# NFRD External Playwright UX Scene Collector

`collect_ux_scene.py` is the supported external reference collector for [`design.ux-matrix`](../../docs/adr-ux-matrix.md) and `nfrd ux-visual`.

`nfrd-core` and `nfrd` enforce `#![forbid(unsafe_code)]`, minimal dependencies, and zero browser automation, shell execution, or network calls. Browser rendering stays strictly outside the Rust crate tree: `collect_ux_scene.py` drives headless Chromium via Playwright (`playwright.sync_api`) and writes a bounded, schema-valid `UxSceneBundle` v1 JSON payload (`<= 64,000` UTF-8 bytes) plus optional above-the-fold PNG screenshots (`1x` CSS pixel scale) for hybrid pixel auditing.

## Prerequisites

- Python `3.10+`
- Playwright for Python with Chromium installed:

```bash
python3 -m pip install playwright
python3 -m playwright install chromium
```

## CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--url <URL_OR_FILE_URI>` | *(required)* | Target `https://` / `http://` URL, `file://` URI, `data:text/html,...` URI, or local HTML file path. |
| `--out-scene <PATH.json>` | *(required)* | Destination path for `UxSceneBundle` v1 JSON (`<= 64,000` UTF-8 bytes). |
| `--screenshot-dir <DIR>` | *(optional)* | When set, saves above-the-fold `<prefix>_<tier>.png` screenshots at `device_scale_factor=1` for `nfrd ux-visual --scene`. |
| `--prefix <SLUG>` | `capture` | Filename prefix for screenshots written into `--screenshot-dir`. |
| `--profile <PROFILE_ID>` | `universal-accessible` | Target NFRD design profile ID (`1..=64` UTF-8 bytes). |
| `--scope <SCOPE>` | `full-document` | Analysis scope (`full-document` / `full_document` or `viewport`). `viewport` filters candidates to above-the-fold `[0, vp.height)` before the 256-node cap so 100% of the node budget goes to the active fold. |
| `--ignore-https-errors` | `false` | Ignore HTTPS certificate errors inside isolated container or corporate TLS-intercepting proxy environments. |
| `--viewports <CSV>` | `phone,tablet,desktop,ultrawide` | Comma-separated subset of canonical tiers: `phone` (`390x844`), `tablet` (`768x1024`), `desktop` (`1440x900`), `ultrawide` (`1920x1080`). |

## Usage Examples

### 1. Multi-Viewport DOM Scene Audit (`full-document` vs `viewport`)

```bash
python3 tools/ux-collector/collect_ux_scene.py \
  --url https://example.com \
  --profile product-launch-landing \
  --scope viewport \
  --out-scene /tmp/scene.json

nfrd --enable design run design.ux-matrix --file /tmp/scene.json --fail-on high
```

### 2. Hybrid DOM + Pixel Visual Audit (`nfrd ux-visual`)

```bash
python3 tools/ux-collector/collect_ux_scene.py \
  --url https://example.com \
  --profile editorial-longform \
  --scope viewport \
  --out-scene /tmp/scene.json \
  --screenshot-dir /tmp/shots \
  --prefix site

nfrd ux-visual \
  --scene /tmp/scene.json \
  --viewport phone=/tmp/shots/site_phone.png \
  --viewport tablet=/tmp/shots/site_tablet.png \
  --viewport desktop=/tmp/shots/site_desktop.png \
  --viewport ultrawide=/tmp/shots/site_ultrawide.png \
  --fail-on high
```

### 3. Isolated TLS Proxy / Local HTML Capture

```bash
python3 tools/ux-collector/collect_ux_scene.py \
  --url https://github.com/ \
  --ignore-https-errors \
  --viewports phone,desktop \
  --out-scene /tmp/gh_scene.json
```

## DOM Capture Semantics

To prevent synthetic collector false positives without weakening `design.ux-matrix` thresholds or fabricating unmeasured styles, the collector applies twelve deterministic rules:

1. **Cross-Viewport Stable Semantic IDs (`1..=64` ASCII `[a-z0-9._-]`):** Derived from `el.id`, `data-testid`, `aria-label`, or `<tag>-<landmark>-<content_slug>` and deduplicated per viewport without pixel coordinates so `DSN-026` matches identical elements across `phone`, `tablet`, `desktop`, and `ultrawide`.
2. **Parent Hierarchy & Presentational Deduplication:** Emits `parent_id` pointing to the nearest captured layout ancestor and skips nested presentational children (`<span>`, `<svg>`, `<img>`, `<strong>`, etc.) inside `<button>`, `<a>`, `<summary>`, and `<label>` so inner icons/spans never synthesize `0px` sibling gaps or fake overlaps. For `<label>` elements wrapping form controls, measures the caption range box directly and wires `label_for`.
3. **Visibility, `sr_only` & Inactive State Filtering:** Skips `display: none`, `visibility: hidden`, `opacity: 0`, `[aria-hidden="true"]`, `[inert]`, zero-area boxes, screen-reader-only helpers (`<= 1.5x1.5` px, `clip: rect(0,0,0,0)`, `clip-path: inset(50%)`, off-canvas skip links), and empty `pointer-events: none` triggers (marking remaining `pointer-events: none` nodes `interactive: false`).
4. **Ancestor `overflow: hidden | clip` Intersection:** Intersects each element rect against clipping ancestors' padding/client boxes, drops nodes clipped to zero area, and marks partially clipped nodes `clipped_by_ancestor: true` when the document itself has no horizontal overflow (`scrollWidth <= innerWidth + 1`).
5. **Scroll-Container Awareness:** Sets `scrollable_x: true` / `scrollable_y: true` when an element or enclosing scroll container has `overflow-x` / `overflow-y` in `auto | scroll` with active scrollable range.
6. **Full-Card Transparent Overlay Links:** Marks `<a>` overlays covering `> 25%` of viewport area (or transparent card-wrapper / stretched-link anchors without direct text) with `decorative_overlap: true` and `non_text: true`.
7. **Inline Lead-In Typography Disambiguation:** Inspects `getClientRects()` line boxes for `display: inline` siblings (such as inline `<h2>` + `<p>` run-in copy). When outer `getBoundingClientRect()` boxes overlap solely because the second element wraps onto subsequent lines without line-box intersection (`<= 2px²`), marks the lead-in inline element `decorative_overlap: true`.
8. **Intentional Media Layering & `responsive_crop`:** Marks `media` (`<img>`, `<video>`, `<canvas>`) with `responsive_crop: true` when `object-fit` is `cover` or `contain` so `DSN-026` distinguishes intentional art-directed framing from `object-fit: fill` aspect distortion, and marks stacked stage media or large background media backdrops (`>= 3x` foreground area covering `>= 80%` of foreground content) `decorative_overlap: true`.
9. **Non-Text Controls:** Marks icon-only `<button>` / `<a>` controls with zero visible text characters `non_text: true`, omits typography metrics, and never fabricates text contrast/halation from unused inherited `color` (resolving visible `<svg>` stroke/fill only when an explicit solid background fill is present).
10. **Effective Background Compositing:** Walks ancestors alpha-compositing solid `rgb`/`rgba` layers into `#rrggbb`. If any ancestor before an opaque solid surface uses `background-image` (gradients or URLs) or an overlapping `<video>`, `<canvas>`, `<img>`, or `<picture>` backdrop, `bg` is omitted (`null`) rather than fabricating `#ffffff` so hybrid `nfrd ux-visual` measures actual rendered pixels.
11. **Primary CTA & Destructive Action Detection:** Marks primary submit/accent/hero CTAs `primary_cta: true` (preferring above-the-fold primary CTAs over repeated footer buttons, while preserving below-the-fold detection when no above-the-fold CTA exists) and marks explicit danger/delete actions `destructive: true`.
12. **Truncation Coverage Metadata & `UxSceneBundle` v1 Bounds:** Records per-viewport `coverage` (`eligible_nodes`, `collected_nodes`, `truncated`, updated accurately if byte-budget tail trimming occurs) while enforcing `1..=4` unique viewports, `<= 256` nodes per viewport, `<= 64`-byte strings, finite non-negative box dimensions, and `<= 64,000` UTF-8 output bytes.
