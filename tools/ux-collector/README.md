# NFRD External Playwright UX Scene Collector

`collect_ux_scene.py` is the supported external reference collector for [`design.ux-matrix`](../../docs/adr-ux-matrix.md), `nfrd ux-visual`, and the single-command `nfrd ux-collect` CLI wrapper.

`nfrd-core` enforces `#![forbid(unsafe_code)]`, minimal dependencies, and zero browser automation, shell execution, or network calls. Browser rendering stays strictly outside `nfrd-core`: `collect_ux_scene.py` drives headless Chromium via Playwright (`playwright.sync_api`) and writes a bounded, schema-valid `UxSceneBundle` v1 JSON payload (`<= 64,000` UTF-8 bytes) plus optional above-the-fold PNG screenshots (`1x` CSS pixel scale) for hybrid pixel auditing. Release archives bundle `tools/ux-collector/collect_ux_scene.py` alongside `nfrd` so `nfrd ux-collect` works out of the box once Playwright Chromium is installed.

## Prerequisites

- Python `3.10+`
- Playwright for Python with either Playwright's managed Chromium **or** a system Chromium/Chrome/Edge installation:

```bash
python3 -m pip install playwright
python3 -m playwright install chromium   # optional if system Chrome/Chromium/Edge is installed
```

Browser resolution order (`collect_ux_scene.py`, `nfrd ux-collect`, and `nfrd doctor`):

1. Explicit `--browser-executable <path>` (symlinks such as `/usr/bin/google-chrome` are allowed).
2. Environment variables `NFRD_CHROMIUM_PATH` or `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH`.
3. Playwright's managed Chromium cache.
4. Automatic system fallback via `PATH` (`chromium`, `chromium-browser`, `google-chrome`, `google-chrome-stable`, `msedge`) and standard macOS (`/Applications/...`) / Windows (`%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%LOCALAPPDATA%`) install paths.

If Playwright is not installed in the active Python environment, `collect_ux_scene.py` exits cleanly with status `1` (without a Python traceback) and prints:

```text
error: playwright is not installed; run: pip install playwright && playwright install chromium
```

## Single-Command CLI Wrapper (`nfrd ux-collect`)

For end-to-end hybrid DOM + pixel auditing in one command (defaulting to `--scope viewport --preset editorial-craft` and `--viewports phone,desktop`):

```bash
nfrd ux-collect \
  --url https://milestones.media \
  --scope viewport \
  --preset editorial-craft \
  --fail-on high \
  --require-complete
```

When `--profile` is omitted, `nfrd ux-collect` picks a preset-matched default profile (`editorial-craft` -> `editorial-longform`, `material-3`/`apple-hig` -> `mobile-first-utility`, other presets/specs -> `universal-accessible`). Reports emit `profile_override:` whenever a preset overrides the scene profile's default bands and `effective_bands:` immediately after `matrix_preset:` in TSV (e.g. `effective_bands: preset editorial-craft (contrast>=4.50, touch>=24px, type_scale<=7, anti_halation=true)`), and always include top-level `effective_bands` (with `profile_overridden_by_preset`) in JSON.

Use `--preset strict-wcag` for strict WCAG 2.2 AAA (`7.0:1` contrast, `44px` touch targets), `--curve golden-30` to project the scene onto the built-in 30-site linear-algebra UX curve, `--browser-executable <path>` to pin a specific Chrome/Chromium binary, or `--save-dir /tmp/ux-artifacts` to retain the intermediate `scene.json` and `<prefix>_<tier>.png` captures. Run `nfrd doctor --strict` (or `nfrd doctor --strict --browser-executable <path>`) to verify Playwright Chromium actually launches (not merely exists on disk) and preserve actionable launch failure details.

## Committed Golden CI Regression Fixture & Locked Baseline

For deterministic CI checks without launching a browser, the committed `milestones.media` golden viewport fixture lives at [`crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.json`](../../crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.json) with its locked baseline at [`milestones_viewport.baseline.json`](../../crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.baseline.json) (gated in `.github/workflows/ci.yml`):

```sh
nfrd --enable design run design.ux-matrix \
  --preset editorial-craft \
  --require-complete \
  --baseline crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.baseline.json \
  --file crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.json
```

## UX Regression Baselines (`#162`, `v0.2.5`, `v0.2.6` Integrity)

Record a frozen baseline JSON from a live capture or an existing audit JSON report, then fail CI (`exit 2`) on regressions or incompatible comparisons:

```sh
# Record / intentionally update a locked baseline (2-line workflow; --curve locks the manifold contract)
nfrd ux-collect --url https://milestones.media --scope viewport --preset editorial-craft --curve golden-30 \
  --require-complete --write-baseline .nfrd/ux-baseline.json

# Or record from an existing design.ux-matrix JSON report
nfrd ux-baseline record --report /tmp/audit.json --out .nfrd/ux-baseline.json

# Enforce no regressions in CI (default tolerance: 0.05)
nfrd ux-collect --url https://milestones.media --scope viewport --preset editorial-craft --curve golden-30 \
  --baseline .nfrd/ux-baseline.json --baseline-tolerance 0.05 --require-complete

# Offline diff between two saved baseline/report files
nfrd ux-baseline diff --baseline .nfrd/ux-baseline.json --current /tmp/curr.json --tolerance 0.05 --format tsv
```

| Exit code | Meaning |
| --- | --- |
| `0` | Audit passed configured `--fail-on`, `--require-complete`, and `--baseline` checks. |
| `2` | Gate breach: verdict exceeded `--fail-on`, incomplete/mismatched/truncated/unverified coverage under `--require-complete`, or baseline regression / incompatibility (verdict drop, crossing `< 0` even within tolerance, cell drop `> tolerance`, changed `profile`/`matrix_preset`/`effective_bands`/`scope`/`collected_scope`, missing `effective_bands`, coverage invariant violation, removed or incompatible manifold `id`/`config_digest`/`viewport_knots_px`/trajectory targets, or `hybrid`-to-`dom` / pixel coverage downgrade). |
| `1` | Runtime or input error (missing browser, invalid JSON/spec/baseline, symlink rejected, or size limit exceeded). |

Diagnostic integrity invariants (`#158`–`#161`, `v0.2.5`, `v0.2.6`):

- **No scope escalation (`#158`):** `collected_scope` stays immutable; requesting `full_document` on a `viewport`-collected scene reports `coverage_status: "insufficient_scope"` and `SCOPE ESCALATION`, exiting `2` under `--require-complete`.
- **Separate DOM & decoder-verified pixel coverage (`#159`, `v0.2.5`, `v0.2.6`):** JSON exposes `dom_coverage_status`, `pixel_coverage_status` (`complete`, `partial`, `mismatched`, `unverified`, `viewport_only`, `none`), and per-viewport `evidence_mode` / `has_pixels`. Pixel provenance is granted strictly after PNG decoding and coordinate validation; forging `"source": "hybrid"` or stuffing pixel claims on DOM/screenshot JSON fails closed (`Incomplete`), and mismatched/unverified/viewport-only PNGs never qualify as full-document complete evidence.
- **Media collisions, independent hard/soft channels & measurement confidence (`#160`–`#161`, `v0.2.5`, `v0.2.6`):** same-`z_index` undecorated `Media`-on-`Media` overlaps require `>= 3x` backdrop containment; structural `nav` is excluded from contrast sampling; collector emits `bg_kind` (`solid`/`gradient`/`translucent`/`media`), `animated`, `effOpacity`, and `pixel_capture`; gamma-encoded sRGB alpha compositing runs before relative luminance (`rgba(0,0,0,0.8)` over `#ffffff` ≈ `12.63:1`); uncertain failures (gradient, ambiguous translucent, animated, pixel-only) are capped at `Review` (`score >= -0.499`, `confidence <= 0.60`, `*_uncertain`) in an independent advisory channel and never suppress confirmed `High` violations (strictly monotone and permutation-invariant).

## Direct Collector CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--url <URL_OR_FILE_URI>` | *(required)* | Target `https://` / `http://` URL, `file://` URI, `data:text/html,...` URI, or local HTML file path. |
| `--out-scene <PATH.json>` | *(required)* | Destination path for `UxSceneBundle` v1 JSON (`<= 64,000` UTF-8 bytes). |
| `--screenshot-dir <DIR>` | *(optional)* | When set, saves above-the-fold `<prefix>_<tier>.png` screenshots at `device_scale_factor=1` for `nfrd ux-visual --scene`. |
| `--prefix <SLUG>` | `capture` | Filename prefix for screenshots written into `--screenshot-dir`. |
| `--profile <PROFILE_ID>` | `universal-accessible` | Target NFRD design profile ID (`1..=64` UTF-8 bytes). |
| `--scope <SCOPE>` | `full-document` | Analysis scope (`full-document` / `full_document` or `viewport`). `viewport` filters candidates to above-the-fold `[0, vp.height)` before the 256-node cap so 100% of the node budget goes to the active fold. |
| `--browser-executable <PATH>` | *(auto)* | Optional path to a Chromium/Chrome/Edge binary (symlinks allowed). Overrides `NFRD_CHROMIUM_PATH`, `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH`, Playwright cache, and system fallback. |
| `--ignore-https-errors` | `false` | Ignore HTTPS certificate errors inside isolated container or corporate TLS-intercepting proxy environments. |
| `--viewports <CSV>` | `phone,tablet,desktop,ultrawide` | Comma-separated subset of canonical tiers: `phone` (`390x844`), `tablet` (`768x1024`), `desktop` (`1440x900`), `ultrawide` (`1920x1080`). |

## Direct Two-Step Usage Examples

### 1. Multi-Viewport DOM Scene Audit (`full-document` vs `viewport`)

```bash
python3 tools/ux-collector/collect_ux_scene.py \
  --url https://example.com \
  --profile editorial-longform \
  --scope viewport \
  --out-scene /tmp/scene.json

nfrd --enable design run design.ux-matrix --preset editorial-craft --file /tmp/scene.json --fail-on high --require-complete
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
  --preset editorial-craft \
  --scene /tmp/scene.json \
  --viewport phone=/tmp/shots/site_phone.png \
  --viewport tablet=/tmp/shots/site_tablet.png \
  --viewport desktop=/tmp/shots/site_desktop.png \
  --viewport ultrawide=/tmp/shots/site_ultrawide.png \
  --fail-on high \
  --require-complete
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
8. **Intentional Media Layering & Hardened `responsive_crop` (`#150`):** Marks `media` (`<img>`, `<video>`, `<canvas>`) with `responsive_crop: true` when any intentional responsive framing signal is present:
   - Explicit opt-in attribute `data-nfrd-crop` (or `data-ux-crop`)
   - Aspect-preserving `object-fit` (`cover`, `contain`, `scale-down`, `none`)
   - Art-directed `<picture>` containing `<source media="...">` or `<source srcset="...">`
   - Ancestor-clipped hero frame (`overflow: hidden | clip`) or viewport-spanning hero `<video>` / `<canvas>` (`>= 75%` viewport width)
   Meanwhile, `natural_aspect` continues to be emitted on `<img>` elements with `object-fit: fill` (`naturalWidth > 0 && naturalHeight > 0`), so genuinely stretched or squished images still fail `DSN-026`. Stacked stage media and large background media backdrops (`>= 3x` foreground area covering `>= 80%` of foreground content) are marked `decorative_overlap: true`.
9. **Non-Text Controls:** Marks icon-only `<button>` / `<a>` controls with zero visible text characters `non_text: true`, omits typography metrics, and never fabricates text contrast/halation from unused inherited `color` (resolving visible `<svg>` stroke/fill only when an explicit solid background fill is present).
10. **Effective Background Compositing:** Walks ancestors alpha-compositing solid `rgb`/`rgba` layers into `#rrggbb`. If any ancestor before an opaque solid surface uses `background-image` (gradients or URLs) or an overlapping `<video>`, `<canvas>`, `<img>`, or `<picture>` backdrop, `bg` is omitted (`null`) rather than fabricating `#ffffff` so hybrid `nfrd ux-visual` measures actual rendered pixels.
11. **Primary CTA & Destructive Action Detection:** Marks primary submit/accent/hero CTAs `primary_cta: true` (preferring above-the-fold primary CTAs over repeated footer buttons, while preserving below-the-fold detection when no above-the-fold CTA exists) and marks explicit danger/delete actions `destructive: true`.
12. **Truncation Coverage Metadata & `UxSceneBundle` v1 Bounds:** Records per-viewport `coverage` (`eligible_nodes`, `collected_nodes`, `truncated`, updated accurately if byte-budget tail trimming occurs) while enforcing `1..=4` unique viewports, `<= 256` nodes per viewport, `<= 64`-byte strings, finite non-negative box dimensions, and `<= 64,000` UTF-8 output bytes.
