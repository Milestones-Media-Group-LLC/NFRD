# ADR: Signed UX Fit Matrix (`design.ux-matrix`) and `UxSceneBundle` v1

Status: **Accepted & Implemented — Slice 1 (`design.ux-matrix`), Slice 2 (`design-vision`), Slice 3 (`MatrixSpec`, presets, `ux-calibrate`), `v0.2.1` dogfooding hardening (`#131`–`#137`), `v0.2.2` precision/scope/explainability (`#140`–`#144`), and `v0.2.3` ergonomics/calibration/coverage/layering (`#147`–`#151`) (2027-01-01)**.

## Context

`NFRD` (`F3-2`) introduced `design.ui-ux.recommend` (13 domain profiles backed by `Bm25Index`) and `design.ui-audit` (`DSN-001`..`DSN-014` static Tree-sitter HTML/CSS/SVG and W3C DTCG JSON auditing). Static AST rules catch token, syntax, and semantic hygiene defects:

- `DSN-001`: hardcoded color literals
- `DSN-002`: typography cliches / missing fallback family
- `DSN-003`: specificity overrides (`!important`)
- `DSN-004`: inline `style=` attributes
- `DSN-005`: static CSS/DTCG WCAG contrast pairs
- `DSN-006`: AI-slop indigo/violet palette and harsh `#000000`/`#ffffff` pairs
- `DSN-007`: outline suppression and reduced-motion hygiene
- `DSN-008`: semantic HTML accessibility (`alt`, clickable `<div>`/`<span>`, unlabeled `<button>`)
- `DSN-009` / `DSN-010` / `DSN-012`: SVG `viewBox`, accessibility labels, and active scripting (`<script>`, `on*`, `javascript:` URIs)
- `DSN-011`: diagram micro-type
- `DSN-013` / `DSN-014`: DTCG token structure and perceptual color hygiene

Static source inspection cannot observe rendered box geometry, sibling overlaps, horizontal overflow, text clipping, physical touch-target sizing, thumb-zone distance, Fitts flow difficulty, Gestalt spacing ratios, 4px grid rhythm, above-the-fold whitespace balance, composited contrast over background noise, or cross-viewport reflow continuity.

Because `nfrd-core` enforces `#![forbid(unsafe_code)]`, minimal dependencies, and **zero browser automation, shell execution, network calls, or LLM APIs**, rendered auditing must separate capture from evaluation. External collectors (Playwright/CDP, Flutter widget tests, or opt-in `design-vision` pixel extraction) emit a bounded, closed `UxSceneBundle` v1 JSON payload; `design.ux-matrix` evaluates it deterministically in pure Rust with zero new Cargo dependencies (`design` already enables `ast` -> `serde` + `serde_json`) and zero raw input reflection.

## Decision

`NFRD` adds `design.ux-matrix` (aliases: `ux-matrix`, `layout-audit`, `ux-fit`) under `crates/nfrd-core/src/skills/design/ux_matrix.rs` and submodules (`scene.rs`, `fit.rs`, `geometry.rs`, `continuity.rs`, `ergonomics.rs`, `perception.rs`, `render.rs`, `spec.rs`), recommended by `design.architect`, alongside the closed Draft 2020-12 schemas `SchemaKind::UxScene` (`crates/nfrd-core/src/schema/ux_scene.rs`, `nfrd pkg schema ux-scene`) and `SchemaKind::UxMatrixSpec` (`crates/nfrd-core/src/schema/ux_matrix_spec.rs`, `nfrd pkg schema ux-matrix-spec`). `ux_matrix.rs` exposes `evaluate_ux_bundle` and `parse_scene_bundle` so the Slice 2 `design-vision` analyzer reuses the identical validation, scoring, and TSV/JSON rendering pipeline.

### 1. Signed Vector Axis `[-1.00, +1.00] ∪ {null}`

Every matrix cell stores `Option<i16>` in basis points (`-1000..=1000`):

- **Fixed-point formatting:** rendered strictly via integer math with an explicit sign (`bps >= 0` -> `+{}.{:02}` via `(bps + 5) / 10`; `bps < 0` -> `-{}.{:02}` rounded away from zero so any negative `bps < 0` prints at most `-0.01`, never `0.00`).
- **Pass/fail boundary (`0.00`):** `Some(s)` with `s >= 0` passes on that column. `Some(s)` with `s < 0` represents a measured UX defect and emits a finding row.
- **Defects vs. parser errors:** malformed JSON, unknown fields (`#[serde(deny_unknown_fields)]`), `scene_version != 1`, empty or oversized arrays, duplicate tiers or node IDs, unknown profiles, invalid `level` (`1..=6`), non-finite floats, negative rect dimensions, or out-of-range `pixel_stats` never masquerade as negative UX scores. They return `verdict: Incomplete` with a static `incomplete_reason: <code>`, all matrix cells `null`, `min_hard: null`, `min_soft: null`, `min_cell: null`, `bell_state: incomplete`, and `findings: 0`. Input exceeding `MAX_SCAN_BYTES` (`64 KiB`) fails closed with `Err(Error::InputLimit)`; unknown or duplicate `tone:` / `format:` directives fail closed with `Err(Error::NotFound(...))`.
- **Honest `null`:** `None` encodes unmeasured or inapplicable cells (for example `DSN-017` on `desktop`/`ultrawide`, `DSN-026` with fewer than two viewports, or missing contrast/flow inputs). `null` renders as literal `null` in TSV and JSON, is never coerced to `0.00` or `+1.00`, and is excluded from minima.
- **No composite mean:** weighted averages let high whitespace or alignment scores mask an overlapping CTA or unreadable text. Verdict gating uses worst-case minima only:
  - `min_hard`: minimum non-null cell across hard rules (`DSN-015`, `DSN-024`).
  - `min_soft`: minimum non-null cell across soft rules (`DSN-017`, `DSN-018`, `DSN-020`, `DSN-021`, `DSN-023`, `DSN-026`).
  - `min_cell`: minimum across all non-null cells.
  - `verdict`: `Incomplete` (validation error or `min_cell` is `None`), `High` (`min_hard < Some(0)` or `min_cell <= Some(-500)`), `Review` (`min_cell < Some(0)`), else `Clean`.

### 2. Scoring Curves, Two-Tailed Flat-Top Bell, and `bell_state`

`fit.rs` provides four pure scoring primitives returning basis points in `-1000..=1000`:

- `score_binary(violations)`: `0 => +1000`, `_ => -1000` (hard layout invariants).
- `score_ramp_up(x, fail_full, pass_zero, ideal_full)`: piecewise linear ascending curve (`-1000` at/below `fail_full`, `0` at `pass_zero`, `+1000` at/above `ideal_full`).
- `score_ramp_down(x, ideal_full, pass_zero, fail_full)`: mirror piecewise linear descending curve (`+1000` at/below `ideal_full`, `0` at `pass_zero`, `-1000` at/above `fail_full`).
- `score_trapezoid(x, band)`: two-tailed flat-top bell parameterized by `TrapezoidBand { fail_lo, pass_lo, sweet_lo, sweet_hi, pass_hi, fail_hi }`: `+1000` across `[sweet_lo, sweet_hi]`, linearly falling to `0` at `pass_lo`/`pass_hi`, and linearly falling to `-1000` at `fail_lo`/`fail_hi`.

Because real interfaces balance competing tensions (information density vs. breathing room, hit-target reach vs. screen share, grouping tightness vs. clutter), crafted screens naturally form a positive bell with moderate headroom variation rather than pinning every soft metric at `+1.00`. `bell_state` summarizes that distribution:

| `bell_state` | Condition | Interpretation |
| --- | --- | --- |
| `incomplete` | `verdict == Incomplete` | Scene failed validation or contained zero measurable cells. |
| `skew_negative` | `min_cell < Some(0)` | At least one rule recorded a UX defect below `0.00`. |
| `saturated_high` | `>= 4` non-null soft cells and all `>= 980` (`+0.98`) | Every soft dimension hit the ceiling; check for synthetic fixtures, stripped screens, or uncalibrated inputs. |
| `healthy_bell` | Otherwise | All measured cells pass without collapsing into uniform saturation. |

### 3. Anti-Gaming Guardrails (Goodhart's Law)

Every heuristic threshold invites reward hacking if optimized blindly:

- **Sterile Swiss-grid bias:** single universal whitespace and alignment cutoffs penalize dense trading terminals and expressive editorial layouts. `ProfileBands` parameterizes whitespace, alignment, horizontal balance, contrast floor, and touch floor across all 13 `DESIGN_PROFILES` IDs (see table below).
- **Giant-CTA Fitts hack:** inflating a button across the screen shrinks Fitts index of difficulty toward zero. `DSN-017` caps button area ratio with `score_ramp_down((w * h) / (W * H), 0.06, 0.20, 0.40)`.
- **Pure `#000000/#ffffff` contrast hack:** maximizing WCAG ratio (`21:1`) with raw black on pure white causes harsh halation on opinionated aesthetic profiles. Under `v0.2.1` (`#133`), `DSN-024` gates this strictly behind `anti_halation: true` (default `false` on normative `wcag-2.2-aa`, `wcag-2.2-aaa`, `universal-accessible`, and `clinical-health`) and skips `non_text: true` controls and `Media`. When enabled and WCAG contrast otherwise passes, `#000000/#ffffff` (or `pixel_stats.harsh_bw_ratio > 0.35`) emits `-250` (`-0.25`) with `soft_override = true` and `relation = "anti_halation"`, entering `min_soft` as `Review` (never `min_hard` / `High`).
- **`clickable_div` `null`-evasion:** omitting `interactive: true` on clickable `<div>`/`<span>` wrappers to skip `DSN-017`. Setting `clickable_div: true` immediately forces `DSN-017` to `-1000` (`-1.00`).
- **Empty-screen whitespace hack:** removing content to push whitespace ratio toward `1.0`. The right tail of `score_trapezoid` in `DSN-023` drops back through `0` at `pass_hi` to `-1000` at `fail_hi`.
- **Button soup:** marking every action `primary_cta` to guarantee reach or parity. `DSN-018` checks Hick-Hyman competition entropy when `>= 3` above-the-fold `primary_cta` nodes appear (`score_ramp_down(h_norm, 0.70, 0.92, 0.99)`).
- **Intentional overlap:** layering art, badges, or background surfaces is annotated via `decorative_overlap: true` (and `Container`/`Surface` role exclusions) rather than loosening `DSN-015` intersection checks.
- **Scope honesty:** `design.ux-matrix` measures **visual and ergonomic hygiene, not complete product UX**. It does not evaluate copy clarity, brand voice, workflow correctness, emotional trust, assistive-tech semantics beyond supplied flags, or end-to-end task completion.

### 4. Profile Bands (All 13 `DESIGN_PROFILES` IDs)

When `profile` is omitted or `null`, `UxSceneBundle` defaults to `universal-accessible`. Unknown profile IDs return `verdict: Incomplete`.

| Profile Group | Profile IDs | Whitespace `(fail_lo, pass_lo, sweet_lo, sweet_hi, pass_hi, fail_hi)` | `align_pass` / `align_fail` | `balance_pass` | `contrast_floor` | `touch_floor` | `type_scale_max` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Dense | `fintech-terminal`, `enterprise-console` | `(0.06, 0.12, 0.16, 0.34, 0.52, 0.72)` | `0.65 / 0.90` | `0.18` | `4.5` | `44.0` | `6` |
| Generous | `editorial-longform` | `(0.16, 0.28, 0.35, 0.62, 0.76, 0.88)` | `0.78 / 0.96` | `0.18` | `4.5` | `24.0` | `7` |
| Generous | `creative-showcase` | `(0.16, 0.28, 0.35, 0.62, 0.76, 0.88)` | `0.78 / 0.96` | `0.26` | `4.5` | `24.0` | `7` |
| Generous | `product-launch-landing` | `(0.16, 0.28, 0.35, 0.62, 0.76, 0.88)` | `0.65 / 0.90` | `0.18` | `4.5` | `44.0` | `6` |
| Standard | `saas-dashboard`, `developer-docs-cli`, `ecommerce-storefront`, `agentic-workbench`, `diagram-architecture-explorer` | `(0.10, 0.20, 0.26, 0.52, 0.68, 0.84)` | `0.65 / 0.90` | `0.18` | `4.5` | `44.0` | `6` |
| Standard (AAA) | `clinical-health`, `universal-accessible` | `(0.10, 0.20, 0.26, 0.52, 0.68, 0.84)` | `0.65 / 0.90` | `0.18` | `7.0` | `44.0` | `6` |
| Standard (Touch) | `mobile-first-utility` | `(0.10, 0.20, 0.26, 0.52, 0.68, 0.84)` | `0.65 / 0.90` | `0.18` | `4.5` | `48.0` | `6` |

### 5. Exact 8-Rule Matrix (`DSN-015`..`DSN-026`)

Rule IDs retain explicit sparse numbering within `DSN-015`..`DSN-026`. A finding row is emitted iff the cell score is `Some(s)` with `s < 0`.

| Rule | Category | Tier | Columns | Evaluation & Sub-Scores (worst-case min when multiple apply) | `null` Condition |
| --- | --- | --- | --- | --- | --- |
| `DSN-015` | `layout_collision` | Hard | per-vp | `score_binary(defects)` excluding `is_sr_only()` nodes. Defects: sibling overlap (same `parent_id`, same `z_index`, neither `decorative_overlap`, neither `Container\|Surface`, neither full-card overlay `Link`, neither `is_intentional_media_layer` — concentric `Media` pair with `intersection_area >= 0.80 * min(area_a, area_b)` or a `Media` backdrop `>= 3.0x` area enclosing `>= 80%` of a foreground node, intersection area `> 1.0` px²); horizontal overflow (visible `w > 0 && h > 0`, `!clipped_by_ancestor`, not inside `scrollable_x` parent, `x < -1.0` or `x + w > vp.width + 1.0`); clipping (`overflow_x && !scrollable_x` or `overflow_y && !scrollable_y` on `Text\|Heading\|Label\|Button`); above-the-fold starvation (`Heading` with `level == Some(1)` or `primary_cta` at `y >= vp.height`). | `nodes.is_empty()` |
| `DSN-017` | `touch_ergonomics` | Soft | `phone`, `tablet` | Any non-`sr_only` `clickable_div` -> `-1000`. On non-`sr_only` interactive nodes (`interactive \|\| Button\|Link\|Input`): adaptive hit target `score_trapezoid(w.min(h), fail_lo, bands.touch_floor, sweet_lo, sweet_hi, 120.0, 220.0)` with `fail_lo = (touch_floor - 20.0).clamp(12.0, 24.0)`, `sweet_lo = touch_floor.max(48.0)`, `sweet_hi = sweet_lo.max(72.0)` (`24px` SC 2.5.8 floor ramps smoothly across `12..24`); giant-CTA cap `score_ramp_down((w*h)/(W*H), 0.06, 0.20, 0.40)`; sibling gap `score_ramp_up(min_gap, 0.0, 8.0, 16.0)` (same `parent_id` and `z_index`, edge gap `dx.max(dy)`, `0` if overlapping); `phone`-only `primary_cta` thumb energy `e = hypot(cx - 0.5*W, cy - 0.82*H) / hypot(W, H)`, `score_ramp_down(e, 0.35, 0.58, 0.78)`. | `desktop`, `ultrawide`, or no interactive nodes (and no `clickable_div`) |
| `DSN-018` | `fitts_flow` | Soft | per-vp | Flows = `vp.flows`, or if empty and `source != screenshot`, inferred `primary` edge from last non-`sr_only` `Input` to first non-`sr_only` `primary_cta`. Non-destructive `ID = log2(d / w_eff + 1.0)` with `w_eff = to.w.min(to.h).max(1.0)`; mobile trapezoid `(0.0, 0.4, 1.2, 3.2, 4.2, 6.2)`, desktop `(0.0, 0.4, 1.2, 3.8, 5.0, 7.0)`. Destructive-CTA adjacency (`primary_cta` + `destructive`, same `z_index`): `score_ramp_up(gap, 0.0, 12.0, 24.0)`. Hick-Hyman competition (`>= 3` above-the-fold `primary_cta`, normalized entropy `h_norm`): `score_ramp_down(h_norm, 0.70, 0.92, 0.99)`. | No flows, no destructive pair, and `< 3` primary CTAs |
| `DSN-020` | `gestalt_proximity` | Soft | per-vp | Excludes `is_sr_only()` nodes and full-card overlay `Link`s from target/external-neighbor candidates; `nearest_external` also skips `ext.decorative_overlap` and `Media` backdrops enclosing the anchor (`backdrop_contains(ext, anchor)`), and restricts external neighbors to `\|ext.cy - anchor.cy\| <= vp.height`. Pairs `(anchor, target)` via `anchor.label_for == Some(target.id)` or `Heading\|Label` with nearest non-anchor sibling sharing `parent_id` and `cy_target >= cy_anchor - 2.0`. One-sided `rho = d_inter / d_intra.max(1.0)` scored with `score_ramp_up(rho, 1.0, 1.45, 2.2)` (`relation: "proximity"`), plus detached-anchor guard when `d_intra > 56.0` (`score_ramp_down(d_intra, 32.0, 56.0, 96.0)`, `relation: "anchor_detached"`). Role-aware typography scale (`>= 2` sized nodes total): hard H1 inversion (`level == Some(1)` and `font_size_px <= body_median`) -> `-1000` (`relation: "type_hierarchy"`); separate `1.0px` clustering for `Heading` vs `Text`/`Label` taking the larger bucket against `max_steps = bands.type_scale_max.max(2)` (`ideal = max(max_steps - 2.0, 2.0)`, `fail_full = max_steps + 3.0`, floored at `0` for `<= max_steps` clusters, negative only above `max_steps`, `soft_override`, `relation: "type_scale"`). | Neither proximity pairs nor typography scale applies |
| `DSN-021` | `grid_alignment` | Soft | per-vp | On visible non-container, non-`sr_only`, non-overlay-`Link` leaf nodes (`w > 0 && h > 0`, not `Container\|Surface`): cluster `{x, x+w}` within `2.0` px (`nx`) and `{y, y+h}` within `2.0` px (`ny`); `c_align = (nx + ny) / (4 * n)`, `score_ramp_down(c_align, 0.45, bands.align_pass, bands.align_fail)`. 4px rhythm quantization over positive same-parent sibling gaps in `[1.0, 96.0]`: `mean_res = mean(\|gap - round(gap / 4) * 4\|)`, `score_ramp_down(mean_res, 0.4, 1.2, 2.0)`. | `< 3` eligible leaf nodes |
| `DSN-023` | `whitespace_balance` | Soft | per-vp | Visible non-container, non-`sr_only`, non-overlay-`Link` leaves clipped to `[0, W] x [0, H]`. Above-the-fold whitespace via exact X sweep-line rectangle union area: `ws = 1 - union / (W * H)`, `score_trapezoid(ws, bands.whitespace)`. Optical horizontal balance using `pixel_stats.centroid_x` or area-weighted `centroid_x / W`: drift `\|cx - 0.5\|`, `score_ramp_down(drift, 0.08, bands.balance_pass, 0.35)`. Pixel clutter (`pixel_stats.clutter_tile_ratio`): `score_ramp_down(r, 0.45, 0.65, 0.85)`. | No leaves and `pixel_stats` is `None` |
| `DSN-024` | `rendered_contrast` | Hard | per-vp | Skips `is_sr_only()`, `Container\|Surface`, and `Media`. Uses `rendered_contrast` or parsed `(fg, bg)` via `color::{parse_color_expr, wcag_contrast_ratio, is_pure_black, is_pure_white}`. Floor = `3.0` if `non_text` or `font_size_px >= 24.0` (`4.5` if `bands.contrast_floor >= 7.0`), else `bands.contrast_floor`. `score_ramp_up(ratio, 1.5, floor, (floor + 2.5).max(7.0))`. Pure `#000000/#ffffff` pair or `pixel_stats.harsh_bw_ratio > 0.35` applies only when `bands.anti_halation` is `true` and `!node.non_text`, emitting `-250` with `soft_override = true` (`Review`, never `High`). Text-over-noise halo variance (`halo_luma_sigma` or `pixel_stats.halo_luma_sigma_max`): `score_ramp_down(sigma, 0.08, 0.18, 0.35)`. | No contrast or halo inputs |
| `DSN-026` | `viewport_continuity` | Soft | `cross` | Viewports sorted canonically (`phone < tablet < desktop < ultrawide`), excluding `is_sr_only()`. Sub-scores: Kendall's tau on matched `Heading\|Button\|Nav\|Input\|Text` IDs (`>= 3`) and media aspect pair drift (`\|ln((wb/hb) / (wa/ha))\|`) skip pairs where either viewport has `source == screenshot` (synthetic `seg_N` IDs); pair drift also skips nodes with `responsive_crop: true` (expanded `v0.2.3` signals: `data-nfrd-crop`/`data-ux-crop`, aspect-preserving `object-fit`, `<picture>`, ancestor-clipped hero frames, viewport-spanning video/canvas), while `natural_aspect` (`object-fit: fill`) drift (`score_ramp_down(max_drift, 0.02, 0.06, 0.25)`), primary-CTA parity (widest has `>= 1` `primary_cta` and `phone` has `0` `primary_cta` and `0` `Nav` -> `-1000`), and tablet reflow cliff (`ws_desktop - ws_tablet > 0.18 && ws_tablet < bands.whitespace.pass_lo` -> `score_ramp_down(diff, 0.10, 0.18, 0.35)`) always run when applicable. | `< 2` viewports or no sub-score applies |

### 6. `UxSceneBundle` v1 Schema and Directive Headers

`nfrd pkg schema ux-scene` emits the closed Draft 2020-12 JSON Schema (`$id = "urn:nfrd:schema:v1:ux-scene"`). `crates/nfrd-core/src/schema/ux_scene.rs` compiles under `package` without requiring `design`, enforcing `additionalProperties: false` on every object (`UxSceneBundle`, `ViewportSnapshot`, `ViewportCoverage`, `SceneNode`, `Rect`, `FlowEdge`, `PixelStats`).

Bounded limits:

- `scene_version`: required integer constant `1`.
- `scope` (`v0.2.2`, `#140`): optional root enum `"full_document"` (default) or `"viewport"` (filters each snapshot to non-`sr_only` nodes overlapping `[0, vp.height)` before rule evaluation, clearing dangling `parent_id`/`label_for`/`flows`).
- `MAX_SCAN_BYTES`: `64 KiB` (`65536` bytes) total input ceiling.
- `viewports`: `1..=4` unique tiers (`phone`, `tablet`, `desktop`, `ultrawide`); `width` and `height` in `(0, 16384.0]`; optional `coverage` (`v0.2.2`, `#144`; strict invariants in `v0.2.3`, `#149`): `{ eligible_nodes: 0..=65535, collected_nodes: 0..=256, truncated: bool }` enforcing `collected_nodes == vp.nodes.len()`, `eligible_nodes >= collected_nodes`, and `collected_nodes < eligible_nodes => truncated == true` (`Err("invalid_coverage")` otherwise).
- `nodes`: up to `256` per viewport; unique `id` within each viewport; `level` in `1..=6` when present; `rect.w >= 0.0`, `rect.h >= 0.0`; optional boolean semantics: `sr_only` (also inferred when `w <= 1.5 && h <= 1.5`), `clipped_by_ancestor`, `non_text` (`v0.2.1`, `#135`), and `responsive_crop` (`v0.2.2`/`v0.2.3`, `#143`/`#150`). Full-card overlay `Link`s (`> 25%` viewport area enclosing non-container siblings) are excluded from opaque whitespace, alignment, sibling overlap, and proximity candidates.
- `flows`: up to `128` per viewport; `from` and `to` must exist in the viewport's `nodes`.
- String identifiers (`id`, `parent_id`, `label_for`, `from`, `to`, `profile`, `fg`, `bg`): `<= 64` bytes (`minLength: 1` for IDs/references).
- `pixel_stats`: optional nullable object whose five fields (`clutter_tile_ratio`, `centroid_x`, `centroid_y`, `halo_luma_sigma_max`, `harsh_bw_ratio`) are finite numbers in `[0.0, 1.0]`.
- `MAX_FINDINGS`: `128`.

Optional leading directive headers (up to 4 lines, any order, case-insensitive prefix):

- `tone:standard|barbaric` (default `standard`; emits `tone: barbaric` and a blunt, non-vulgar `verdict_note:` only when `barbaric` is requested).
- `format:tsv|json` (default `tsv`; distinct from the CLI `--format json` flag, which formats batch-run summaries).
- `scope:viewport|full_document|full-document` (overrides `bundle.scope`, default `full_document`; CLI `--scope` rejects duplicates or other skills).
- `matrix:<preset>` or `matrix-json:<single-line MatrixSpec JSON>` (mutually exclusive; 6 presets: `editorial-craft`, `strict-wcag`, `material-3`, `apple-hig`, `wcag-2.2-aa`, `wcag-2.2-aaa`; `matrix-json:` is parsed via `parse_matrix_spec` and injected by CLI `--matrix-spec <path.json>`; emits `matrix_preset: <id>` only when set, keeping output byte-identical when omitted; duplicate, conflicting, or invalid values return `Err(Error::NotFound("unsupported matrix directive"))`).

TSV output header sequence: `skill: design.ux-matrix`, `profile: <id>`, optional `matrix_preset: <id>`, `verdict: <Clean|Review|High|Incomplete>`, optional `scope: viewport` (only when `scope == Viewport`), optional `truncated: true` (only when any viewport is truncated), optional `coverage_warning: ...` (also mirrored to `stderr` as `WARNING: ...`) or `coverage: complete (<col>/<elig> nodes across <n> viewports)` (when `coverage` is present without warnings), optional `tone:`/`verdict_note:`, optional `incomplete_reason:`, `min_hard:`, `min_soft:`, `min_cell:`, `bell_state:`, the matrix header `rule\tcategory\tphone\ttablet\tdesktop\tultrawide\tcross` plus 8 rows, `findings: <N>`, and the 10-column header `rule\tseverity\tcategory\tviewport\tscore\tvalue\tthreshold\trelation\trefs\taction` plus deterministically sorted negative rows (`refs` holds up to `4` zero-reflection opaque tokens `#idx:sha8` / `id:sha8` via `crate::hash::short_sha256_hex`, or `"-"` when viewport-wide). JSON output adds top-level `"scope"`, `"truncated"`, `"coverage_status"` (`"complete"|"partial"|"unknown"`), optional `"coverage_warning"`, optional `"coverage"` array (each with `"viewport"`, `"eligible_nodes"`, `"collected_nodes"`, `"analyzed_nodes"`, `"truncated"`), and per-finding `"scope"` (`"cross"|"document"|"viewport"|"section"`), `"confidence"` (`0.75` screenshot, `0.85` hybrid pixel `halo_noise`/`pixel_clutter`, `0.95` otherwise), and `"evidence"` (`"pixel"|"hybrid"|"dom"`) alongside `"relation"` and `"refs"`.

### 7. External Reference Collector & Recipes

The repository ships (and release archives bundle under `tools/ux-collector/`) a standalone Python Playwright reference collector at `tools/ux-collector/collect_ux_scene.py` (`tools/ux-collector/README.md`, `#132`, `#140`/`#143`/`#144`/`#147`/`#150`) that keeps browser automation strictly outside `nfrd-core` and `nfrd`. It guards the Playwright import cleanly without tracebacks (`pip install playwright && playwright install chromium`), supports `--scope {full-document,viewport}` and `--ignore-https-errors`, captures `phone`/`tablet`/`desktop`/`ultrawide` DOM boxes with stable cross-viewport semantic IDs, parent deduplication, `[aria-hidden="true"]`/`[inert]`/`pointer-events: none` filtering, inline `getClientRects()` flow disambiguation, `sr_only` / `clipped_by_ancestor` / `non_text` / expanded `responsive_crop` (`data-nfrd-crop`/`data-ux-crop`, aspect-preserving `object-fit`, `<picture>`, ancestor-clipped hero frames, viewport-spanning video/canvas; keeps `natural_aspect` on `object-fit: fill`), media backdrop & scroll-container/overlay-link detection, solid alpha-composited `bg` resolution (omitting `bg` over gradients/images/video/canvas), exact `coverage` metadata (updated after byte-budget trimming), and optional above-the-fold PNG screenshots for hybrid `nfrd ux-visual --scene` or single-command `nfrd ux-collect`.

Conceptual minimal snippets (outside NFRD):

**Playwright / CDP (`source: "dom"`):**

```js
// Conceptual collector executed outside NFRD.
const nodes = await page.evaluate(() => {
  const els = [...document.querySelectorAll('h1,h2,p,label,button,a,input,nav,img')].slice(0, 256);
  return els.map((el, i) => {
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return {
      id: el.id || `n${i}`,
      role: el.tagName === 'BUTTON' ? 'button' : el.tagName === 'A' ? 'link'
        : el.tagName === 'INPUT' ? 'input' : el.tagName === 'IMG' ? 'media'
        : el.tagName === 'H1' ? 'heading' : el.tagName === 'LABEL' ? 'label'
        : el.tagName === 'NAV' ? 'nav' : 'text',
      rect: { x: r.x, y: r.y, w: r.width, h: r.height },
      level: el.tagName === 'H1' ? 1 : null,
      font_size_px: parseFloat(cs.fontSize) || null,
      fg: cs.color,
      bg: cs.backgroundColor,
    };
  });
});
const bundle = { scene_version: 1, profile: 'saas-dashboard', viewports: [
  { tier: 'desktop', source: 'dom', width: 1280, height: 800, nodes },
]};
```

**Flutter widget test (`source: "flutter"`):**

```dart
// Conceptual collector executed inside `flutter test`, outside NFRD.
Map<String, Object?> captureBox(String id, String role, GlobalKey key) {
  final box = key.currentContext!.findRenderObject()! as RenderBox;
  final origin = box.localToGlobal(Offset.zero);
  return {
    'id': id,
    'role': role,
    'rect': {'x': origin.dx, 'y': origin.dy, 'w': box.size.width, 'h': box.size.height},
  };
}
```

## Slice 2: Opt-In Pure-Rust Pixel Analyzer (`design-vision`)

Slice 2 is implemented behind the Cargo feature `design-vision` (`design-vision = ["design"]` opt-in in `nfrd-core`; enabled in `nfrd` default features so release binaries include `nfrd ux-visual`; zero new external crates, `#![forbid(unsafe_code)]`, zero I/O in `nfrd-core`).

Submodules under `crates/nfrd-core/src/skills/design/vision/`:

- **`inflate.rs`:** pure-Rust bounded RFC 1950/1951 zlib + DEFLATE decompressor (`inflate_zlib`) supporting CMF/FLG validation (rejects `FDICT`), stored blocks (`BTYPE=0`), fixed Huffman (`BTYPE=1`), dynamic Huffman (`BTYPE=2` with repeat codes `16`/`17`/`18`), overlap-safe LZ77 copies, trailing big-endian Adler-32 verification, and a hard `max_out` check before every write to defeat zip bombs (`VisionError::InflateLimit`).
- **`png.rs`:** pure-Rust bounded PNG codec (`decode_png`, `encode_png_rgba`, `RgbaImage`, static non-reflecting `VisionError`). Enforces `MAX_PNG_BYTES = 16 MiB`, `MAX_IMAGE_DIM = 4096`, `MAX_IMAGE_PIXELS = 4,194,304`, PNG signature, IEEE CRC-32 (`0xEDB8_8320`) on every chunk, `IHDR` first, 8-bit non-interlaced color types `0` (Gray), `2` (RGB), `3` (Indexed), `4` (GrayAlpha), and `6` (RGBA), `PLTE`/`tRNS`, and all five PNG filters (`0..=4`).
- **`pixel.rs`:** perceptual OKLab field (`srgb_u8_to_oklab`, `srgb_u8_luminance`), deterministic downsampling stride `(max(w, h) / 480).max(1)`, border-estimated background color, `16x16` Sobel edge-density clutter tiles (`clutter_tile_ratio`, mean `|∇L| > 0.08`), saliency-weighted optical centroid (`centroid_x`, `centroid_y`), `harsh_bw_ratio` (near-pure black `<= 2` and white `>= 253` both `>= 2%`), and hybrid box pixel sampling (`sample_box_contrast_and_halo`: `map_rect_to_px` rejects non-uniform scaling `|sx - sy| / max(sx, sy) > 0.05` and fold-straddling boxes outside `[-1.5, dim + 1.5]`; `p02 / median / p98` foreground-vs-background WCAG contrast requires `>= 8` samples and `hi - lo > 0.015`; `sample_box_halo` computes per-side `4px` exterior strip sigmas with `>= 2` samples each and returns their **median**, avoiding adjacent photo/card-border false positives). `enrich_nodes_from_pixels` skips `is_sr_only()`, `Container|Surface`, `Media`, `non_text`, and invisible nodes, and preserves calm solid CSS `(fg, bg)` unless `rendered_contrast` is missing or `halo_luma_sigma > 0.18`.
- **`xycut.rs`:** recursive XY-Cut whitespace-valley segmentation (`depth <= 6`, `<= 256` leaves, dropping specks `< 6x6` px, valley density `< 0.02` over `>= 3` grid cells) emitting `SceneNode`s (`seg_0`, `seg_1`, ...) classified as `Button`, `Heading`, `Text`, or `Media` with `source: "screenshot"`, populating `rendered_contrast`/`halo_luma_sigma` only on `Heading | Text | Button` leaves (`Media` stays `None`, `responsive_crop: false`).
- **`vision.rs`:** `VisualAuditOptions` (including `matrix_spec_json: Option<&str>`, `#137`, `scope: Option<&str>`, `#140`, and mutually exclusive `matrix_preset: Option<&str>`, `#148`) and `audit_ux_visual`, feeding directly into `ux_matrix`'s `[-1.00, +1.00] ∪ {null}` pipeline for both screenshot-only mode (`source: "screenshot"`, empty `flows`) and hybrid mode (`--scene <scene.json>` `<= 64 KiB` + PNGs, `source: "hybrid"`, rejecting missing matching viewports).

Thin CLI-only projections (`crates/nfrd/src/vision_cli.rs` and `crates/nfrd/src/collect_cli.rs`):

```text
nfrd ux-visual --viewport <tier>=<path.png> [--scene <scene.json>] [--profile <id>] [--scope full-document|viewport] [--preset <PRESET> | --matrix-spec <path.json>] [--tone standard|barbaric] [--fail-on review|high|incomplete] [--require-complete] [--format tsv|json]
nfrd ux-collect --url <URL_OR_FILE> [--viewports <CSV>] [--scope viewport|full-document] [--preset <PRESET> | --matrix-spec <path.json>] [--profile <id>] [--tone standard|barbaric] [--fail-on review|high|incomplete] [--require-complete] [--ignore-https-errors] [--save-dir <DIR>] [--collector <path.py>] [--python <path>] [--format tsv|json]
```

`--viewport` repeats up to `4` times (`phone`, `tablet`, `desktop`, `ultrawide`), reading regular non-symlink PNGs (`<= 16 MiB`), optional `--scene` JSON (`<= 64 KiB`), and optional `--matrix-spec` JSON (`<= 64 KiB`) via `read_bounded_cli_bytes`. `--format` accepts `tsv` or `json` only (rejecting `sarif`). `--fail-on` prints the report to stdout and exits `2` on breach (`0` when omitted or clean, `1` on runtime/input error); `--require-complete` exits `2` unless coverage is explicitly `complete` and not truncated. `nfrd ux-collect` invokes the bundled external Playwright collector in a subprocess (or `--collector`/`NFRD_UX_COLLECTOR`) and evaluates the captured scene/PNGs in-process; when `--preset`, `--matrix-spec`, and `--profile` are all omitted, it defaults to `--preset editorial-craft --scope viewport` (`editorial-longform`).

## Slice 3: Declarative `MatrixSpec`, Presets, and Golden Calibration

Slice 3 decouples threshold bands from hardcoded Rust constants using `MatrixSpec` v1 (`MATRIX_SPEC_VERSION = 1`, `crates/nfrd-core/src/skills/design/ux_matrix/spec.rs`) and its closed Draft 2020-12 JSON Schema (`SchemaKind::UxMatrixSpec`, `crates/nfrd-core/src/schema/ux_matrix_spec.rs`, `nfrd pkg schema ux-matrix-spec`, `$id = "urn:nfrd:schema:v1:ux-matrix-spec"`, `additionalProperties: false`, expanding `pkg schema all` to `12` formats).

- **Schema & bounds:** `spec_version` (`const: 1`), `id` (`^[a-z0-9][a-z0-9._-]{1,63}$`), optional `clause_prefix` (`^$|^[A-Z0-9._-]{1,24}$`), `whitespace` (6 non-decreasing numbers in `[0.0, 1.0]` with `w[5] > w[0]`), `align_pass` (`(0.0, 1.0]`), `align_fail` (`(align_pass, 1.5]`), `contrast_floor` (`[1.0, 21.0]`), `touch_floor` (`[16.0, 96.0]`), `balance_pass` (`(0.0, 0.5]`), optional `anti_halation` (`bool`, default `true`), and optional `type_scale_max` (`integer`, `2..=16`, default `6`, `v0.2.3` `#148`).
- **Built-in presets (`matrix:<preset>` directive or `--preset <PRESET>`):**

| Preset ID | `clause_prefix` | Whitespace `[fail_lo, pass_lo, sweet_lo, sweet_hi, pass_hi, fail_hi]` | `align_pass` / `align_fail` | `contrast_floor` | `touch_floor` | `balance_pass` | `anti_halation` | `type_scale_max` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `editorial-craft` | `CRAFT` | `[0.14, 0.24, 0.32, 0.64, 0.80, 0.92]` | `0.78 / 0.96` | `4.5` | `24.0` | `0.22` | `true` | `7` |
| `strict-wcag` | `STRICT-WCAG` | `[0.10, 0.20, 0.26, 0.54, 0.72, 0.88]` | `0.70 / 0.92` | `7.0` | `44.0` | `0.20` | `false` | `6` |
| `material-3` | `M3` | `[0.10, 0.20, 0.26, 0.52, 0.68, 0.84]` | `0.60 / 0.88` | `4.5` | `48.0` | `0.18` | `true` | `6` (default) |
| `apple-hig` | `HIG` | `[0.14, 0.24, 0.30, 0.58, 0.74, 0.88]` | `0.68 / 0.92` | `4.5` | `44.0` | `0.18` | `true` | `6` (default) |
| `wcag-2.2-aa` | `WCAG-AA` | `[0.06, 0.12, 0.18, 0.56, 0.76, 0.90]` | `0.75 / 0.95` | `4.5` | `24.0` | `0.25` | `false` | `6` (default) |
| `wcag-2.2-aaa` | `WCAG-AAA` | `[0.10, 0.20, 0.26, 0.54, 0.72, 0.88]` | `0.70 / 0.92` | `7.0` | `44.0` | `0.20` | `false` | `6` (default) |
| `golden-30` | `GOLDEN30` | `[0.013, 0.093, 0.359, 0.806, 0.908, 0.988]` | `0.832 / 1.032` | `4.5` | `24.0` | `0.115` | `false` | `7` |

- **Golden-example calibration (`nfrd ux-calibrate`):** CLI-only subcommand (`crates/nfrd/src/calibrate_cli.rs`, gated `#[cfg(feature = "design")]`):
  `nfrd ux-calibrate --id <slug> [--manifold] --scene <path.json> [--scene <path2.json> ...]`.
  Reads `1..=32` (`MAX_CALIBRATE_BUNDLES = 32`) regular non-symlink `UxSceneBundle` JSON files (`<= 64 KiB` each), invokes `calibrate_matrix_spec` to derive deterministic clamped flat-top bell bands (using `[p10, p25, p75, p90]` when `>= 8` bundles are supplied, falling back to `universal-accessible` defaults when a metric has zero samples; `anti_halation` defaults to `true`, `type_scale_max` defaults to `None` -> `6`), and outputs validated `MatrixSpec` JSON (or `UxManifold` JSON with `--manifold`) to freeze in Git.
- **Custom spec loading (`#137`):** pass `--matrix-spec <path.json>` on `nfrd run`, `nfrd ux-visual`, or `nfrd ux-collect` (regular non-symlink `<= 64 KiB`), or prepend `matrix-json:<single-line JSON>` over stdin/MCP `run`.
- **Scope honesty:** `MatrixSpec` presets and calibrated specs guarantee measurable **layout, rhythm, contrast, and ergonomic density** — not qualitative UX, spring physics, or copy quality.

## `v0.2.1` Dogfooding Hardening & Empirical Summary

Live `v0.2.0` dogfooding surfaced seven concrete issues (`#131`–`#137`):

- **`milestones.media` (`#133`, `#137`):** reported a single finding (`DSN-024 = -0.25`, `High`) from a `21:1` pure `#000000/#ffffff` dark-mode toggle; replacing `#000000` with `#0F172A` flipped the verdict from `High` to `Clean` (`healthy_bell`, `0` findings). Separately, `nfrd ux-calibrate` emitted a valid `MatrixSpec` (`mmg-calibrated-spec.json`) that could not be reloaded via `matrix:`.
- **`apple.com` (`1363x936`, `#135`):** first-viewport DOM capture triggered `DSN-015`, `DSN-020`, `DSN-021`, and `DSN-023` due to raw DOM boxes lacking `sr_only`, ancestor-clip, and overlay-link semantics.
- **`stripe.com` (`1363x936`, `#135`):** first-viewport DOM capture triggered `DSN-015`, `DSN-020`, `DSN-023`, and `DSN-024` across layered visuals, cropped hero media, transparent/gradient surfaces, and hidden text.
- **Release & CI gaps (`#131`, `#132`, `#134`, `#136`):** the `v0.2.0` Linux binary reported `0.2.0-dev` and omitted `design-vision`; captures required ad-hoc browser scripts; findings lacked element references; and `nfrd run design.ux-matrix` exited `0` even on `High`/`Incomplete`.

| Issue | Change in `v0.2.1` |
| --- | --- |
| `#131` | Bumped workspace version to `0.2.1`; enabled `design-vision` in default `nfrd` builds; added release-tag vs `--version` check in `.github/workflows/release.yml`. |
| `#132` | Added standalone Playwright reference collector `tools/ux-collector/collect_ux_scene.py` outside `nfrd-core`/`nfrd`. |
| `#133` | Separated normative WCAG contrast from anti-halation via `MatrixSpec.anti_halation` / `ProfileBands.anti_halation` and `soft_override = true` (`Review`, `-0.25`, skipped on `non_text`/`Media`). |
| `#134` | Added `relation` and bounded zero-reflection `refs` (`#idx:sha8` / `id:sha8`, `"-"` when viewport-wide) to TSV and JSON findings. |
| `#135` | Added `sr_only`, `clipped_by_ancestor`, `non_text`, full-card overlay `Link` exclusions, `DSN-026` screenshot ID guard, `p02/median/p98` pixel contrast, `Media` exclusion, and hybrid DOM preservation. |
| `#136` | Added `--fail-on review\|high\|incomplete` on `nfrd run` and `nfrd ux-visual` (`0` pass/omitted, `2` breach, `1` runtime/input error). |
| `#137` | Added `--matrix-spec <path.json>` and inline `matrix-json:<JSON>` directive so calibrated `MatrixSpec` files reload directly. |

## `v0.2.2` Precision, Scope & Explainability (`#140`–`#144`, shipped)

Merged to `integration` in PR `#145` (`d8e4bd1`; promotion PR `#146`).

| Issue | Change in `v0.2.2` |
| --- | --- |
| `#140` | Added explicit `AnalysisScope` (`full_document` default vs `viewport` above-the-fold `[0, vp.height)`) via `UxSceneBundle.scope`, leading `scope:` directive (4-line header scan), `VisualAuditOptions.scope`, and CLI `--scope`, plus local vertical-neighborhood scoping (`\|ext.cy - anchor.cy\| <= vp.height`) in `DSN-020`. |
| `#141` | Reconciled CSS vs. pixel contrast in `vision/pixel.rs`: uniform-scale (`<= 5%`) and full-image containment (`[-1.5, dim + 1.5]`) guards in `map_rect_to_px`, median per-side `4px` strip `halo_luma_sigma` (avoiding single adjacent photo/border false positives), and preserving calm solid CSS `(fg, bg)` unless `halo > 0.18`. |
| `#142` | Replaced two-tailed `DSN-020` `rho` trapezoid with one-sided `score_ramp_up(rho, 1.0, 1.45, 2.2)` plus `anchor_detached` (`d_intra > 56.0`) guard; replaced global font-size soup with role-aware `1.0px` clustering (`Heading` vs `Text`/`Label`, soft `type_scale` negative only at `>= 7` clusters in one role, preserving hard `H1 <= body_median` `type_hierarchy`). |
| `#143` | Added intentional `Media` stage/backdrop overlap exemptions (`is_intentional_media_layer`), `SceneNode.responsive_crop` (`object-fit: cover \| contain`, skipped in `DSN-026` pair drift while keeping `natural_aspect` drift active), inline `getClientRects()` flow disambiguation, and `[aria-hidden]`/`[inert]`/`pointer-events: none` filtering in `tools/ux-collector/collect_ux_scene.py`. |
| `#144` | Added `ViewportSnapshot.coverage` (`eligible_nodes`, `collected_nodes`, `truncated`), optional TSV `scope: viewport` and `truncated: true` headers, and additive JSON fields (`scope`, `truncated`, `coverage`, plus per-finding `scope`, `confidence`, and `evidence`). |

## `v0.2.3` Ergonomics, Calibration, Coverage & Layering (`#147`–`#151`)

| Issue | Change in `v0.2.3` |
| --- | --- |
| `#147` | Added CLI-only `nfrd ux-collect` (`crates/nfrd/src/collect_cli.rs`), bundled `tools/ux-collector/` in release archives, and guarded Python Playwright imports with actionable install guidance (no tracebacks). |
| `#148` | Added `MatrixSpec.type_scale_max` (`2..=16`), `--preset` on `nfrd run`/`ux-visual`/`ux-collect`, `editorial-craft` (`CRAFT`, default on `ux-collect` with `editorial-longform`, `4.5:1`, `24px` SC 2.5.8 target, 7-step scale), `strict-wcag` (`STRICT-WCAG`, `7.0:1`, `44px`, 6-step scale, `anti_halation: false`), and adaptive `DSN-017` `fail_lo`. |
| `#149` | Enforced strict coverage invariants (`collected == vp.nodes.len()`, `eligible >= collected`, `collected < eligible => truncated == true`), tracked `analyzed_nodes`, added `coverage_status` (`complete\|partial\|unknown`), emitted loud TSV/JSON/stderr `coverage_warning`, and added `--require-complete` (`exit 2`). |
| `#150` | Tightened `DSN-015` concentric `Media` overlap (`>= 80%` min area), excluded `decorative_overlap` and enclosing `Media` backdrops from `DSN-020` `nearest_external`, and expanded `responsive_crop` signals (`data-nfrd-crop`/`data-ux-crop`, aspect-preserving `object-fit`, `<picture>`, ancestor-clipped hero frames, viewport-spanning video/canvas; keeps `natural_aspect` on `object-fit: fill`). |
| `#151` | Committed 5 golden hybrid regression scenes under `crates/nfrd-core/tests/fixtures/ux_golden/` (`milestones_viewport.json`, `milestones_full_regressions.json`, `editorial_photo_hero_hybrid.json`, `saas_dashboard_strict.json`, `ecommerce_truncated_defects.json`), `ux_golden_v023.rs`, `cli_v023.rs`, and the dogfooding guide in `docs/usage.md`. |

## `v0.2.5` Trust Hardening & Golden-30 Linear-Algebra Manifold

The `v0.2.5` release keeps the 8-rule catalog (`DSN-015`..`DSN-026`) frozen and fixes measurement accuracy, baseline strictness, runtime diagnostics, and multi-viewport curve fitting without adding any external crates:

- **P0 — Baseline integrity (`baseline_check.rs`):** Rejects incompatible comparisons involving changed `profile`, `matrix_preset`, `effective_bands` (including custom `MatrixSpec` edits with unchanged `id`), missing `effective_bands`, `scope`, `collected_scope`, per-viewport `evidence_mode` (`hybrid` -> `dom`), degraded pixel coverage, mismatched pixels, truncated coverage, and any cell crossing from `>= 0` to `< 0` even inside the `0.05` default tolerance. Locks `crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.baseline.json` in `.github/workflows/ci.yml` and adds `profile_override:` (TSV) / `effective_bands.profile_overridden_by_preset` (JSON) when a preset overrides a profile's default bands.
- **P0 — Pixel evidence validation (`pixel_gate.rs`):** Validates PNG dimensions, aspect ratio, DPR against `[1.0, 1.25, 1.5, 2.0, 2.5, 3.0]`, node coordinate mapping, and `pixel_capture` scope (`full_page` vs viewport). Distinguishes `viewport_only`, `mismatched`, `partial`, `none`, and `complete` pixel coverage from full-document DOM coverage; mismatched screenshots never qualify as complete.
- **P1 — Gamma-encoded sRGB alpha compositing (`color.rs`):** Alpha-blends foreground over background in gamma-encoded sRGB prior to relative luminance conversion (`rgba(0, 0, 0, 0.8)` over `#ffffff` ≈ `12.63:1`, eliminating false positives caused by the `4.20:1` linear-light bug).
- **P1 — Runtime diagnostics (`doctor_probe.rs`):** `nfrd doctor --strict` verifies POSIX executable permission (`os.X_OK`) and executes a 15s-timeout headless Chromium launch probe, preserving trailing actionable stderr details (filtering Python `Traceback`/`File "` frames when diagnostic lines exist).
- **P2 — Dark-mode XY-cut whitespace (`vision/pixel.rs`, `vision/xycut.rs`):** Uses polarity-symmetric luminance ratio (`luma_ratio > 1.22`) and `try_resegment_surface` so dark card surfaces (`#18181b` on `#09090b`) are not misclassified as occupied foreground content, plus a 16-bin interior luminance gradient spread check replacing the bimodal box IQR false positive.
- **P2 — Explicit measurement confidence (`confidence.rs`, `perception.rs`):** Emits `gradient_uncertain`, `translucent_uncertain`, `animated_uncertain`, and `pixel_only_uncertain` and caps unreliable failures at `Review` (`score >= -0.499`, `confidence <= 0.60`), while mathematically impossible translucent contrast pairs and solid opaque failures remain `High`.
- **Golden-30 cohort & linear-algebra UX curve (`manifold.rs`, `golden_30_manifold.json`):** Captures `30` real sites across `120` canonical 4-viewport snapshots (`phone,tablet,desktop,ultrawide`) in `crates/nfrd-core/tests/fixtures/ux_golden_30/` (`MANIFEST.tsv`). Under strict `editorial-craft` hard floors, `milestones.media` returns `Clean` while `29/30` sampled sites return `High` (documented honestly without weakening rules). The distilled manifold embeds:
  - Log-viewport barycentric hat-basis trajectory $\mu(\ln w) = B \cdot \phi(\ln w)$ over knots `[390, 768, 1440, 1920]` across 6 axes (`whitespace`, `align_complexity`, `rhythm_residual`, `centroid_drift`, `type_clusters`, `ergonomic_margin`).
  - Median/MAD whitening (`W`), ridge-regularized (`λ = 0.15`) 6×6 covariance factorization $\Sigma = L L^\top$ via Cholesky Mahalanobis distance `d_M`, and 64-step power-iteration principal axis `v_1` (`λ_1 ≈ 1.554`).
  - Signed per-axis standardized residuals and non-compensatory hard floors on `DSN-015` and `DSN-024` (`hard_gate_passed`). Pass `--curve golden-30` (or `--curve-file <manifold.json>`, or inline `curve:` / `curve-json:`) on `nfrd run`, `ux-visual`, `ux-collect`, or MCP `run`.

## `v0.2.6` Trustworthiness, Provenance & Calibration Separation

`v0.2.6` preserves all `v0.2.4`/`v0.2.5` fixes, keeps the 8-rule catalog (`DSN-015`..`DSN-026`) frozen, and resolves four trustworthiness defects without adding any Cargo dependencies:

- **P0 — Hard-failure aggregation (`fit.rs`, `render.rs`, `ux_matrix.rs`):** Replaces single-slot cell folding with `DualOutcome { confirmed, advisory }` and independent `CellChannels` (`hard_cells`, `confirmed_soft_cells`, `soft_cells`). Confirmed violations (`min_hard < 0` or `min_confirmed_soft <= -500`) always yield `High` and emit alongside advisory `Review` findings; adding unrelated uncertain evidence (`animated`, `gradient`, `translucent`, `anti_halation`) can never suppress or improve a hard-failure verdict (strict monotonicity). Tie-breaking sorts by `(score, |value - threshold|, relation, ref_digest)` using index-stripped SHA-256 `ref_digest` for exact permutation invariance across node and viewport orders.
- **P0 — Evidence provenance (`scene.rs`, `pixel_gate.rs`, `vision.rs`):** Adds `#[serde(skip)] pixel_provenance_verified: bool` on `ViewportSnapshot`, set exclusively after `decode_png` + `validate_viewport_pixels` + `analyze_pixel_field`. Forged `"source": "hybrid"`, contradictory screenshot DOM attributes, stuffed pixel claims on `"screenshot"` or `"dom"`, and pre-declared hybrid/pixel inputs to `audit_ux_visual` fail closed (`unverified_hybrid_source`, `unverified_pixel_source`, `contradictory_screenshot_dom`, `contradictory_evidence_state`, `VisionError::InvalidSceneJson`). Unverified legacy `"source": "screenshot"` JSON reports `pixel_coverage_status: "unverified"` (`has_pixels: false`, `coverage_status: "partial"`).
- **P1 — Manifold & coverage baseline contract (`baseline.rs`, `baseline_diff.rs`, `baseline_manifold.rs`):** Extends `UxBaseline` with `manifold: Option<BaselineManifold>` (64-hex SHA-256 `config_digest`, `viewport_knots_px`, `normative_status`, `conformity_status`, `max_viewport_distance`, `worst_viewport`, and per-viewport `target` $\mu(\ln w)$) and `coverage: Vec<BaselineCoverageEntry>`. Rejects removed manifolds (`(Some, None)`), incompatible `id`/`config_digest`/`viewport_knots_px`/viewport support, per-viewport trajectory regressions, normative gate drops, and tampered coverage/truncation invariants (`check_baseline_coverage_invariants`).
- **P1 — Golden-30 calibration & held-out validation (`spec.rs`, `ergonomics.rs`, `manifold.rs`):** Anchors normative floors to WCAG 2.2 AA (`contrast_floor: 4.5`, `touch_floor: 24.0`, SC 2.5.8 spacing-circle check `violates_wcag_258`, `anti_halation: false`) and routes stylistic spatial deviations to `Review` (`statistical_conformity: true`). Desaturates the curve ramp to `score_ramp_down(d_m, 0.0, 1.85, 3.50)` (`0/30` golden and `0/10` held-out sites saturated at `+1.00`) and combines `0.5 * rms_d + 0.5 * max_d` with a non-compensatory viewport curve floor so a single broken viewport drives `off_curve`. Removes `01_milestones_media.json` from `ux_golden_30/` in favor of external `01_gov_uk.json` (`0` MMG sites in calibration) and adds 10 independently labeled held-out sites in `crates/nfrd-core/tests/fixtures/ux_heldout_10/`.

## Security & Architecture Invariants

- **Domain purity:** `nfrd-core` contains only deterministic geometry, curve math, linear algebra, schema validation, and pure-Rust pixel decoding/analysis (`#![forbid(unsafe_code)]`, zero filesystem I/O, browser processes, shell calls, network calls, or LLM calls).
- **Zero reflection & fail-closed admission:** arbitrary strings (`id`, `profile`, `fg`, `bg`) are never echoed (findings emit hashed `#idx:sha8` / `id:sha8` tokens only); invalid bundles yield `verdict: Incomplete` with static codes, `VisionError` and `parse_matrix_spec` / `calibrate_matrix_spec` / `parse_ux_manifold` emit static messages only, and oversized/malformed PNGs or zip bombs fail closed before unbounded allocation.
- **Feature isolation & constant MCP surface:** `SchemaKind::UxScene` and `SchemaKind::UxMatrixSpec` compile under `package` without `design`; `design-vision` is opt-in in `nfrd-core` and enabled in default `nfrd` binaries (excluded from `--no-default-features`); `ux-visual`, `ux-collect`, `ux-calibrate`, and `ux-baseline` are strictly CLI-only; `design.ux-matrix` (including `curve:` / `curve-json:` / `baseline-json:`) runs through the existing `run` tool on the constant 9-tool read-only MCP server (`< 4 KiB` combined `inputSchema` JSON, distinct from the ~`5.5 KiB` full compact `tools/list` wire payload including descriptions).
