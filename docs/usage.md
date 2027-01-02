# NFRD technical usage guide

The Homebrew of agent contexts and toolkits. A binary-first, local-first Rust CLI and micro-MCP for self-discovering personas, policies, knowledge and executable skills. Git is for authoring; agents consume compiled or digest-verified capabilities, not copied skill directories.

## Naming and formats

NFRD uses `nfrd` as its canonical executable. Optional shell alias: `alias nf='nfrd'` (PowerShell: `Set-Alias nf nfrd`). Check for an existing `nf` command before adding an alias.

Canonical v1 on-disk and signed format identifiers: `Nfrd.toml`, `Nfrd.lock`, `.nfrd.tar`, `.nfrd/store`, `urn:nfrd:schema:v1:*`, `nfrd-stamp-v1`, and `nfrd-index-v1`.

## Status

Rust framework (`rustc 1.100`, `Cargo.lock` committed, `#![forbid(unsafe_code)]`) with end-to-end stdio MCP smoke tests, multi-target non-executing security inspection, Tree-sitter structural AST extraction, bounded CLI workspace snapshots, a local SHA-256 declarative package cellar with bounded backtracking SemVer dependency resolution and rollback history, offline M-of-N Ed25519 signed static package indexes with pinned local `registries.toml` anti-rollback state, and explicit `--config` workspace session manifests. Original demonstration content only; no upstream skill ports, remote HTTP registry fetches, or untrusted binary/WASM execution.

## Build and use

```sh
cargo build --locked --release -p nfrd
./target/release/nfrd --enable engineering prime
./target/release/nfrd --enable engineering prime --max-tokens 250 --tier compact
./target/release/nfrd --enable engineering search "architect review" --budget 4096
./target/release/nfrd --enable engineering get arch --section approach
./target/release/nfrd --enable engineering links engineering.simplicity --mode impact
./target/release/nfrd --enable engineering resolve arch rev --format yaml --max-tokens 400
./target/release/nfrd run core.text-metrics --input "Hello agent"
./target/release/nfrd --enable design run design.ui-ux.recommend --input "saas telemetry dashboard"
printf 'lang:css\n.btn { color: #999999; background: #ffffff; }\n' | ./target/release/nfrd --enable design run design.ui-audit --stdin
./target/release/nfrd doctor
./target/release/nfrd status
```

### Token budgets and projection tiers

`prime`, `get` plus `resolve` accept `--max-tokens <N>` (offline token estimation via `estimate_tokens`) and `--tier <full|compact|index|reference-only>` alongside `--budget <BYTES>` (default `8192`, clamped to `64 KiB`). When `--tier` is omitted and output exceeds the active byte or token ceiling, NFRD steps down deterministically from `full` to `compact`, `index` or `reference-only` without dropping mandatory `requires` dependencies:

- `full`: complete summary, all sections plus all `requires`/`recommends` links (and `workspace_facts` in `prime`).
- `compact`: summary, at most one section per node plus `requires` links only (`prime` retains fact `id` and `summary` only).
- `index`: summary and `requires` links with zero sections (`prime` omits `workspace_facts`).
- `reference-only`: capability ID, version, kind plus required IDs only (`prime` lists enabled features and capability IDs).

Output rendered below `full` or with `--max-tokens` appends `# projection: tier=<tier> bytes=<bytes> est_tokens=<tokens> omitted=<count>`. If an explicit `--tier` or `reference-only` still exceeds either ceiling, the command fails closed with `BudgetExceeded`.

### Compiled design capabilities (`--enable design`)

Enabling `design` exposes five built-in capabilities backed by `crates/nfrd-core/src/skills/design.rs`:

- `design.policy` (policy): WCAG 2.1 contrast floors (`4.5:1` body, `3:1` large text/UI), `:focus-visible`, `prefers-reduced-motion`, perceptual OKLCH / W3C DTCG tokens plus script-free SVG hygiene.
- `design.architect` (persona): requires `design.policy` and recommends the three analysis skills below.
- `design.ui-ux.recommend` (skill): ranks 13 curated domain profiles via `Bm25Index` (falling back to `universal-accessible`, `saas-dashboard` and `developer-docs-cli`), returning typography pairings, OKLCH palettes, WCAG floors, layout patterns, W3C DTCG JSON templates plus anti-patterns without echoing raw input.
- `design.ui-audit` (skill): pure-Rust static Tree-sitter HTML/CSS/SVG and W3C DTCG JSON auditor (`DSN-001`..`DSN-014`). Prefix input with an optional first line `lang:html`, `lang:css`, `lang:svg`, or `lang:dtcg` (or omit it for auto-detection); `nfrd run --stdin` reads up to `64 KiB`. Emits TSV findings (`rule`, `severity`, `category`, `line`, `value`, `threshold`, `action`) and `verdict` (`Clean`, `Review`, `High`, `Incomplete`) with zero raw input reflection.
- `design.ux-matrix` (skill; aliases: `ux-matrix`, `layout-audit`, `ux-fit`): pure-Rust rendered geometry, ergonomics, and cross-viewport continuity matrix (`DSN-015`..`DSN-026`, see [`adr-ux-matrix.md`](adr-ux-matrix.md)). Consumes a bounded `UxSceneBundle` v1 JSON payload (`MAX_SCAN_BYTES = 64 KiB`, schema via `nfrd pkg schema ux-scene`, up to `4` viewports, `256` nodes/viewport, `128` flows/viewport) and emits signed `[-1.00, +1.00]` basis-point scores or literal `null`, worst-case minima (`min_hard`, `min_soft`, `min_cell`), `bell_state` (`healthy_bell`, `skew_negative`, `saturated_high`, `incomplete`), `verdict` (`Clean`, `Review`, `High`, `Incomplete`), and negative-cell findings only with zero raw input reflection. Findings carry `relation` and bounded opaque `refs` (`#idx:sha8` / `id:sha8`, or `"-"` in TSV when viewport-wide): TSV columns `rule`, `severity`, `category`, `viewport`, `score`, `value`, `threshold`, `relation`, `refs`, `action`. TSV emits optional `matrix_preset: <preset>` followed immediately by `effective_bands: preset <preset> (contrast>=<c>, touch>=<t>px, type_scale<=<n>, anti_halation=<bool>)` (omitted when no preset/spec is active), optional `scope: viewport` right after `verdict:` only when `scope == viewport`, optional `collected_scope: <scope>` when immutable `collected_scope != scope` (`viewport -> full_document` escalation reports `coverage_status: insufficient_scope` and `SCOPE ESCALATION`, never `complete`), `truncated: true` when any viewport is truncated, and either `coverage_warning: ...` (also printed as `WARNING: ...` on `stderr`, including `PARTIAL HYBRID EVIDENCE` when any viewport lacks PNGs) or `coverage: complete (<col>/<elig> nodes across <n> viewports)`. JSON adds top-level `effective_bands` (`{"source": "preset"|"profile", "contrast_floor", "touch_floor", "type_scale_max", "anti_halation"}`), `scope` (`"full_document"` | `"viewport"`), `collected_scope`, `truncated` (`bool`), `coverage_status` (`"complete"` | `"partial"` | `"insufficient_scope"` | `"unknown"`), `dom_coverage_status`, `pixel_coverage_status`, optional `coverage_warning`, optional `coverage` (`[{"viewport", "eligible_nodes", "collected_nodes", "analyzed_nodes", "truncated", "evidence_mode", "has_pixels"}]`), and per-finding `scope` (`"cross"|"document"|"viewport"|"section"`), measurement-derived `confidence` (`0.95` explicit/CSS, `0.90` agreeing noisy CSS+pixel, `0.85` clean pixel-only `halo <= 0.12`, `0.60` noisy pixel-only `halo > 0.12`, `0.55` conflicting CSS+pixel), `evidence` (`"dom"|"hybrid"|"pixel"|"pixel_uncertain"|"conflicting_evidence"`), and optional `declared_value`, `measured_value`, and `conflicting_evidence: true`. Structural `nav` containers (`Container`, `Surface`, `Nav`, `Media`) are excluded from `DSN-024` contrast sampling, and same-`z_index` undecorated `Media`-on-`Media` overlaps require `>= 3x` backdrop containment (distinct `z_index` or `decorative_overlap: true` remain exempt). Supports up to four optional leading directive lines in any order: `tone:standard|barbaric` (or CLI `--tone barbaric`, rejecting duplicates), `format:tsv|json` (default `tsv`; distinct from CLI `--format json`, which formats batch-run summaries), `scope:viewport|full_document|full-document` (or CLI `--scope viewport|full-document`; overrides `bundle.scope`, default `full_document`), and either `matrix:<preset>` (`editorial-craft`, `strict-wcag`, `material-3`, `apple-hig`, `wcag-2.2-aa`, or `wcag-2.2-aaa`) or `matrix-json:<single-line MatrixSpec JSON>` (mutually exclusive; emits `matrix_preset: <id>` only when set). On CLI `nfrd run`, pass `--preset <PRESET>` or `--matrix-spec <path.json>` (mutually exclusive; `--matrix-spec` requires a regular non-symlink file `<= 64 KiB` and injects `matrix-json:`), `--fail-on review|high|incomplete` (prints full report to stdout, exits `2` on breach, `0` when omitted or clean, `1` on runtime/input error), and `--require-complete` (exits `2` unless overall coverage is explicitly `complete`, not escalated, and not truncated).

```sh
./target/release/nfrd --enable design run design.ux-matrix --stdin < scene.json
./target/release/nfrd --enable design run design.ux-matrix --scope viewport --preset editorial-craft --tone barbaric --fail-on high --require-complete --stdin < scene.json
{ printf 'format:json\nscope:viewport\n'; cat scene.json; } | ./target/release/nfrd --enable design run design.ux-matrix --stdin
{ printf 'matrix:wcag-2.2-aa\n'; cat scene.json; } | ./target/release/nfrd --enable design run design.ux-matrix --stdin
./target/release/nfrd --enable design run design.ux-matrix --matrix-spec matrix-spec.json --fail-on review --file scene.json
./target/release/nfrd pkg schema ux-scene
./target/release/nfrd pkg schema ux-matrix-spec
./target/release/nfrd ux-calibrate --id team-design --scene golden-1.json --scene golden-2.json > matrix-spec.json

# External Playwright reference collector (browser stays outside nfrd / nfrd-core):
python3 tools/ux-collector/collect_ux_scene.py \
  --url https://example.com \
  --out-scene /tmp/scene.json \
  --screenshot-dir /tmp/shots \
  --prefix capture \
  --profile editorial-longform \
  --scope viewport \
  --viewports phone,tablet,desktop,ultrawide
# Optional: --browser-executable /usr/bin/google-chrome (or NFRD_CHROMIUM_PATH / PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH).
# Add --ignore-https-errors behind corporate/sandbox TLS interception proxies.
```

`matrix:<preset>` (or `--preset <PRESET>`) applies a built-in `MatrixSpec` (`spec_version = 1`, schema `urn:nfrd:schema:v1:ux-matrix-spec`, optional `type_scale_max` in `2..=16`, default `6`):

- **`editorial-craft`** (`CRAFT`): `4.5:1` contrast, `24px` SC 2.5.8 touch floor, `type_scale_max: 7`, whitespace `[0.14..0.92]`, `align 0.78/0.96`, `balance_pass: 0.22`, `anti_halation: true`.
- **`strict-wcag`** (`STRICT-WCAG`): `7.0:1` WCAG 2.2 AAA contrast, `44px` touch floor, `type_scale_max: 6`, whitespace `[0.10..0.88]`, `align 0.70/0.92`, `balance_pass: 0.20`, `anti_halation: false` (opt-in strict accessibility gate).
- **`material-3`** (`M3`): `48px` touch, `align 0.60/0.88`, `4.5:1` contrast, `anti_halation: true`.
- **`apple-hig`** (`HIG`): `44px` touch, whitespace `[0.14..0.88]`, `4.5:1` contrast, `anti_halation: true`.
- **`wcag-2.2-aa`** (`WCAG-AA`): `24px` AA target, `4.5:1` contrast, `anti_halation: false`.
- **`wcag-2.2-aaa`** (`WCAG-AAA`): `44px` AAA target, `7.0:1` contrast, `anti_halation: false`.

Normative accessibility presets (`strict-wcag`, `wcag-2.2-aa`, `wcag-2.2-aaa`) and `universal-accessible`/`clinical-health` profiles pass `21:1` `#000000/#ffffff` contrast cleanly; opinionated profiles/presets with `anti_halation: true` emit `-0.25` as a `soft_override` `Review` (never `High`), skipped on `non_text: true` controls and `Media`. Without `--preset`, raw `design.ux-matrix` and `ux-visual` keep `universal-accessible` and `full_document` defaults for backward compatibility. CLI-only `nfrd ux-calibrate` reads `1..=32` regular non-symlink `UxSceneBundle` JSON files (`<= 64 KiB` each), derives deterministic clamped flat-top bell bands, and emits `MatrixSpec` JSON to freeze in Git. These bands check measurable layout, rhythm, contrast, and ergonomic density — not qualitative UX, spring physics, or copy quality.

#### Pure-Rust pixel analyzer (`design-vision`)

Enabled by default in `nfrd` release builds (and opt-in via `--features design-vision` on `nfrd-core`; excluded from `--no-default-features`; zero new external crates; `#![forbid(unsafe_code)]`), the CLI-only `nfrd ux-visual` subcommand is backed by `crates/nfrd-core/src/skills/design/vision/` (`inflate.rs`, `png.rs`, `pixel.rs`, `xycut.rs`, `vision.rs`). It decodes bounded 8-bit non-interlaced PNGs (color types `0`/`2`/`3`/`4`/`6`, `PLTE`/`tRNS`, filters `0..=4`; `MAX_PNG_BYTES = 16 MiB`, `MAX_IMAGE_DIM = 4096`, `MAX_IMAGE_PIXELS = 4,194,304`), extracts OKLab fields, `16x16` Sobel clutter tiles, saliency centroids, `harsh_bw_ratio`, and box contrast/halo metrics (`p02 / median / p98` luminance contrast with uniform-scale and full-containment box guards, median per-side `4px` exterior strip `halo_luma_sigma`, preserving calm solid CSS `(fg, bg)` unless missing or `halo_luma_sigma > 0.18`), and feeds directly into `design.ux-matrix` in either screenshot-only mode (`source: "screenshot"` via recursive XY-Cut) or hybrid mode (`--scene <scene.json>` regular non-symlink file `<= 64 KiB`, `source: "hybrid"`).

```sh
cargo build --locked --release -p nfrd

# Screenshot-only (recursive XY-Cut segmentation across 1-4 viewports)
./target/release/nfrd ux-visual --viewport phone=phone.png --viewport desktop=desktop.png --profile saas-dashboard

# Hybrid (enriches supplied UxSceneBundle JSON with pixel contrast, halo, and clutter metrics)
./target/release/nfrd ux-visual --viewport desktop=desktop.png --scene scene.json --scope viewport --preset editorial-craft --tone barbaric --format json --fail-on high --require-complete
```

Flags: `--viewport <tier>=<path.png>` (`phone`, `tablet`, `desktop`, or `ultrawide`; repeatable up to `4`, rejects symlinks), optional `--scene <path>`, optional `--profile <id>`, optional `--scope full-document|viewport`, optional `--preset <PRESET>` or `--matrix-spec <path.json>` (mutually exclusive), optional `--tone standard|barbaric`, optional `--fail-on review|high|incomplete` (exits `2` on breach, `0` when omitted or clean, `1` on runtime/input error), optional `--require-complete` (exits `2` if coverage is partial, insufficient_scope, or unverified), optional `--write-baseline <path.json>`, optional `--baseline <path.json>` + `--baseline-tolerance <f64>` (default `0.05`), and `--format tsv|json` (default `tsv`; rejects `sarif`). `ux-visual` is strictly CLI-only and keeps the 9-tool read-only stdio MCP server unchanged.

#### Single-command live audit (`nfrd ux-collect`)

Release archives bundle `tools/ux-collector/collect_ux_scene.py` and `tools/ux-collector/README.md` alongside the `nfrd` binary so `nfrd ux-collect` captures DOM + PNG screenshots via Python Playwright and evaluates them in-process via `audit_ux_visual`. When `--profile` is omitted, `nfrd ux-collect` selects a preset-matched default profile (`editorial-craft` -> `editorial-longform`, `material-3`/`apple-hig` -> `mobile-first-utility`, other presets/custom specs -> `universal-accessible`); when `--preset`, `--matrix-spec`, and `--profile` are all omitted, it defaults to **`--preset editorial-craft --scope viewport`** (`editorial-longform` profile: `4.5:1` contrast, `24px` SC 2.5.8 touch floor, 7-step editorial type scale, generous whitespace, soft `Review` anti-halation) so clean editorial and photographic sites have an honest pass path above the fold while still catching `< 24px` targets, collisions, and low contrast.

Flags: required `--url <URL_OR_HTML_FILE>`, `--viewports <CSV>` (default `phone,desktop`; `1..=4` unique tiers), `--scope viewport|full-document` (default `viewport`), `--preset <PRESET>` (mutually exclusive with `--matrix-spec`), `--profile <id>`, `--matrix-spec <path.json>`, `--tone standard|barbaric`, `--format tsv|json` (default `tsv`), `--fail-on review|high|incomplete`, `--require-complete`, `--write-baseline <path.json>`, `--baseline <path.json>`, `--baseline-tolerance <f64>` (default `0.05`), `--ignore-https-errors`, `--save-dir <DIR>` (persists captured JSON/PNGs instead of deleting a temp dir), `--browser-executable <path>` (optional Chromium/Chrome/Edge executable; symlinks like `/usr/bin/google-chrome` are allowed), `--collector <path.py>` (overrides `NFRD_UX_COLLECTOR`, `<exe_dir>/tools/ux-collector/collect_ux_scene.py`, `<exe_dir>/../../tools/ux-collector/collect_ux_scene.py`, and `./tools/ux-collector/collect_ux_scene.py`), and `--python <path>` (overrides `python3`/`python` probing).

Browser resolution order: explicit `--browser-executable`, then `NFRD_CHROMIUM_PATH` or `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH`, then Playwright's managed Chromium cache, and finally automatic fallback to system Chromium/Chrome/Edge (`PATH` lookup for `chromium`, `chromium-browser`, `google-chrome`, `google-chrome-stable`, `msedge`, plus standard macOS and Windows install paths). Missing Python, Playwright, or Chromium returns actionable installation instructions (`playwright install chromium` or setting `NFRD_CHROMIUM_PATH` / `--browser-executable`) without raw Python tracebacks.

#### UX regression baselines (`nfrd ux-baseline`, `#162`)

Freeze an accepted `UxBaseline` (`baseline_version = 1`) and fail CI (`exit 2`) on regressions across verdict degradation, coverage downgrade from `"complete"`, passing-to-negative cell crossings (never excused by tolerance), dropped cells (`Some -> None`), scope/preset mismatch (or profile mismatch when preset is unset), or score drops beyond `--baseline-tolerance` (default `0.05`):

```sh
# Record directly from a live capture (also supported on nfrd ux-visual)
nfrd ux-collect --url https://milestones.media --scope viewport --preset editorial-craft \
  --write-baseline .nfrd/ux-baseline.json

# Or record offline from an existing design.ux-matrix JSON report
nfrd ux-baseline record --report /tmp/audit.json --out .nfrd/ux-baseline.json

# Enforce no regressions in CI
nfrd ux-collect --url https://milestones.media --scope viewport --preset editorial-craft \
  --baseline .nfrd/ux-baseline.json --baseline-tolerance 0.05 --require-complete

# Diff two saved baseline/report JSON files offline
nfrd ux-baseline diff --baseline .nfrd/ux-baseline.json --current /tmp/curr.json --tolerance 0.05 --format tsv
```

### How to dogfood your own site

Install Playwright and Chromium once (or point to system Chrome/Chromium via `NFRD_CHROMIUM_PATH` / `--browser-executable`), then verify your local toolchain with `nfrd doctor`:

```sh
pip install playwright && playwright install chromium
nfrd doctor          # fast local summary (legacy headers + [✓]/[!] checks; exits 0 on optional warnings)
nfrd doctor -v       # verbose details for every category
nfrd doctor --format json
nfrd doctor --strict # exits 2 if any optional check warns (e.g. missing Playwright/Chromium)
# Optional: nfrd doctor --browser-executable /usr/bin/google-chrome
```

`nfrd doctor` preserves all legacy integrity headers (`status: healthy`, `ruleset`, `features_available`, `cellar_packages_verified`, `history_revisions`, `registries_verified`, optional `workspace_config` / `memory_entries_verified`; exits `1` on tampering) and runs 5 fast local read-only checks with `[✓]`/`[!]`/`[✗]` status markers and `• Fix:` hints (zero network calls, zero browser launch): `runtime` (`NFRD runtime`), `catalog_cellar` (`Catalog & cellar integrity`), `design_vision` (`Design & UX vision engine`), `git` (`Git CLI`), and `ux_collector` (`UX collector toolchain` — collector script, Python interpreter, Playwright package, and Playwright Chromium cache or system Chromium/Chrome/Edge; accepts `--collector`, `--python`, and `--browser-executable`).

Run the default above-the-fold editorial craft gate against a live URL:

```sh
nfrd ux-collect --url https://milestones.media --scope viewport --preset editorial-craft --fail-on high --require-complete
```

Verified output (`nfrd 0.2.3`, exit `0`, empty stderr):

```text
skill: design.ux-matrix
profile: universal-accessible
verdict: Clean
matrix_preset: editorial-craft
scope: viewport
coverage: complete (40/40 nodes across 2 viewports)
min_hard: +0.04
min_soft: +0.17
min_cell: +0.04
bell_state: healthy_bell
rule	category	phone	tablet	desktop	ultrawide	cross
DSN-015	layout_collision	+1.00	null	+1.00	null	null
DSN-017	touch_ergonomics	+0.17	null	null	null	null
DSN-018	fitts_flow	null	null	null	null	null
DSN-020	gestalt_proximity	+1.00	null	+1.00	null	null
DSN-021	grid_alignment	+0.20	null	+0.28	null	null
DSN-023	whitespace_balance	+1.00	null	+0.85	null	null
DSN-024	rendered_contrast	+0.04	null	+0.04	null	null
DSN-026	viewport_continuity	null	null	null	null	+1.00
findings: 0
rule	severity	category	viewport	score	value	threshold	relation	refs	action
```

Starting in `v0.2.4`/`v0.2.5`, passing `--preset editorial-craft` without `--profile` automatically selects `profile: editorial-longform`, prints `profile_override: preset editorial-craft overrides profile editorial-longform` whenever a preset overrides a profile's default bands, and inserts `effective_bands: preset editorial-craft (contrast>=4.50, touch>=24px, type_scale<=7, anti_halation=true)` immediately after `matrix_preset:` in TSV (plus `effective_bands` with `profile_overridden_by_preset` in JSON).

For offline CI regression testing without launching a browser, run the two distinct gates against the committed multi-archetype `goldens/` corpus (66 complete non-truncated entries strictly separated into 42 `reference`, 10 `heldout`, and 14 `controlled`, plus committed fail-closed fixtures `adv_01..adv_17` in `goldens/adversarial/`; see [`goldens/README.md`](../goldens/README.md)):

```sh
# 1. Baseline reproducibility (SHA-256 + complete-evidence & rule-measurement contract + digest-verified custom manifolds; does NOT measure accuracy)
nfrd ux-golden verify --dir goldens

# 2. Defect-detection accuracy (schema v2 cryptographic provenance binding HTML fixtures, scenes, 1-to-1 viewport_specs, oracle labels & expected RuleMeasurementState; requires 100% controlled measurement coverage and never counts PartialMeasurement/NotApplicable/InsufficientEvidence as true negatives)
nfrd ux-golden eval-accuracy --dir goldens

nfrd ux-golden list --dir goldens --tag web-app
```

In `v0.2.13`/`v0.2.14`, `design.ux-matrix` evaluates contrast and mobile target rules through a canonical single-fold evidence model (`ContrastItemEvidence` / `TargetItemEvidence`, `UnmeasuredReason` / `ReasonBreakdown`) backed by a centralized report-wide invariant validator (`report_contract.rs`) shared across audit self-check (`render_json`), `ux-baseline record`/`diff`, and `ux-golden eval-accuracy`. `report_contract.rs` enforces per-viewport ↔ aggregate count arithmetic, worst-case lattice rollup, `measurements.rules`, `measurement_status`, `evidence_complete`, `verdict`, and bidirectional `High`-finding/`MeasuredFail` consistency so contradictory per-viewport vs aggregate reports (`adv_16`) fail closed everywhere. Every report separates **finding severity** (`verdict`) from **evidence completeness** (`evidence_complete: true|false`, `measurement_status: complete|partial|insufficient`), computes completeness **per rule, applicable element, and viewport** (`measurements.viewports`) directly from resolved rule outcomes before cross-viewport lattice aggregation (`MeasuredFail > InsufficientEvidence > PartialMeasurement > MeasuredPass > NotApplicable`), and emits 5 explicit discriminated `RuleMeasurementState` values under `measurements` (JSON, including `uncertain_items`, `exempt_items`, and `unmeasured_breakdown: { "contrast": { ... }, "target": { ... } }` with non-zero reason keys) and `measurements:` + `measurement_detail:` (TSV):

```text
measurements: contrast=MeasuredPass target=PartialMeasurement collision=MeasuredPass
measurement_detail: contrast=18/18(unmeasured=0) target=2/4(unmeasured=2,reasons=stripped_interactive_target=2) collision=18/18
```

- `MeasuredPass` — 100% of applicable items confirmed measured on every applicable viewport (`unmeasured_items == 0`, `uncertain_items == 0`) with zero confirmed violations. Non-text interactive controls (including transparent `<svg>` icon buttons and bordered transparent buttons resolved by `collect_ux_scene.py` under WCAG 1.4.11) are explicitly included in the contrast denominator; only unmeasured non-interactive decorative non-text elements and unmeasured textless full-card overlay links are tracked in `exempt_items`. Text-bearing overlay links and overlay links with a resolved contrast outcome (e.g. `1:1`) are never exempted. Inline-prose link exemptions (`inline_prose: true`) require semantic ancestry (`text`/`label` prose ancestor with zero `nav` or interactive ancestors across both `DSN-017` and `DSN-015`); `collect_ux_scene.py` mirrors this by excluding `nav`/`[role="navigation"]` and bare `<li>` containers when tagging `inline_prose`.
- `MeasuredFail` — at least one confirmed `High` violation (monotonic: never masked by uncertainty or partial coverage; emitted iff the corresponding `DSN-024` / `DSN-017` / `DSN-015` rule has a `High` finding).
- `PartialMeasurement` — some but not all applicable items were confirmed measured (`0 < measured < applicable`, including `missing_colors`, `gradient_bg`, `media_bg`, `translucent_uncertain`, `animated_uncertain`, `pixel_uncertain`, `conflicting_evidence`, `unmeasured_nontext_control`, `stripped_interactive_target`, or per-landmark `unmeasured_nav_landmark` when a visible `<nav>` landmark contains zero covered targets); never certified as `MeasuredPass` or `Clean`, never credited as a true negative, and rejected fail-closed on `controlled` goldens.
- `InsufficientEvidence` — at least one applicable viewport has zero confirmed measurements (`0/N`); valid measurements on another viewport (e.g. `tablet`) never compensate for missing evidence on `phone`. Upgrades non-`High` verdicts to `Incomplete` (`incomplete_reason: insufficient_rule_evidence`).
- `NotApplicable` — zero applicable items in the captured viewports (e.g. mobile touch targets on a desktop-only capture); never credited as a true negative.

`--require-complete` is an independent, deterministic, severity-orthogonal acceptance gate: it exits `2` whenever `truncated == true`, `coverage_status != "complete"`, `measurement_status != "complete"`, `evidence_complete == false`, or viewport dimensions fail canonical tier bounds (`viewport_dims_verified == false`, e.g., a `390x844` phone capture relabeled as `desktop`), regardless of whether findings are `Clean`, `Review`, `High`, or `Incomplete`.

**Real-world `--require-complete` guidance:** DOM-only (`design.ux-matrix` / `collect_ux_scene.py` without screenshots) requires resolvable CSS colors on every applicable text and non-text interactive element; gradient- or image-heavy pages require `nfrd ux-collect` hybrid pixel+DOM capture to resolve non-solid backgrounds, while animated or conflicting items remain honestly `PartialMeasurement` (never forced to `MeasuredPass` or `Clean`).

Controlled `record`, `verify`, and `eval-accuracy` enforce the declared schema-v2 capture provenance contract in `ground_truth.json`, including `provenance.viewports`, `provenance.scope`, `provenance.preset`, and **exact 1-to-1 correspondence** between `provenance.viewports` and `provenance.viewport_specs` (per-tier `{ width, height, source }` hashed into `provenance.labels_sha256`; removing or omitting any spec fails closed with `missing_viewport_spec` as tested by `adv_17`, and explicit coverage `width`/`height` are required alongside canonical tier bounds, scene geometry, capture source, and `report_contract.rs` state consistency). Custom and historical manifolds are persisted immutably under `<goldens_dir>/manifolds/<config_digest>.manifold.json` and cryptographically verified by digest on replay; see [`goldens/manifolds/README.md`](../goldens/manifolds/README.md) for the historical manifold migration runbook.

Record your own organization's complete golden baselines, lock org defaults in explicit `nfrd.toml` (`[ux]`), and calibrate a custom manifold from up to 64 `reference` entries (`ux-calibrate --goldens-dir` verifies `scene_sha256` + `baseline_sha256`, requires complete non-truncated evidence, and strictly excludes both `split=heldout` and `split=controlled`):

```toml
# nfrd.toml (loaded only via explicit --config or --workspace)
config_version = 1

[ux]
goldens_dir = ".nfrd/goldens"
default_preset = "editorial-craft"   # applied consistently by ux-collect, ux-visual, ux-golden record, and run design.ux-matrix
default_curve = "golden-30"          # applied consistently by ux-collect, ux-visual, ux-golden record, and run design.ux-matrix
default_scope = "viewport"           # applied consistently by ux-collect, ux-visual, ux-golden record, and run design.ux-matrix
default_tags = ["web-app", "swiss-grid"] # default tags for ux-golden record ONLY; never narrows verify, list, or ux-calibrate
```

```sh
nfrd --config nfrd.toml ux-golden record --slug checkout --url https://app.example/checkout --surface web-app --tag web-app --tag swiss-grid
nfrd --config nfrd.toml ux-golden verify
nfrd --config nfrd.toml ux-calibrate --id org-web-app --manifold --goldens-dir .nfrd/goldens --tag web-app > .nfrd/org-manifold.json
```

Record or intentionally update a locked baseline (default tolerance `0.05`, strict compatibility checks reject changed `profile`, `matrix_preset`, `effective_bands`, `scope`, `collected_scope`, `hybrid`-to-`dom` downgrades, missing `effective_bands`, legacy baselines missing per-viewport coverage metadata, truncated/mismatched coverage, coverage `width`/`height` mismatches (`viewport_dims mismatch`), coverage count/truncation invariant tampering, baseline `measurements` locking & degradation surfaced via `baseline_measurement_status` / `current_measurement_status` in TSV and JSON diffs, removed **or newly added** curve manifolds symmetrically including `config_digest` / `viewport_knots_px` / trajectory targets, and any cell crossing from `>= 0` to `< 0` even inside tolerance, with an explicit `migration_hint:`):

```sh
nfrd ux-collect --url https://your-site.example --scope viewport --preset editorial-craft --curve golden-30 --require-complete --write-baseline .nfrd/ux-baseline.json
nfrd ux-baseline record --report /tmp/audit.json --out .nfrd/ux-baseline.json
```

Project any scene onto the built-in external-only 30-site linear-algebra UX curve (`golden-30`, or a custom manifold generated via `nfrd ux-calibrate --manifold`). Passing `--curve` with `--write-baseline` locks the manifold `id`, 64-hex SHA-256 `config_digest`, `viewport_knots_px`, and per-viewport trajectory targets into the baseline; omitting `--curve`, adding `--curve` against a curve-less baseline, or modifying the manifold fails comparison (`exit 2`). Hybrid `"source": "hybrid"` scenes require decoder-verified PNG pixel provenance (`nfrd ux-visual` / `nfrd ux-collect`); forged or pre-stuffed pixel claims fail closed as `Incomplete`:

```sh
nfrd ux-collect --url https://milestones.media --viewports phone,tablet,desktop,ultrawide --scope viewport --preset editorial-craft --curve golden-30 --require-complete
nfrd ux-calibrate --id team-curve --manifold --scene s1.json --scene s2.json > .nfrd/team-manifold.json
nfrd --enable design run design.ux-matrix --preset editorial-craft --curve-file .nfrd/team-manifold.json --file scene.json
```

Run an opt-in strict WCAG 2.2 AAA accessibility check (`7.0:1` contrast, `44px` touch floor, `type_scale_max: 6`, `anti_halation: false`):

```sh
nfrd ux-collect --url https://milestones.media --scope viewport --preset strict-wcag --fail-on high --require-complete
```

Expected exit codes for `ux-collect`, `ux-visual`, `ux-baseline`, `ux-golden`, and `run --fail-on` / `--require-complete` / `--baseline`:

| Exit code | Meaning |
| --- | --- |
| `0` | Passed all configured thresholds, coverage checks, and baseline comparisons. |
| `2` | Gate breach: verdict breached `--fail-on`, incomplete/mismatched/truncated coverage or unverified viewport dimensions under `--require-complete`, or baseline regression / incompatibility. |
| `1` | Runtime or input error (missing browser, malformed JSON/spec/baseline, symlink rejected, or size limit exceeded). |

Add a copy-paste-safe GitHub Actions gate to CI:

```yaml
name: UX Audit
on:
  pull_request:
permissions:
  contents: read
jobs:
  ux-matrix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install playwright && playwright install --with-deps chromium
      - run: |
          # Install the pinned NFRD release archive (includes tools/ux-collector/)
          curl -fsSL https://github.com/Milestones-Media-Group-LLC/NFRD/releases/download/v0.2.14/nfrd-v0.2.14-x86_64-unknown-linux-gnu.tar.gz | tar -xz
          ./nfrd-v0.2.14-x86_64-unknown-linux-gnu/nfrd doctor --strict
          ./nfrd-v0.2.14-x86_64-unknown-linux-gnu/nfrd ux-collect \
            --url https://your-site.example \
            --scope viewport \
            --preset editorial-craft \
            --baseline .nfrd/ux-baseline.json \
            --baseline-tolerance 0.05 \
            --fail-on high \
            --require-complete
```

### Compiled Barberism capabilities (`--enable barberism`)

Enabling `barberism` exposes four built-in capabilities backed by `crates/nfrd-core/src/skills/barberism.rs`:

- `barberism.policy` (policy) and `barberism.architect` (persona): structural minimalism guardrails and complexity thresholds.
- `barberism.audit` (skill): pure-Rust static Tree-sitter bloat auditor (`BRB-001`..`BRB-010`) reading up to `64 KiB` via `nfrd run --stdin` or `--file <PATH>` (rejecting symlinks). Pass `--lang <NAME>` (`rust`/`rs`, `dart`/`flutter`, `go`/`golang`, `python`/`py`, `typescript`/`ts`, `tsx`, `javascript`/`js`, `html`/`htm`/`svg`, `css`), prefix stdin with a first line `lang:<name>`, or let `--file` infer `<name>` from the file extension (or omit it for heuristic detection). Dart calibration skips `BRB-006` trivial-wrapper findings on `@override` methods and `=>` arrow expression bodies and flags empty `catch` blocks under `BRB-010`. Emits `verdict` (`Trim`, `Review`, `Bloated`) and TSV findings without echoing raw source snippets.
- `barberism.diff-audit` (skill): unified diff scope auditor (`BRD-001`..`BRD-006`).

```sh
./target/release/nfrd --enable barberism run barberism.audit --file crates/nfrd-core/src/upstreams.rs
printf 'lang:dart\nclass Greeter { @override String toString() => "hi"; }\n' | ./target/release/nfrd --enable barberism run barberism.audit --stdin
./target/release/nfrd --enable barberism run barberism.audit --lang go --stdin < main.go
./target/release/nfrd --enable barberism run barberism.audit --tone barbaric --lang rust --stdin < main.rs
```

#### Barbaric Mode (`--tone barbaric` / `tone:barbaric`)

Barbaric Mode switches Barberism from standard remediation text to blunt, zero-fluff, non-vulgar directives (`verb + constraint + fix`). It keeps the exact same rule IDs, severities, line numbers, thresholds, and non-reflecting guarantees while removing polite filler tokens so humans and agents lock straight onto what needs to be cut.

- **Users (CLI):** Pass `--tone barbaric` (or `--tone standard`) to `barberism.audit` or `barberism.diff-audit` across `--stdin`, `--input`, `--file`, `--dir`, and `--changed-since`:
  ```sh
  nfrd --enable barberism run barberism.audit --tone barbaric --file crates/nfrd/src/cli_io.rs
  nfrd --enable barberism run barberism.audit --tone barbaric --dir crates/
  git diff origin/integration | nfrd --enable barberism run barberism.diff-audit --tone barbaric --stdin
  ```
- **Agents (MCP `run` / library calls):** Prepend `tone:barbaric` as a leading directive line in the `input` payload — no extra MCP `inputSchema` fields required. For `barberism.audit`, `tone:` and `lang:` work in either order:
  ```text
  tone:barbaric
  lang:rust
  pub fn ok() {}
  ```
- **Default & fail-closed behavior:**
  - Omitting `--tone` / `tone:` uses `standard` and emits neither `tone:` nor `verdict_note:`.
  - Unknown or empty `tone:` directives (e.g. `tone:invalid` or `tone:`) fail closed with `NotFound("unsupported tone directive")`.
  - Passing `--tone` when the input already starts with a `tone:` header is rejected by the CLI.

Real output on `NFRD` (`barberism.audit --tone barbaric --file crates/nfrd/src/cli_io.rs`):

```text
skill: barberism.audit
lang: rust
mode: builtin_ast
verdict: Review
tone: barbaric
verdict_note: Sloppy. Fix every finding below before you call this done. Cut fluff. No excuses.
syntax_errors: false
findings: 1
rule	severity	category	line	value	threshold	action
BRB-003	Review	high_branch_complexity	179	14	10	Branch soup. Replace this tangled mess with a lookup table, enum match, or focused helpers.
```

`verdict_note` by verdict:
- `Trim`: `Zero bloat found. Keep it this way. Do not touch what is already clean.`
- `Review`: `Sloppy. Fix every finding below before you call this done. Cut fluff. No excuses.`
- `Bloated`: `Disaster. Stop writing spaghetti and clean this up now. Every line below is your mess.`


`nfrd-core` consumes pinned `lattice-core`, `lattice-graph`, and `lattice-extract` (`docs-md` only under `--no-default-features`, zero Tree-sitter C grammars and zero process-spawning modules). Minimal CLI builds without MCP, AST grammars or package support compile via `cargo build --locked -p nfrd --no-default-features`. Feature and package enablement is explicit per invocation/server session.

> **Private git dependency note:** `NFRD` pins crates from the private `Milestones-Media-Group-LLC/lattice` repository. Local builds rely on `.cargo/config.toml` (`git-fetch-with-cli = true`) with authenticated git credentials; CI requires the `LATTICE_READ_TOKEN` repository secret (read-only `Contents` on `Milestones-Media-Group-LLC/lattice`).

## Declarative package cellar, signed static indexes, solver and workspace configs (`F2`/`F2.5`)

Install, upgrade, inspect, verify and roll back zero-privilege declarative packages (`Nfrd.toml`, `.nfrd.tar`, `Nfrd.lock`, `registries.toml`, `history/history.toml`) via CLI-only commands:

```sh
./target/release/nfrd --store .nfrd/store install ./path/to/my-package
./target/release/nfrd --store .nfrd/store list
./target/release/nfrd --store .nfrd/store doctor
./target/release/nfrd --store .nfrd/store --enable engineering --enable my-package resolve my-package.guide
./target/release/nfrd --store .nfrd/store rollback --list
./target/release/nfrd --store .nfrd/store rollback --package my-package
./target/release/nfrd --store .nfrd/store rollback
./target/release/nfrd --store .nfrd/store rollback --revision 1
./target/release/nfrd --store .nfrd/store uninstall my-package
```

Author, check, score, bundle, sign, index, register and resolve declarative package releases offline (`pub`-inspired):

```sh
./target/release/nfrd pkg init ./my-package --id my-package
./target/release/nfrd pkg check ./my-package
./target/release/nfrd pkg score ./my-package
./target/release/nfrd pkg keygen ./release.key
./target/release/nfrd pkg stamp ./my-package --out dist --key-file ./release.key
./target/release/nfrd pkg verify dist/my-package-0.1.0.nfrd.tar dist/my-package-0.1.0.stamp.toml --trusted-key <PUBLIC_KEY_HEX>
./target/release/nfrd --store .nfrd/store install dist/my-package-0.1.0.nfrd.tar --stamp dist/my-package-0.1.0.stamp.toml --trusted-key <PUBLIC_KEY_HEX>

# Offline M-of-N signed static index, local registry pin, solver install/upgrade & outdated check:
./target/release/nfrd pkg index init-trust-root trust-root.toml --key alice=<PK_ALICE> --key bob=<PK_BOB> --threshold 2
./target/release/nfrd pkg index build dist --out index.toml --key-file alice.key --seq 1
./target/release/nfrd pkg index cosign index.toml --out index.toml --key-file bob.key
./target/release/nfrd pkg index verify index.toml --trust-root trust-root.toml --min-seq 1

./target/release/nfrd --store .nfrd/store install --from-index index.toml --trust-root trust-root.toml --dry-run my-package@^0.1.0
./target/release/nfrd --store .nfrd/store install --from-index index.toml --trust-root trust-root.toml my-package@^0.1.0
./target/release/nfrd --store .nfrd/store pkg registry add main --index index.toml --dist dist --trust-root trust-root.toml
./target/release/nfrd --store .nfrd/store pkg registry list
./target/release/nfrd --store .nfrd/store pkg outdated --registry main --format tsv
./target/release/nfrd --store .nfrd/store upgrade --registry main --dry-run
./target/release/nfrd --store .nfrd/store upgrade --registry main
./target/release/nfrd --store .nfrd/store pkg registry remove main

# Explicit opt-in workspace session config (`--config`, never auto-loaded from CWD):
./target/release/nfrd --config workspace.toml install
./target/release/nfrd --config workspace.toml doctor
./target/release/nfrd --config workspace.toml resolve my-package.guide

# Closed Draft 2020-12 JSON Schemas (all 12 formats: manifest, lockfile, stamp, index, trust-root, scan-report, registries, workspace-config, memory, llm-routes, ux-scene, ux-matrix-spec):
./target/release/nfrd pkg schema registries
./target/release/nfrd pkg schema workspace-config
./target/release/nfrd pkg schema memory
./target/release/nfrd pkg schema ux-scene
./target/release/nfrd pkg schema ux-matrix-spec
./target/release/nfrd pkg schema all
./target/release/nfrd pkg workflow > .github/workflows/release-package.yml
```

Packages in v0 may declare `persona`, `policy` and `knowledge` capabilities only, namespaced under `<package.id>.*`, with `permissions = []`, and optional `[dependencies]` using strict bounded SemVer constraints (`MAJOR.MINOR.PATCH`, `^`, `~`, `=`, `<`, `<=`, `>`, `>=`, comma-ANDed; no wildcards, `||` unions or pre-release/build tags). A pure bounded backtracking dependency solver (`solve_install` / `solve_upgrade`, capped at 4096 steps / 32 requests / 256 packages) resolves multi-version dependency graphs and applies batch plans transactionally in a single `history/history.toml` revision (`Nfrd.lock` + `history/blobs/<sha256>.toml`), verifying full digest, ruleset, dependency, and optional `--package-trust-root` parity between each index entry and `.nfrd.tar`/`.stamp.toml` bundle before touching disk. `pkg registry` pins local non-symlink index/dist/trust-root paths (`registries.toml`) with SHA-256 `trust_root_sha256` digests and monotonic `last_verified_seq` anti-rollback floors (never reverted by cellar `rollback` and re-verified by `doctor`). `--config <workspace.toml>` explicitly binds `store`, `enable`, `default_registry`, and required `[packages]` SemVer ranges for runtime, `doctor`, and MCP `serve --stdio` sessions without ambient CWD auto-discovery. Any permission request, namespace violation, traversal/symlink entry, SHA-256 mismatch, signature failure or scanner finding fails closed. A valid signature establishes signer attribution only and never certifies safety; `NoFindings` does not certify safety. Administrative, install, upgrade, registry, index and rollback commands are never exposed on MCP.

### Workspace session config (`focus`, `exclude`, `facts`)

`WorkspaceConfig` (`config_version = 1`, schema `urn:nfrd:schema:v1:workspace-config`) supports session-level discovery pruning and scanner-verified repository hints in the file passed to `--config <workspace.toml>`:

```toml
config_version = 1
enable = ["engineering", "design"]
focus = ["engineering.*", "design.policy", "design.ui-audit"]
exclude = ["design.architect"]

[[facts]]
id = "repo.test"
summary = "Run workspace test suite before handoff"
command_hint = "cargo test --locked --workspace --all-features"
source_path = "Cargo.toml"
```

- `focus` and `exclude` (up to `64` selectors each, exact IDs or `<prefix>.*`) filter enabled capabilities for `prime` and `search` without mutating `Nfrd.lock` or installed packages. Pruning is fail-closed over mandatory dependency closure: `Registry::with_pruning` computes `DependencyOrder` along `requires` edges for retained nodes and fails with `PruningViolation` if any retained capability requires a pruned dependency.
- `[[facts]]` (up to `32` entries with `id`, `summary`, optional `command_hint`, optional `source_path`) must pass path/control/BiDi checks and `nfrd-core::security::scan_text` at config load and again in `prime_projected`; any finding fails admission closed (`SecurityRejected`). Verified entries render in `prime` under `# workspace_facts (untrusted_repo_context; non_authoritative)` at `full` and `compact` tiers. They are untrusted non-executing text hints and never override host policy, user authority, or `AGENTS.md`.
- `[[upstreams]]` (`F4-1`, up to `32` entries with `id`, `transport = "stdio" | "streamable-http"`, bounded `timeout_ms` / `max_response_bytes`, optional `pass_env` allowlist): `stdio` entries declare a clean binary/path `command` and `args`; `streamable-http` entries require `https://` or loopback `http://` URLs with zero embedded userinfo/credentials. Forbidden auth headers (`Authorization`, `Cookie`, `X-Api-Key`, etc.) and secret-like header values (`Bearer `, `ghp_`, etc.) fail closed with `SecurityRejected`.

### Reference declarative packages (`packages/ponytail`, `packages/diagram-design`)

Two zero-privilege (`permissions = []`) reference manifests ship in the repository:

- `packages/ponytail/Nfrd.toml` (`ponytail@0.1.0`): `ponytail.policy` (policy), `ponytail.architect` (persona) plus `ponytail.checklist` (knowledge) for structural minimalism and complexity trimming.
- `packages/diagram-design/Nfrd.toml` (`diagram-design@0.1.0`): `diagram-design.policy` (policy), `diagram-design.visual-grammar` (persona) plus `diagram-design.svg-checklist` (knowledge) for visual hierarchy, OKLCH contrast and static SVG hygiene.

Validate or install either bundle locally via the cellar CLI:

```sh
./target/release/nfrd pkg check ./packages/ponytail
./target/release/nfrd pkg check ./packages/diagram-design
./target/release/nfrd --store .nfrd/store install ./packages/ponytail
./target/release/nfrd --store .nfrd/store --enable ponytail resolve ponytail.architect
```

## Workspace initialization, `.nfrd.ignore` and persistent learning memory (`F3-3`)

Initialize a Git-modeled `.nfrd/` workspace layout, manage additive-only path exclusions in `.nfrd.ignore`, and curate scanner-verified learning memory without ambient working-directory auto-loading:

```sh
# Initialize .nfrd.ignore, .nfrd/.gitignore, .nfrd/config.toml and .nfrd/memory.toml (CLI-only):
./target/release/nfrd init .
# Or discover sub-package manifests and populate [[scopes]] in .nfrd/config.toml:
./target/release/nfrd init . --discover

# Discover or update [[scopes]] independently:
./target/release/nfrd workspace scopes .
./target/release/nfrd workspace scopes . --write

# Index a single declared scope into .nfrd/snapshot.json and enforce scope boundaries in audit:
./target/release/nfrd --workspace . workspace index --scope app
./target/release/nfrd --workspace . workspace audit .nfrd/snapshot.json

# Propose a quarantined entry into .nfrd/proposed.toml:
./target/release/nfrd --workspace . memory propose \
  --id repo.build-lock \
  --kind workflow \
  --summary "Use --locked when building workspace crates" \
  --command-hint "cargo build --locked --release -p nfrd" \
  --source-path Cargo.toml \
  --symbol-id file:Cargo.toml

# Inspect quarantined proposals and verified entries:
./target/release/nfrd --workspace . memory list --all
./target/release/nfrd --workspace . memory list --proposed

# Promote or reject quarantined proposals:
./target/release/nfrd --workspace . memory promote repo.build-lock
./target/release/nfrd --workspace . memory reject obsolete.note

# Check verified anchors against .nfrd/snapshot.json (or --snapshot <PATH>) and prune stale entries:
./target/release/nfrd workspace index . --out .nfrd/snapshot.json
./target/release/nfrd --workspace . memory check
./target/release/nfrd --workspace . memory check --write
./target/release/nfrd --workspace . memory prune
./target/release/nfrd --workspace . memory prune --proposed

# Import vendor-agnostic NDJSON session traces into quarantined .nfrd/proposed.toml:
./target/release/nfrd --workspace . memory import-trace --file session.ndjson --source claude --dry-run
./target/release/nfrd --workspace . memory import-trace --file session.ndjson --source claude

# Opt-in runtime use with explicit --workspace (never auto-loaded from CWD):
./target/release/nfrd --workspace . prime
./target/release/nfrd --workspace . doctor
./target/release/nfrd pkg schema memory
```

- `nfrd init [DIR] [--discover]`: Creates `.nfrd.ignore`, `.nfrd/.gitignore`, `.nfrd/config.toml` (`store = "store"`) plus `.nfrd/memory.toml` (`memory_version = 1`) only if missing, rejecting symlinks on every path segment. `.nfrd/.gitignore` keeps `proposed.toml`, `snapshot.json` and `store/` local and untracked. Pass either `[DIR]` or `--workspace` to `init`, not both. Passing `--discover` scans non-ignored directories (up to depth `6`, `512` manifests) for `Cargo.toml`, `pubspec.yaml`, `go.mod`, `package.json`, and `pyproject.toml`, writing `[[scopes]]` into `.nfrd/config.toml` when `scopes` is empty.
- `nfrd workspace scopes [DIR] [--write]` and `[[scopes]]`: Prints discovered `[[scopes]]` TOML entries (`id`, relative `root`, `allow_deps`) or, with `--write`, atomically updates `scopes` in `.nfrd/config.toml` (or `--config <PATH>`). Up to `64` scopes may be declared; `allow_deps` whitelists allowed target scope IDs for cross-scope imports.
- Bounded indexing & boundary enforcement (`--scope <ID>` and `workspace audit`): `nfrd --workspace <DIR> workspace index --scope <ID>` (or `--config <PATH>`) indexes only the non-symlink directory of `<ID>` into `.nfrd/snapshot.json` (or `--out <PATH>`). When an unscoped `workspace index` exceeds `512` files, `4 MiB`, or snapshot graph limits, NFRD suggests discovered `[[scopes]]` blocks with `init --discover` / `workspace scopes --write` commands. When `--workspace` or `--config` supplies `[[scopes]]`, `nfrd --workspace <DIR> workspace audit <SNAPSHOT>` appends `# scope_boundaries` (`scopes_checked`, `boundary_violations`, and TSV `from_scope`, `to_scope`, `from_file`, `to_file` rows for cross-scope `Imports` edges omitted from `allow_deps`).
- `.nfrd.ignore`: Bounded to `32 KiB` and `256` rules (`4` `*` wildcards per pattern, trailing `/` for directory-only rules, optional leading `**/`). Negation (`!`), backslashes (`\`), `..` traversal plus control/BiDi characters are rejected. Sensitive files (`.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`, `credentials.json`, `.npmrc`, `.pypirc`) and hardcoded directories (`.git`, `.hg`, `.svn`, `.nfrd`, `target`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.next`) are always excluded and cannot be un-ignored. Enforced by both `nfrd workspace index` and `memory` anchor validation.
- `--workspace <DIR>`: Runtime commands (`prime`, `serve --stdio`, `doctor`, cellar commands) never read `.nfrd/` from CWD unless `--workspace <DIR>` (repo root or `.nfrd`) is passed. `--workspace` loads `.nfrd/config.toml` (unless `--config` overrides it), defaults the cellar store to `.nfrd/store/` (unless `--store` or `config.toml` `store` is set) plus injects `verified` entries from `memory.toml` into `prime` under `# workspace_facts (untrusted_repo_context; non_authoritative)`. `proposed.toml` is never loaded by `prime`, `serve --stdio` or `doctor`.
- `nfrd memory`: CLI-only subcommands (`serve --stdio` preserves the 9 read-only tools). Every entry (`fact`, `gotcha`, `invariant`, `workflow`, up to `128` entries or `64 KiB` per store) must pass `NFRD-*` lexical scanning (`scan_text`), control/BiDi checks, non-ignored `source_path` validation, `sym:`/`file:` `symbol_id` checks plus optional 64-char hex `file_sha256` validation. `memory check` (requires the `ast` feature) compares anchored entries against a verified `WorkspaceSnapshot`, reporting `missing_file`, `file_changed` or `missing_symbol`; `--write` transitions stale entries to `stale` so `prime` excludes them until pruned with `memory prune`. `memory import-trace [--file <PATH>] [--source <SLUG>] [--dry-run]` ingests vendor-agnostic canonical NDJSON trace events (`kind`: `"terminal"`, `"tool"`, `"usage"`) from a regular non-symlink file or stdin (bounded to `64 MiB`), deduplicates candidates, and writes only to quarantined `.nfrd/proposed.toml` after full `NFRD-*` scanning.
- `nfrd pkg schema memory`: Emits the closed Draft 2020-12 JSON Schema (`urn:nfrd:schema:v1:memory`, `additionalProperties: false`).

## MCP discovery server

Example MCP configuration (host-specific wrapper may vary):

```json
{"mcpServers":{"nfrd":{"command":"/absolute/path/to/nfrd","args":["--enable","engineering","serve","--stdio"]}}}
```

The server enforces a 256 KiB per-frame ceiling on stdio JSON-RPC (`stdio_pipes`) and exposes nine read-only discovery/inspection tools: `prime`, `search`, `get`, `resolve`, `links`, `run`, `scan`, `extract`, `status`.

- `prime`, `get` plus `resolve` accept `max_tokens` and `tier` (`"full"`, `"compact"`, `"index"`, `"reference-only"`) using the same adaptive projection engine as the CLI. `resolve` returns mandatory context in deterministic dependency order without silent truncation.
- `get` and `resolve` track session hydrations in `HydrationLedger` (bounded to `512` entries, keyed by `(capability_id, section_id, content_sha256, tier)`). Repeating an unchanged hydration in the same session returns `[already_hydrated] id=... section=... tier=... sha256=... saved_bytes=... saved_tokens=... hint=pass force=true to re-hydrate`; pass `force: true` on `get` or `resolve` to bypass deduplication. Failed over-budget `resolve` calls never mutate the ledger.
- `status` reports runtime metadata plus session counters: `session_hydrated_entries`, `session_dedup_hits` plus `session_saved_tokens` (and redacted upstream admission/quarantine digests when `[[upstreams]]` are configured).
- `links` supports `outgoing`, `incoming` and `impact` (transitive reverse dependents).
- **Opt-in stdio MCP aggregation (`--features proxy`)**: Build with `cargo build --locked --features proxy -p nfrd` and declare `[[upstreams]]` (`transport = "stdio"`) in `.nfrd/config.toml` (explicit `--workspace <DIR>` or `--config <PATH>` only; never auto-discovered from CWD). NFRD scrubs sensitive ambient environment variables (`*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*CREDENTIAL*`, `AUTHORIZATION`, `COOKIE`) except explicitly listed `pass_env` names, enforces per-upstream `max_bytes`/`timeout_ms` ceilings and `PaginationGuard` cursor-cycle/page caps, screens every upstream tool through `mcp-tools` (`NFRD-*` rules) to fail-closed quarantine poisoned/malformed tools with redacted SHA-256 diagnostics, and collapses admitted catalogs into 1-line-per-upstream summaries in `prime` while exposing full on-demand discovery via `search` and schema hydration via `get`/`resolve` under `TokenBudget` and `HydrationLedger` without growing the 9 constant top-level MCP tools (`< 4 KiB` combined input schemas; ~`5.5 KiB` full `tools/list` response with descriptions).

A host may not call `prime` automatically. Keep a short project-specific `AGENTS.md`, or configure a startup hook. MCP is not a mechanism to override host policies.

## Security first

See [SECURITY.md](../SECURITY.md) and [security architecture](security-architecture.md). Shared non-executing inspection (`ruleset 0.3.0`) backs the CLI, MCP, startup catalog audit and package cellar admission. Targets include `skill-text`, `mcp-tools` (JSON schema & cross-tool poisoning check with `\uXXXX` unescaping), `manifest`, `rust`, `python` and `typescript`, with `tsv`, `json` and `sarif` report formats and redacted SHA-256 evidence digests:

```sh
nfrd scan < SKILL.md
nfrd scan --target mcp-tools --format sarif < tools.json
nfrd scan --target python --file script.py
nfrd audit
```

CLI `scan` exits 2 for findings or incomplete coverage. Reports never echo raw untrusted source snippets. `NoFindings` does not certify safety.

## Graph-first infrastructure

See [graph architecture](graph-architecture.md) and [the Lattice convergence ADR](adr-lattice-convergence.md). A shared bounded `lattice_graph::kernel::Graph<K, R>` drives catalog dependency validation, `Neighbors` and `ImpactSet` traversals, modeled intra-scope source-to-sink security checks, redacted `extract` topology (`markdown`, `skill-text`, `rust`, `python`, `typescript`), and CLI-only non-symlink `schema_version = 2` workspace snapshots (`workspace index` ingests `.rs`, `.dart`, `.go`, `.py`, `.ts`, `.tsx`, and `.js` source files, bounded to `512` files / `4 MiB`, with `--scope <ID>` and `workspace audit` scope boundary checks) with per-edge provenance (`extracted`, `inferred`, `ambiguous`):

```sh
nfrd extract --kind rust < src/lib.rs
nfrd workspace index . --out snapshot.json
nfrd --workspace . workspace index --scope app
nfrd workspace symbols snapshot.json scan_target
nfrd workspace impact snapshot.json sym:crates/nfrd-core/src/security.rs::scan_target@235
nfrd --workspace . workspace audit --snapshot .nfrd/snapshot.json
```

## Development

- `crates/nfrd-core`: pure domain (`#![forbid(unsafe_code)]`), immutable registry, SHA-256 digests, shared Lattice graph/AST adapters, scanner, effect/flow analyzers and package manifest validation.
- `crates/nfrd`: CLI, bounded local cellar/workspace I/O adapters and stdio MCP server sharing the core.
- `docs/architecture.md`: foundational decisions and invariants.
- `docs/adr-lattice-convergence.md`: ADR converging graph kernel and AST extraction onto Lattice.
- `docs/adr-token-economy.md`: ADR for token budgets, projection tiers, pruning, facts and hydration deduplication.
- `docs/adr-learning-memory.md`: ADR for `.nfrd/` workspace layout, `.nfrd.ignore` and persistent learning memory.
- `docs/adr-ux-matrix.md`: ADR for `design.ux-matrix`, signed basis-point vector scoring, `UxSceneBundle` v1, opt-in `design-vision` (`nfrd ux-visual`), `MatrixSpec` presets, and `nfrd ux-calibrate`.
- `docs/roadmap.md`: staged package manager and upstream migration plan.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo test --locked -p nfrd-core --no-default-features
cargo test --locked -p nfrd-core --no-default-features --features ast
cargo test --locked -p nfrd --no-default-features
python3 tests/mcp_smoke.py target/release/nfrd
```

No public license has been selected; maintainer decision required before distribution. No upstream code, assets or datasets included.
