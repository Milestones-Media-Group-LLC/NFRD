# NFRD UX Goldens & Governance Baselines

Transparent, SHA-256-verified golden scenes and baselines across websites, web apps, media, news, social platforms, held-out references, and controlled ground-truth fixtures.

## Evaluation Domains

NFRD separates UX measurement into four distinct domains so a statistically unusual design is never conflated with an accessibility defect:

- **Normative (`High`):** Verifiable WCAG 2.2 AA/AAA requirements (contrast `DSN-024`, SC 2.5.8 / SC 2.5.5 target size & clickable non-semantic controls `DSN-017`).
- **Functional (`High`):** Confirmed visual collisions, horizontal overflow, non-scrollable clipping, and below-fold primary content (`DSN-015`).
- **Conformity (Manifold):** 6D linear-algebra distance from a tagged design-theory reference manifold (`--curve` / `--curve-file`).
- **Advisory (`Review`):** Subjective layout heuristics (`DSN-020`, `DSN-021`, `DSN-023`, `DSN-026`), flush full-size target spacing, and uncertain measurements (gradients, media, animated elements).

## Directory Layout & Strict Dataset Separation

- `MANIFEST.tsv` — canonical SHA-256 index (`slug`, `split`, `surface`, `tags`, `url`, `captured_at`, `preset`, `scene_file`, `baseline_file`, `scene_sha256`, `baseline_sha256`). Split-to-path and split-to-URL invariants are enforced fail-closed (`reference/` + `http(s)://`, `heldout/` + `http(s)://`, `controlled/` + `controlled:<slug>` + `surface=controlled`).
- `reference/` (42 complete 4-viewport entries) — external reference websites, web apps, media, news, and social surfaces. **Only `split=reference`** is eligible for `nfrd ux-calibrate --goldens-dir`; every entry's `scene_sha256` and `baseline_sha256` are cryptographically verified during calibration and every viewport must have complete, non-truncated evidence (`truncated == false`, `collected_nodes == eligible_nodes`).
- `heldout/` (10 complete 4-viewport entries) — independently held-out websites (`split=heldout`); **unconditionally excluded from `ux-calibrate` manifold fitting and threshold tuning**.
- `controlled/` (14 complete 2-viewport entries) — independently authored HTML ground-truth fixtures (`html/*.html`), captured scenes/baselines, and `ground_truth.json` (`schema_version: 2`, cryptographically binding `html_sha256`, `scene_sha256`, `expected_measurement`, 1-to-1 `provenance.viewport_specs`, and independent `axe-core 4.14.1` + manual WCAG 2.2 AA labels via `provenance.labels_sha256`). **Unconditionally excluded from `ux-calibrate` reference fitting.** **Never auto-regenerate `ground_truth.json` merely to make CI pass.**
- `manifolds/` — immutable, digest-addressed custom and historical `UxManifold` definitions (`<config_digest>.manifold.json`) persisted on `ux-golden record --curve-file` and verified cryptographically during `ux-golden verify`. See [`manifolds/README.md`](manifolds/README.md) for the **Historical Manifold Migration** policy and runbook (including why the `v0.2.5..v0.2.9` `golden-30` digest `a84926de...` is archived alongside the `v0.2.10` `81f0c633...` refresh).
- `adversarial/` — non-manifest negative fixtures (`adv_01..adv_17`, including animated/translucent uncertain contrast, unmeasured non-text interactive controls, tablet-masking-phone cross-viewport gaps, missing declared viewports, stripped explicit CTAs, `1:1` overlay-link contrast contradictions, relabeled phone-as-desktop viewports, spoofed `inline_prose` `<nav>` links, contradictory per-viewport vs aggregate reports, and missing `viewport_specs` entries) exercising semantic-ancestry `inline_prose` checks, per-landmark `<nav>` applicability, centralized `report_contract.rs` invariants, exact 1-to-1 `viewport_specs` provenance, and fail-closed rejection across `record`, `verify`, `calibrate`, `ux-baseline`, and `eval-accuracy`.

## Baseline Reproducibility vs. Defect-Detection Accuracy

NFRD separates these two questions into distinct commands and report headers:

- **Baseline reproducibility (`nfrd ux-golden verify --dir goldens`):** Emits `check_kind: baseline_reproducibility` with per-split counts (`reference`, `heldout`, `controlled`). Verifies SHA-256 integrity, canonical viewport tier dimensions, per-viewport resolved rule measurement completeness (strict 100% confirmed, non-uncertain per-viewport measurement + exact 1-to-1 `provenance.viewport_specs` capture contract on `controlled` entries), digest-addressed manifolds (`manifolds/<config_digest>.manifold.json`), and deterministic engine replay against recorded baselines; **does not measure defect-detection accuracy**.
- **Defect-detection accuracy (`nfrd ux-golden eval-accuracy --dir goldens`):** Emits `check_kind: defect_detection_accuracy` and `provenance: verified (schema v2)`. Verifies canonical `html_sha256`, `scene_sha256`, `provenance.labels_sha256`, exact 1-to-1 declared capture contract (`provenance.viewports` ↔ `provenance.viewport_specs`, `provenance.scope`, `provenance.preset`), centralized `report_contract.rs` invariants (per-viewport ↔ aggregate arithmetic, worst-case lattice rollup, `measurement_status`, `evidence_complete`, `verdict`, and `findings` consistency), and strict 100% confirmed per-viewport controlled rule measurement (`unmeasured_items == 0`, `uncertain_items == 0`), then computes TP/FP/FN/TN/Partial/NA/Insufficient, precision, and recall against independent `controlled/ground_truth.json` using discriminated `RuleMeasurementState` (`MeasuredPass`, `MeasuredFail`, `PartialMeasurement`, `InsufficientEvidence`, `NotApplicable`) — never counting `PartialMeasurement`, `NotApplicable`, or `InsufficientEvidence` as true negatives.

## Surface & Design-Theory Tags

Each golden carries both a **surface** archetype and one or more **design-theory** tags so agents and teams can target relevant aesthetics without forcing every interface onto one average curve:

- **Surfaces:** `website`, `web-app`, `media`, `news`, `social`, `docs`, `civic`, `ecommerce`, `dashboard`, `controlled`
- **Design theories:** `civic-accessible`, `editorial-typography`, `swiss-grid`, `dark-studio`, `component-system`, `minimalist-showcase`, `high-density`

## Team & Org Governance Workflow

1. Record your org's own complete goldens into a repo folder (e.g. `.nfrd/goldens/`; `ux-golden record` fails closed on truncated or incomplete captures):

```sh
nfrd ux-golden record \
  --dir .nfrd/goldens \
  --slug acme_checkout \
  --url https://app.acme.example/checkout \
  --surface web-app \
  --tag web-app --tag swiss-grid \
  --preset wcag-2.2-aa \
  --viewports phone,tablet,desktop,ultrawide
```

2. Distill a custom org curve from your tagged `reference` goldens (cryptographically verifying `scene_sha256` + `baseline_sha256`, requiring complete evidence, and strictly excluding `heldout` and `controlled`):

```sh
nfrd ux-calibrate \
  --goldens-dir .nfrd/goldens \
  --tag web-app \
  --id acme-web-app \
  --manifold > .nfrd/acme-web-app.manifold.json
```

3. Set org defaults explicitly in `nfrd.toml` (never auto-loaded from CWD; pass `--config nfrd.toml` or `--workspace .nfrd`):

```toml
config_version = 1

[ux]
goldens_dir = ".nfrd/goldens"
default_preset = "wcag-2.2-aa"
default_curve = ".nfrd/acme-web-app.manifold.json"
default_scope = "viewport"
default_tags = ["web-app", "swiss-grid"]
```

4. Gate CI separately on baseline reproducibility and controlled accuracy:

```sh
nfrd --config nfrd.toml ux-golden verify
nfrd --config nfrd.toml ux-golden eval-accuracy
```

## Contributing a Public Golden (PR Checklist)

1. Pick a public, non-login-gated URL (website, web app, media, news, or social surface) that captures with complete, non-truncated coverage across all requested viewports.
2. Run `nfrd ux-golden record --dir goldens --slug <slug> --url <url> --surface <surface> --tag <theory> ...`.
3. Verify both gates pass: `nfrd ux-golden verify --dir goldens` and `nfrd ux-golden eval-accuracy --dir goldens`.
4. Explain any baseline or scene diff explicitly in the PR description (e.g. upstream site redesign vs collector update vs NFRD evaluator change).

## Independent Benchmark & Golden-vs-Live Investigation (`v0.2.8`–`v0.2.14`)

- **Fresh native Chromium + live `axe-core 4.14.1` (14 controlled HTML fixtures, `phone` + `desktop`, `--preset wcag-2.2-aa`):** **14/14** matched independent ground truth (`1.000` precision / `1.000` recall on Contrast `DSN-024`, SC 2.5.8 Target Size `DSN-017`, and Collision/Overflow `DSN-015`). Semantic ARIA (`gt_14`) remains explicitly out of NFRD's visual-geometry scope and deferred to `axe-core` / DOM a11y checks.
- **Evidence integrity contracts (`v0.2.14`):**
  1. **Semantic-ancestry `inline_prose` & per-landmark `<nav>` applicability:** `inline_prose: true` exemptions require a `text`/`label` prose ancestor with zero `nav` or interactive ancestors across both `DSN-017` and `DSN-015` (`adv_15`); `tools/ux-collector/collect_ux_scene.py` likewise excludes `nav`/`[role="navigation"]` and bare `<li>` ancestors when emitting `inline_prose`. Each visible `<nav>` landmark must contain at least one covered target or counts as `unmeasured_nav_landmark`.
  2. **Centralized `report_contract.rs`:** Shared across audit self-check (`render_json`), `ux-baseline record`/`diff`, and `ux-golden eval-accuracy`, enforcing per-viewport ↔ aggregate arithmetic, worst-case lattice rollup, `measurements.rules`, `measurement_status`, `evidence_complete`, `verdict`, and bidirectional `High`-finding/`MeasuredFail` parity (`adv_16`).
  3. **Exact 1-to-1 `viewport_specs` provenance:** `ground_truth.json` v2 requires every entry in `provenance.viewports` to have a matching `provenance.viewport_specs` record and explicit coverage `width`/`height`; removing or omitting any spec fails closed with `missing_viewport_spec` (`adv_17`).
- **Canonical single-fold evidence model & viewport provenance (`v0.2.13`):**
  1. `ContrastItemEvidence` and `TargetItemEvidence` unify classification and denominator folding into a single pass, enforcing bidirectional `High`-finding/`MeasuredFail` parity, surfacing `measurement_detail:` in TSV and `measurements.unmeasured_breakdown` in JSON, and never exempting text-bearing overlay links, resolved-contrast overlay links (`adv_13`), or spoofed `inline_prose` non-link / CTA targets (`adv_12`).
  2. `ground_truth.json` v2 adds `provenance.viewport_specs` (hashed into `provenance.labels_sha256`), binding declared dimensions and capture source alongside canonical tier dimension checks (`adv_14`). Baseline diffs lock `measurements` and surface `baseline_measurement_status` / `current_measurement_status` plus coverage `viewport_dims mismatch`.
  3. `tools/ux-collector/collect_ux_scene.py` resolves WCAG 1.4.11 non-text contrast in deterministic order: visible `<svg>` icon (including `background: transparent` buttons and `fill="none"` wrappers with painted child paths), solid `ownBg` vs parent surface, and `>= 1px` bordered transparent controls vs parent surface.
  4. **Real-world `--require-complete` guidance:** DOM-only requires resolvable CSS colors on every applicable element; gradient/image-heavy pages require `nfrd ux-collect` hybrid pixel+DOM capture to resolve non-solid backgrounds, while animated/conflicting items remain honestly `PartialMeasurement`.
- **Resolved per-viewport evidence model (`v0.2.12`):**
  1. `RuleMeasurement` is now derived directly from resolved per-element, per-viewport rule outcomes (`measurements.viewports`), aggregated via a strict worst-case lattice (`MeasuredFail > InsufficientEvidence > PartialMeasurement > MeasuredPass > NotApplicable`) with explicit `uncertain_items` and `exempt_items` counts. Uncertain contrast outcomes (`animated_uncertain`, `translucent_uncertain`, `gradient_uncertain`, `pixel_uncertain`, `conflicting_evidence`) and unmeasured non-text interactive controls never produce `MeasuredPass`.
  2. `goldens/reference/bsky.baseline.json` (`phone` & `tablet` 0/8 DOM contrast over gradient hero) and `goldens/reference/dub.baseline.json` (`ultrawide` 0/11 confirmed contrast, 1 `animated_uncertain`) were updated from legacy `Review` to truthful `Incomplete` (`contrast=InsufficientEvidence`) with zero matrix cell changes.
  3. `tools/ux-collector/collect_ux_scene.py` now extracts WCAG 1.4.11 UI-component boundary contrast (`ownBg` vs parent surface) for solid non-text buttons without SVG children; `gt_14_semantic_a11y_missing.scene.json` was re-captured from its unchanged canonical HTML fixture (`expected_ground_truth` and `axe-core` labels untouched).
- **Golden-vs-live investigation before `v0.2.8` refresh:** Live 4-viewport native Chromium comparison against `v0.2.7` committed goldens identified two root causes:
  1. The 40 original `golden-30` reference/held-out scenes had been captured with the pre-`v0.2.7` collector (missing `elementsFromPoint`, `isTextHidden`, and `inline_prose`), causing committed `gov_uk`, `w3_org`, and `uswds` baselines to report `High` while fresh live captures accurately reported `Review` (`0` Highs, matching `axe-core`). All 40 were re-captured with the current collector under complete-coverage gating.
  2. Five dense news/media/social sites (`guardian_news`, `npr_news`, `vimeo`, `hacker_news`, `lobsters`) exceeded the 64 KiB 4-viewport scene budget and truncated (`collected_nodes < eligible_nodes`), violating complete-evidence reference fitting. They were replaced with five verified 0-truncation 4-viewport public sites (`propublica`, `the_verge`, `spotify_about`, `bsky`, `mastodon`) so 100% of `reference/` (42/42), `heldout/` (10/10), and `controlled/` (14/14) carry complete evidence.
