# NFRD UX Goldens & Governance Baselines

Transparent, SHA-256-verified golden scenes and baselines across websites, web apps, media, news, social platforms, held-out references, and controlled ground-truth fixtures.

## Evaluation Domains

NFRD separates UX measurement into four distinct domains so a statistically unusual design is never conflated with an accessibility defect:

- **Normative (`High`):** Verifiable WCAG 2.2 AA/AAA requirements (contrast `DSN-024`, SC 2.5.8 / SC 2.5.5 target size & clickable non-semantic controls `DSN-017`).
- **Functional (`High`):** Confirmed visual collisions, horizontal overflow, non-scrollable clipping, and below-fold primary content (`DSN-015`).
- **Conformity (Manifold):** 6D linear-algebra distance from a tagged design-theory reference manifold (`--curve` / `--curve-file`).
- **Advisory (`Review`):** Subjective layout heuristics (`DSN-020`, `DSN-021`, `DSN-023`, `DSN-026`), flush full-size target spacing, and uncertain measurements (gradients, media, animated elements).

## Directory Layout

- `MANIFEST.tsv` — canonical SHA-256 index (`slug`, `split`, `surface`, `tags`, `url`, `captured_at`, `preset`, `scene_file`, `baseline_file`, `scene_sha256`, `baseline_sha256`).
- `reference/` — external reference websites, web apps, media, news, and social surfaces eligible for tagged calibration (`nfrd ux-calibrate --goldens-dir goldens --tag <tag>`).
- `heldout/` — independently held-out websites (`split=heldout`); **automatically excluded from `ux-calibrate` manifold fitting and threshold tuning**.
- `controlled/` — independently authored HTML ground-truth fixtures (`html/*.html`), captured scenes/baselines, and `ground_truth.json` (independent `axe-core 4.14.1` + manual WCAG 2.2 AA labels). **Never auto-regenerate `ground_truth.json` merely to make CI pass.**

## Surface & Design-Theory Tags

Each golden carries both a **surface** archetype and one or more **design-theory** tags so agents and teams can target relevant aesthetics without forcing every interface onto one average curve:

- **Surfaces:** `website`, `web-app`, `media`, `news`, `social`, `docs`, `civic`, `ecommerce`, `dashboard`, `controlled`
- **Design theories:** `civic-accessible`, `editorial-typography`, `swiss-grid`, `dark-studio`, `component-system`, `minimalist-showcase`, `high-density`

## Team & Org Governance Workflow

1. Record your org's own goldens into a repo folder (e.g. `.nfrd/goldens/`):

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

2. Distill a custom org curve from your tagged reference goldens (excluding `heldout`):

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

4. Gate CI on all committed goldens:

```sh
nfrd --config nfrd.toml ux-golden verify
```

## Contributing a Public Golden (PR Checklist)

1. Pick a public, non-login-gated URL (website, web app, media, news, or social surface).
2. Run `nfrd ux-golden record --dir goldens --slug <slug> --url <url> --surface <surface> --tag <theory> ...`.
3. Verify the entire corpus passes with zero regressions: `nfrd ux-golden verify --dir goldens`.
4. Explain any baseline or scene diff explicitly in the PR description (e.g. upstream site redesign vs NFRD evaluator change).

## Independent Benchmark Summary (`v0.2.7` vs `axe-core 4.14.1` vs Agentic Skills)

Measured on 14 controlled ground-truth HTML fixtures (`controlled/html/`) and 10 live websites (`phone` + `desktop`, `--preset wcag-2.2-aa`), separating deterministic engines from static rubrics and LLM workflows:

- **Controlled ground truth (14 cases):** NFRD `v0.2.7` achieved **1.000 precision / 1.000 recall** on Contrast (`DSN-024`, tying `axe-core 4.14.1` and outperforming Chrome DevTools `a11y-debugging`'s transparent-background contrast snippet at `0.250` precision), **1.000 / 1.000** on SC 2.5.8 Target Size (`DSN-017`, tying `axe-core`), and **1.000 / 1.000** on visual overlap & mobile overflow (`DSN-015`, which `axe-core` and DevTools missed at `0.000` recall).
- **Explicitly out of NFRD's visual-geometry scope:** Semantic ARIA / missing `alt` / orphaned form `<label>` / `<html lang>` (`gt_14`) — covered by `axe-core`, Chrome DevTools `a11y-debugging`, and static code review skills like Vercel `web-design-guidelines`.
- **Live zero-violation reference sites (`w3.org`, `gov.uk`, `designsystem.digital.gov`, `example.com`):** All four returned `0` WCAG 2.2 AA violations on `axe-core 4.14.1` and `0` normative `High` verdicts on NFRD `v0.2.7`.
