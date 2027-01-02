# Adversarial UX Goldens (`goldens/adversarial/`)

These fixtures are intentionally defective evidence payloads kept strictly outside
`goldens/MANIFEST.tsv`. They are replayed automatically by `ux_v0210_measurement_provenance`
and `cli_v0210_measurement_provenance` to prove that NFRD fails closed instead of producing
false `Clean` verdicts or crediting unmeasured rules as true negatives:

| Fixture | Attack / Failure Mode | Expected Result |
| --- | --- | --- |
| `adv_01_stripped_contrast.scene.json` | Valid non-truncated node collection with all `fg`/`bg`/`rendered_contrast` stripped from text nodes | `DSN-024: InsufficientEvidence`, `verdict: Incomplete` (never `Clean`); rejected by `record`, `verify`, `calibrate`, and `eval-accuracy` (`tn=0`, `insuf>0`) |
| `adv_02_stripped_interactive_nav.scene.json` | Mobile viewport with `nav` and `primary_cta` but zero measurable interactive targets | `DSN-017: InsufficientEvidence`, `verdict: Incomplete` (never `Clean`); rejected by `record`, `verify`, `calibrate`, and `eval-accuracy` |
| `adv_03_desktop_only_no_mobile_targets.scene.json` | Complete desktop-only scene with contrast and geometry but zero mobile viewports | `DSN-017: NotApplicable`; never credited as a true negative when `expected_measurement.target` is `MeasuredPass` or `MeasuredFail` |
| `adv_04_partial_contrast_omitted.scene.json` | One solid-background text node passes contrast while a second solid text node omits `fg`/`bg` | `DSN-024: InsufficientEvidence`, `verdict: Incomplete` (never `Clean`), never credited as a true negative in `eval-accuracy` |
