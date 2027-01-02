# Adversarial UX Goldens (`goldens/adversarial/`)

These fixtures are intentionally defective evidence payloads kept strictly outside
`goldens/MANIFEST.tsv`. They are replayed automatically by `ux_v0210_measurement_provenance`,
`cli_v0210_measurement_provenance`, `ux_v0211_completeness_partial`, and
`cli_v0211_completeness_partial` to prove that NFRD fails closed instead of producing
false `Clean` verdicts, nonmonotonic `--require-complete` passes, or crediting unmeasured
rules as true negatives:

| Fixture | Attack / Failure Mode | Expected Result |
| --- | --- | --- |
| `adv_01_stripped_contrast.scene.json` | Valid non-truncated node collection with all `fg`/`bg`/`rendered_contrast` stripped from text nodes | `DSN-024: InsufficientEvidence`, `verdict: Incomplete`, `evidence_complete: false`; rejected by `--require-complete`, `record`, `verify`, `calibrate`, and `eval-accuracy` (`tn=0`, `insuf>0`) |
| `adv_02_stripped_interactive_nav.scene.json` | Mobile viewport with `nav` and `primary_cta` but zero measurable interactive targets | `DSN-017: InsufficientEvidence`, `verdict: Incomplete`, `evidence_complete: false`; rejected by `--require-complete`, `record`, `verify`, `calibrate`, and `eval-accuracy` |
| `adv_03_desktop_only_no_mobile_targets.scene.json` | Complete desktop-only scene with contrast and geometry but zero mobile viewports | `DSN-017: NotApplicable`; never credited as a true negative when `expected_measurement.target` is `MeasuredPass` or `MeasuredFail` |
| `adv_04_partial_contrast_omitted.scene.json` | One solid-background text node passes contrast while a second solid text node omits `fg`/`bg` | `DSN-024: PartialMeasurement`, `measurement_status: partial`, `evidence_complete: false`, `verdict != Clean`; never credited as a true negative in `eval-accuracy` |
| `adv_05_incomplete_with_spacing_violation.scene.json` | Stripped contrast (`0/8` measured -> `InsufficientEvidence`) plus an added `DSN-017` target-spacing violation (`2px < 8px`) | `verdict: Incomplete`, `measurement_status: insufficient`, `evidence_complete: false`, `--require-complete` exits `2` monotonically (severity-independent) |
| `adv_06_controlled_partial_contrast_2_of_22.scene.json` | Controlled `gt_01_clean_light` scene with only `2/22` applicable contrast items measured (`20/22` uncertain `bg_kind: gradient`) | `DSN-024: PartialMeasurement` (never `MeasuredPass`), `measurement_status: partial`, `evidence_complete: false`, `--require-complete` exits `2`; rejected by `record --split controlled`, `verify` (`IncompleteEvidence`), `compare_ux_baseline` (`measurement_degraded`), and `eval-accuracy` (`tn=0`, `partial=1`, `all_matched=false`) |
