#![forbid(unsafe_code)]

#[cfg(feature = "design-vision")]
pub(crate) const UX_COLLECT_HELP: &str = "\
Baseline tolerance & exit codes:
  Default --baseline-tolerance is 0.05 (score deltas <= 0.05 pass).
  Tolerance never excuses: >=0 crossing to <0, dropped cells, coverage downgrades,
  or incompatible profile/preset/effective_bands/scope/evidence_mode comparisons.
  Exit codes: 0 = pass, 2 = gate/baseline breach or mismatch, 1 = runtime/input error.

Record & update baseline:
  nfrd ux-collect --url https://example.com --scope viewport --preset editorial-craft --require-complete --write-baseline .ux-baseline.json
  nfrd ux-collect --url https://example.com --scope viewport --preset editorial-craft --require-complete --baseline .ux-baseline.json";

#[cfg(feature = "design")]
pub(crate) const UX_BASELINE_HELP: &str = "\
Baseline tolerance & exit codes:
  Default --tolerance is 0.05 (score deltas <= 0.05 pass).
  Tolerance never excuses: >=0 crossing to <0, dropped cells, coverage downgrades,
  or incompatible profile/preset/effective_bands/scope/evidence_mode comparisons.
  Exit codes: 0 = pass, 2 = regression or incompatibility mismatch, 1 = invalid input.

Update & verify offline:
  nfrd run design.ux-matrix --preset editorial-craft --require-complete --write-baseline .ux-baseline.json --file scene.json
  nfrd ux-baseline diff --baseline .ux-baseline.json --current report.json --tolerance 0.05";
