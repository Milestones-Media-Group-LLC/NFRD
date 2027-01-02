//! Baseline comparison and regression delta classification for `design.ux-matrix`.

#![forbid(unsafe_code)]

use super::baseline::{
    BASELINE_EPS, BASELINE_VIEWPORTS, BaselineCoverageEntry, BaselineDelta, BaselineDiffReport,
    BaselineManifold, BaselineRow, BaselineViewportCurve, UxBaseline, invalid, validate_baseline,
    verdict_rank,
};
use super::baseline_check::{check_coverage_deltas, collect_strict_mismatches};
use super::baseline_manifold::check_baseline_coverage_invariants;
use super::fit::{RULES, RuleSpec};
use crate::Error;
use std::collections::BTreeMap;

fn make_delta(
    kind: &'static str,
    rule: &str,
    viewport: &str,
    pair: (Option<f64>, Option<f64>),
    severity: &'static str,
) -> BaselineDelta {
    let delta = pair
        .0
        .zip(pair.1)
        .map(|(b, c)| ((c - b) * 10_000.0).round() / 10_000.0);
    BaselineDelta {
        kind,
        rule: rule.into(),
        viewport: viewport.into(),
        baseline: pair.0,
        current: pair.1,
        delta,
        severity,
    }
}

fn push_score_delta(
    kinds: (&'static str, &'static str, &'static str),
    vp: &str,
    scores: (f64, f64),
    tol: f64,
    out: (&mut Vec<BaselineDelta>, &mut Vec<BaselineDelta>),
) {
    let (bv, cv) = scores;
    let sev = if cv < 0.0 { "High" } else { "Review" };
    let pair = (Some(bv), Some(cv));
    if bv >= 0.0 && cv < 0.0 {
        out.0.push(make_delta(kinds.0, "manifold", vp, pair, sev));
    } else if cv < bv - tol - BASELINE_EPS {
        out.0.push(make_delta(kinds.1, "manifold", vp, pair, sev));
    } else if cv > bv + tol + BASELINE_EPS {
        out.1
            .push(make_delta(kinds.2, "manifold", vp, pair, "Info"));
    }
}

fn check_hard_floor_delta(
    b_hard: Option<f64>,
    c_hard: Option<f64>,
    tol: f64,
    regs: &mut Vec<BaselineDelta>,
) {
    let (Some(bh), Some(ch)) = (b_hard, c_hard) else {
        return;
    };
    let pair = (Some(bh), Some(ch));
    if bh >= 0.0 && ch < 0.0 {
        regs.push(make_delta(
            "hard_floor_crossed_negative",
            "min_hard",
            "overall",
            pair,
            "High",
        ));
    } else if ch < bh - tol - BASELINE_EPS {
        let sev = if ch < 0.0 { "High" } else { "Review" };
        regs.push(make_delta(
            "hard_floor_regressed",
            "min_hard",
            "overall",
            pair,
            sev,
        ));
    }
}

fn check_per_vp_coverage_deltas(
    bcov: &[BaselineCoverageEntry],
    ccov: &[BaselineCoverageEntry],
    regs: &mut Vec<BaselineDelta>,
) {
    let cmap: BTreeMap<&str, &BaselineCoverageEntry> =
        ccov.iter().map(|e| (e.viewport.as_str(), e)).collect();
    for b in bcov {
        let Some(c) = cmap.get(b.viewport.as_str()) else {
            regs.push(make_delta(
                "coverage_viewport_dropped",
                "coverage",
                &b.viewport,
                (None, None),
                "High",
            ));
            continue;
        };
        if c.truncated && !b.truncated {
            regs.push(make_delta(
                "coverage_truncated",
                "coverage",
                &b.viewport,
                (None, None),
                "High",
            ));
        }
        if c.analyzed_nodes == 0 && b.analyzed_nodes > 0 {
            let pair = (
                Some(f64::from(b.analyzed_nodes)),
                Some(f64::from(c.analyzed_nodes)),
            );
            regs.push(make_delta(
                "coverage_analyzed_dropped",
                "coverage",
                &b.viewport,
                pair,
                "High",
            ));
        }
    }
}

fn check_manifold_deltas(
    bm: &BaselineManifold,
    cm: &BaselineManifold,
    tol: f64,
    regs: &mut Vec<BaselineDelta>,
    imps: &mut Vec<BaselineDelta>,
) {
    if bm.id != cm.id || bm.config_digest != cm.config_digest {
        return;
    }
    if bm.hard_gate_passed && !cm.hard_gate_passed {
        regs.push(make_delta(
            "manifold_hard_gate_failed",
            "manifold",
            "overall",
            (None, None),
            "High",
        ));
    }
    if bm.normative_status.as_deref() == Some("pass")
        && cm.normative_status.as_deref() == Some("fail")
    {
        regs.push(make_delta(
            "manifold_normative_failed",
            "manifold",
            "overall",
            (None, None),
            "High",
        ));
    }
    let ov_k = (
        "manifold_crossed_negative",
        "manifold_regressed",
        "manifold_improved",
    );
    push_score_delta(ov_k, "overall", (bm.score, cm.score), tol, (regs, imps));
    let cmap: BTreeMap<&str, &BaselineViewportCurve> = cm
        .viewports
        .iter()
        .map(|v| (v.viewport.as_str(), v))
        .collect();
    let vp_k = (
        "manifold_viewport_crossed_negative",
        "manifold_viewport_regressed",
        "manifold_viewport_improved",
    );
    for bv in &bm.viewports {
        if let Some(cv) = cmap.get(bv.viewport.as_str()) {
            push_score_delta(vp_k, &bv.viewport, (bv.score, cv.score), tol, (regs, imps));
        }
    }
}

fn compare_summary(
    b: &UxBaseline,
    c: &UxBaseline,
    tol: f64,
    regs: &mut Vec<BaselineDelta>,
    imps: &mut Vec<BaselineDelta>,
) {
    let (br, cr) = (
        verdict_rank(&b.verdict).unwrap_or(3),
        verdict_rank(&c.verdict).unwrap_or(3),
    );
    if cr > br {
        let sev = if cr >= 2 { "High" } else { "Review" };
        regs.push(make_delta(
            "verdict_degraded",
            "verdict",
            "overall",
            (None, None),
            sev,
        ));
    } else if cr < br {
        imps.push(make_delta(
            "verdict_improved",
            "verdict",
            "overall",
            (None, None),
            "Info",
        ));
    }
    check_coverage_deltas(b, c, regs, imps);
    check_hard_floor_delta(b.min_hard, c.min_hard, tol, regs);
    check_per_vp_coverage_deltas(&b.coverage, &c.coverage, regs);
    if let (Some(bm), Some(cm)) = (&b.manifold, &c.manifold) {
        check_manifold_deltas(bm, cm, tol, regs, imps);
    }
}

fn classify_scored(
    spec: RuleSpec,
    b: f64,
    c: f64,
    tol: f64,
) -> Option<(bool, &'static str, &'static str)> {
    let sev = if c < 0.0 && (spec.is_hard || c <= -0.50) {
        "High"
    } else {
        "Review"
    };
    if b >= 0.0 && c < 0.0 {
        Some((true, "cell_crossed_negative", sev))
    } else if c < b - tol - BASELINE_EPS {
        Some((true, "cell_regressed", sev))
    } else if b < 0.0 && c >= 0.0 {
        Some((false, "cell_recovered", "Info"))
    } else if c > b + tol + BASELINE_EPS {
        Some((false, "cell_improved", "Info"))
    } else {
        None
    }
}

fn compare_cell(
    spec: RuleSpec,
    vp: &str,
    pair: (Option<f64>, Option<f64>),
    tol: f64,
) -> Option<(bool, BaselineDelta)> {
    let (is_reg, kind, sev) = match pair {
        (Some(b), Some(c)) => classify_scored(spec, b, c, tol)?,
        (Some(_), None) => (true, "cell_dropped", "Review"),
        (None, Some(c)) if c >= 0.0 => (false, "cell_added", "Info"),
        _ => return None,
    };
    Some((is_reg, make_delta(kind, spec.rule, vp, pair, sev)))
}

fn row_cells(rows: &[BaselineRow], rule: &str) -> [Option<f64>; 5] {
    rows.iter()
        .find(|r| r.rule == rule)
        .map_or([None; 5], |r| r.cells.as_array())
}

fn measurement_status_str(m: super::measurement::BaselineMeasurements) -> String {
    use super::measurement::RuleMeasurementState as S;
    let states = [m.contrast, m.target, m.collision];
    if states.contains(&S::InsufficientEvidence) {
        "insufficient".into()
    } else if states.contains(&S::PartialMeasurement) {
        "partial".into()
    } else {
        "complete".into()
    }
}

fn check_measurement_deltas(
    bm: Option<super::measurement::BaselineMeasurements>,
    cm: Option<super::measurement::BaselineMeasurements>,
    regs: &mut Vec<BaselineDelta>,
) {
    use super::measurement::RuleMeasurementState as State;
    let (Some(b), Some(c)) = (bm, cm) else {
        if bm.is_some() {
            regs.push(make_delta(
                "measurement_degraded",
                "measurements",
                "overall",
                (None, None),
                "High",
            ));
        }
        return;
    };
    for (rule, bs, cs) in [
        ("DSN-024", b.contrast, c.contrast),
        ("DSN-017", b.target, c.target),
        ("DSN-015", b.collision, c.collision),
    ] {
        let degraded = (bs.is_measured() && !cs.is_measured())
            || (bs == State::PartialMeasurement
                && matches!(cs, State::InsufficientEvidence | State::NotApplicable))
            || (bs == State::MeasuredPass && cs == State::MeasuredFail);
        if degraded {
            regs.push(make_delta(
                "measurement_degraded",
                rule,
                "overall",
                (None, None),
                "High",
            ));
        }
    }
}

pub fn compare_ux_baseline(
    baseline: &UxBaseline,
    current: &UxBaseline,
    tolerance: f64,
) -> Result<BaselineDiffReport, Error> {
    if !tolerance.is_finite() || !(0.0..=1.0).contains(&tolerance) {
        return Err(invalid("invalid baseline tolerance"));
    }
    validate_baseline(baseline)?;
    validate_baseline(current)?;
    let mut mismatches = collect_strict_mismatches(baseline, current);
    if let Err(reason) = check_baseline_coverage_invariants(baseline) {
        mismatches.push(format!("coverage_invariant mismatch: baseline {reason}"));
    }
    if let Err(reason) = check_baseline_coverage_invariants(current) {
        mismatches.push(format!("coverage_invariant mismatch: current {reason}"));
    }
    let (mut regressions, mut improvements) = (Vec::new(), Vec::new());
    compare_summary(
        baseline,
        current,
        tolerance,
        &mut regressions,
        &mut improvements,
    );
    check_measurement_deltas(
        baseline.measurements,
        current.measurements,
        &mut regressions,
    );
    for spec in RULES {
        let bc = row_cells(&baseline.matrix, spec.rule);
        let cc = row_cells(&current.matrix, spec.rule);
        for (idx, vp) in BASELINE_VIEWPORTS.iter().enumerate() {
            let Some((is_reg, d)) = compare_cell(spec, vp, (bc[idx], cc[idx]), tolerance) else {
                continue;
            };
            if is_reg {
                regressions.push(d);
            } else {
                improvements.push(d);
            }
        }
    }
    let migration_hint = super::baseline_check::build_migration_hint(&mismatches);
    Ok(BaselineDiffReport {
        regressed: !mismatches.is_empty() || !regressions.is_empty(),
        baseline_verdict: baseline.verdict.clone(),
        current_verdict: current.verdict.clone(),
        baseline_measurement_status: baseline.measurements.map(measurement_status_str),
        current_measurement_status: current.measurements.map(measurement_status_str),
        tolerance,
        mismatches,
        migration_hint,
        regressions,
        improvements,
    })
}
