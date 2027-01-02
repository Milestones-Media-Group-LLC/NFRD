//! Strict compatibility and coverage-degradation checks for UX baselines.

#![forbid(unsafe_code)]

use super::baseline::{BaselineDelta, UxBaseline};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const BAND_EPS: f64 = 1e-6;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineBands {
    pub source: String,
    #[serde(default)]
    pub profile_overridden_by_preset: bool,
    pub contrast_floor: f64,
    pub touch_floor: f64,
    pub type_scale_max: u8,
    pub anti_halation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whitespace: Option<[f64; 6]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub align_pass: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub align_fail: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance_pass: Option<f64>,
    #[serde(default)]
    pub statistical_conformity: bool,
}

pub(super) fn valid_coverage_status(s: &str) -> bool {
    matches!(
        s,
        "complete"
            | "viewport_only"
            | "partial"
            | "mismatched"
            | "unverified"
            | "insufficient_scope"
            | "truncated"
            | "unknown"
            | "none"
    )
}

pub(super) fn coverage_rank(s: &str) -> u8 {
    match s {
        "complete" => 0,
        "viewport_only" => 1,
        "partial" => 2,
        "mismatched" | "unverified" | "insufficient_scope" => 3,
        _ => 4,
    }
}

fn valid_band_scalars(b: &BaselineBands) -> bool {
    let src_ok = matches!(b.source.as_str(), "preset" | "profile");
    let c_ok = b.contrast_floor.is_finite() && (1.0..=21.0).contains(&b.contrast_floor);
    let t_ok = b.touch_floor.is_finite() && (16.0..=96.0).contains(&b.touch_floor);
    src_ok && c_ok && t_ok && (2..=16).contains(&b.type_scale_max)
}

fn valid_band_opts(b: &BaselineBands) -> bool {
    let ws_ok = b
        .whitespace
        .is_none_or(|w| w.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
    let pos_opt = |o: Option<f64>| o.is_none_or(|v| v.is_finite() && v > 0.0);
    ws_ok && pos_opt(b.align_pass) && pos_opt(b.align_fail) && pos_opt(b.balance_pass)
}

pub(super) fn valid_bands(b: &BaselineBands) -> bool {
    valid_band_scalars(b) && valid_band_opts(b)
}

fn opt_eq(a: Option<f64>, b: Option<f64>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => (x - y).abs() <= BAND_EPS,
        (None, None) => true,
        _ => false,
    }
}

fn ws_eq(a: Option<[f64; 6]>, b: Option<[f64; 6]>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x
            .iter()
            .zip(y.iter())
            .all(|(p, q)| (p - q).abs() <= BAND_EPS),
        (None, None) => true,
        _ => false,
    }
}

pub(super) fn bands_equal(a: &BaselineBands, b: &BaselineBands) -> bool {
    a.source == b.source
        && (a.contrast_floor - b.contrast_floor).abs() <= BAND_EPS
        && (a.touch_floor - b.touch_floor).abs() <= BAND_EPS
        && a.type_scale_max == b.type_scale_max
        && a.anti_halation == b.anti_halation
        && a.statistical_conformity == b.statistical_conformity
        && ws_eq(a.whitespace, b.whitespace)
        && opt_eq(a.align_pass, b.align_pass)
        && opt_eq(a.align_fail, b.align_fail)
        && opt_eq(a.balance_pass, b.balance_pass)
}

fn evidence_diff_summary(b: &BTreeMap<String, String>, c: &BTreeMap<String, String>) -> String {
    let mut keys: Vec<&String> = b.keys().chain(c.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| b.get(*k) != c.get(*k))
        .map(|k| {
            let bv = b.get(k).map_or("none", String::as_str);
            let cv = c.get(k).map_or("none", String::as_str);
            format!("{k}: {bv}->{cv}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn check_identity_mismatches(b: &UxBaseline, c: &UxBaseline, out: &mut Vec<String>) {
    if b.profile != c.profile {
        out.push(format!(
            "profile mismatch: baseline={} current={}",
            b.profile, c.profile
        ));
    }
    if b.matrix_preset != c.matrix_preset {
        let bp = b.matrix_preset.as_deref().unwrap_or("none");
        let cp = c.matrix_preset.as_deref().unwrap_or("none");
        out.push(format!(
            "matrix_preset mismatch: baseline={bp} current={cp}"
        ));
    }
    match (&b.effective_bands, &c.effective_bands) {
        (Some(bb), Some(cb)) if !bands_equal(bb, cb) => {
            out.push(
                "effective_bands mismatch: thresholds differ between baseline and current".into(),
            );
        }
        (Some(_), None) | (None, Some(_)) => {
            out.push("effective_bands mismatch: missing effective_bands metadata".into());
        }
        _ => {}
    }
    if b.scope != c.scope {
        out.push(format!(
            "scope mismatch: baseline={} current={}",
            b.scope, c.scope
        ));
    }
    if b.collected_scope != c.collected_scope {
        let bc = b.collected_scope.as_deref().unwrap_or("unspecified");
        let cc = c.collected_scope.as_deref().unwrap_or("unspecified");
        out.push(format!(
            "collected_scope mismatch: baseline={bc} current={cc}"
        ));
    }
}

pub(super) const MAX_BASELINE_TAGS: usize = 16;

pub(super) fn valid_baseline_tag(raw: &str) -> bool {
    let b = raw.as_bytes();
    (2..=48).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

pub(super) fn valid_baseline_tags(tags: &[String]) -> bool {
    if tags.len() > MAX_BASELINE_TAGS {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    tags.iter()
        .all(|t| valid_baseline_tag(t) && seen.insert(t.as_str()))
}

pub(super) fn valid_source_url(raw: &str) -> bool {
    let ok_scheme =
        raw.starts_with("https://") || raw.starts_with("http://") || raw.starts_with("file://");
    ok_scheme
        && raw.len() <= 256
        && !raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

pub(super) fn build_migration_hint(mismatches: &[String]) -> Option<String> {
    if mismatches.is_empty() {
        return None;
    }
    let legacy = mismatches.iter().any(|m| {
        m.contains("missing effective_bands")
            || m.contains("legacy baseline")
            || m.contains("missing in baseline")
    });
    let ev_shift = mismatches
        .iter()
        .any(|m| m.starts_with("evidence_mode mismatch:"));
    let msg = if legacy {
        "Legacy baseline format detected; re-record with the current preset/scope/curve using --write-baseline <path>."
    } else if ev_shift {
        "Evidence mode differs (e.g., offline dom vs live hybrid); compare dom baselines with `nfrd run design.ux-matrix` or re-record a hybrid baseline via `nfrd ux-collect --write-baseline <path>`."
    } else {
        "Baseline contract differs; align --preset/--scope/--curve or intentionally re-record with --write-baseline <path>."
    };
    Some(msg.into())
}

fn check_coverage_dims_mismatches(b: &UxBaseline, c: &UxBaseline, out: &mut Vec<String>) {
    for bc in &b.coverage {
        let Some(cc) = c.coverage.iter().find(|e| e.viewport == bc.viewport) else {
            continue;
        };
        if let (Some(bw), Some(bh), Some(cw), Some(ch)) = (bc.width, bc.height, cc.width, cc.height)
            && ((bw - cw).abs() > 0.5 || (bh - ch).abs() > 0.5)
        {
            out.push(format!(
                "viewport_dims mismatch: {} baseline={bw:.0}x{bh:.0} current={cw:.0}x{ch:.0}",
                bc.viewport
            ));
        }
    }
}

pub(super) fn collect_strict_mismatches(b: &UxBaseline, c: &UxBaseline) -> Vec<String> {
    let mut out = Vec::new();
    check_identity_mismatches(b, c, &mut out);
    if b.viewport_evidence != c.viewport_evidence {
        let summary = evidence_diff_summary(&b.viewport_evidence, &c.viewport_evidence);
        out.push(format!("evidence_mode mismatch: {summary}"));
    }
    if b.coverage.is_empty() && !c.coverage.is_empty() {
        out.push(
            "coverage_metadata mismatch: legacy baseline missing per-viewport coverage entries"
                .into(),
        );
    }
    check_coverage_dims_mismatches(b, c, &mut out);
    if b.pixel_coverage_status.as_deref() == Some("complete")
        && c.pixel_coverage_status.as_deref() != Some("complete")
    {
        let cp = c.pixel_coverage_status.as_deref().unwrap_or("none");
        out.push(format!(
            "pixel_coverage_status mismatch: baseline=complete current={cp}"
        ));
    }
    let bad_px = matches!(
        b.pixel_coverage_status.as_deref(),
        Some("mismatched" | "unverified")
    ) || matches!(
        c.pixel_coverage_status.as_deref(),
        Some("mismatched" | "unverified")
    );
    if bad_px {
        out.push(
            "pixel_evidence mismatch: mismatched or unverified screenshot evidence rejected".into(),
        );
    }
    super::baseline_manifold::check_manifold_mismatches(
        b.manifold.as_ref(),
        c.manifold.as_ref(),
        &mut out,
    );
    out
}

fn cov_delta(kind: &'static str, rule: &str) -> BaselineDelta {
    BaselineDelta {
        kind,
        rule: rule.into(),
        viewport: "overall".into(),
        baseline: None,
        current: None,
        delta: None,
        severity: "High",
    }
}

fn check_layer_cov(b: &UxBaseline, c: &UxBaseline, regs: &mut Vec<BaselineDelta>) {
    let dropped = |bs: &Option<String>, cs: &Option<String>| match (bs, cs) {
        (Some(bv), Some(cv)) => coverage_rank(cv) > coverage_rank(bv),
        _ => false,
    };
    if dropped(&b.dom_coverage_status, &c.dom_coverage_status) {
        regs.push(cov_delta("dom_coverage_downgraded", "dom_coverage"));
    }
    if dropped(&b.pixel_coverage_status, &c.pixel_coverage_status) {
        regs.push(cov_delta("pixel_coverage_downgraded", "pixel_coverage"));
    }
    if c.truncated && !b.truncated {
        regs.push(cov_delta("coverage_truncated", "coverage"));
    }
}

pub(super) fn check_coverage_deltas(
    b: &UxBaseline,
    c: &UxBaseline,
    regs: &mut Vec<BaselineDelta>,
    imps: &mut Vec<BaselineDelta>,
) {
    let (br, cr) = (
        coverage_rank(&b.coverage_status),
        coverage_rank(&c.coverage_status),
    );
    if cr > br {
        regs.push(cov_delta("coverage_downgraded", "coverage"));
    } else if cr < br {
        let mut d = cov_delta("coverage_improved", "coverage");
        d.severity = "Info";
        imps.push(d);
    }
    check_layer_cov(b, c, regs);
}

fn write_delta_table(out: &mut String, heading: &str, rows: &[BaselineDelta]) {
    use std::fmt::Write as _;
    let fmt = |v: Option<f64>| v.map_or_else(|| "null".into(), |n| format!("{n:+.2}"));
    let _ = writeln!(
        out,
        "{heading}: {}\nkind\trule\tviewport\tbaseline\tcurrent\tdelta\tseverity",
        rows.len()
    );
    for d in rows {
        let (b, c, dl) = (fmt(d.baseline), fmt(d.current), fmt(d.delta));
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{b}\t{c}\t{dl}\t{}",
            d.kind, d.rule, d.viewport, d.severity
        );
    }
}

pub fn render_baseline_diff_tsv(diff: &super::baseline::BaselineDiffReport) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "skill: design.ux-baseline\nregressed: {}\nbaseline_verdict: {}\ncurrent_verdict: {}\ntolerance: {:.2}\nmismatches: {}\n",
        diff.regressed,
        diff.baseline_verdict,
        diff.current_verdict,
        diff.tolerance,
        diff.mismatches.len()
    );
    for m in &diff.mismatches {
        let _ = writeln!(out, "mismatch: {m}");
    }
    if let Some(hint) = &diff.migration_hint {
        let _ = writeln!(out, "migration_hint: {hint}");
    }
    if let Some(s) = &diff.baseline_measurement_status {
        let _ = writeln!(out, "baseline_measurement_status: {s}");
    }
    if let Some(s) = &diff.current_measurement_status {
        let _ = writeln!(out, "current_measurement_status: {s}");
    }
    write_delta_table(&mut out, "regressions", &diff.regressions);
    write_delta_table(&mut out, "improvements", &diff.improvements);
    out
}

pub(super) fn validate_baseline_measurements(b: &UxBaseline) -> Result<(), crate::Error> {
    use super::measurement::RuleMeasurementState as S;
    let Some(m) = b.measurements else {
        return Ok(());
    };
    let states = [m.contrast, m.target, m.collision];
    let bad = (states.contains(&S::InsufficientEvidence)
        && !matches!(b.verdict.as_str(), "High" | "Incomplete"))
        || (states.contains(&S::PartialMeasurement) && b.verdict == "Clean")
        || (states.contains(&S::MeasuredFail) && b.verdict != "High");
    if bad {
        return Err(crate::Error::InvalidCatalog(
            "invalid ux baseline measurement verdict consistency".into(),
        ));
    }
    Ok(())
}

pub(super) fn check_report_state_consistency(report_json: &str) -> Result<(), crate::Error> {
    let v: serde_json::Value = serde_json::from_str(report_json)
        .map_err(|_| crate::Error::InvalidCatalog("invalid ux matrix report json".into()))?;
    if v.get("measurements").is_some() {
        super::report_contract::validate_report_invariants(
            &v,
            "report",
            super::report_contract::ReportValidationMode::BaselineIngestion,
        )?;
    }
    Ok(())
}

pub(super) fn attach_baseline_diff(
    rendered: String,
    json_rep: &str,
    base_json: &str,
    tolerance: f64,
    is_json: bool,
) -> Result<String, crate::Error> {
    let base = super::baseline::parse_ux_baseline(base_json)?;
    let curr = super::baseline::baseline_from_report_json(json_rep)?;
    let diff = super::baseline::compare_ux_baseline(&base, &curr, tolerance)?;
    if !is_json {
        return Ok(format!("{rendered}\n{}", render_baseline_diff_tsv(&diff)));
    }
    let mut doc: serde_json::Value = serde_json::from_str(&rendered)
        .map_err(|_| crate::Error::InvalidCatalog("ux matrix json parse failed".into()))?;
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| crate::Error::InvalidCatalog("expected ux matrix json object".into()))?;
    let diff_val = serde_json::to_value(&diff)
        .map_err(|_| crate::Error::InvalidCatalog("baseline diff serialization failed".into()))?;
    obj.insert("baseline_diff".into(), diff_val);
    serde_json::to_string_pretty(&doc)
        .map_err(|_| crate::Error::InvalidCatalog("ux matrix serialization failed".into()))
}
