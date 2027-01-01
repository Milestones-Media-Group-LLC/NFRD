//! Versioned UX matrix regression baselines and deterministic diffing (`#162`).

#![forbid(unsafe_code)]

use super::fit::{RULES, RuleSpec};
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub const BASELINE_VERSION: u32 = 1;
pub const DEFAULT_BASELINE_TOLERANCE: f64 = 0.05;

const VIEWPORTS: [&str; 5] = ["phone", "tablet", "desktop", "ultrawide", "cross"];
const EPS: f64 = 1e-9;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineCells {
    pub phone: Option<f64>,
    pub tablet: Option<f64>,
    pub desktop: Option<f64>,
    pub ultrawide: Option<f64>,
    pub cross: Option<f64>,
}

impl BaselineCells {
    fn as_array(&self) -> [Option<f64>; 5] {
        [
            self.phone,
            self.tablet,
            self.desktop,
            self.ultrawide,
            self.cross,
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineRow {
    pub rule: String,
    pub category: String,
    pub cells: BaselineCells,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UxBaseline {
    pub baseline_version: u32,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matrix_preset: Option<String>,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected_scope: Option<String>,
    pub coverage_status: String,
    pub verdict: String,
    pub bell_state: String,
    pub min_hard: Option<f64>,
    pub min_soft: Option<f64>,
    pub min_cell: Option<f64>,
    pub findings_count: usize,
    pub matrix: Vec<BaselineRow>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BaselineDelta {
    pub kind: &'static str,
    pub rule: String,
    pub viewport: String,
    pub baseline: Option<f64>,
    pub current: Option<f64>,
    pub delta: Option<f64>,
    pub severity: &'static str,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BaselineDiffReport {
    pub regressed: bool,
    pub baseline_verdict: String,
    pub current_verdict: String,
    pub tolerance: f64,
    pub mismatches: Vec<String>,
    pub regressions: Vec<BaselineDelta>,
    pub improvements: Vec<BaselineDelta>,
}

#[derive(Deserialize)]
struct ReportProjection {
    skill: String,
    profile: String,
    #[serde(default)]
    matrix_preset: Option<String>,
    scope: String,
    #[serde(default)]
    collected_scope: Option<String>,
    coverage_status: String,
    verdict: String,
    bell_state: String,
    min_hard: Option<f64>,
    min_soft: Option<f64>,
    min_cell: Option<f64>,
    matrix: Vec<BaselineRow>,
    findings: Vec<serde::de::IgnoredAny>,
}

fn invalid(msg: &'static str) -> Error {
    Error::InvalidCatalog(msg.into())
}

fn valid_id(raw: &str) -> bool {
    let ok_byte =
        |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.');
    !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(ok_byte)
}

fn verdict_rank(raw: &str) -> Option<u8> {
    match raw {
        "Clean" => Some(0),
        "Review" => Some(1),
        "High" => Some(2),
        "Incomplete" => Some(3),
        _ => None,
    }
}

fn valid_score(v: f64) -> bool {
    v.is_finite() && (-1.0..=1.0).contains(&v)
}

fn validate_matrix(rows: &[BaselineRow]) -> Result<(), Error> {
    if rows.is_empty() || rows.len() > RULES.len() {
        return Err(invalid("invalid ux baseline matrix rows"));
    }
    let mut seen = [false; RULES.len()];
    for row in rows {
        let Some(idx) = RULES
            .iter()
            .position(|spec| spec.rule == row.rule && spec.category == row.category)
        else {
            return Err(invalid("unknown ux baseline rule or category"));
        };
        if seen[idx] {
            return Err(invalid("duplicate ux baseline rule row"));
        }
        seen[idx] = true;
        if !row.cells.as_array().into_iter().flatten().all(valid_score) {
            return Err(invalid("ux baseline cell score out of range"));
        }
    }
    Ok(())
}

fn validate_baseline(b: &UxBaseline) -> Result<(), Error> {
    let is_scope = |s: &str| matches!(s, "full_document" | "viewport");
    let valid_cov = matches!(
        b.coverage_status.as_str(),
        "complete" | "partial" | "insufficient_scope" | "truncated" | "unknown"
    );
    let ok = b.baseline_version == BASELINE_VERSION
        && valid_id(&b.profile)
        && b.matrix_preset.as_deref().is_none_or(valid_id)
        && is_scope(&b.scope)
        && b.collected_scope.as_deref().is_none_or(is_scope)
        && valid_cov
        && verdict_rank(&b.verdict).is_some()
        && valid_id(&b.bell_state)
        && [b.min_hard, b.min_soft, b.min_cell]
            .into_iter()
            .flatten()
            .all(valid_score);
    if !ok {
        return Err(invalid("invalid ux baseline metadata or summary scores"));
    }
    validate_matrix(&b.matrix)
}

pub fn baseline_from_report_json(report_json: &str) -> Result<UxBaseline, Error> {
    if report_json.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let p: ReportProjection =
        serde_json::from_str(report_json).map_err(|_| invalid("invalid ux matrix report json"))?;
    if p.skill != "design.ux-matrix" {
        return Err(invalid("report json is not a design.ux-matrix payload"));
    }
    let baseline = UxBaseline {
        baseline_version: BASELINE_VERSION,
        profile: p.profile,
        matrix_preset: p.matrix_preset,
        scope: p.scope,
        collected_scope: p.collected_scope,
        coverage_status: p.coverage_status,
        verdict: p.verdict,
        bell_state: p.bell_state,
        min_hard: p.min_hard,
        min_soft: p.min_soft,
        min_cell: p.min_cell,
        findings_count: p.findings.len(),
        matrix: p.matrix,
    };
    validate_baseline(&baseline)?;
    Ok(baseline)
}

pub fn parse_ux_baseline(json: &str) -> Result<UxBaseline, Error> {
    if json.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let baseline: UxBaseline =
        serde_json::from_str(json).map_err(|_| invalid("invalid ux baseline json"))?;
    validate_baseline(&baseline)?;
    Ok(baseline)
}

pub fn render_ux_baseline_json(baseline: &UxBaseline) -> Result<String, Error> {
    serde_json::to_string_pretty(baseline)
        .map(|s| format!("{s}\n"))
        .map_err(|_| invalid("ux baseline serialization failed"))
}

pub fn render_baseline_diff_json(diff: &BaselineDiffReport) -> Result<String, Error> {
    serde_json::to_string_pretty(diff)
        .map(|s| format!("{s}\n"))
        .map_err(|_| invalid("ux baseline diff serialization failed"))
}

fn collect_mismatches(b: &UxBaseline, c: &UxBaseline) -> Vec<String> {
    let mut out = Vec::new();
    if b.scope != c.scope {
        out.push(format!(
            "scope mismatch: baseline={} current={}",
            b.scope, c.scope
        ));
    }
    if b.matrix_preset != c.matrix_preset {
        let bp = b.matrix_preset.as_deref().unwrap_or("none");
        let cp = c.matrix_preset.as_deref().unwrap_or("none");
        out.push(format!(
            "matrix_preset mismatch: baseline={bp} current={cp}"
        ));
    } else if b.matrix_preset.is_none() && b.profile != c.profile {
        out.push(format!(
            "profile mismatch: baseline={} current={}",
            b.profile, c.profile
        ));
    }
    out
}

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

fn compare_summary(
    b: &UxBaseline,
    c: &UxBaseline,
    regs: &mut Vec<BaselineDelta>,
    imps: &mut Vec<BaselineDelta>,
) {
    let ov = |k, r, s| make_delta(k, r, "overall", (None, None), s);
    let (br, cr) = (
        verdict_rank(&b.verdict).unwrap_or(3),
        verdict_rank(&c.verdict).unwrap_or(3),
    );
    if cr > br {
        let sev = if cr >= 2 { "High" } else { "Review" };
        regs.push(ov("verdict_degraded", "verdict", sev));
    } else if cr < br {
        imps.push(ov("verdict_improved", "verdict", "Info"));
    }
    if b.coverage_status == "complete" && c.coverage_status != "complete" {
        regs.push(ov("coverage_downgraded", "coverage", "High"));
    } else if b.coverage_status != "complete" && c.coverage_status == "complete" {
        imps.push(ov("coverage_improved", "coverage", "Info"));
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
    } else if c < b - tol - EPS {
        Some((true, "cell_regressed", sev))
    } else if b < 0.0 && c >= 0.0 {
        Some((false, "cell_recovered", "Info"))
    } else if c > b + tol + EPS {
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
    let mismatches = collect_mismatches(baseline, current);
    let (mut regressions, mut improvements) = (Vec::new(), Vec::new());
    compare_summary(baseline, current, &mut regressions, &mut improvements);
    for spec in RULES {
        let bc = row_cells(&baseline.matrix, spec.rule);
        let cc = row_cells(&current.matrix, spec.rule);
        for (idx, vp) in VIEWPORTS.iter().enumerate() {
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
    Ok(BaselineDiffReport {
        regressed: !mismatches.is_empty() || !regressions.is_empty(),
        baseline_verdict: baseline.verdict.clone(),
        current_verdict: current.verdict.clone(),
        tolerance,
        mismatches,
        regressions,
        improvements,
    })
}

fn write_delta_table(out: &mut String, heading: &str, rows: &[BaselineDelta]) {
    let fmt = |v: Option<f64>| v.map_or_else(|| "null".into(), |n| format!("{n:+.2}"));
    let n = rows.len();
    let _ = writeln!(
        out,
        "{heading}: {n}\nkind\trule\tviewport\tbaseline\tcurrent\tdelta\tseverity"
    );
    for d in rows {
        let (b, c, dl) = (fmt(d.baseline), fmt(d.current), fmt(d.delta));
        let (k, r, vp, s) = (d.kind, &d.rule, &d.viewport, d.severity);
        let _ = writeln!(out, "{k}\t{r}\t{vp}\t{b}\t{c}\t{dl}\t{s}");
    }
}

pub fn render_baseline_diff_tsv(diff: &BaselineDiffReport) -> String {
    let (r, bv, cv) = (
        diff.regressed,
        &diff.baseline_verdict,
        &diff.current_verdict,
    );
    let (tol, mm) = (diff.tolerance, diff.mismatches.len());
    let mut out = format!(
        "skill: design.ux-baseline\nregressed: {r}\nbaseline_verdict: {bv}\ncurrent_verdict: {cv}\ntolerance: {tol:.2}\nmismatches: {mm}\n"
    );
    for m in &diff.mismatches {
        let _ = writeln!(out, "mismatch: {m}");
    }
    write_delta_table(&mut out, "regressions", &diff.regressions);
    write_delta_table(&mut out, "improvements", &diff.improvements);
    out
}
