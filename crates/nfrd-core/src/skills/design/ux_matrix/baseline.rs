//! Versioned UX matrix regression baselines and deterministic diffing (`#162`).

#![forbid(unsafe_code)]

pub use super::baseline_check::render_baseline_diff_tsv;
use super::baseline_check::{
    BaselineBands, check_coverage_deltas, collect_strict_mismatches, valid_bands,
    valid_coverage_status,
};
use super::fit::{RULES, RuleSpec};
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_bands: Option<BaselineBands>,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected_scope: Option<String>,
    pub coverage_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dom_coverage_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pixel_coverage_status: Option<String>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub viewport_evidence: BTreeMap<String, String>,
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
struct CoverageProjection {
    viewport: String,
    evidence_mode: String,
}

#[derive(Deserialize)]
struct ReportProjection {
    skill: String,
    profile: String,
    #[serde(default)]
    matrix_preset: Option<String>,
    #[serde(default)]
    effective_bands: Option<BaselineBands>,
    scope: String,
    #[serde(default)]
    collected_scope: Option<String>,
    coverage_status: String,
    #[serde(default)]
    dom_coverage_status: Option<String>,
    #[serde(default)]
    pixel_coverage_status: Option<String>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    coverage: Vec<CoverageProjection>,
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

fn validate_baseline_meta(b: &UxBaseline) -> bool {
    let is_scope = |s: &str| matches!(s, "full_document" | "viewport");
    b.baseline_version == BASELINE_VERSION
        && valid_id(&b.profile)
        && b.matrix_preset.as_deref().is_none_or(valid_id)
        && b.effective_bands.as_ref().is_none_or(valid_bands)
        && is_scope(&b.scope)
        && b.collected_scope.as_deref().is_none_or(is_scope)
}

fn validate_baseline_coverage_and_scores(b: &UxBaseline) -> bool {
    let cov_ok = valid_coverage_status(&b.coverage_status)
        && b.dom_coverage_status
            .as_deref()
            .is_none_or(valid_coverage_status)
        && b.pixel_coverage_status
            .as_deref()
            .is_none_or(valid_coverage_status);
    let scores_ok = verdict_rank(&b.verdict).is_some()
        && valid_id(&b.bell_state)
        && [b.min_hard, b.min_soft, b.min_cell]
            .into_iter()
            .flatten()
            .all(valid_score);
    cov_ok && scores_ok
}

fn validate_baseline(b: &UxBaseline) -> Result<(), Error> {
    if !validate_baseline_meta(b) || !validate_baseline_coverage_and_scores(b) {
        return Err(invalid("invalid ux baseline metadata or summary scores"));
    }
    validate_matrix(&b.matrix)
}

fn build_vp_evidence(
    cov: &[CoverageProjection],
    matrix: &[BaselineRow],
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if !cov.is_empty() {
        for c in cov {
            map.insert(c.viewport.clone(), c.evidence_mode.clone());
        }
        return map;
    }
    for (idx, vp) in VIEWPORTS.iter().take(4).enumerate() {
        if matrix.iter().any(|r| r.cells.as_array()[idx].is_some()) {
            map.insert((*vp).to_string(), "dom".to_string());
        }
    }
    map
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
    let viewport_evidence = build_vp_evidence(&p.coverage, &p.matrix);
    let baseline = UxBaseline {
        baseline_version: BASELINE_VERSION,
        profile: p.profile,
        matrix_preset: p.matrix_preset,
        effective_bands: p.effective_bands,
        scope: p.scope,
        collected_scope: p.collected_scope,
        coverage_status: p.coverage_status,
        dom_coverage_status: p.dom_coverage_status,
        pixel_coverage_status: p.pixel_coverage_status,
        truncated: p.truncated,
        viewport_evidence,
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
    let mismatches = collect_strict_mismatches(baseline, current);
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
