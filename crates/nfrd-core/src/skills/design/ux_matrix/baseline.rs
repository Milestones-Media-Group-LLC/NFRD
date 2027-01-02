//! Versioned UX matrix regression baselines and deterministic diffing (`#162`).

#![forbid(unsafe_code)]

pub use super::baseline_check::render_baseline_diff_tsv;
use super::baseline_check::{
    BaselineBands, valid_bands, valid_baseline_tags, valid_coverage_status, valid_source_url,
};
pub use super::baseline_diff::compare_ux_baseline;
pub use super::baseline_manifold::{
    BaselineCoverageEntry, BaselineManifold, BaselineViewportCurve,
};
use super::baseline_manifold::{check_baseline_coverage_invariants, valid_manifold_block};
use super::fit::RULES;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const BASELINE_VERSION: u32 = 1;
pub const DEFAULT_BASELINE_TOLERANCE: f64 = 0.05;

pub(super) const BASELINE_VIEWPORTS: [&str; 5] =
    ["phone", "tablet", "desktop", "ultrawide", "cross"];
pub(super) const BASELINE_EPS: f64 = 1e-9;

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
    pub(super) fn as_array(&self) -> [Option<f64>; 5] {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<BaselineCoverageEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifold: Option<BaselineManifold>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurements: Option<super::measurement::BaselineMeasurements>,
    pub verdict: String,
    pub bell_state: String,
    pub min_hard: Option<f64>,
    pub min_soft: Option<f64>,
    pub min_cell: Option<f64>,
    pub findings_count: usize,
    pub matrix: Vec<BaselineRow>,
}

impl UxBaseline {
    pub fn with_metadata(
        mut self,
        source_url: Option<String>,
        captured_at: Option<String>,
        mut tags: Vec<String>,
    ) -> Result<Self, Error> {
        tags.sort();
        tags.dedup();
        self.source_url = source_url;
        self.captured_at = captured_at;
        self.tags = tags;
        validate_baseline(&self)?;
        Ok(self)
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_measurement_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_measurement_status: Option<String>,
    pub tolerance: f64,
    pub mismatches: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub migration_hint: Option<String>,
    pub regressions: Vec<BaselineDelta>,
    pub improvements: Vec<BaselineDelta>,
}

#[derive(Deserialize)]
struct CurveViewportProjection {
    viewport: String,
    width: f64,
    distance: f64,
    score: f64,
    target: [f64; 6],
    residuals: [f64; 6],
}

#[derive(Deserialize)]
struct CurveProjection {
    id: String,
    manifold_version: u32,
    config_digest: String,
    viewport_knots_px: [f64; 4],
    distance: f64,
    score: f64,
    hard_gate_passed: bool,
    #[serde(default)]
    normative_status: Option<String>,
    #[serde(default)]
    conformity_status: Option<String>,
    #[serde(default)]
    max_viewport_distance: Option<f64>,
    #[serde(default)]
    worst_viewport: Option<String>,
    residuals: BTreeMap<String, f64>,
    viewports: Vec<CurveViewportProjection>,
}

#[derive(Deserialize)]
struct ReportMeasurements {
    contrast: super::measurement::RuleMeasurement,
    target: super::measurement::RuleMeasurement,
    collision: super::measurement::RuleMeasurement,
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
    coverage: Vec<BaselineCoverageEntry>,
    #[serde(default)]
    curve: Option<CurveProjection>,
    #[serde(default)]
    measurements: Option<ReportMeasurements>,
    verdict: String,
    bell_state: String,
    min_hard: Option<f64>,
    min_soft: Option<f64>,
    min_cell: Option<f64>,
    matrix: Vec<BaselineRow>,
    findings: Vec<serde::de::IgnoredAny>,
}

pub(super) fn invalid(msg: &'static str) -> Error {
    Error::InvalidCatalog(msg.into())
}

fn valid_id(raw: &str) -> bool {
    let ok_byte =
        |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.');
    !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(ok_byte)
}

pub(super) fn verdict_rank(raw: &str) -> Option<u8> {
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

fn valid_timestamp(raw: &str) -> bool {
    (10..=40).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'T' | b'Z' | b'+' | b'.'))
}

fn validate_baseline_meta(b: &UxBaseline) -> bool {
    let is_scope = |s: &str| matches!(s, "full_document" | "viewport");
    b.baseline_version == BASELINE_VERSION
        && b.source_url.as_deref().is_none_or(valid_source_url)
        && b.captured_at.as_deref().is_none_or(valid_timestamp)
        && valid_baseline_tags(&b.tags)
        && valid_id(&b.profile)
        && b.matrix_preset.as_deref().is_none_or(valid_id)
        && b.effective_bands.as_ref().is_none_or(valid_bands)
        && is_scope(&b.scope)
        && b.collected_scope.as_deref().is_none_or(is_scope)
}

fn validate_baseline_coverage_and_scores(b: &UxBaseline) -> bool {
    let ok_cov = valid_coverage_status;
    let cov_ok = ok_cov(&b.coverage_status)
        && b.dom_coverage_status.as_deref().is_none_or(ok_cov)
        && b.pixel_coverage_status.as_deref().is_none_or(ok_cov);
    let sum_ok = [b.min_hard, b.min_soft, b.min_cell]
        .into_iter()
        .flatten()
        .all(valid_score);
    cov_ok && verdict_rank(&b.verdict).is_some() && valid_id(&b.bell_state) && sum_ok
}

pub(super) fn validate_baseline(b: &UxBaseline) -> Result<(), Error> {
    if !validate_baseline_meta(b) || !validate_baseline_coverage_and_scores(b) {
        return Err(invalid("invalid ux baseline metadata or summary scores"));
    }
    if b.manifold
        .as_ref()
        .is_some_and(|m| !valid_manifold_block(m))
    {
        return Err(invalid("invalid ux baseline manifold block"));
    }
    super::baseline_check::validate_baseline_measurements(b)?;
    validate_matrix(&b.matrix)
}

fn curve_to_baseline(c: CurveProjection) -> BaselineManifold {
    let viewports = c
        .viewports
        .into_iter()
        .map(|v| BaselineViewportCurve {
            viewport: v.viewport,
            width: v.width,
            distance: v.distance,
            score: v.score,
            target: v.target,
            residuals: v.residuals,
        })
        .collect();
    BaselineManifold {
        id: c.id,
        manifold_version: c.manifold_version,
        config_digest: c.config_digest,
        viewport_knots_px: c.viewport_knots_px,
        distance: c.distance,
        score: c.score,
        hard_gate_passed: c.hard_gate_passed,
        normative_status: c.normative_status,
        conformity_status: c.conformity_status,
        max_viewport_distance: c.max_viewport_distance,
        worst_viewport: c.worst_viewport,
        residuals: c.residuals,
        viewports,
    }
}

fn build_vp_evidence(
    cov: &[BaselineCoverageEntry],
    matrix: &[BaselineRow],
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if !cov.is_empty() {
        for c in cov {
            map.insert(c.viewport.clone(), c.evidence_mode.clone());
        }
        return map;
    }
    for (idx, vp) in BASELINE_VIEWPORTS.iter().take(4).enumerate() {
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
    super::baseline_check::check_report_state_consistency(report_json)?;
    let viewport_evidence = build_vp_evidence(&p.coverage, &p.matrix);
    let baseline = UxBaseline {
        baseline_version: BASELINE_VERSION,
        source_url: None,
        captured_at: None,
        tags: Vec::new(),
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
        coverage: p.coverage,
        manifold: p.curve.map(curve_to_baseline),
        measurements: p
            .measurements
            .map(|m| super::measurement::BaselineMeasurements {
                contrast: m.contrast.state,
                target: m.target.state,
                collision: m.collision.state,
            }),
        verdict: p.verdict,
        bell_state: p.bell_state,
        min_hard: p.min_hard,
        min_soft: p.min_soft,
        min_cell: p.min_cell,
        findings_count: p.findings.len(),
        matrix: p.matrix,
    };
    validate_baseline(&baseline)?;
    check_baseline_coverage_invariants(&baseline)
        .map_err(|_| invalid("ux baseline coverage invariant violated"))?;
    Ok(baseline)
}

pub fn parse_ux_baseline(json: &str) -> Result<UxBaseline, Error> {
    if json.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let baseline: UxBaseline =
        serde_json::from_str(json).map_err(|_| invalid("invalid ux baseline json"))?;
    validate_baseline(&baseline)?;
    check_baseline_coverage_invariants(&baseline)
        .map_err(|_| invalid("ux baseline coverage invariant violated"))?;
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
