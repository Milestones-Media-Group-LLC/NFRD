//! Explicit discriminated rule measurement states (`MeasuredPass`, `MeasuredFail`,
//! `PartialMeasurement`, `InsufficientEvidence`, `NotApplicable`) and per-viewport
//! resolved measurement completeness contracts.
#![forbid(unsafe_code)]

use super::evidence_model::ReasonBreakdown;
use super::fit::{ProfileBands, RULES};
use super::measurement_vp::{
    ViewportRuleMeasurements, aggregate_rule_measurements, evaluate_scene_vp_measurements,
};
use super::scene::ValidatedScene;
use super::{FindingEntry, UxReport};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::skills::design) enum UxTone {
    Standard,
    Barbaric,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::skills::design) enum UxFormat {
    Tsv,
    Json,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::skills::design) enum UxVerdict {
    Clean,
    Review,
    High,
    Incomplete,
}

impl UxVerdict {
    pub(in crate::skills::design) const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Review => "Review",
            Self::High => "High",
            Self::Incomplete => "Incomplete",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RuleMeasurementState {
    MeasuredPass,
    MeasuredFail,
    PartialMeasurement,
    InsufficientEvidence,
    NotApplicable,
}

impl RuleMeasurementState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeasuredPass => "MeasuredPass",
            Self::MeasuredFail => "MeasuredFail",
            Self::PartialMeasurement => "PartialMeasurement",
            Self::InsufficientEvidence => "InsufficientEvidence",
            Self::NotApplicable => "NotApplicable",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "MeasuredPass" => Some(Self::MeasuredPass),
            "MeasuredFail" => Some(Self::MeasuredFail),
            "PartialMeasurement" => Some(Self::PartialMeasurement),
            "InsufficientEvidence" => Some(Self::InsufficientEvidence),
            "NotApplicable" => Some(Self::NotApplicable),
            _ => None,
        }
    }

    pub const fn is_measured(self) -> bool {
        matches!(self, Self::MeasuredPass | Self::MeasuredFail)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMeasurement {
    pub state: RuleMeasurementState,
    pub applicable_items: u32,
    pub measured_items: u32,
    pub unmeasured_items: u32,
    #[serde(default)]
    pub uncertain_items: u32,
    #[serde(default)]
    pub exempt_items: u32,
}

impl RuleMeasurement {
    pub(super) const fn empty_na() -> Self {
        Self {
            state: RuleMeasurementState::NotApplicable,
            applicable_items: 0,
            measured_items: 0,
            unmeasured_items: 0,
            uncertain_items: 0,
            exempt_items: 0,
        }
    }

    pub(super) const fn insufficient(applicable_items: u32, unmeasured_items: u32) -> Self {
        Self {
            state: RuleMeasurementState::InsufficientEvidence,
            applicable_items,
            measured_items: 0,
            unmeasured_items,
            uncertain_items: 0,
            exempt_items: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineMeasurements {
    pub contrast: RuleMeasurementState,
    pub target: RuleMeasurementState,
    pub collision: RuleMeasurementState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SceneMeasurementSummary {
    pub contrast: RuleMeasurement,
    pub target: RuleMeasurement,
    pub collision: RuleMeasurement,
    pub rules: [RuleMeasurementState; 8],
    pub viewports: Vec<ViewportRuleMeasurements>,
    pub viewport_dims_verified: bool,
    pub contrast_reasons: ReasonBreakdown,
    pub target_reasons: ReasonBreakdown,
}

impl SceneMeasurementSummary {
    pub(super) const fn incomplete_default() -> Self {
        Self {
            contrast: RuleMeasurement::insufficient(0, 0),
            target: RuleMeasurement::insufficient(0, 0),
            collision: RuleMeasurement::insufficient(0, 0),
            rules: [RuleMeasurementState::InsufficientEvidence; 8],
            viewports: Vec::new(),
            viewport_dims_verified: false,
            contrast_reasons: ReasonBreakdown::empty(),
            target_reasons: ReasonBreakdown::empty(),
        }
    }

    pub(super) fn has_insufficient_evidence(&self) -> bool {
        let agg = [self.contrast, self.target, self.collision]
            .iter()
            .any(|d| {
                matches!(d.state, RuleMeasurementState::InsufficientEvidence)
                    || (d.applicable_items > 0 && d.measured_items == 0)
            });
        agg || self
            .viewports
            .iter()
            .any(ViewportRuleMeasurements::has_insufficient)
    }

    pub(super) fn has_partial_measurement(&self) -> bool {
        let agg = [self.contrast, self.target, self.collision]
            .iter()
            .any(|d| {
                matches!(d.state, RuleMeasurementState::PartialMeasurement)
                    || d.unmeasured_items > 0
                    || d.uncertain_items > 0
            });
        agg || self
            .viewports
            .iter()
            .any(ViewportRuleMeasurements::has_partial)
    }

    pub(super) fn is_complete(&self) -> bool {
        !self.has_insufficient_evidence() && !self.has_partial_measurement()
    }

    pub(super) fn status_str(&self) -> &'static str {
        if self.has_insufficient_evidence() {
            "insufficient"
        } else if self.has_partial_measurement() {
            "partial"
        } else {
            "complete"
        }
    }
}

fn soft_rule_state(
    cells: &[Option<i16>; 5],
    findings: &[FindingEntry],
    rule: &str,
) -> RuleMeasurementState {
    if findings.iter().any(|f| f.rule == rule) {
        RuleMeasurementState::MeasuredFail
    } else if cells.iter().any(Option::is_some) {
        RuleMeasurementState::MeasuredPass
    } else {
        RuleMeasurementState::NotApplicable
    }
}

fn align_hard_state(m: &mut RuleMeasurement, findings: &[FindingEntry], rule: &str) {
    let has_high = findings.iter().any(|f| f.rule == rule && f.is_high);
    let is_fail = m.state == RuleMeasurementState::MeasuredFail;
    debug_assert_eq!(
        has_high, is_fail,
        "contradictory {rule} state: has_high={has_high}, state={:?}",
        m.state
    );
    if has_high && !is_fail {
        m.state = RuleMeasurementState::MeasuredFail;
    } else if is_fail && !has_high {
        m.state = super::evidence_model::state_from_counts(
            m.applicable_items,
            m.measured_items,
            m.unmeasured_items,
            m.uncertain_items,
            false,
        );
    }
}

pub(super) fn summarize_measurements(
    viewports: Vec<ViewportRuleMeasurements>,
    cells: &[[Option<i16>; 5]; 8],
    findings: &[FindingEntry],
    viewport_dims_verified: bool,
) -> SceneMeasurementSummary {
    let mut contrast = aggregate_rule_measurements(&viewports, |v| v.contrast);
    let mut target = aggregate_rule_measurements(&viewports, |v| v.target);
    let mut collision = aggregate_rule_measurements(&viewports, |v| v.collision);
    let (mut contrast_reasons, mut target_reasons) =
        (ReasonBreakdown::empty(), ReasonBreakdown::empty());
    for vp in &viewports {
        contrast_reasons.merge(vp.contrast_reasons);
        target_reasons.merge(vp.target_reasons);
    }
    align_hard_state(&mut collision, findings, "DSN-015");
    align_hard_state(&mut target, findings, "DSN-017");
    align_hard_state(&mut contrast, findings, "DSN-024");
    let rules = [
        collision.state,
        target.state,
        soft_rule_state(&cells[2], findings, "DSN-018"),
        soft_rule_state(&cells[3], findings, "DSN-020"),
        soft_rule_state(&cells[4], findings, "DSN-021"),
        soft_rule_state(&cells[5], findings, "DSN-023"),
        contrast.state,
        soft_rule_state(&cells[7], findings, "DSN-026"),
    ];
    SceneMeasurementSummary {
        contrast,
        target,
        collision,
        rules,
        viewports,
        viewport_dims_verified,
        contrast_reasons,
        target_reasons,
    }
}

/// Shared scene-level rule-evidence contract invoked by `validate_complete_evidence_scene`
/// so recording, verification, calibration, and accuracy evaluation enforce consistent evidence.
/// Enforces per-viewport geometry and per-viewport mobile target evidence (valid tablet targets
/// can never compensate for missing phone targets) plus non-zero confirmed contrast evidence.
pub(super) fn validate_scene_rule_evidence(
    sc: &ValidatedScene,
    bands: ProfileBands,
) -> Result<(), &'static str> {
    let vps = evaluate_scene_vp_measurements(sc, bands);
    if vps.is_empty()
        || vps
            .iter()
            .any(|v| v.collision.applicable_items == 0 || !v.collision.state.is_measured())
    {
        return Err("insufficient_geometry_evidence");
    }
    if vps
        .iter()
        .any(|v| v.target.state == RuleMeasurementState::InsufficientEvidence)
    {
        return Err("insufficient_interactive_evidence");
    }
    let total_c_app: u32 = vps.iter().map(|v| v.contrast.applicable_items).sum();
    let total_c_meas: u32 = vps.iter().map(|v| v.contrast.measured_items).sum();
    if total_c_app > 0 && total_c_meas == 0 {
        return Err("insufficient_contrast_evidence");
    }
    Ok(())
}

/// Strict full-measurement evidence contract for controlled ground-truth scenes:
/// enforces complete, confirmed per-viewport evidence for collision, targets, and contrast
/// (rejecting missing viewport contrast, uncertain animated/translucent outcomes, and unmeasured
/// non-text interactive controls before aggregation).
pub(super) fn validate_strict_scene_rule_evidence(
    sc: &ValidatedScene,
    bands: ProfileBands,
) -> Result<(), &'static str> {
    validate_scene_rule_evidence(sc, bands)?;
    let vps = evaluate_scene_vp_measurements(sc, bands);
    for vp in &vps {
        if vp.contrast.state == RuleMeasurementState::InsufficientEvidence {
            return Err(if vp.contrast.uncertain_items > 0 {
                "uncertain_contrast_evidence"
            } else {
                "insufficient_contrast_evidence"
            });
        }
        if vp.contrast.uncertain_items > 0 {
            return Err("uncertain_contrast_evidence");
        }
        if vp.contrast.state == RuleMeasurementState::PartialMeasurement
            || vp.contrast.unmeasured_items > 0
        {
            return Err("partial_contrast_evidence");
        }
        if vp.target.state == RuleMeasurementState::PartialMeasurement
            || vp.target.unmeasured_items > 0
        {
            return Err("partial_interactive_evidence");
        }
    }
    Ok(())
}

pub(super) fn apply_verdict(
    verdict: super::UxVerdict,
    reason: Option<&'static str>,
    bell_state: &'static str,
    m: &SceneMeasurementSummary,
) -> (super::UxVerdict, Option<&'static str>, &'static str) {
    if verdict == super::UxVerdict::High {
        return (verdict, reason, bell_state);
    }
    if m.has_insufficient_evidence() {
        return (
            super::UxVerdict::Incomplete,
            Some("insufficient_rule_evidence"),
            "incomplete",
        );
    }
    if verdict == super::UxVerdict::Clean && m.has_partial_measurement() {
        return (super::UxVerdict::Review, reason, bell_state);
    }
    (verdict, reason, bell_state)
}

pub(super) fn report_evidence_complete(r: &UxReport) -> bool {
    r.measurements.viewport_dims_verified
        && !r.truncated
        && r.coverage_status == "complete"
        && r.measurements.is_complete()
}

fn format_detail_item(label: &str, m: RuleMeasurement, reasons: &ReasonBreakdown) -> String {
    let mut extras = vec![format!("unmeasured={}", m.unmeasured_items)];
    if !reasons.is_empty() {
        extras.push(format!("reasons={}", reasons.format_compact()));
    }
    if m.exempt_items > 0 {
        extras.push(format!("exempt={}", m.exempt_items));
    }
    format!(
        "{label}={}/{}({})",
        m.measured_items,
        m.applicable_items,
        extras.join(",")
    )
}

pub(super) fn write_measurement_tsv(out: &mut String, r: &UxReport) {
    use std::fmt::Write as _;
    let m = &r.measurements;
    let _ = writeln!(
        out,
        "evidence_complete: {}\nmeasurement_status: {}\nmeasurements: contrast={} target={} collision={}\nmeasurement_detail: {} {} collision={}/{}",
        report_evidence_complete(r),
        m.status_str(),
        m.contrast.state.as_str(),
        m.target.state.as_str(),
        m.collision.state.as_str(),
        format_detail_item("contrast", m.contrast, &m.contrast_reasons),
        format_detail_item("target", m.target, &m.target_reasons),
        m.collision.measured_items,
        m.collision.applicable_items,
    );
}

pub(super) fn insert_measurement_json(obj: &mut Map<String, Value>, r: &UxReport) {
    let m = &r.measurements;
    let mut rules_map = Map::new();
    for (idx, state) in m.rules.iter().enumerate() {
        rules_map.insert(RULES[idx].rule.into(), json!(state.as_str()));
    }
    obj.insert(
        "evidence_complete".into(),
        json!(report_evidence_complete(r)),
    );
    obj.insert("measurement_status".into(), json!(m.status_str()));
    obj.insert(
        "measurements".into(),
        json!({
            "contrast": m.contrast,
            "target": m.target,
            "collision": m.collision,
            "rules": Value::Object(rules_map),
            "viewports": m.viewports,
            "unmeasured_breakdown": {
                "contrast": m.contrast_reasons.to_json_value(),
                "target": m.target_reasons.to_json_value(),
            },
        }),
    );
}
