//! Explicit discriminated rule measurement states (`MeasuredPass`, `MeasuredFail`,
//! `NotApplicable`, `InsufficientEvidence`) and shared measurement completeness contract.
#![forbid(unsafe_code)]

use super::super::color::parse_color_expr;
use super::fit::RULES;
use super::scene::{BgKind, NodeRole, SceneNode, ValidatedScene};
use super::{FindingEntry, UxReport};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RuleMeasurementState {
    MeasuredPass,
    MeasuredFail,
    NotApplicable,
    InsufficientEvidence,
}

impl RuleMeasurementState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeasuredPass => "MeasuredPass",
            Self::MeasuredFail => "MeasuredFail",
            Self::NotApplicable => "NotApplicable",
            Self::InsufficientEvidence => "InsufficientEvidence",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "MeasuredPass" => Some(Self::MeasuredPass),
            "MeasuredFail" => Some(Self::MeasuredFail),
            "NotApplicable" => Some(Self::NotApplicable),
            "InsufficientEvidence" => Some(Self::InsufficientEvidence),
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
}

impl RuleMeasurement {
    pub(super) const fn empty_na() -> Self {
        Self {
            state: RuleMeasurementState::NotApplicable,
            applicable_items: 0,
            measured_items: 0,
            unmeasured_items: 0,
        }
    }

    pub(super) const fn insufficient(applicable_items: u32, unmeasured_items: u32) -> Self {
        Self {
            state: RuleMeasurementState::InsufficientEvidence,
            applicable_items,
            measured_items: 0,
            unmeasured_items,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SceneMeasurementSummary {
    pub contrast: RuleMeasurement,
    pub target: RuleMeasurement,
    pub collision: RuleMeasurement,
    pub rules: [RuleMeasurementState; 8],
}

impl SceneMeasurementSummary {
    pub(super) const fn incomplete_default() -> Self {
        Self {
            contrast: RuleMeasurement::insufficient(0, 0),
            target: RuleMeasurement::insufficient(0, 0),
            collision: RuleMeasurement::insufficient(0, 0),
            rules: [RuleMeasurementState::InsufficientEvidence; 8],
        }
    }

    pub(super) const fn has_insufficient_evidence(&self) -> bool {
        matches!(
            self.contrast.state,
            RuleMeasurementState::InsufficientEvidence
        ) || matches!(
            self.target.state,
            RuleMeasurementState::InsufficientEvidence
        ) || matches!(
            self.collision.state,
            RuleMeasurementState::InsufficientEvidence
        )
    }

    pub(super) const fn status_str(&self) -> &'static str {
        if self.has_insufficient_evidence() {
            "insufficient"
        } else {
            "complete"
        }
    }
}

fn node_has_contrast_evidence(node: &SceneNode) -> bool {
    if node.rendered_contrast.is_some() || node.pixel_contrast.is_some() {
        return true;
    }
    node.fg
        .as_deref()
        .zip(node.bg.as_deref())
        .and_then(|(f, b)| parse_color_expr(f).zip(parse_color_expr(b)))
        .is_some()
}

fn is_uncertain_bg(bg_kind: Option<BgKind>) -> bool {
    matches!(
        bg_kind,
        Some(BgKind::Media | BgKind::Gradient | BgKind::Translucent)
    )
}

#[derive(Default)]
struct EvidenceCounts {
    collision_nodes: u32,
    text_applicable: u32,
    text_measured: u32,
    text_unmeasured_solid: u32,
    extra_contrast_measured: u32,
    mobile_interactive: u32,
    mobile_nav_or_cta: u32,
}

fn tally_node_contrast(n: &SceneNode, c: &mut EvidenceCounts) {
    if !n.role.is_contrast_role() {
        return;
    }
    let measured = node_has_contrast_evidence(n);
    if n.non_text {
        if measured {
            c.extra_contrast_measured = c.extra_contrast_measured.saturating_add(1);
        }
        return;
    }
    c.text_applicable = c.text_applicable.saturating_add(1);
    if measured {
        c.text_measured = c.text_measured.saturating_add(1);
    } else if !is_uncertain_bg(n.bg_kind) {
        c.text_unmeasured_solid = c.text_unmeasured_solid.saturating_add(1);
    }
}

fn tally_mobile_target(n: &SceneNode, c: &mut EvidenceCounts) {
    let is_target =
        n.clickable_div || (!n.inline_prose && (n.interactive || n.role.is_interactive_role()));
    if is_target {
        c.mobile_interactive = c.mobile_interactive.saturating_add(1);
    } else if n.role == NodeRole::Nav || n.primary_cta || n.destructive {
        c.mobile_nav_or_cta = c.mobile_nav_or_cta.saturating_add(1);
    }
}

fn tally_scene_evidence(scene: &ValidatedScene) -> EvidenceCounts {
    let mut c = EvidenceCounts::default();
    for vp in &scene.viewports {
        if vp.pixel_stats.and_then(|p| p.halo_luma_sigma_max).is_some() {
            c.extra_contrast_measured = c.extra_contrast_measured.saturating_add(1);
        }
        let mobile = vp.tier.is_mobile();
        for n in vp.nodes.iter().filter(|n| !n.is_sr_only()) {
            c.collision_nodes = c.collision_nodes.saturating_add(1);
            tally_node_contrast(n, &mut c);
            if mobile {
                tally_mobile_target(n, &mut c);
            }
        }
    }
    c
}

fn has_high(findings: &[FindingEntry], rule: &str) -> bool {
    findings.iter().any(|f| f.is_high && f.rule == rule)
}

fn classify_contrast(c: &EvidenceCounts, failed: bool) -> RuleMeasurement {
    let measured = c.text_measured.saturating_add(c.extra_contrast_measured);
    let unmeasured = c.text_applicable.saturating_sub(c.text_measured);
    let state = if failed {
        RuleMeasurementState::MeasuredFail
    } else if c.text_applicable == 0 && c.extra_contrast_measured == 0 {
        RuleMeasurementState::NotApplicable
    } else if c.text_applicable > 0 && (c.text_measured == 0 || c.text_unmeasured_solid > 0) {
        RuleMeasurementState::InsufficientEvidence
    } else {
        RuleMeasurementState::MeasuredPass
    };
    RuleMeasurement {
        state,
        applicable_items: c.text_applicable,
        measured_items: measured,
        unmeasured_items: unmeasured,
    }
}

fn classify_target(c: &EvidenceCounts, failed: bool) -> RuleMeasurement {
    if failed {
        return RuleMeasurement {
            state: RuleMeasurementState::MeasuredFail,
            applicable_items: c.mobile_interactive.max(1),
            measured_items: c.mobile_interactive.max(1),
            unmeasured_items: 0,
        };
    }
    if c.mobile_interactive > 0 {
        return RuleMeasurement {
            state: RuleMeasurementState::MeasuredPass,
            applicable_items: c.mobile_interactive,
            measured_items: c.mobile_interactive,
            unmeasured_items: 0,
        };
    }
    if c.mobile_nav_or_cta > 0 {
        return RuleMeasurement::insufficient(c.mobile_nav_or_cta, c.mobile_nav_or_cta);
    }
    RuleMeasurement::empty_na()
}

fn classify_collision(
    c: &EvidenceCounts,
    cells: &[Option<i16>; 5],
    failed: bool,
) -> RuleMeasurement {
    let evaluated = cells.iter().any(Option::is_some);
    let state = if failed {
        RuleMeasurementState::MeasuredFail
    } else if c.collision_nodes == 0 && !evaluated {
        RuleMeasurementState::NotApplicable
    } else if evaluated {
        RuleMeasurementState::MeasuredPass
    } else {
        RuleMeasurementState::InsufficientEvidence
    };
    let measured = if evaluated { c.collision_nodes } else { 0 };
    RuleMeasurement {
        state,
        applicable_items: c.collision_nodes,
        measured_items: measured,
        unmeasured_items: c.collision_nodes.saturating_sub(measured),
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

pub(super) fn summarize_measurements(
    scene: &ValidatedScene,
    cells: &[[Option<i16>; 5]; 8],
    findings: &[FindingEntry],
) -> SceneMeasurementSummary {
    let counts = tally_scene_evidence(scene);
    let collision = classify_collision(&counts, &cells[0], has_high(findings, "DSN-015"));
    let target = classify_target(&counts, has_high(findings, "DSN-017"));
    let contrast = classify_contrast(&counts, has_high(findings, "DSN-024"));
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
    }
}

/// Shared scene-level rule-evidence contract invoked by `validate_complete_evidence_scene`
/// so recording, verification, calibration, and accuracy evaluation enforce consistent evidence.
pub(super) fn validate_scene_rule_evidence(sc: &ValidatedScene) -> Result<(), &'static str> {
    let c = tally_scene_evidence(sc);
    if c.collision_nodes == 0 {
        return Err("insufficient_geometry_evidence");
    }
    if c.text_applicable > 0 && c.text_measured == 0 {
        return Err("insufficient_contrast_evidence");
    }
    if c.mobile_interactive == 0 && c.mobile_nav_or_cta > 0 {
        return Err("insufficient_interactive_evidence");
    }
    Ok(())
}

pub(super) fn apply_verdict(
    verdict: super::UxVerdict,
    reason: Option<&'static str>,
    bell_state: &'static str,
    m: &SceneMeasurementSummary,
) -> (super::UxVerdict, Option<&'static str>, &'static str) {
    if verdict == super::UxVerdict::Clean && m.has_insufficient_evidence() {
        (
            super::UxVerdict::Incomplete,
            Some("insufficient_rule_evidence"),
            "incomplete",
        )
    } else {
        (verdict, reason, bell_state)
    }
}

pub(super) fn write_measurement_tsv(out: &mut String, m: &SceneMeasurementSummary) {
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "measurement_status: {}\nmeasurements: contrast={} target={} collision={}",
        m.status_str(),
        m.contrast.state.as_str(),
        m.target.state.as_str(),
        m.collision.state.as_str()
    );
}

pub(super) fn insert_measurement_json(obj: &mut Map<String, Value>, r: &UxReport) {
    let m = &r.measurements;
    let mut rules_map = Map::new();
    for (idx, state) in m.rules.iter().enumerate() {
        rules_map.insert(RULES[idx].rule.into(), json!(state.as_str()));
    }
    obj.insert("measurement_status".into(), json!(m.status_str()));
    obj.insert(
        "measurements".into(),
        json!({
            "contrast": m.contrast,
            "target": m.target,
            "collision": m.collision,
            "rules": Value::Object(rules_map),
        }),
    );
}
