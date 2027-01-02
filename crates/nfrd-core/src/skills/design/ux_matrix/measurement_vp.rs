//! Per-viewport resolved-outcome evidence accounting and strict lattice aggregation
//! for `design.ux-matrix`. Never allows valid evidence on one viewport to mask missing
//! or uncertain evidence on another viewport.
#![forbid(unsafe_code)]

use super::confidence::is_uncertain_outcome;
use super::fit::{CellOutcome, DualOutcome, ProfileBands};
use super::geometry::is_overlay_link;
use super::measurement::{RuleMeasurement, RuleMeasurementState};
use super::scene::{NodeRole, SceneNode, ValidatedScene, ViewportSnapshot, ViewportTier};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ViewportRuleMeasurements {
    pub viewport: &'static str,
    pub contrast: RuleMeasurement,
    pub target: RuleMeasurement,
    pub collision: RuleMeasurement,
}

impl ViewportRuleMeasurements {
    pub(super) fn has_insufficient(&self) -> bool {
        [self.contrast, self.target, self.collision]
            .iter()
            .any(|d| {
                matches!(d.state, RuleMeasurementState::InsufficientEvidence)
                    || (d.applicable_items > 0 && d.measured_items == 0)
            })
    }

    pub(super) fn has_partial(&self) -> bool {
        [self.contrast, self.target, self.collision]
            .iter()
            .any(|d| {
                matches!(d.state, RuleMeasurementState::PartialMeasurement)
                    || d.unmeasured_items > 0
                    || d.uncertain_items > 0
            })
    }
}

pub(super) const fn tier_name(tier: ViewportTier) -> &'static str {
    match tier {
        ViewportTier::Phone => "phone",
        ViewportTier::Tablet => "tablet",
        ViewportTier::Desktop => "desktop",
        ViewportTier::Ultrawide => "ultrawide",
    }
}

fn is_contrast_exempt(vp: &ViewportSnapshot, node: &SceneNode, has_outcome: bool) -> bool {
    if is_overlay_link(node, vp) {
        return true;
    }
    let interactive = node.interactive || node.clickable_div || node.role.is_interactive_role();
    node.non_text && !interactive && !has_outcome
}

#[derive(Default)]
pub(super) struct ContrastTally {
    applicable: u32,
    measured: u32,
    unmeasured: u32,
    uncertain: u32,
    exempt: u32,
    failed: u32,
}

impl ContrastTally {
    /// Record one visible, non-`sr_only`, contrast-role node using its resolved `DSN-024` outcome.
    /// Non-text interactive controls are explicitly included in the contrast denominator;
    /// full-card overlay links and unmeasured non-text decorative elements are explicitly exempted.
    pub(super) fn record_node(
        &mut self,
        vp: &ViewportSnapshot,
        node: &SceneNode,
        outcome: Option<&CellOutcome>,
    ) {
        if is_contrast_exempt(vp, node, outcome.is_some()) {
            self.exempt = self.exempt.saturating_add(1);
            return;
        }
        self.applicable = self.applicable.saturating_add(1);
        match outcome {
            None => {
                self.unmeasured = self.unmeasured.saturating_add(1);
            }
            Some(o) if is_uncertain_outcome(o) => {
                self.uncertain = self.uncertain.saturating_add(1);
                self.unmeasured = self.unmeasured.saturating_add(1);
            }
            Some(o) => {
                self.measured = self.measured.saturating_add(1);
                if !o.soft_override && o.score < 0 {
                    self.failed = self.failed.saturating_add(1);
                }
            }
        }
    }

    pub(super) fn record_halo(&mut self, standalone_vp: bool, failed: bool) {
        if standalone_vp {
            self.applicable = self.applicable.saturating_add(1);
            self.measured = self.measured.saturating_add(1);
        }
        if failed {
            self.failed = self.failed.saturating_add(1);
        }
    }

    pub(super) fn finalize(self) -> RuleMeasurement {
        let state = if self.failed > 0 {
            RuleMeasurementState::MeasuredFail
        } else if self.applicable == 0 {
            RuleMeasurementState::NotApplicable
        } else if self.measured == 0 {
            RuleMeasurementState::InsufficientEvidence
        } else if self.unmeasured > 0 || self.uncertain > 0 {
            RuleMeasurementState::PartialMeasurement
        } else {
            RuleMeasurementState::MeasuredPass
        };
        RuleMeasurement {
            state,
            applicable_items: self.applicable,
            measured_items: self.measured,
            unmeasured_items: self.unmeasured,
            uncertain_items: self.uncertain,
            exempt_items: self.exempt,
        }
    }
}

fn tally_mobile_counts(nodes: &[SceneNode]) -> (u32, u32) {
    let (mut interactive, mut nav_or_cta) = (0u32, 0u32);
    for n in nodes.iter().filter(|n| !n.is_sr_only()) {
        let is_target =
            n.clickable_div || (!n.inline_prose && (n.interactive || n.role.is_interactive_role()));
        if is_target {
            interactive = interactive.saturating_add(1);
        } else if n.role == NodeRole::Nav || n.primary_cta || n.destructive {
            nav_or_cta = nav_or_cta.saturating_add(1);
        }
    }
    (interactive, nav_or_cta)
}

pub(super) fn classify_vp_target(vp: &ViewportSnapshot, dual: &DualOutcome) -> RuleMeasurement {
    if !vp.tier.is_mobile() {
        return RuleMeasurement::empty_na();
    }
    let (interactive, nav_or_cta) = tally_mobile_counts(&vp.nodes);
    if dual.confirmed.as_ref().is_some_and(|o| o.score <= -500) {
        let items = interactive.max(1);
        return RuleMeasurement {
            state: RuleMeasurementState::MeasuredFail,
            applicable_items: items,
            measured_items: items,
            unmeasured_items: 0,
            uncertain_items: 0,
            exempt_items: 0,
        };
    }
    if interactive > 0 {
        return RuleMeasurement {
            state: RuleMeasurementState::MeasuredPass,
            applicable_items: interactive,
            measured_items: interactive,
            unmeasured_items: 0,
            uncertain_items: 0,
            exempt_items: 0,
        };
    }
    if nav_or_cta > 0 {
        return RuleMeasurement::insufficient(nav_or_cta, nav_or_cta);
    }
    RuleMeasurement::empty_na()
}

pub(super) fn classify_vp_collision(
    vp: &ViewportSnapshot,
    outcome: Option<&CellOutcome>,
) -> RuleMeasurement {
    let visible = vp.nodes.iter().filter(|n| !n.is_sr_only()).count() as u32;
    let Some(o) = outcome else {
        return if visible == 0 {
            RuleMeasurement::empty_na()
        } else {
            RuleMeasurement::insufficient(visible, visible)
        };
    };
    let state = if o.score < 0 {
        RuleMeasurementState::MeasuredFail
    } else {
        RuleMeasurementState::MeasuredPass
    };
    RuleMeasurement {
        state,
        applicable_items: visible,
        measured_items: visible,
        unmeasured_items: 0,
        uncertain_items: 0,
        exempt_items: 0,
    }
}

const fn lattice_rank(state: RuleMeasurementState) -> u8 {
    match state {
        RuleMeasurementState::NotApplicable => 0,
        RuleMeasurementState::MeasuredPass => 1,
        RuleMeasurementState::PartialMeasurement => 2,
        RuleMeasurementState::InsufficientEvidence => 3,
        RuleMeasurementState::MeasuredFail => 4,
    }
}

const fn state_from_rank(rank: u8) -> RuleMeasurementState {
    match rank {
        4 => RuleMeasurementState::MeasuredFail,
        3 => RuleMeasurementState::InsufficientEvidence,
        2 => RuleMeasurementState::PartialMeasurement,
        1 => RuleMeasurementState::MeasuredPass,
        _ => RuleMeasurementState::NotApplicable,
    }
}

/// Aggregate per-viewport rule measurements via a strict worst-case lattice:
/// `MeasuredFail` > `InsufficientEvidence` > `PartialMeasurement` > `MeasuredPass` > `NotApplicable`.
/// Valid evidence on one viewport can never compensate for missing or uncertain evidence on another.
pub(super) fn aggregate_rule_measurements<F>(
    vps: &[ViewportRuleMeasurements],
    pick: F,
) -> RuleMeasurement
where
    F: Fn(&ViewportRuleMeasurements) -> RuleMeasurement,
{
    let (mut app, mut meas, mut unm, mut unc, mut ex, mut rank) =
        (0u32, 0u32, 0u32, 0u32, 0u32, 0u8);
    for vp in vps {
        let m = pick(vp);
        app = app.saturating_add(m.applicable_items);
        meas = meas.saturating_add(m.measured_items);
        unm = unm.saturating_add(m.unmeasured_items);
        unc = unc.saturating_add(m.uncertain_items);
        ex = ex.saturating_add(m.exempt_items);
        rank = rank.max(lattice_rank(m.state));
    }
    RuleMeasurement {
        state: state_from_rank(rank),
        applicable_items: app,
        measured_items: meas,
        unmeasured_items: unm,
        uncertain_items: unc,
        exempt_items: ex,
    }
}

pub(super) fn build_vp_measurements(
    vp: &ViewportSnapshot,
    dsn015: Option<&CellOutcome>,
    dsn017: &DualOutcome,
    contrast: RuleMeasurement,
) -> ViewportRuleMeasurements {
    ViewportRuleMeasurements {
        viewport: tier_name(vp.tier),
        contrast,
        target: classify_vp_target(vp, dsn017),
        collision: classify_vp_collision(vp, dsn015),
    }
}

/// Evaluate per-viewport resolved evidence for validation contracts using the exact same
/// rule evaluators (`eval_dsn015`, `eval_dsn017`, `eval_dsn024_with_evidence`) as `audit_ux_matrix`.
pub(super) fn evaluate_scene_vp_measurements(
    scene: &ValidatedScene,
    bands: ProfileBands,
) -> Vec<ViewportRuleMeasurements> {
    let mut scoped_vps = scene.viewports.clone();
    if scene.scope == super::scope::AnalysisScope::Viewport {
        super::scope::apply_viewport_scope(&mut scoped_vps);
    }
    scoped_vps
        .iter()
        .map(|vp| {
            let col_out = super::geometry::eval_dsn015(vp);
            let tgt_out = super::ergonomics::eval_dsn017(vp, bands);
            let (_, contrast) = super::perception::eval_dsn024_with_evidence(vp, bands);
            build_vp_measurements(vp, col_out.as_ref(), &tgt_out, contrast)
        })
        .collect()
}
