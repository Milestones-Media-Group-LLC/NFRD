//! Per-viewport resolved-outcome evidence accounting and strict lattice aggregation
//! for `design.ux-matrix`. Never allows valid evidence on one viewport to mask missing
//! or uncertain evidence on another viewport.
#![forbid(unsafe_code)]

use super::evidence_model::ReasonBreakdown;
use super::fit::{CellOutcome, ProfileBands};
use super::measurement::{RuleMeasurement, RuleMeasurementState};
use super::scene::{ValidatedScene, ViewportSnapshot, ViewportTier};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ViewportRuleMeasurements {
    pub viewport: &'static str,
    pub contrast: RuleMeasurement,
    pub target: RuleMeasurement,
    pub collision: RuleMeasurement,
    #[serde(skip)]
    pub(super) contrast_reasons: ReasonBreakdown,
    #[serde(skip)]
    pub(super) target_reasons: ReasonBreakdown,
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

pub(super) const fn lattice_rank(state: RuleMeasurementState) -> u8 {
    match state {
        RuleMeasurementState::NotApplicable => 0,
        RuleMeasurementState::MeasuredPass => 1,
        RuleMeasurementState::PartialMeasurement => 2,
        RuleMeasurementState::InsufficientEvidence => 3,
        RuleMeasurementState::MeasuredFail => 4,
    }
}

pub(super) const fn state_from_rank(rank: u8) -> RuleMeasurementState {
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
    target: (RuleMeasurement, ReasonBreakdown),
    contrast: (RuleMeasurement, ReasonBreakdown),
) -> ViewportRuleMeasurements {
    ViewportRuleMeasurements {
        viewport: tier_name(vp.tier),
        contrast: contrast.0,
        target: target.0,
        collision: classify_vp_collision(vp, dsn015),
        contrast_reasons: contrast.1,
        target_reasons: target.1,
    }
}

/// Evaluate per-viewport resolved evidence for validation contracts using the exact same
/// rule evaluators (`eval_dsn015`, `eval_dsn017_with_evidence`, `eval_dsn024_with_evidence`)
/// as `audit_ux_matrix`.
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
            let (_, tgt, tgt_r) = super::ergonomics::eval_dsn017_with_evidence(vp, bands);
            let (_, ctr, ctr_r) = super::perception::eval_dsn024_with_evidence(vp, bands);
            build_vp_measurements(vp, col_out.as_ref(), (tgt, tgt_r), (ctr, ctr_r))
        })
        .collect()
}
