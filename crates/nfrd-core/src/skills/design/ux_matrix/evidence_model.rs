//! Canonical single-fold evidence model for `DSN-017` mobile touch targets,
//! `DSN-024` contrast accounting, unmeasured reason attribution, and viewport
//! tier dimension bounds.

#![forbid(unsafe_code)]

use super::fit::{CellOutcome, DualOutcome};
use super::geometry::is_overlay_link;
use super::measurement::{RuleMeasurement, RuleMeasurementState};
use super::scene::{BgKind, NodeRole, SceneNode, ValidatedScene, ViewportSnapshot, ViewportTier};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(super) enum UnmeasuredReason {
    MissingColors = 0,
    GradientBg = 1,
    MediaBg = 2,
    TranslucentUncertain = 3,
    AnimatedUncertain = 4,
    PixelUncertain = 5,
    ConflictingEvidence = 6,
    UnmeasuredNontextControl = 7,
    StrippedInteractiveTarget = 8,
    UnmeasuredNavLandmark = 9,
}

const REASON_KEYS: [&str; 10] = [
    "missing_colors",
    "gradient_bg",
    "media_bg",
    "translucent_uncertain",
    "animated_uncertain",
    "pixel_uncertain",
    "conflicting_evidence",
    "unmeasured_nontext_control",
    "stripped_interactive_target",
    "unmeasured_nav_landmark",
];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ReasonBreakdown {
    counts: [u32; 10],
}

impl ReasonBreakdown {
    pub(super) const fn empty() -> Self {
        Self { counts: [0; 10] }
    }

    pub(super) fn record(&mut self, r: UnmeasuredReason) {
        let slot = &mut self.counts[r as usize];
        *slot = slot.saturating_add(1);
    }

    pub(super) fn merge(&mut self, other: Self) {
        for (a, b) in self.counts.iter_mut().zip(other.counts) {
            *a = a.saturating_add(b);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.counts.iter().all(|&c| c == 0)
    }

    pub(super) fn format_compact(&self) -> String {
        let map: BTreeMap<&'static str, u32> = REASON_KEYS
            .iter()
            .copied()
            .zip(self.counts)
            .filter(|&(_, c)| c > 0)
            .collect();
        map.into_iter()
            .map(|(k, c)| format!("{k}={c}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    pub(super) fn to_json_value(self) -> Value {
        let map: BTreeMap<&'static str, u32> = REASON_KEYS
            .iter()
            .copied()
            .zip(self.counts)
            .filter(|&(_, c)| c > 0)
            .collect();
        json!(map)
    }
}

pub(super) fn state_from_counts(
    applicable: u32,
    measured: u32,
    unmeasured: u32,
    uncertain: u32,
    failed: bool,
) -> RuleMeasurementState {
    if failed {
        RuleMeasurementState::MeasuredFail
    } else if applicable == 0 {
        RuleMeasurementState::NotApplicable
    } else if measured == 0 {
        RuleMeasurementState::InsufficientEvidence
    } else if unmeasured > 0 || uncertain > 0 {
        RuleMeasurementState::PartialMeasurement
    } else {
        RuleMeasurementState::MeasuredPass
    }
}

pub(super) enum ContrastItemEvidence {
    MeasuredPass(CellOutcome),
    MeasuredFail(CellOutcome),
    Uncertain(CellOutcome, UnmeasuredReason),
    Unmeasured(UnmeasuredReason),
    Exempt,
}

fn bg_unmeasured_reason(bg_kind: Option<BgKind>) -> UnmeasuredReason {
    match bg_kind {
        Some(BgKind::Gradient) => UnmeasuredReason::GradientBg,
        Some(BgKind::Media) => UnmeasuredReason::MediaBg,
        Some(BgKind::Translucent) => UnmeasuredReason::TranslucentUncertain,
        _ => UnmeasuredReason::MissingColors,
    }
}

fn classify_unmeasured_contrast(vp: &ViewportSnapshot, node: &SceneNode) -> ContrastItemEvidence {
    if !node.non_text {
        return ContrastItemEvidence::Unmeasured(bg_unmeasured_reason(node.bg_kind));
    }
    let interactive = node.interactive || node.clickable_div || node.role.is_interactive_role();
    if is_overlay_link(node, vp) || !interactive {
        ContrastItemEvidence::Exempt
    } else {
        ContrastItemEvidence::Unmeasured(UnmeasuredReason::UnmeasuredNontextControl)
    }
}

pub(super) fn classify_contrast_item(
    vp: &ViewportSnapshot,
    node: &SceneNode,
    co: Option<CellOutcome>,
) -> ContrastItemEvidence {
    let Some(o) = co else {
        return classify_unmeasured_contrast(vp, node);
    };
    if let Some(reason) = super::confidence::uncertain_reason(&o) {
        return ContrastItemEvidence::Uncertain(o.mark_soft(), reason);
    }
    if !o.soft_override && o.score < 0 {
        ContrastItemEvidence::MeasuredFail(o)
    } else {
        ContrastItemEvidence::MeasuredPass(o)
    }
}

#[derive(Default)]
pub(super) struct ContrastTally {
    applicable: u32,
    measured: u32,
    unmeasured: u32,
    uncertain: u32,
    exempt: u32,
    failed: bool,
    reasons: ReasonBreakdown,
}

impl ContrastTally {
    /// Fold one classified contrast-role item into both `DualOutcome` and evidence counts.
    pub(super) fn fold(&mut self, ev: ContrastItemEvidence, out: &mut DualOutcome) {
        if matches!(ev, ContrastItemEvidence::Exempt) {
            self.exempt = self.exempt.saturating_add(1);
            return;
        }
        self.applicable = self.applicable.saturating_add(1);
        match ev {
            ContrastItemEvidence::MeasuredPass(o) => {
                self.measured = self.measured.saturating_add(1);
                out.push(Some(o));
            }
            ContrastItemEvidence::MeasuredFail(o) => {
                self.measured = self.measured.saturating_add(1);
                self.failed = true;
                out.push(Some(o));
            }
            ContrastItemEvidence::Uncertain(o, reason) => {
                self.uncertain = self.uncertain.saturating_add(1);
                self.unmeasured = self.unmeasured.saturating_add(1);
                self.reasons.record(reason);
                out.push(Some(o.mark_soft()));
            }
            ContrastItemEvidence::Unmeasured(reason) => {
                self.unmeasured = self.unmeasured.saturating_add(1);
                self.reasons.record(reason);
            }
            ContrastItemEvidence::Exempt => {}
        }
    }

    pub(super) fn record_halo(&mut self, standalone_vp: bool, failed: bool) {
        if standalone_vp || (failed && self.measured == 0) {
            self.applicable = self.applicable.saturating_add(1);
            self.measured = self.measured.saturating_add(1);
        }
        self.failed |= failed;
    }

    pub(super) fn finalize(self) -> (RuleMeasurement, ReasonBreakdown) {
        let state = state_from_counts(
            self.applicable,
            self.measured,
            self.unmeasured,
            self.uncertain,
            self.failed,
        );
        let meas = RuleMeasurement {
            state,
            applicable_items: self.applicable,
            measured_items: self.measured,
            unmeasured_items: self.unmeasured,
            uncertain_items: self.uncertain,
            exempt_items: self.exempt,
        };
        (meas, self.reasons)
    }
}

pub(super) enum TargetItemEvidence {
    ExemptInlineLink,
    ClickableDiv,
    MeasuredTarget,
    UnmeasuredTarget(UnmeasuredReason),
    NavLandmark,
    Ignored,
}

fn is_exempt_inline_link(node: &SceneNode) -> bool {
    node.inline_prose
        && node.role == NodeRole::Link
        && !node.primary_cta
        && !node.destructive
        && !node.clickable_div
}

/// True only when an inline-prose link sits inside prose (`text`/`label`)
/// with no enclosing `nav`, `button`, `link`, or `input` ancestor (bounded 32 hops).
pub(super) fn is_valid_inline_prose(node: &SceneNode, by_id: &BTreeMap<&str, &SceneNode>) -> bool {
    if !is_exempt_inline_link(node) {
        return false;
    }
    let (mut has_prose, mut cur) = (false, node.parent_id.as_deref());
    for _ in 0..32 {
        let Some(pid) = cur else { break };
        let Some(anc) = by_id.get(pid) else { break };
        match anc.role {
            NodeRole::Nav | NodeRole::Button | NodeRole::Link | NodeRole::Input => return false,
            NodeRole::Text | NodeRole::Label => has_prose = true,
            _ => {}
        }
        cur = anc.parent_id.as_deref();
    }
    has_prose
}

fn non_semantic_target(node: &SceneNode) -> TargetItemEvidence {
    if node.primary_cta || node.destructive {
        TargetItemEvidence::UnmeasuredTarget(UnmeasuredReason::StrippedInteractiveTarget)
    } else if node.role == NodeRole::Nav {
        TargetItemEvidence::NavLandmark
    } else {
        TargetItemEvidence::Ignored
    }
}

pub(super) fn classify_target_item(
    node: &SceneNode,
    by_id: &BTreeMap<&str, &SceneNode>,
) -> TargetItemEvidence {
    if node.is_sr_only() {
        return TargetItemEvidence::Ignored;
    }
    if is_valid_inline_prose(node, by_id) {
        return TargetItemEvidence::ExemptInlineLink;
    }
    if node.clickable_div {
        return TargetItemEvidence::ClickableDiv;
    }
    if node.interactive || node.role.is_interactive_role() {
        return if node.rect.is_visible() {
            TargetItemEvidence::MeasuredTarget
        } else {
            TargetItemEvidence::UnmeasuredTarget(UnmeasuredReason::StrippedInteractiveTarget)
        };
    }
    non_semantic_target(node)
}

#[derive(Default)]
pub(super) struct TargetScan<'a> {
    pub clickables: Vec<(usize, &'a SceneNode)>,
    pub interactive: Vec<(usize, &'a SceneNode)>,
    applicable: u32,
    measured: u32,
    unmeasured: u32,
    exempt: u32,
    reasons: ReasonBreakdown,
}

impl<'a> TargetScan<'a> {
    pub(super) fn finalize(self, dual: &DualOutcome) -> (RuleMeasurement, ReasonBreakdown) {
        let failed = dual.confirmed.as_ref().is_some_and(|o| o.score <= -500);
        let state = state_from_counts(self.applicable, self.measured, self.unmeasured, 0, failed);
        let meas = RuleMeasurement {
            state,
            applicable_items: self.applicable,
            measured_items: self.measured,
            unmeasured_items: self.unmeasured,
            uncertain_items: 0,
            exempt_items: self.exempt,
        };
        (meas, self.reasons)
    }
}

fn mark_nav_ancestors<'a>(
    node: &SceneNode,
    by_id: &BTreeMap<&'a str, &'a SceneNode>,
    covered: &mut BTreeSet<&'a str>,
) {
    let mut cur = node.parent_id.as_deref();
    for _ in 0..32 {
        let Some(pid) = cur else { break };
        let Some(anc) = by_id.get(pid) else { break };
        if anc.role == NodeRole::Nav {
            covered.insert(anc.id.as_str());
        }
        cur = anc.parent_id.as_deref();
    }
}

pub(super) fn scan_mobile_targets(vp: &ViewportSnapshot) -> TargetScan<'_> {
    let by_id: BTreeMap<&str, &SceneNode> = vp.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let (mut scan, mut nav_ids, mut covered) =
        (TargetScan::default(), BTreeSet::new(), BTreeSet::new());
    for (idx, node) in vp.nodes.iter().enumerate() {
        match classify_target_item(node, &by_id) {
            TargetItemEvidence::ExemptInlineLink => scan.exempt = scan.exempt.saturating_add(1),
            TargetItemEvidence::NavLandmark => {
                nav_ids.insert(node.id.as_str());
            }
            TargetItemEvidence::Ignored => {}
            TargetItemEvidence::ClickableDiv => {
                scan.applicable = scan.applicable.saturating_add(1);
                scan.measured = scan.measured.saturating_add(1);
                scan.clickables.push((idx, node));
                mark_nav_ancestors(node, &by_id, &mut covered);
            }
            TargetItemEvidence::MeasuredTarget => {
                scan.applicable = scan.applicable.saturating_add(1);
                scan.measured = scan.measured.saturating_add(1);
                scan.interactive.push((idx, node));
                mark_nav_ancestors(node, &by_id, &mut covered);
            }
            TargetItemEvidence::UnmeasuredTarget(r) => {
                scan.applicable = scan.applicable.saturating_add(1);
                scan.unmeasured = scan.unmeasured.saturating_add(1);
                scan.reasons.record(r);
                mark_nav_ancestors(node, &by_id, &mut covered);
            }
        }
    }
    for _ in nav_ids.difference(&covered) {
        scan.applicable = scan.applicable.saturating_add(1);
        scan.unmeasured = scan.unmeasured.saturating_add(1);
        scan.reasons.record(UnmeasuredReason::UnmeasuredNavLandmark);
    }
    scan
}

pub(in crate::skills::design) fn tier_matches_dims(
    tier: ViewportTier,
    width: f64,
    height: f64,
) -> bool {
    if [width, height]
        .iter()
        .any(|&v| !v.is_finite() || v > 16_384.0)
    {
        return false;
    }
    let (min_w, max_w, min_h) = match tier {
        ViewportTier::Phone => (240.0, 599.0, 240.0),
        ViewportTier::Tablet => (600.0, 1023.0, 320.0),
        ViewportTier::Desktop => (1024.0, 1679.0, 480.0),
        ViewportTier::Ultrawide => (1680.0, 16_384.0, 480.0),
    };
    (min_w..=max_w).contains(&width) && height >= min_h
}

pub(super) fn scene_has_canonical_tier_dims(sc: &ValidatedScene) -> bool {
    !sc.viewports.is_empty()
        && sc
            .viewports
            .iter()
            .all(|vp| tier_matches_dims(vp.tier, vp.width, vp.height))
        && sc.viewports.windows(2).all(|w| w[0].width < w[1].width)
}
