//! Strict, deny-unknown-fields scene bundle contract and fail-closed validator
//! for multi-viewport UX fit auditing.

#![forbid(unsafe_code)]

use serde::Deserialize;
use std::collections::BTreeSet;

pub(super) const SCENE_VERSION: u32 = 1;
pub(super) const MAX_VIEWPORTS: usize = 4;
pub(in crate::skills::design) const MAX_NODES_PER_VIEWPORT: usize = 256;
pub(super) const MAX_FLOWS_PER_VIEWPORT: usize = 128;
pub(super) const MAX_ID_LEN: usize = 64;
const MAX_DIM: f64 = 16_384.0;

pub(in crate::skills::design) use super::pixel_gate::{BgKind, PixelCaptureMeta};
pub(in crate::skills::design) use super::scope::AnalysisScope;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::skills::design) enum ViewportTier {
    Phone,
    Tablet,
    Desktop,
    Ultrawide,
}

impl ViewportTier {
    pub(super) const fn column_idx(self) -> usize {
        match self {
            Self::Phone => 0,
            Self::Tablet => 1,
            Self::Desktop => 2,
            Self::Ultrawide => 3,
        }
    }

    pub(super) const fn is_mobile(self) -> bool {
        matches!(self, Self::Phone | Self::Tablet)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::skills::design) enum SceneSource {
    #[default]
    Dom,
    Flutter,
    Screenshot,
    Hybrid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::skills::design) enum NodeRole {
    Container,
    Heading,
    Text,
    Label,
    Button,
    Link,
    Input,
    Nav,
    Media,
    Badge,
    Surface,
}

impl NodeRole {
    pub(in crate::skills::design) const fn is_container(self) -> bool {
        matches!(self, Self::Container | Self::Surface)
    }

    pub(super) const fn is_interactive_role(self) -> bool {
        matches!(self, Self::Button | Self::Link | Self::Input)
    }

    pub(super) const fn is_clip_role(self) -> bool {
        matches!(
            self,
            Self::Text | Self::Heading | Self::Label | Self::Button
        )
    }

    pub(super) const fn is_flow_order_role(self) -> bool {
        matches!(
            self,
            Self::Heading | Self::Button | Self::Nav | Self::Input | Self::Text
        )
    }

    pub(in crate::skills::design) const fn is_contrast_role(self) -> bool {
        matches!(
            self,
            Self::Heading
                | Self::Text
                | Self::Label
                | Self::Button
                | Self::Link
                | Self::Input
                | Self::Badge
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::skills::design) enum FlowKind {
    #[default]
    Primary,
    Secondary,
    Destructive,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct Rect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

impl Rect {
    pub(super) fn cx(self) -> f64 {
        self.x + self.w * 0.5
    }

    pub(super) fn cy(self) -> f64 {
        self.y + self.h * 0.5
    }

    pub(in crate::skills::design) fn is_visible(self) -> bool {
        self.w > 0.0 && self.h > 0.0
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct SceneNode {
    pub id: String,
    pub role: NodeRole,
    pub rect: Rect,
    #[serde(default)]
    pub level: Option<u8>,
    #[serde(default)]
    pub z_index: i32,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub label_for: Option<String>,
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub primary_cta: bool,
    #[serde(default)]
    pub destructive: bool,
    #[serde(default)]
    pub decorative_overlap: bool,
    #[serde(default)]
    pub scrollable_x: bool,
    #[serde(default)]
    pub scrollable_y: bool,
    #[serde(default)]
    pub overflow_x: bool,
    #[serde(default)]
    pub overflow_y: bool,
    #[serde(default)]
    pub font_size_px: Option<f64>,
    #[serde(default)]
    pub line_height_px: Option<f64>,
    #[serde(default)]
    pub fg: Option<String>,
    #[serde(default)]
    pub bg: Option<String>,
    #[serde(default)]
    pub rendered_contrast: Option<f64>,
    #[serde(default)]
    pub halo_luma_sigma: Option<f64>,
    #[serde(default)]
    pub natural_aspect: Option<f64>,
    #[serde(default)]
    pub clickable_div: bool,
    #[serde(default)]
    pub sr_only: bool,
    #[serde(default)]
    pub clipped_by_ancestor: bool,
    #[serde(default)]
    pub non_text: bool,
    #[serde(default)]
    pub responsive_crop: bool,
    #[serde(default)]
    pub bg_kind: Option<BgKind>,
    #[serde(default)]
    pub animated: bool,
    #[serde(default)]
    pub pixel_contrast: Option<f64>,
    #[serde(skip)]
    pub pixel_spread_uncertain: bool,
}

impl SceneNode {
    pub(in crate::skills::design) fn is_sr_only(&self) -> bool {
        self.sr_only || (self.rect.w <= 1.5 && self.rect.h <= 1.5)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct FlowEdge {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub kind: FlowKind,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct PixelStats {
    #[serde(default)]
    pub clutter_tile_ratio: Option<f64>,
    #[serde(default)]
    pub centroid_x: Option<f64>,
    #[serde(default)]
    pub centroid_y: Option<f64>,
    #[serde(default)]
    pub halo_luma_sigma_max: Option<f64>,
    #[serde(default)]
    pub harsh_bw_ratio: Option<f64>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct ViewportCoverage {
    pub eligible_nodes: u32,
    pub collected_nodes: u32,
    pub truncated: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct ViewportSnapshot {
    pub tier: ViewportTier,
    #[serde(default)]
    pub source: SceneSource,
    pub width: f64,
    pub height: f64,
    #[serde(default)]
    pub nodes: Vec<SceneNode>,
    #[serde(default)]
    pub flows: Vec<FlowEdge>,
    #[serde(default)]
    pub pixel_stats: Option<PixelStats>,
    #[serde(default)]
    pub coverage: Option<ViewportCoverage>,
    #[serde(default)]
    pub pixel_capture: Option<PixelCaptureMeta>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct UxSceneBundle {
    pub scene_version: u32,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub scope: Option<AnalysisScope>,
    pub viewports: Vec<ViewportSnapshot>,
}

pub(super) struct ValidatedScene {
    pub profile: &'static str,
    pub scope: AnalysisScope,
    pub viewports: Vec<ViewportSnapshot>,
}

pub(in crate::skills::design) struct SceneError {
    pub profile: &'static str,
    pub reason: &'static str,
}

fn resolve_profile(raw: Option<&str>) -> Option<&'static str> {
    let needle = raw.unwrap_or("universal-accessible");
    super::super::profiles::all_profile_ids()
        .into_iter()
        .find(|id| *id == needle)
}

fn valid_unit_opt(value: Option<f64>) -> bool {
    match value {
        Some(v) => v.is_finite() && (0.0..=1.0).contains(&v),
        None => true,
    }
}

fn validate_pixel_stats(stats: Option<PixelStats>) -> Result<(), &'static str> {
    let Some(s) = stats else { return Ok(()) };
    let ok = [
        s.clutter_tile_ratio,
        s.centroid_x,
        s.centroid_y,
        s.halo_luma_sigma_max,
        s.harsh_bw_ratio,
    ]
    .into_iter()
    .all(valid_unit_opt);
    ok.then_some(()).ok_or("invalid_pixel_stats")
}

fn valid_finite_opt(value: Option<f64>, positive_only: bool) -> bool {
    match value {
        Some(v) if !v.is_finite() => false,
        Some(v) if positive_only => v > 0.0,
        Some(v) => v >= 0.0,
        None => true,
    }
}

fn validate_opt_id(opt: Option<&str>) -> Result<(), &'static str> {
    opt.is_none_or(|s| !s.is_empty() && s.len() <= MAX_ID_LEN)
        .then_some(())
        .ok_or("id_too_long")
}

fn valid_rect(r: Rect) -> bool {
    [r.x, r.y, r.w, r.h].into_iter().all(f64::is_finite) && r.w >= 0.0 && r.h >= 0.0
}

fn valid_color_len(opt: Option<&str>) -> bool {
    opt.is_none_or(|s| s.len() <= MAX_ID_LEN)
}

fn validate_node(node: &SceneNode) -> Result<(), &'static str> {
    if node.id.is_empty() || node.id.len() > MAX_ID_LEN {
        return Err("id_too_long");
    }
    validate_opt_id(node.parent_id.as_deref())?;
    validate_opt_id(node.label_for.as_deref())?;
    if !valid_rect(node.rect) {
        return Err("invalid_rect");
    }
    if node.level.is_some_and(|lvl| !(1..=6).contains(&lvl)) {
        return Err("invalid_heading_level");
    }
    let metrics_ok = [
        (node.font_size_px, false),
        (node.line_height_px, false),
        (node.rendered_contrast, false),
        (node.pixel_contrast, true),
        (node.natural_aspect, true),
    ]
    .into_iter()
    .all(|(v, pos)| valid_finite_opt(v, pos))
        && valid_unit_opt(node.halo_luma_sigma)
        && valid_color_len(node.fg.as_deref())
        && valid_color_len(node.bg.as_deref());
    metrics_ok.then_some(()).ok_or("invalid_node_metric")
}

fn valid_vp_dims(w: f64, h: f64) -> bool {
    [w, h]
        .into_iter()
        .all(|v| v.is_finite() && v > 0.0 && v <= MAX_DIM)
}

fn validate_flows(flows: &[FlowEdge], ids: &BTreeSet<&str>) -> Result<(), &'static str> {
    for edge in flows {
        if edge.from.len() > MAX_ID_LEN || edge.to.len() > MAX_ID_LEN {
            return Err("id_too_long");
        }
        if !ids.contains(edge.from.as_str()) || !ids.contains(edge.to.as_str()) {
            return Err("invalid_flow_ref");
        }
    }
    Ok(())
}

fn validate_viewport(vp: &ViewportSnapshot) -> Result<(), &'static str> {
    if !valid_vp_dims(vp.width, vp.height) {
        return Err("invalid_viewport_dims");
    }
    if vp.nodes.len() > MAX_NODES_PER_VIEWPORT {
        return Err("too_many_nodes");
    }
    if vp.flows.len() > MAX_FLOWS_PER_VIEWPORT {
        return Err("too_many_flows");
    }
    validate_pixel_stats(vp.pixel_stats)?;
    super::pixel_gate::validate_pixel_capture_meta(vp.pixel_capture)?;
    super::scope::validate_viewport_coverage(vp)?;
    let mut ids = BTreeSet::new();
    for node in &vp.nodes {
        validate_node(node)?;
        if !ids.insert(node.id.as_str()) {
            return Err("duplicate_node_id");
        }
    }
    validate_flows(&vp.flows, &ids)
}

pub(super) fn validate_bundle(mut bundle: UxSceneBundle) -> Result<ValidatedScene, SceneError> {
    if bundle.scene_version != SCENE_VERSION {
        return Err(SceneError {
            profile: "unknown",
            reason: "unsupported_scene_version",
        });
    }
    let profile = resolve_profile(bundle.profile.as_deref()).ok_or(SceneError {
        profile: "unknown",
        reason: "unknown_profile",
    })?;
    if bundle.viewports.is_empty() {
        return Err(SceneError {
            profile,
            reason: "empty_viewports",
        });
    }
    if bundle.viewports.len() > MAX_VIEWPORTS {
        return Err(SceneError {
            profile,
            reason: "too_many_viewports",
        });
    }
    let mut seen_tiers = BTreeSet::new();
    for vp in &bundle.viewports {
        if !seen_tiers.insert(vp.tier) {
            return Err(SceneError {
                profile,
                reason: "duplicate_tier",
            });
        }
        validate_viewport(vp).map_err(|reason| SceneError { profile, reason })?;
    }
    bundle.viewports.sort_by_key(|vp| vp.tier);
    Ok(ValidatedScene {
        profile,
        scope: bundle.scope.unwrap_or(AnalysisScope::FullDocument),
        viewports: bundle.viewports,
    })
}
