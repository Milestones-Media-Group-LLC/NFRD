//! Pixel capture metadata, background-kind tags, and fail-closed screenshot
//! dimension/aspect/DPR/coordinate validation for hybrid UX auditing.

#![forbid(unsafe_code)]

use super::scene::SceneNode;
use serde::{Deserialize, Serialize};

const MAX_CAP_DIM: u32 = 16_384;
const MIN_DPR: f64 = 0.5;
const MAX_DPR: f64 = 8.0;
const MIN_SCALE: f64 = 0.95;
const MAX_SCALE: f64 = 4.05;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::skills::design) enum BgKind {
    #[default]
    Solid,
    Gradient,
    Media,
    Translucent,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::skills::design) struct PixelCaptureMeta {
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub dpr: Option<f64>,
    #[serde(default)]
    pub full_page: bool,
}

pub(super) fn validate_pixel_capture_meta(
    cap: Option<PixelCaptureMeta>,
) -> Result<(), &'static str> {
    let Some(c) = cap else { return Ok(()) };
    let dims_ok = (1..=MAX_CAP_DIM).contains(&c.width) && (1..=MAX_CAP_DIM).contains(&c.height);
    let dpr_ok = c
        .dpr
        .is_none_or(|d| d.is_finite() && (MIN_DPR..=MAX_DPR).contains(&d));
    if dims_ok && dpr_ok {
        Ok(())
    } else {
        Err("invalid_pixel_capture")
    }
}

fn is_mappable_node(n: &SceneNode, vp_w: f64, capture_css_h: f64, sx: f64, sy: f64) -> bool {
    let r = n.rect;
    let role_ok = !n.is_sr_only() && n.role.is_contrast_role() && !n.non_text && r.is_visible();
    let in_vp =
        r.x >= 0.0 && r.y >= 0.0 && r.x + r.w <= vp_w + 1.5 && r.y + r.h <= capture_css_h + 1.5;
    role_ok && in_vp && r.w * sx >= 2.0 && r.h * sy >= 2.0
}

fn check_mapped_bounds(
    nodes: &[SceneNode],
    dims: (f64, f64, f64),
    cap: PixelCaptureMeta,
    sx: f64,
) -> Result<(), &'static str> {
    let (vp_w, capture_css_h, sy) = dims;
    let (fw, fh) = (f64::from(cap.width), f64::from(cap.height));
    let tol = 1.5 * sx.max(sy) + 1.0;
    for n in nodes
        .iter()
        .filter(|n| is_mappable_node(n, vp_w, capture_css_h, sx, sy))
    {
        let r = n.rect;
        let out_x = r.x * sx < -tol || (r.x + r.w) * sx > fw + tol;
        let out_y = r.y * sy < -tol || (r.y + r.h) * sy > fh + tol;
        if out_x || out_y {
            return Err("coordinate_out_of_bounds");
        }
    }
    Ok(())
}

fn check_full_page_height(
    nodes: &[SceneNode],
    vp_h: f64,
    cap_h: u32,
    sx: f64,
) -> Result<f64, &'static str> {
    let css_h = f64::from(cap_h) / sx;
    if css_h < vp_h * 0.98 {
        return Err("insufficient_full_page_height");
    }
    let max_y1 = nodes
        .iter()
        .filter(|n| {
            !n.is_sr_only() && n.role.is_contrast_role() && n.rect.is_visible() && n.rect.y >= 0.0
        })
        .map(|n| n.rect.y + n.rect.h)
        .fold(0.0f64, f64::max);
    if max_y1 > 0.0 && css_h + 2.0 < max_y1 {
        return Err("insufficient_full_page_height");
    }
    Ok(css_h)
}

fn check_dpr_scale(
    vp_w: f64,
    vp_h: f64,
    cap: PixelCaptureMeta,
) -> Result<(f64, f64), &'static str> {
    let vp_ok = [vp_w, vp_h].into_iter().all(|v| v.is_finite() && v > 0.0);
    if !vp_ok || cap.width == 0 || cap.height == 0 {
        return Err("invalid_dpr");
    }
    let (sx, sy) = (f64::from(cap.width) / vp_w, f64::from(cap.height) / vp_h);
    let dpr_bad = cap
        .dpr
        .is_some_and(|d| !d.is_finite() || d <= 0.0 || (sx - d).abs() > 0.03 * d);
    if !(MIN_SCALE..=MAX_SCALE).contains(&sx) || dpr_bad {
        return Err("invalid_dpr");
    }
    Ok((sx, sy))
}

/// Validate screenshot dimensions, aspect ratio, DPR, and node coordinate mapping.
/// Returns the verified effective DPR (`cap.width / vp_w`) on success.
pub(in crate::skills::design) fn validate_viewport_pixels(
    vp_w: f64,
    vp_h: f64,
    nodes: &[SceneNode],
    cap: PixelCaptureMeta,
) -> Result<f64, &'static str> {
    let (sx, sy) = check_dpr_scale(vp_w, vp_h, cap)?;
    let (capture_css_h, eff_sy) = if cap.full_page {
        (check_full_page_height(nodes, vp_h, cap.height, sx)?, sx)
    } else {
        if !(MIN_SCALE..=MAX_SCALE).contains(&sy) {
            return Err("invalid_dpr");
        }
        if ((sx - sy).abs() / sx.max(sy)) > 0.02 {
            return Err("aspect_ratio_mismatch");
        }
        (vp_h, sy)
    };
    check_mapped_bounds(nodes, (vp_w, capture_css_h, eff_sy), cap, sx)?;
    Ok(sx)
}

pub(super) fn has_verified_pixels(vp: &super::scene::ViewportSnapshot) -> bool {
    use super::scene::SceneSource;
    if !vp.pixel_provenance_verified
        || !matches!(vp.source, SceneSource::Hybrid | SceneSource::Screenshot)
    {
        return false;
    }
    let Some(cap) = vp.pixel_capture else {
        return false;
    };
    let Ok(dpr) = validate_viewport_pixels(vp.width, vp.height, &vp.nodes, cap) else {
        return false;
    };
    let stats_ok = vp.pixel_stats.is_some_and(|ps| {
        ps.clutter_tile_ratio.is_some()
            && ps.centroid_x.is_some()
            && ps.centroid_y.is_some()
            && ps.harsh_bw_ratio.is_some()
    });
    if !stats_ok {
        return false;
    }
    if vp.source == SceneSource::Screenshot {
        return true;
    }
    let (css_h, eff_sy) = if cap.full_page {
        (f64::from(cap.height) / dpr, dpr)
    } else {
        (vp.height, f64::from(cap.height) / vp.height)
    };
    vp.nodes
        .iter()
        .filter(|n| is_mappable_node(n, vp.width, css_h, dpr, eff_sy))
        .all(|n| n.halo_luma_sigma.is_some())
}

fn node_has_dom_attrs(n: &SceneNode) -> bool {
    [
        n.fg.is_some(),
        n.bg.is_some(),
        n.font_size_px.is_some(),
        n.line_height_px.is_some(),
        n.natural_aspect.is_some(),
        n.clickable_div,
        n.sr_only,
        n.clipped_by_ancestor,
        n.label_for.is_some(),
        n.parent_id.is_some(),
    ]
    .into_iter()
    .any(|v| v)
}

fn has_dom_fields_in_screenshot(vp: &super::scene::ViewportSnapshot) -> bool {
    !vp.flows.is_empty() || vp.coverage.is_some() || vp.nodes.iter().any(node_has_dom_attrs)
}

fn has_raw_pixel_claims(vp: &super::scene::ViewportSnapshot) -> bool {
    vp.pixel_capture.is_some()
        || vp.pixel_stats.is_some()
        || vp.nodes.iter().any(|n| {
            n.pixel_contrast.is_some()
                || n.halo_luma_sigma.is_some()
                || n.rendered_contrast.is_some()
        })
}

fn check_screenshot_provenance(vp: &super::scene::ViewportSnapshot) -> Result<(), &'static str> {
    if has_dom_fields_in_screenshot(vp) {
        return Err("contradictory_screenshot_dom");
    }
    if !vp.pixel_provenance_verified && has_raw_pixel_claims(vp) {
        return Err("unverified_pixel_source");
    }
    if vp.pixel_provenance_verified && !has_verified_pixels(vp) {
        return Err("incomplete_pixel_measurements");
    }
    Ok(())
}

fn check_dom_provenance(vp: &super::scene::ViewportSnapshot) -> Result<(), &'static str> {
    let stuffed = vp.pixel_capture.is_some()
        && (vp.pixel_stats.is_some() || vp.nodes.iter().any(|n| n.pixel_contrast.is_some()));
    if stuffed && !vp.pixel_provenance_verified {
        return Err("contradictory_evidence_state");
    }
    Ok(())
}

pub(super) fn validate_evidence_provenance(
    vp: &super::scene::ViewportSnapshot,
) -> Result<(), &'static str> {
    use super::scene::SceneSource;
    match vp.source {
        SceneSource::Hybrid if !vp.pixel_provenance_verified => Err("unverified_hybrid_source"),
        SceneSource::Hybrid if !has_verified_pixels(vp) => Err("incomplete_hybrid_measurements"),
        SceneSource::Hybrid => Ok(()),
        SceneSource::Screenshot => check_screenshot_provenance(vp),
        SceneSource::Dom | SceneSource::Flutter => check_dom_provenance(vp),
    }
}

pub(super) fn push_pixel_warnings(
    warns: &mut Vec<String>,
    px: &PixelCoverageState,
    hybrid_requested: bool,
) {
    if !px.mismatched.is_empty() {
        let reason = px.mismatch_reason.unwrap_or("dimension_mismatch");
        warns.push(format!(
            "PIXEL EVIDENCE MISMATCH: invalid screenshot dimensions/aspect/DPR on viewport(s): {} ({reason}); supply matching viewport PNGs.",
            px.mismatched.join(",")
        ));
    }
    if !px.unverified.is_empty() {
        warns.push(format!(
            "UNVERIFIED PIXEL EVIDENCE: viewport(s) declare pixel/hybrid source without decoder-verified measurements ({}); supply real PNG captures.",
            px.unverified.join(",")
        ));
    }
    if !px.viewport_only.is_empty() {
        warns.push(format!(
            "VIEWPORT PIXEL SCOPE: screenshots cover viewport height only while full_document analysis was requested ({}); use --scope viewport or supply full-page pixel captures.",
            px.viewport_only.join(",")
        ));
    }
    if hybrid_requested && !px.missing_hybrid.is_empty() && px.mismatched.is_empty() {
        warns.push(format!(
            "PARTIAL HYBRID EVIDENCE: missing screenshots for viewport(s): {} (fell back to DOM-only); supply all viewport PNGs or omit --require-complete.",
            px.missing_hybrid.join(",")
        ));
    }
}

pub(super) struct PixelCoverageState {
    pub status: &'static str,
    pub missing_hybrid: Vec<&'static str>,
    pub mismatched: Vec<&'static str>,
    pub mismatch_reason: Option<&'static str>,
    pub unverified: Vec<&'static str>,
    pub viewport_only: Vec<&'static str>,
}

const TIER_NAMES: [&str; 4] = ["phone", "tablet", "desktop", "ultrawide"];

fn classify_pixel_status(
    st: &PixelCoverageState,
    any_shot: bool,
    any_hybrid: bool,
    hybrid_requested: bool,
) -> &'static str {
    let rules = [
        (!st.mismatched.is_empty(), "mismatched"),
        (!st.unverified.is_empty(), "unverified"),
        (any_shot && !hybrid_requested && !any_hybrid, "complete"),
        (
            (hybrid_requested || any_hybrid) && !st.missing_hybrid.is_empty(),
            "partial",
        ),
        (!st.viewport_only.is_empty(), "viewport_only"),
        (any_hybrid || any_shot, "complete"),
    ];
    rules
        .into_iter()
        .find(|(hit, _)| *hit)
        .map_or("none", |(_, label)| label)
}

pub(super) fn evaluate_pixel_coverage(
    viewports: &[super::scene::ViewportSnapshot],
    full_document: bool,
    hybrid_requested: bool,
) -> PixelCoverageState {
    use super::scene::SceneSource;
    let mut st = PixelCoverageState {
        status: "none",
        missing_hybrid: Vec::new(),
        mismatched: Vec::new(),
        mismatch_reason: None,
        unverified: Vec::new(),
        viewport_only: Vec::new(),
    };
    let (mut any_shot, mut any_hybrid) = (false, false);
    for vp in viewports {
        let name = TIER_NAMES[vp.tier.column_idx()];
        if let Some(cap) = vp.pixel_capture
            && let Err(reason) = validate_viewport_pixels(vp.width, vp.height, &vp.nodes, cap)
        {
            st.mismatched.push(name);
            st.mismatch_reason.get_or_insert(reason);
            continue;
        }
        if !has_verified_pixels(vp) {
            if matches!(vp.source, SceneSource::Screenshot | SceneSource::Hybrid) {
                st.unverified.push(name);
            } else {
                st.missing_hybrid.push(name);
            }
            continue;
        }
        match vp.source {
            SceneSource::Screenshot => any_shot = true,
            SceneSource::Hybrid => {
                any_hybrid = true;
                if full_document && !vp.pixel_capture.is_some_and(|c| c.full_page) {
                    st.viewport_only.push(name);
                }
            }
            SceneSource::Dom | SceneSource::Flutter => st.missing_hybrid.push(name),
        }
    }
    st.status = classify_pixel_status(&st, any_shot, any_hybrid, hybrid_requested);
    st
}

pub(super) fn vp_evidence_mode(vp: &super::scene::ViewportSnapshot) -> (&'static str, bool) {
    use super::scene::SceneSource;
    if let Some(cap) = vp.pixel_capture
        && validate_viewport_pixels(vp.width, vp.height, &vp.nodes, cap).is_err()
    {
        return ("pixel_mismatched", false);
    }
    if !has_verified_pixels(vp) {
        return match vp.source {
            SceneSource::Screenshot | SceneSource::Hybrid => ("unverified", false),
            SceneSource::Dom | SceneSource::Flutter => ("dom", false),
        };
    }
    match vp.source {
        SceneSource::Screenshot => ("pixel", true),
        SceneSource::Hybrid => ("hybrid", true),
        SceneSource::Dom | SceneSource::Flutter => ("dom", false),
    }
}

pub(super) fn collect_vp_sources(
    scene: &super::scene::ValidatedScene,
) -> ([Option<(super::scene::SceneSource, bool)>; 4], Vec<usize>) {
    let mut vp_sources = [None; 4];
    let pre_counts = scene
        .viewports
        .iter()
        .map(|vp| {
            vp_sources[vp.tier.column_idx()] = Some((vp.source, has_verified_pixels(vp)));
            vp.nodes.len()
        })
        .collect();
    (vp_sources, pre_counts)
}
