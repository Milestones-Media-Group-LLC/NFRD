//! Opt-in zero-dependency PNG screenshot and hybrid pixel analyzer (`design-vision`).
//! Feeds `design.ux-matrix`'s exact `[-1.00, +1.00] ∪ {null}` scoring pipeline.

#![forbid(unsafe_code)]

mod inflate;
mod pixel;
mod png;
mod xycut;

use super::ux_matrix::pixel_gate::validate_viewport_pixels;
use super::ux_matrix::scene::{
    AnalysisScope, PixelCaptureMeta, SceneSource, UxSceneBundle, ViewportSnapshot, ViewportTier,
};
use super::ux_matrix::{
    BundleEvalOpts, builtin_matrix_preset, canonical_preset_id, evaluate_ux_bundle,
    parse_matrix_spec, parse_scene_bundle,
};
use crate::security::MAX_SCAN_BYTES;
use std::collections::BTreeSet;

pub use png::{
    MAX_IMAGE_DIM, MAX_IMAGE_PIXELS, MAX_PNG_BYTES, RgbaImage, VisionError, decode_png,
    encode_png_rgba,
};

const MAX_VIEWPORTS: usize = 4;

/// Options governing screenshot-only and hybrid UX visual audits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VisualAuditOptions<'a> {
    pub profile: Option<&'a str>,
    pub hybrid_scene_json: Option<&'a str>,
    pub matrix_spec_json: Option<&'a str>,
    pub matrix_preset: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub curve_id: Option<&'a str>,
    pub curve_json: Option<&'a str>,
    pub barbaric: bool,
    pub json_output: bool,
}

fn parse_viewport_tier(raw: &str) -> Result<ViewportTier, VisionError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "phone" => Ok(ViewportTier::Phone),
        "tablet" => Ok(ViewportTier::Tablet),
        "desktop" => Ok(ViewportTier::Desktop),
        "ultrawide" => Ok(ViewportTier::Ultrawide),
        _ => Err(VisionError::InvalidViewportTier),
    }
}

fn validate_shots<'a>(
    screenshots: &'a [(&'a str, &'a [u8])],
) -> Result<Vec<(ViewportTier, &'a [u8])>, VisionError> {
    if screenshots.is_empty() || screenshots.len() > MAX_VIEWPORTS {
        return Err(VisionError::InvalidViewportTier);
    }
    let mut seen = BTreeSet::new();
    let mut parsed = Vec::with_capacity(screenshots.len());
    for &(tier_raw, bytes) in screenshots {
        let tier = parse_viewport_tier(tier_raw)?;
        if !seen.insert(tier) {
            return Err(VisionError::DuplicateViewportTier);
        }
        parsed.push((tier, bytes));
    }
    Ok(parsed)
}

fn build_screenshot_bundle(
    shots: &[(ViewportTier, &[u8])],
    profile: Option<&str>,
) -> Result<UxSceneBundle, VisionError> {
    let mut viewports = Vec::with_capacity(shots.len());
    for &(tier, bytes) in shots {
        let img = decode_png(bytes)?;
        let mut stats = pixel::analyze_pixel_field(&img);
        let nodes = xycut::segment_screenshot(&img);
        stats.halo_luma_sigma_max = nodes
            .iter()
            .filter_map(|n| n.halo_luma_sigma)
            .max_by(f64::total_cmp);
        viewports.push(ViewportSnapshot {
            tier,
            source: SceneSource::Screenshot,
            width: f64::from(img.width),
            height: f64::from(img.height),
            nodes,
            flows: Vec::new(),
            pixel_stats: Some(stats),
            pixel_capture: Some(super::ux_matrix::pixel_gate::PixelCaptureMeta {
                width: img.width,
                height: img.height,
                dpr: Some(1.0),
                full_page: false,
            }),
            coverage: None,
            pixel_provenance_verified: true,
        });
    }
    Ok(UxSceneBundle {
        scene_version: 1,
        profile: profile.map(str::to_string),
        scope: None,
        viewports,
    })
}

fn has_prestuffed_pixel_evidence(vp: &ViewportSnapshot) -> bool {
    matches!(vp.source, SceneSource::Hybrid | SceneSource::Screenshot)
        || vp.pixel_stats.is_some()
        || vp
            .nodes
            .iter()
            .any(|n| n.pixel_contrast.is_some() || n.halo_luma_sigma.is_some())
}

fn build_hybrid_bundle(
    shots: &[(ViewportTier, &[u8])],
    scene_json: &str,
    profile: Option<&str>,
) -> Result<UxSceneBundle, VisionError> {
    if scene_json.len() > MAX_SCAN_BYTES {
        return Err(VisionError::InputLimit);
    }
    let mut bundle = parse_scene_bundle(scene_json).map_err(|_| VisionError::InvalidSceneJson)?;
    if bundle.viewports.iter().any(has_prestuffed_pixel_evidence) {
        return Err(VisionError::InvalidSceneJson);
    }
    for &(tier, bytes) in shots {
        let vp = bundle
            .viewports
            .iter_mut()
            .find(|v| v.tier == tier)
            .ok_or(VisionError::MissingHybridViewport)?;
        let img = decode_png(bytes)?;
        let cap = PixelCaptureMeta {
            width: img.width,
            height: img.height,
            dpr: vp.pixel_capture.and_then(|c| c.dpr),
            full_page: vp.pixel_capture.is_some_and(|c| c.full_page),
        };
        vp.pixel_capture = Some(cap);
        if let Ok(dpr) = validate_viewport_pixels(vp.width, vp.height, &vp.nodes, cap) {
            let css_h = if cap.full_page {
                f64::from(img.height) / dpr
            } else {
                vp.height
            };
            let mut stats = pixel::analyze_pixel_field(&img);
            vp.source = SceneSource::Hybrid;
            stats.halo_luma_sigma_max =
                pixel::enrich_nodes_from_pixels(&mut vp.nodes, &img, (vp.width, css_h), dpr);
            vp.pixel_stats = Some(stats);
            vp.pixel_provenance_verified = true;
        }
    }
    if let Some(p) = profile {
        bundle.profile = Some(p.to_string());
    }
    Ok(bundle)
}

fn resolve_visual_curve(
    opts: &VisualAuditOptions<'_>,
) -> Result<Option<super::ux_matrix::UxManifold>, VisionError> {
    match (opts.curve_id, opts.curve_json) {
        (Some(_), Some(_)) => Err(VisionError::ProfileInvalid),
        (Some(id), None) => Ok(Some(
            super::ux_matrix::builtin_ux_manifold(id).ok_or(VisionError::ProfileInvalid)?,
        )),
        (None, Some(raw)) => Ok(Some(
            super::ux_matrix::parse_ux_manifold(raw).map_err(|_| VisionError::ProfileInvalid)?,
        )),
        (None, None) => Ok(None),
    }
}

/// Analyze 1..=4 PNG screenshots (and optional hybrid `UxSceneBundle` JSON) through
/// the pure `design.ux-matrix` scoring and rendering pipeline.
pub fn audit_ux_visual(
    screenshots: &[(&str, &[u8])],
    opts: VisualAuditOptions<'_>,
) -> Result<String, VisionError> {
    let shots = validate_shots(screenshots)?;
    let custom_spec = match (opts.matrix_spec_json, opts.matrix_preset) {
        (Some(_), Some(_)) => return Err(VisionError::ProfileInvalid),
        (Some(raw), None) => Some(parse_matrix_spec(raw).map_err(|_| VisionError::ProfileInvalid)?),
        (None, Some(raw)) => Some(
            canonical_preset_id(raw)
                .and_then(builtin_matrix_preset)
                .ok_or(VisionError::ProfileInvalid)?,
        ),
        (None, None) => None,
    };
    let scope_override = opts
        .scope
        .map(|raw| AnalysisScope::parse(raw).ok_or(VisionError::ProfileInvalid))
        .transpose()?;
    let bundle = match opts.hybrid_scene_json {
        Some(scene_json) => build_hybrid_bundle(&shots, scene_json, opts.profile)?,
        None => build_screenshot_bundle(&shots, opts.profile)?,
    };
    let curve = resolve_visual_curve(&opts)?;
    let eval_opts = BundleEvalOpts {
        custom_spec,
        scope_override,
        curve,
        hybrid_requested: opts.hybrid_scene_json.is_some(),
        barbaric: opts.barbaric,
        json_output: opts.json_output,
    };
    evaluate_ux_bundle(bundle, eval_opts).map_err(|_| VisionError::SerializeFailed)
}
