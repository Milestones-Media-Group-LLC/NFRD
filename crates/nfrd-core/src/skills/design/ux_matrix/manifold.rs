//! Pure-Rust linear-algebra golden UX curve & manifold projection (`design.ux-matrix`).
//! Log-viewport barycentric trajectory `mu(w) = B * phi(ln w)`, median/MAD whitening,
//! 6x6 ridge-regularized Cholesky Mahalanobis distance, and non-compensatory hard gates.

#![forbid(unsafe_code)]

pub use super::manifold_linalg::VIEWPORT_KNOTS_PX;
pub use super::manifold_linalg::phi_basis;
use super::manifold_linalg::{
    build_mad_and_z, build_trajectory, cholesky_6, eval_mu, power_eigenvector_6,
    ridge_covariance_6, solve_lower_6,
};

use super::fit::{ProfileBands, score_ramp_down};
use super::geometry::{
    above_the_fold_whitespace, alignment_complexity, centroid_drift_x, mean_rhythm_residual,
};
use super::parse_scene_bundle;
use super::perception::max_type_clusters;
use super::scene::{ValidatedScene, ViewportSnapshot, validate_bundle};
use super::spec::{MAX_CALIBRATE_BUNDLES, valid_spec_id};
use crate::security::MAX_SCAN_BYTES;
use serde::{Deserialize, Serialize};

pub const MANIFOLD_VERSION: u32 = 1;
pub const CRAFT_AXES: [&str; 6] = [
    "whitespace",
    "align_complexity",
    "rhythm_residual",
    "centroid_drift",
    "type_clusters",
    "ergonomic_margin",
];
const TIER_NAMES: [&str; 4] = ["phone", "tablet", "desktop", "ultrawide"];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UxManifold {
    pub manifold_version: u32,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
    pub sample_bundles: usize,
    pub sample_viewports: usize,
    pub axes: [String; 6],
    pub viewport_knots_px: [f64; 4],
    pub trajectory_b: [[f64; 4]; 6],
    pub mad_scale: [f64; 6],
    pub chol_lower: [[f64; 6]; 6],
    pub principal_axis: [f64; 6],
    pub principal_eigenvalue: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ViewportCurveFit {
    pub viewport: &'static str,
    pub width: f64,
    pub mahalanobis_rms: f64,
    pub curve_score_bps: i16,
    pub target: [f64; 6],
    pub whitened_residual: [f64; 6],
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ManifoldProjection {
    pub manifold_id: String,
    pub manifold_version: u32,
    pub config_digest: String,
    pub viewport_knots_px: [f64; 4],
    pub hard_gate_passed: bool,
    pub normative_status: &'static str,
    pub conformity_status: &'static str,
    pub rms_distance: f64,
    pub max_viewport_distance: f64,
    pub worst_viewport: &'static str,
    pub overall_distance: f64,
    pub overall_score_bps: i16,
    pub mean_residual: [f64; 6],
    pub viewports: Vec<ViewportCurveFit>,
}

fn extract_craft_raw(vp: &ViewportSnapshot, touch_floor: f64) -> [Option<f64>; 6] {
    let ergo = if vp.tier.is_mobile() && touch_floor > 0.0 {
        vp.nodes
            .iter()
            .filter(|n| {
                !n.is_sr_only()
                    && (n.interactive || n.role.is_interactive_role())
                    && n.rect.is_visible()
            })
            .map(|n| n.rect.w.min(n.rect.h))
            .min_by(f64::total_cmp)
            .map(|dim| (dim / touch_floor).clamp(0.25, 3.0))
    } else {
        None
    };
    [
        above_the_fold_whitespace(vp),
        alignment_complexity(vp),
        mean_rhythm_residual(vp),
        centroid_drift_x(vp),
        max_type_clusters(&vp.nodes),
        ergo,
    ]
}

fn valid_chol_lower(l: &[[f64; 6]; 6]) -> bool {
    (0..6).all(|i| {
        let diag = l[i][i].is_finite() && l[i][i] > 1e-6;
        let low = (0..i).all(|j| l[i][j].is_finite());
        let up = ((i + 1)..6).all(|j| l[i][j].is_finite() && l[i][j].abs() <= 1e-9);
        diag && low && up
    })
}

fn validate_manifold_matrix(m: &UxManifold) -> bool {
    let knots_ok = m
        .viewport_knots_px
        .iter()
        .all(|k| k.is_finite() && *k > 0.0)
        && m.viewport_knots_px.windows(2).all(|p| p[0] < p[1]);
    let traj_ok = m.trajectory_b.iter().flatten().all(|v| v.is_finite());
    let mad_ok = m.mad_scale.iter().all(|v| v.is_finite() && *v > 1e-6);
    knots_ok && traj_ok && mad_ok && valid_chol_lower(&m.chol_lower)
}

fn validate_manifold(m: &UxManifold) -> Result<(), &'static str> {
    let header_ok = m.manifold_version == MANIFOLD_VERSION
        && valid_spec_id(&m.id)
        && m.sample_bundles > 0
        && m.sample_viewports > 0
        && m.principal_eigenvalue.is_finite()
        && m.principal_axis.iter().all(|v| v.is_finite());
    if header_ok && validate_manifold_matrix(m) {
        Ok(())
    } else {
        Err("invalid_manifold")
    }
}

fn fmt_canon_f64(out: &mut String, v: f64) {
    use std::fmt::Write as _;
    let clean = if v.abs() < 1e-11 { 0.0 } else { v };
    let _ = write!(out, "{clean:.8},");
}

/// Deterministic SHA-256 configuration digest over a `UxManifold`'s identity and parameters.
pub fn manifold_config_digest(m: &UxManifold) -> String {
    use std::fmt::Write as _;
    let mut buf = String::new();
    let _ = write!(
        buf,
        "v={};id={};axes={};knots=",
        m.manifold_version,
        m.id,
        m.axes.join(",")
    );
    for &k in &m.viewport_knots_px {
        fmt_canon_f64(&mut buf, k);
    }
    buf.push_str(";b=");
    for &v in m.trajectory_b.iter().flatten() {
        fmt_canon_f64(&mut buf, v);
    }
    buf.push_str(";mad=");
    for &v in &m.mad_scale {
        fmt_canon_f64(&mut buf, v);
    }
    buf.push_str(";chol=");
    for &v in m.chol_lower.iter().flatten() {
        fmt_canon_f64(&mut buf, v);
    }
    crate::hash::sha256_hex(buf.as_bytes())
}

/// Parse and strictly validate a serialized `UxManifold` JSON payload.
pub fn parse_ux_manifold(json: &str) -> Result<UxManifold, &'static str> {
    if json.len() > MAX_SCAN_BYTES {
        return Err("input_limit");
    }
    let mut m: UxManifold = serde_json::from_str(json).map_err(|_| "invalid_json")?;
    validate_manifold(&m)?;
    let expected = manifold_config_digest(&m);
    if let Some(ref got) = m.config_digest {
        if got != &expected {
            return Err("invalid_manifold");
        }
    } else {
        m.config_digest = Some(expected);
    }
    Ok(m)
}

/// Distill a pure-Rust `UxManifold` curve from 1..=32 validated `UxSceneBundle` payloads.
pub fn distill_ux_manifold(id: &str, scene_jsons: &[&str]) -> Result<UxManifold, &'static str> {
    if !valid_spec_id(id) {
        return Err("invalid_spec_id");
    }
    if scene_jsons.is_empty() || scene_jsons.len() > MAX_CALIBRATE_BUNDLES {
        return Err("invalid_bundle_count");
    }
    let mut samples = Vec::new();
    for raw in scene_jsons {
        if raw.len() > MAX_SCAN_BYTES {
            return Err("input_limit");
        }
        let sc = parse_scene_bundle(raw)
            .and_then(validate_bundle)
            .map_err(|e| e.reason)?;
        super::golden::validate_complete_calibration_scene(&sc)?;
        let tf = super::fit::profile_bands(sc.profile).touch_floor;
        for vp in &sc.viewports {
            samples.push((vp.width, vp.tier.column_idx(), extract_craft_raw(vp, tf)));
        }
    }
    if samples.is_empty() {
        return Err("empty_viewports");
    }
    let trajectory_b = build_trajectory(&samples);
    let (mad_scale, zs) = build_mad_and_z(&samples, &trajectory_b);
    let sigma = ridge_covariance_6(&zs);
    let chol_lower = cholesky_6(&sigma)?;
    let (principal_axis, principal_eigenvalue) = power_eigenvector_6(&sigma);
    let mut m = UxManifold {
        manifold_version: MANIFOLD_VERSION,
        id: id.to_string(),
        config_digest: None,
        sample_bundles: scene_jsons.len(),
        sample_viewports: samples.len(),
        axes: CRAFT_AXES.map(str::to_string),
        viewport_knots_px: VIEWPORT_KNOTS_PX,
        trajectory_b,
        mad_scale,
        chol_lower,
        principal_axis,
        principal_eigenvalue,
    };
    validate_manifold(&m)?;
    m.config_digest = Some(manifold_config_digest(&m));
    Ok(m)
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn project_viewport(
    vp: &ViewportSnapshot,
    touch_floor: f64,
    manifold: &UxManifold,
) -> (ViewportCurveFit, [f64; 6], f64) {
    let mu = eval_mu(&manifold.trajectory_b, phi_basis(vp.width));
    let raw = extract_craft_raw(vp, touch_floor);
    let mut z = [0.0f64; 6];
    for i in 0..6 {
        z[i] = raw[i].map_or(0.0, |v| (v - mu[i]) / manifold.mad_scale[i]);
    }
    let u = solve_lower_6(&manifold.chol_lower, z);
    let d_m = (u.iter().map(|x| x * x).sum::<f64>() / 6.0).sqrt();
    let fit = ViewportCurveFit {
        viewport: TIER_NAMES[vp.tier.column_idx()],
        width: vp.width,
        mahalanobis_rms: round3(d_m),
        curve_score_bps: score_ramp_down(d_m, 0.0, 1.85, 3.50),
        target: mu.map(round3),
        whitened_residual: z.map(|x| (x * 100.0).round() / 100.0),
    };
    (fit, z, d_m)
}

/// Project a validated multi-viewport scene onto a `UxManifold` using Cholesky whitening.
pub(super) fn project_scene_onto_manifold(
    scene: &ValidatedScene,
    bands: ProfileBands,
    manifold: &UxManifold,
    min_hard: Option<i16>,
    has_normative_high: bool,
) -> ManifoldProjection {
    let mut viewports = Vec::with_capacity(scene.viewports.len());
    let (mut res_sum, mut d_sq_sum) = ([0.0f64; 6], 0.0f64);
    let (mut max_d, mut worst_vp, mut min_vp_score) = (0.0f64, "none", 1000i16);
    for vp in &scene.viewports {
        let (fit, z, d_m) = project_viewport(vp, bands.touch_floor, manifold);
        for i in 0..6 {
            res_sum[i] += z[i];
        }
        d_sq_sum += d_m * d_m;
        if d_m >= max_d || worst_vp == "none" {
            max_d = d_m;
            worst_vp = fit.viewport;
        }
        min_vp_score = min_vp_score.min(fit.curve_score_bps);
        viewports.push(fit);
    }
    let n = viewports.len().max(1) as f64;
    let rms_d = (d_sq_sum / n).sqrt();
    let overall_d = 0.5 * rms_d + 0.5 * max_d;
    let raw_score = score_ramp_down(overall_d, 0.0, 1.85, 3.50);
    let overall_score_bps = if min_vp_score < 0 {
        raw_score.min(min_vp_score)
    } else {
        raw_score
    };
    let conformity_status = if overall_score_bps < 0 {
        "off_curve"
    } else if overall_score_bps >= 350 {
        "on_curve"
    } else {
        "drifting"
    };
    ManifoldProjection {
        manifold_id: manifold.id.clone(),
        manifold_version: manifold.manifold_version,
        config_digest: manifold
            .config_digest
            .clone()
            .unwrap_or_else(|| manifold_config_digest(manifold)),
        viewport_knots_px: manifold.viewport_knots_px,
        hard_gate_passed: min_hard.is_none_or(|h| h >= 0),
        normative_status: if has_normative_high { "fail" } else { "pass" },
        conformity_status,
        rms_distance: round3(rms_d),
        max_viewport_distance: round3(max_d),
        worst_viewport: worst_vp,
        overall_distance: round3(overall_d),
        overall_score_bps,
        mean_residual: res_sum.map(|x| ((x / n) * 100.0).round() / 100.0),
        viewports,
    }
}

/// Return a compiled reference `UxManifold` preset (currently `"golden-30"`).
pub fn builtin_ux_manifold(id: &str) -> Option<UxManifold> {
    match id.trim().to_ascii_lowercase().as_str() {
        "golden-30" => parse_ux_manifold(include_str!("golden_30_manifold.json")).ok(),
        _ => None,
    }
}

pub(super) fn write_curve_tsv(out: &mut String, c: &ManifoldProjection) {
    use std::fmt::Write as _;
    let pairs: String = CRAFT_AXES
        .iter()
        .zip(c.mean_residual)
        .map(|(axis, val)| format!("{axis}={val:+.2}"))
        .collect::<Vec<_>>()
        .join(",");
    let gate = if c.hard_gate_passed { "pass" } else { "fail" };
    let _ = writeln!(
        out,
        "curve_id: {}\ncurve_digest: {}\ncurve_distance: {:.3}\ncurve_rms_distance: {:.3}\ncurve_worst_viewport: {} ({:.3})\ncurve_score: {}\ncurve_hard_gate: {gate}\ncurve_normative: {}\ncurve_conformity: {}\ncurve_residuals: {pairs}",
        c.manifold_id,
        &c.config_digest[..12],
        c.overall_distance,
        c.rms_distance,
        c.worst_viewport,
        c.max_viewport_distance,
        super::fit::format_bps(Some(c.overall_score_bps)),
        c.normative_status,
        c.conformity_status
    );
}

pub(super) fn curve_to_json(c: &ManifoldProjection) -> serde_json::Value {
    let mut res = serde_json::Map::new();
    for (axis, val) in CRAFT_AXES.iter().zip(c.mean_residual) {
        res.insert((*axis).into(), serde_json::json!(val));
    }
    let vps: Vec<serde_json::Value> = c
        .viewports
        .iter()
        .map(|v| {
            serde_json::json!({
                "viewport": v.viewport,
                "width": v.width,
                "distance": v.mahalanobis_rms,
                "score": super::fit::bps_json(Some(v.curve_score_bps)),
                "target": v.target,
                "residuals": v.whitened_residual,
            })
        })
        .collect();
    serde_json::json!({
        "id": c.manifold_id,
        "manifold_version": c.manifold_version,
        "config_digest": c.config_digest,
        "viewport_knots_px": c.viewport_knots_px,
        "distance": c.overall_distance,
        "rms_distance": c.rms_distance,
        "max_viewport_distance": c.max_viewport_distance,
        "worst_viewport": c.worst_viewport,
        "score": super::fit::bps_json(Some(c.overall_score_bps)),
        "hard_gate_passed": c.hard_gate_passed,
        "normative_status": c.normative_status,
        "conformity_status": c.conformity_status,
        "residuals": res,
        "viewports": vps,
    })
}
