//! Pure-Rust linear-algebra golden UX curve & manifold projection (`design.ux-matrix`).
//! Log-viewport barycentric trajectory `mu(w) = B * phi(ln w)`, median/MAD whitening,
//! 6x6 ridge-regularized Cholesky Mahalanobis distance, and non-compensatory hard gates.

#![forbid(unsafe_code)]

use super::fit::{ProfileBands, median_sorted, score_ramp_down};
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
pub const VIEWPORT_KNOTS_PX: [f64; 4] = [390.0, 768.0, 1440.0, 1920.0];

const MAD_FLOORS: [f64; 6] = [0.04, 0.04, 0.10, 0.03, 0.75, 0.25];
const AXIS_DEFAULTS: [f64; 6] = [0.45, 0.70, 0.40, 0.12, 4.0, 1.0];
const RIDGE_LAMBDA: f64 = 0.15;
const WINSOR_Z: f64 = 3.5;
const MAD_TO_SIGMA: f64 = 1.4826;
const TIER_NAMES: [&str; 4] = ["phone", "tablet", "desktop", "ultrawide"];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UxManifold {
    pub manifold_version: u32,
    pub id: String,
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
    pub whitened_residual: [f64; 6],
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ManifoldProjection {
    pub manifold_id: String,
    pub hard_gate_passed: bool,
    pub overall_distance: f64,
    pub overall_score_bps: i16,
    pub mean_residual: [f64; 6],
    pub viewports: Vec<ViewportCurveFit>,
}

/// Piecewise-linear barycentric hat basis `phi(ln w)` summing to `1.0`.
pub fn phi_basis(width_px: f64) -> [f64; 4] {
    let knots = VIEWPORT_KNOTS_PX.map(f64::ln);
    let lw = width_px.max(1.0).ln().clamp(knots[0], knots[3]);
    let mut phi = [0.0; 4];
    for k in 0..3 {
        if lw <= knots[k + 1] || k == 2 {
            let t = ((lw - knots[k]) / (knots[k + 1] - knots[k])).clamp(0.0, 1.0);
            phi[k] = 1.0 - t;
            phi[k + 1] = t;
            return phi;
        }
    }
    phi
}

fn eval_mu(b: &[[f64; 4]; 6], phi: [f64; 4]) -> [f64; 6] {
    let mut mu = [0.0; 6];
    for i in 0..6 {
        mu[i] = (0..4).map(|k| b[i][k] * phi[k]).sum();
    }
    mu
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

fn cholesky_6(sigma: &[[f64; 6]; 6]) -> Result<[[f64; 6]; 6], &'static str> {
    let mut l = [[0.0f64; 6]; 6];
    for i in 0..6 {
        for j in 0..=i {
            let mut sum = sigma[i][j];
            for k in 0..j {
                sum -= l[i][k] * l[j][k];
            }
            if i == j {
                if !sum.is_finite() || sum <= 1e-12 {
                    return Err("non_spd_covariance");
                }
                l[i][j] = sum.sqrt();
            } else {
                l[i][j] = sum / l[j][j];
            }
        }
    }
    Ok(l)
}

fn solve_lower_6(l: &[[f64; 6]; 6], z: [f64; 6]) -> [f64; 6] {
    let mut u = [0.0f64; 6];
    for i in 0..6 {
        let sum: f64 = (0..i).map(|j| l[i][j] * u[j]).sum();
        u[i] = (z[i] - sum) / l[i][i];
    }
    u
}

fn power_eigenvector_6(sigma: &[[f64; 6]; 6]) -> ([f64; 6], f64) {
    let inv_norm = (1.0f64 / 6.0).sqrt();
    let mut v = [inv_norm; 6];
    for _ in 0..64 {
        let mut w = [0.0f64; 6];
        for i in 0..6 {
            w[i] = (0..6).map(|j| sigma[i][j] * v[j]).sum();
        }
        let norm = w.iter().map(|x| x * x).sum::<f64>().sqrt();
        if norm <= 1e-12 {
            break;
        }
        for i in 0..6 {
            v[i] = w[i] / norm;
        }
    }
    if v.iter().find(|x| x.abs() > 1e-9).is_some_and(|x| *x < 0.0) {
        for x in &mut v {
            *x = -*x;
        }
    }
    let lam = (0..6)
        .map(|i| v[i] * (0..6).map(|j| sigma[i][j] * v[j]).sum::<f64>())
        .sum();
    (v, lam)
}

fn build_trajectory(samples: &[(f64, usize, [Option<f64>; 6])]) -> [[f64; 4]; 6] {
    let mut b = [[0.0f64; 4]; 6];
    for i in 0..6 {
        let mut all: Vec<f64> = samples.iter().filter_map(|(_, _, r)| r[i]).collect();
        let fallback = if all.is_empty() {
            AXIS_DEFAULTS[i]
        } else {
            median_sorted(&mut all)
        };
        for (k, slot) in b[i].iter_mut().enumerate() {
            let mut bucket: Vec<f64> = samples
                .iter()
                .filter(|(_, tier_idx, _)| *tier_idx == k)
                .filter_map(|(_, _, r)| r[i])
                .collect();
            *slot = if bucket.is_empty() {
                fallback
            } else {
                median_sorted(&mut bucket)
            };
        }
    }
    b
}

fn build_mad_and_z(
    samples: &[(f64, usize, [Option<f64>; 6])],
    b: &[[f64; 4]; 6],
) -> ([f64; 6], Vec<[f64; 6]>) {
    let errs: Vec<[f64; 6]> = samples
        .iter()
        .map(|(w, _, raw)| {
            let mu = eval_mu(b, phi_basis(*w));
            let mut e = [0.0f64; 6];
            for i in 0..6 {
                e[i] = raw[i].map_or(0.0, |v| v - mu[i]);
            }
            e
        })
        .collect();
    let mut scale = MAD_FLOORS;
    for i in 0..6 {
        let mut abs_e: Vec<f64> = errs.iter().map(|e| e[i].abs()).collect();
        if !abs_e.is_empty() {
            scale[i] = (MAD_TO_SIGMA * median_sorted(&mut abs_e)).max(MAD_FLOORS[i]);
        }
    }
    let zs = errs
        .into_iter()
        .map(|e| {
            let mut z = [0.0f64; 6];
            for i in 0..6 {
                z[i] = (e[i] / scale[i]).clamp(-WINSOR_Z, WINSOR_Z);
            }
            z
        })
        .collect();
    (scale, zs)
}

fn ridge_covariance_6(zs: &[[f64; 6]]) -> [[f64; 6]; 6] {
    let mut sigma = [[0.0f64; 6]; 6];
    let denom = zs.len().saturating_sub(1).max(1) as f64;
    for i in 0..6 {
        for j in 0..6 {
            let cov: f64 = if zs.len() <= 1 {
                0.0
            } else {
                zs.iter().map(|z| z[i] * z[j]).sum::<f64>() / denom
            };
            let diag = if i == j { RIDGE_LAMBDA } else { 0.0 };
            sigma[i][j] = (1.0 - RIDGE_LAMBDA) * cov + diag;
        }
    }
    sigma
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

/// Parse and strictly validate a serialized `UxManifold` JSON payload.
pub fn parse_ux_manifold(json: &str) -> Result<UxManifold, &'static str> {
    if json.len() > MAX_SCAN_BYTES {
        return Err("input_limit");
    }
    let m: UxManifold = serde_json::from_str(json).map_err(|_| "invalid_json")?;
    validate_manifold(&m)?;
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
    let m = UxManifold {
        manifold_version: MANIFOLD_VERSION,
        id: id.to_string(),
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
    Ok(m)
}

/// Project a validated multi-viewport scene onto a `UxManifold` using Cholesky whitening.
pub(super) fn project_scene_onto_manifold(
    scene: &ValidatedScene,
    bands: ProfileBands,
    manifold: &UxManifold,
    min_hard: Option<i16>,
) -> ManifoldProjection {
    let mut viewports = Vec::with_capacity(scene.viewports.len());
    let mut res_sum = [0.0f64; 6];
    let mut d_sq_sum = 0.0f64;
    for vp in &scene.viewports {
        let mu = eval_mu(&manifold.trajectory_b, phi_basis(vp.width));
        let raw = extract_craft_raw(vp, bands.touch_floor);
        let mut z = [0.0f64; 6];
        for i in 0..6 {
            z[i] = raw[i].map_or(0.0, |v| (v - mu[i]) / manifold.mad_scale[i]);
            res_sum[i] += z[i];
        }
        let u = solve_lower_6(&manifold.chol_lower, z);
        let d_m = (u.iter().map(|x| x * x).sum::<f64>() / 6.0).sqrt();
        d_sq_sum += d_m * d_m;
        viewports.push(ViewportCurveFit {
            viewport: TIER_NAMES[vp.tier.column_idx()],
            width: vp.width,
            mahalanobis_rms: (d_m * 1000.0).round() / 1000.0,
            curve_score_bps: score_ramp_down(d_m, 1.0, 2.0, 3.5),
            whitened_residual: z.map(|x| (x * 100.0).round() / 100.0),
        });
    }
    let n = viewports.len().max(1) as f64;
    let overall_d = (d_sq_sum / n).sqrt();
    ManifoldProjection {
        manifold_id: manifold.id.clone(),
        hard_gate_passed: min_hard.is_none_or(|h| h >= 0),
        overall_distance: (overall_d * 1000.0).round() / 1000.0,
        overall_score_bps: score_ramp_down(overall_d, 1.0, 2.0, 3.5),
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
        "curve_id: {}\ncurve_distance: {:.3}\ncurve_score: {}\ncurve_hard_gate: {gate}\ncurve_residuals: {pairs}",
        c.manifold_id,
        c.overall_distance,
        super::fit::format_bps(Some(c.overall_score_bps))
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
                "residuals": v.whitened_residual,
            })
        })
        .collect();
    serde_json::json!({
        "id": c.manifold_id,
        "distance": c.overall_distance,
        "score": super::fit::bps_json(Some(c.overall_score_bps)),
        "hard_gate_passed": c.hard_gate_passed,
        "residuals": res,
        "viewports": vps,
    })
}
