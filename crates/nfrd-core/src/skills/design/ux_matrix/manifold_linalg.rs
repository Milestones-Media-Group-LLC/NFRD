//! Pure 6x6 linear-algebra, barycentric hat-basis trajectory, and whitening math
//! backing `manifold.rs`.

#![forbid(unsafe_code)]

use super::fit::median_sorted;

pub const VIEWPORT_KNOTS_PX: [f64; 4] = [390.0, 768.0, 1440.0, 1920.0];

const MAD_FLOORS: [f64; 6] = [0.04, 0.04, 0.10, 0.03, 0.75, 0.25];
const AXIS_DEFAULTS: [f64; 6] = [0.45, 0.70, 0.40, 0.12, 4.0, 1.0];
const RIDGE_LAMBDA: f64 = 0.15;
const WINSOR_Z: f64 = 3.5;
const MAD_TO_SIGMA: f64 = 1.4826;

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

pub(super) fn eval_mu(b: &[[f64; 4]; 6], phi: [f64; 4]) -> [f64; 6] {
    let mut mu = [0.0; 6];
    for i in 0..6 {
        mu[i] = (0..4).map(|k| b[i][k] * phi[k]).sum();
    }
    mu
}

pub(super) fn cholesky_6(sigma: &[[f64; 6]; 6]) -> Result<[[f64; 6]; 6], &'static str> {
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

pub(super) fn solve_lower_6(l: &[[f64; 6]; 6], z: [f64; 6]) -> [f64; 6] {
    let mut u = [0.0f64; 6];
    for i in 0..6 {
        let sum: f64 = (0..i).map(|j| l[i][j] * u[j]).sum();
        u[i] = (z[i] - sum) / l[i][i];
    }
    u
}

pub(super) fn power_eigenvector_6(sigma: &[[f64; 6]; 6]) -> ([f64; 6], f64) {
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

pub(super) fn build_trajectory(samples: &[(f64, usize, [Option<f64>; 6])]) -> [[f64; 4]; 6] {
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

pub(super) fn build_mad_and_z(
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

pub(super) fn ridge_covariance_6(zs: &[[f64; 6]]) -> [[f64; 6]; 6] {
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
