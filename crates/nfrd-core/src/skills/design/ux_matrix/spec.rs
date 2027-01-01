//! Declarative `MatrixSpec` contract, built-in design-system / accessibility presets,
//! and deterministic golden-example calibration (`nfrd ux-calibrate`).

#![forbid(unsafe_code)]

use super::super::color::{parse_color_expr, wcag_contrast_ratio};
use super::fit::{ProfileBands, band};
use super::geometry::{above_the_fold_whitespace, alignment_complexity, centroid_drift_x};
use super::parse_scene_bundle;
use super::scene::{SceneNode, ViewportSnapshot, validate_bundle};
use crate::security::MAX_SCAN_BYTES;
use serde::{Deserialize, Serialize};

pub const MATRIX_SPEC_VERSION: u32 = 1;
pub const MAX_CALIBRATE_BUNDLES: usize = 32;

const PRESET_IDS: [&str; 7] = [
    "material-3",
    "apple-hig",
    "wcag-2.2-aa",
    "wcag-2.2-aaa",
    "editorial-craft",
    "strict-wcag",
    "golden-30",
];
const DEFAULT_WS: [f64; 6] = [0.10, 0.20, 0.26, 0.52, 0.68, 0.84];

const fn default_true() -> bool {
    true
}

/// Declarative, versioned band calibration for `design.ux-matrix`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixSpec {
    pub spec_version: u32,
    pub id: String,
    #[serde(default)]
    pub clause_prefix: String,
    pub whitespace: [f64; 6],
    pub align_pass: f64,
    pub align_fail: f64,
    pub contrast_floor: f64,
    pub touch_floor: f64,
    pub balance_pass: f64,
    #[serde(default = "default_true")]
    pub anti_halation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_scale_max: Option<u8>,
}

impl MatrixSpec {
    pub(super) fn to_profile_bands(&self) -> ProfileBands {
        ProfileBands {
            whitespace: band(self.whitespace),
            align_pass: self.align_pass,
            align_fail: self.align_fail,
            contrast_floor: self.contrast_floor,
            touch_floor: self.touch_floor,
            balance_pass: self.balance_pass,
            anti_halation: self.anti_halation,
            type_scale_max: self.type_scale_max.unwrap_or(6),
        }
    }
}

pub(in crate::skills::design) fn canonical_preset_id(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    PRESET_IDS.into_iter().find(|id| *id == lower)
}

struct PresetRow {
    id: &'static str,
    prefix: &'static str,
    ws: [f64; 6],
    align: (f64, f64),
    contrast: f64,
    touch: f64,
    balance: f64,
    anti_halation: bool,
    type_scale_max: Option<u8>,
}

const fn preset(
    id: &'static str,
    prefix: &'static str,
    ws: [f64; 6],
    align: (f64, f64),
    meta: (f64, f64, f64, bool, Option<u8>),
) -> PresetRow {
    PresetRow {
        id,
        prefix,
        ws,
        align,
        contrast: meta.0,
        touch: meta.1,
        balance: meta.2,
        anti_halation: meta.3,
        type_scale_max: meta.4,
    }
}

const PRESETS: [PresetRow; 7] = [
    preset(
        "material-3",
        "M3",
        [0.10, 0.20, 0.26, 0.52, 0.68, 0.84],
        (0.60, 0.88),
        (4.5, 48.0, 0.18, true, None),
    ),
    preset(
        "apple-hig",
        "HIG",
        [0.14, 0.24, 0.30, 0.58, 0.74, 0.88],
        (0.68, 0.92),
        (4.5, 44.0, 0.18, true, None),
    ),
    preset(
        "wcag-2.2-aa",
        "WCAG-AA",
        [0.06, 0.12, 0.18, 0.56, 0.76, 0.90],
        (0.75, 0.95),
        (4.5, 24.0, 0.25, false, None),
    ),
    preset(
        "wcag-2.2-aaa",
        "WCAG-AAA",
        [0.10, 0.20, 0.26, 0.54, 0.72, 0.88],
        (0.70, 0.92),
        (7.0, 44.0, 0.20, false, None),
    ),
    preset(
        "editorial-craft",
        "CRAFT",
        [0.14, 0.24, 0.32, 0.64, 0.80, 0.92],
        (0.78, 0.96),
        (4.5, 24.0, 0.22, true, Some(7)),
    ),
    preset(
        "strict-wcag",
        "STRICT-WCAG",
        [0.10, 0.20, 0.26, 0.54, 0.72, 0.88],
        (0.70, 0.92),
        (7.0, 44.0, 0.20, false, Some(6)),
    ),
    preset(
        "golden-30",
        "GOLDEN30",
        [0.013, 0.093, 0.369, 0.806, 0.908, 0.988],
        (0.832, 1.032),
        (4.795, 24.0, 0.113, true, Some(7)),
    ),
];

/// Return one of the compiled design-system / accessibility `MatrixSpec` presets.
pub fn builtin_matrix_preset(id: &str) -> Option<MatrixSpec> {
    let row = PRESETS.iter().find(|r| r.id == id)?;
    Some(MatrixSpec {
        spec_version: MATRIX_SPEC_VERSION,
        id: row.id.into(),
        clause_prefix: row.prefix.into(),
        whitespace: row.ws,
        align_pass: row.align.0,
        align_fail: row.align.1,
        contrast_floor: row.contrast,
        touch_floor: row.touch,
        balance_pass: row.balance,
        anti_halation: row.anti_halation,
        type_scale_max: row.type_scale_max,
    })
}

pub(super) fn valid_spec_id(id: &str) -> bool {
    let b = id.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_')
        })
}

fn valid_clause_prefix(prefix: &str) -> bool {
    prefix.len() <= 24
        && prefix.bytes().all(|c| {
            c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_')
        })
}

fn valid_whitespace(w: [f64; 6]) -> bool {
    w.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v))
        && w.windows(2).all(|p| p[0] <= p[1])
        && w[5] > w[0]
}

fn finite_between(v: f64, lo: f64, hi: f64) -> bool {
    v.is_finite() && (lo..=hi).contains(&v)
}

fn validate_spec(spec: &MatrixSpec) -> Result<(), &'static str> {
    let checks = [
        (
            spec.spec_version == MATRIX_SPEC_VERSION,
            "unsupported_spec_version",
        ),
        (valid_spec_id(&spec.id), "invalid_spec_id"),
        (
            valid_clause_prefix(&spec.clause_prefix),
            "invalid_clause_prefix",
        ),
        (valid_whitespace(spec.whitespace), "invalid_whitespace_band"),
        (
            finite_between(spec.align_pass, 0.0, 1.0) && spec.align_pass > 0.0,
            "invalid_alignment_band",
        ),
        (
            finite_between(spec.align_fail, spec.align_pass, 1.5)
                && spec.align_fail > spec.align_pass,
            "invalid_alignment_band",
        ),
        (
            finite_between(spec.contrast_floor, 1.0, 21.0),
            "invalid_contrast_floor",
        ),
        (
            finite_between(spec.touch_floor, 16.0, 96.0),
            "invalid_touch_floor",
        ),
        (
            finite_between(spec.balance_pass, 0.0, 0.5) && spec.balance_pass > 0.0,
            "invalid_balance_pass",
        ),
        (
            spec.type_scale_max.is_none_or(|n| (2..=16).contains(&n)),
            "invalid_type_scale_max",
        ),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        Some((_, err)) => Err(err),
        None => Ok(()),
    }
}

/// Parse and strictly validate a declarative `MatrixSpec` JSON payload.
pub fn parse_matrix_spec(json: &str) -> Result<MatrixSpec, &'static str> {
    if json.len() > MAX_SCAN_BYTES {
        return Err("input_limit");
    }
    let spec: MatrixSpec = serde_json::from_str(json).map_err(|_| "invalid_json")?;
    validate_spec(&spec)?;
    Ok(spec)
}

#[derive(Default)]
struct CalibrationSamples {
    whitespace: Vec<f64>,
    align: Vec<f64>,
    drift: Vec<f64>,
    contrast: Vec<f64>,
    touch: Vec<f64>,
}

fn node_contrast(node: &SceneNode) -> Option<f64> {
    if let Some(rc) = node.rendered_contrast {
        return Some(rc);
    }
    let (fg_s, bg_s) = (node.fg.as_deref()?, node.bg.as_deref()?);
    let (fg, bg) = (parse_color_expr(fg_s)?, parse_color_expr(bg_s)?);
    wcag_contrast_ratio(fg, bg)
}

fn push_viewport_samples(samples: &mut CalibrationSamples, vp: &ViewportSnapshot) {
    if let Some(ws) = above_the_fold_whitespace(vp) {
        samples.whitespace.push(ws);
    }
    if let Some(a) = alignment_complexity(vp) {
        samples.align.push(a);
    }
    if let Some(d) = centroid_drift_x(vp) {
        samples.drift.push(d);
    }
    for n in vp.nodes.iter().filter(|n| !n.is_sr_only()) {
        if let Some(c) = node_contrast(n) {
            samples.contrast.push(c);
        }
        if vp.tier.is_mobile()
            && (n.interactive || n.role.is_interactive_role())
            && n.rect.is_visible()
        {
            samples.touch.push(n.rect.w.min(n.rect.h));
        }
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn quantile_sorted(sorted: &[f64], q: f64) -> f64 {
    let pos = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    sorted[lo] * (1.0 - (pos - lo as f64)) + sorted[hi] * (pos - lo as f64)
}

fn derive_whitespace(ws: &mut [f64]) -> [f64; 6] {
    if ws.is_empty() {
        return DEFAULT_WS;
    }
    ws.sort_by(f64::total_cmp);
    let q25 = quantile_sorted(ws, 0.25);
    let q75 = quantile_sorted(ws, 0.75);
    let sweet_lo = (q25 - 0.04).clamp(0.06, 0.80);
    let sweet_hi = (q75 + 0.04).clamp(sweet_lo + 0.06, 0.90);
    let pass_lo = (sweet_lo - 0.06).clamp(0.02, sweet_lo);
    let fail_lo = (pass_lo - 0.08).clamp(0.0, pass_lo);
    let pass_hi = (sweet_hi + 0.10).clamp(sweet_hi, 0.96);
    let fail_hi = (pass_hi + 0.08).clamp(pass_hi, 1.0);
    [fail_lo, pass_lo, sweet_lo, sweet_hi, pass_hi, fail_hi].map(round3)
}

fn derive_spec(id: &str, mut s: CalibrationSamples) -> MatrixSpec {
    let whitespace = derive_whitespace(&mut s.whitespace);
    let (align_pass, align_fail) = match s.align.into_iter().max_by(f64::total_cmp) {
        Some(max_a) => {
            let pass = round3((max_a + 0.06).clamp(0.45, 1.0));
            let fail = round3((pass + 0.20).clamp(pass + 0.05, 1.5));
            (pass, fail)
        }
        None => (0.65, 0.90),
    };
    let balance_pass = match s.drift.into_iter().max_by(f64::total_cmp) {
        Some(max_d) => round3((max_d + 0.05).clamp(0.10, 0.50)),
        None => 0.18,
    };
    let contrast_floor = match s.contrast.into_iter().min_by(f64::total_cmp) {
        Some(min_c) => round3(min_c.clamp(3.0, 7.0)),
        None => 7.0,
    };
    let touch_floor = match s.touch.into_iter().min_by(f64::total_cmp) {
        Some(min_t) => round3(min_t.clamp(24.0, 48.0)),
        None => 44.0,
    };
    MatrixSpec {
        spec_version: MATRIX_SPEC_VERSION,
        id: id.to_string(),
        clause_prefix: String::new(),
        whitespace,
        align_pass,
        align_fail,
        contrast_floor,
        touch_floor,
        balance_pass,
        anti_halation: true,
        type_scale_max: None,
    }
}

fn derive_whitespace_large(ws: &mut [f64]) -> [f64; 6] {
    if ws.is_empty() {
        return DEFAULT_WS;
    }
    ws.sort_by(f64::total_cmp);
    let p10 = quantile_sorted(ws, 0.10);
    let p25 = quantile_sorted(ws, 0.25);
    let p75 = quantile_sorted(ws, 0.75);
    let p90 = quantile_sorted(ws, 0.90);
    let pass_lo = p10.clamp(0.02, 0.75);
    let fail_lo = (pass_lo - 0.08).clamp(0.0, pass_lo);
    let sweet_lo = p25.clamp(pass_lo, 0.80);
    let sweet_hi = p75.clamp(sweet_lo + 0.04, 0.90);
    let pass_hi = p90.clamp(sweet_hi, 0.96);
    let fail_hi = (pass_hi + 0.08).clamp(pass_hi, 1.0);
    [fail_lo, pass_lo, sweet_lo, sweet_hi, pass_hi, fail_hi].map(round3)
}

fn derive_spec_large(id: &str, mut s: CalibrationSamples) -> MatrixSpec {
    let q_or = |v: &mut Vec<f64>, q: f64| -> Option<f64> {
        (!v.is_empty()).then(|| {
            v.sort_by(f64::total_cmp);
            quantile_sorted(v, q)
        })
    };
    let whitespace = derive_whitespace_large(&mut s.whitespace);
    let align_pass = q_or(&mut s.align, 0.90).map_or(0.65, |a| round3((a + 0.06).clamp(0.45, 1.0)));
    let align_fail = round3((align_pass + 0.20).clamp(align_pass + 0.05, 1.5));
    let balance_pass =
        q_or(&mut s.drift, 0.90).map_or(0.18, |d| round3((d + 0.05).clamp(0.10, 0.50)));
    let contrast_floor = q_or(&mut s.contrast, 0.10).map_or(4.5, |c| round3(c.clamp(4.5, 7.0)));
    let touch_floor = q_or(&mut s.touch, 0.10).map_or(24.0, |t| round3(t.clamp(24.0, 48.0)));
    MatrixSpec {
        spec_version: MATRIX_SPEC_VERSION,
        id: id.to_string(),
        clause_prefix: String::new(),
        whitespace,
        align_pass,
        align_fail,
        contrast_floor,
        touch_floor,
        balance_pass,
        anti_halation: true,
        type_scale_max: None,
    }
}

/// Derive a deterministic, validated `MatrixSpec` calibrated from 1..=32 golden `UxSceneBundle` JSON payloads.
pub fn calibrate_matrix_spec(id: &str, scene_jsons: &[&str]) -> Result<MatrixSpec, &'static str> {
    if !valid_spec_id(id) {
        return Err("invalid_spec_id");
    }
    if scene_jsons.is_empty() || scene_jsons.len() > MAX_CALIBRATE_BUNDLES {
        return Err("invalid_bundle_count");
    }
    let mut samples = CalibrationSamples::default();
    for raw in scene_jsons {
        if raw.len() > MAX_SCAN_BYTES {
            return Err("input_limit");
        }
        let validated = parse_scene_bundle(raw)
            .and_then(validate_bundle)
            .map_err(|e| e.reason)?;
        for vp in &validated.viewports {
            push_viewport_samples(&mut samples, vp);
        }
    }
    let spec = if scene_jsons.len() >= 8 {
        derive_spec_large(id, samples)
    } else {
        derive_spec(id, samples)
    };
    validate_spec(&spec)?;
    Ok(spec)
}
