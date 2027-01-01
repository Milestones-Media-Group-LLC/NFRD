//! Fixed-point basis-point (`-1000..=1000`) fit scoring helpers, profile-calibrated
//! bands, opaque defect-localization refs, rule metadata, and geometry primitives.

#![forbid(unsafe_code)]

use crate::hash::short_sha256_hex;
use serde_json::{Number, Value};

pub(super) const BPS_MIN: i16 = -1000;
pub(super) const BPS_MAX: i16 = 1000;

#[derive(Clone, Copy)]
pub(super) struct RuleSpec {
    pub rule: &'static str,
    pub category: &'static str,
    pub is_hard: bool,
}

pub(super) const RULES: [RuleSpec; 8] = [
    RuleSpec {
        rule: "DSN-015",
        category: "layout_collision",
        is_hard: true,
    },
    RuleSpec {
        rule: "DSN-017",
        category: "touch_ergonomics",
        is_hard: false,
    },
    RuleSpec {
        rule: "DSN-018",
        category: "fitts_flow",
        is_hard: false,
    },
    RuleSpec {
        rule: "DSN-020",
        category: "gestalt_proximity",
        is_hard: false,
    },
    RuleSpec {
        rule: "DSN-021",
        category: "grid_alignment",
        is_hard: false,
    },
    RuleSpec {
        rule: "DSN-023",
        category: "whitespace_balance",
        is_hard: false,
    },
    RuleSpec {
        rule: "DSN-024",
        category: "rendered_contrast",
        is_hard: true,
    },
    RuleSpec {
        rule: "DSN-026",
        category: "viewport_continuity",
        is_hard: false,
    },
];

pub(super) fn barbaric_action(rule: &'static str) -> &'static str {
    match rule {
        "DSN-015" => "Stop colliding boxes and overflowing the viewport. Fix bounds now.",
        "DSN-017" => "Tiny, crammed, or fake-div targets wreck thumbs. Use real sized controls.",
        "DSN-018" => {
            "Wasted travel and competing CTAs kill conversion. Shorten flows and consolidate."
        }
        "DSN-020" => {
            "Random spacing and flat type hierarchy confuse readers. Fix grouping and H1 scale."
        }
        "DSN-021" => "Sloppy tracks and off-grid gaps look amateur. Snap edges to a 4px grid.",
        "DSN-023" => "Cramped walls or dead voids wreck scan speed. Rebalance density and weight.",
        "DSN-024" => "Low contrast or harsh #000/#fff fails legibility. Fix colors and scrims now.",
        _ => "Breakpoints contradict each other. Restore order, aspect ratio, and CTA parity.",
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct TrapezoidBand {
    pub fail_lo: f64,
    pub pass_lo: f64,
    pub sweet_lo: f64,
    pub sweet_hi: f64,
    pub pass_hi: f64,
    pub fail_hi: f64,
}

pub(super) const fn band(v: [f64; 6]) -> TrapezoidBand {
    TrapezoidBand {
        fail_lo: v[0],
        pass_lo: v[1],
        sweet_lo: v[2],
        sweet_hi: v[3],
        pass_hi: v[4],
        fail_hi: v[5],
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ProfileBands {
    pub whitespace: TrapezoidBand,
    pub align_pass: f64,
    pub align_fail: f64,
    pub contrast_floor: f64,
    pub touch_floor: f64,
    pub balance_pass: f64,
    pub anti_halation: bool,
    pub type_scale_max: u8,
    pub statistical_conformity: bool,
}

#[derive(Clone, Debug)]
pub(super) struct CellOutcome {
    pub score: i16,
    pub value: f64,
    pub threshold: f64,
    pub relation: &'static str,
    pub refs: Vec<String>,
    pub soft_override: bool,
    pub declared_value: Option<f64>,
    pub measured_value: Option<f64>,
    pub confidence_override: Option<f64>,
    pub evidence_override: Option<&'static str>,
    pub conflicting_evidence: bool,
    pub action: &'static str,
}

impl CellOutcome {
    pub(super) fn with_refs(mut self, mut refs: Vec<String>) -> Self {
        refs.truncate(4);
        self.refs = refs;
        self
    }

    pub(super) fn mark_soft(mut self) -> Self {
        self.soft_override = true;
        self
    }
}

pub(super) const fn cell(
    score: i16,
    value: f64,
    threshold: f64,
    relation: &'static str,
    action: &'static str,
) -> CellOutcome {
    CellOutcome {
        score,
        value,
        threshold,
        relation,
        refs: Vec::new(),
        soft_override: false,
        declared_value: None,
        measured_value: None,
        confidence_override: None,
        evidence_override: None,
        conflicting_evidence: false,
        action,
    }
}

pub(super) fn node_ref(idx: usize, id: &str) -> String {
    let digest = short_sha256_hex(id.as_bytes());
    let short = &digest[..8];
    format!("#{idx}:{short}")
}

pub(super) fn id_ref(id: &str) -> String {
    let digest = short_sha256_hex(id.as_bytes());
    let short = &digest[..8];
    format!("id:{short}")
}

fn editorial_bands(profile_id: &str) -> ProfileBands {
    let editorial = profile_id != "product-launch-landing";
    ProfileBands {
        whitespace: band([0.16, 0.28, 0.35, 0.62, 0.76, 0.88]),
        align_pass: if editorial { 0.78 } else { 0.65 },
        align_fail: if editorial { 0.96 } else { 0.90 },
        contrast_floor: 4.5,
        touch_floor: if editorial { 24.0 } else { 44.0 },
        balance_pass: if profile_id == "creative-showcase" {
            0.26
        } else {
            0.18
        },
        anti_halation: true,
        type_scale_max: if editorial { 7 } else { 6 },
        statistical_conformity: false,
    }
}

pub(super) fn profile_bands(profile_id: &str) -> ProfileBands {
    match profile_id {
        "fintech-terminal" | "enterprise-console" => ProfileBands {
            whitespace: band([0.06, 0.12, 0.16, 0.34, 0.52, 0.72]),
            align_pass: 0.65,
            align_fail: 0.90,
            contrast_floor: 4.5,
            touch_floor: 44.0,
            balance_pass: 0.18,
            anti_halation: true,
            type_scale_max: 6,
            statistical_conformity: false,
        },
        "editorial-longform" | "creative-showcase" | "product-launch-landing" => {
            editorial_bands(profile_id)
        }
        _ => {
            let normative_aaa = matches!(profile_id, "clinical-health" | "universal-accessible");
            ProfileBands {
                whitespace: band([0.10, 0.20, 0.26, 0.52, 0.68, 0.84]),
                align_pass: 0.65,
                align_fail: 0.90,
                contrast_floor: if normative_aaa { 7.0 } else { 4.5 },
                touch_floor: if profile_id == "mobile-first-utility" {
                    48.0
                } else {
                    44.0
                },
                balance_pass: 0.18,
                anti_halation: !normative_aaa,
                type_scale_max: 6,
                statistical_conformity: false,
            }
        }
    }
}

fn clamp_bps(v: f64) -> i16 {
    if !v.is_finite() {
        return BPS_MIN;
    }
    v.round().clamp(-1000.0, 1000.0) as i16
}

fn lerp_bps(x: f64, x0: f64, y0: f64, x1: f64, y1: f64) -> i16 {
    let span = x1 - x0;
    if span.abs() <= f64::EPSILON {
        return clamp_bps(y1);
    }
    clamp_bps(y0 + ((x - x0) / span).clamp(0.0, 1.0) * (y1 - y0))
}

pub(super) fn score_binary(violations: usize) -> i16 {
    if violations == 0 { BPS_MAX } else { BPS_MIN }
}

pub(super) fn score_ramp_up(x: f64, fail_full: f64, pass_zero: f64, ideal_full: f64) -> i16 {
    if !x.is_finite() || x <= fail_full {
        return BPS_MIN;
    }
    if x < pass_zero {
        return lerp_bps(x, fail_full, -1000.0, pass_zero, 0.0);
    }
    if x < ideal_full {
        return lerp_bps(x, pass_zero, 0.0, ideal_full, 1000.0);
    }
    BPS_MAX
}

pub(super) fn score_ramp_down(x: f64, ideal_full: f64, pass_zero: f64, fail_full: f64) -> i16 {
    if !x.is_finite() || x >= fail_full {
        return BPS_MIN;
    }
    if x <= ideal_full {
        return BPS_MAX;
    }
    if x < pass_zero {
        return lerp_bps(x, ideal_full, 1000.0, pass_zero, 0.0);
    }
    lerp_bps(x, pass_zero, 0.0, fail_full, -1000.0)
}

pub(super) fn score_trapezoid(x: f64, b: TrapezoidBand) -> i16 {
    if !x.is_finite() {
        return BPS_MIN;
    }
    if x >= b.sweet_lo && x <= b.sweet_hi {
        return BPS_MAX;
    }
    if x < b.sweet_lo {
        return if x <= b.fail_lo {
            BPS_MIN
        } else if x < b.pass_lo {
            lerp_bps(x, b.fail_lo, -1000.0, b.pass_lo, 0.0)
        } else {
            lerp_bps(x, b.pass_lo, 0.0, b.sweet_lo, 1000.0)
        };
    }
    if x >= b.fail_hi {
        BPS_MIN
    } else if x > b.pass_hi {
        lerp_bps(x, b.pass_hi, 0.0, b.fail_hi, -1000.0)
    } else {
        lerp_bps(x, b.sweet_hi, 1000.0, b.pass_hi, 0.0)
    }
}

pub(super) fn ref_digest(r: &str) -> &str {
    match r.rsplit_once(':') {
        Some((_, d)) => d,
        None => r,
    }
}

fn outcome_cmp(a: &CellOutcome, b: &CellOutcome) -> std::cmp::Ordering {
    a.score
        .cmp(&b.score)
        .then_with(|| {
            (b.value - b.threshold)
                .abs()
                .total_cmp(&(a.value - a.threshold).abs())
        })
        .then_with(|| a.relation.cmp(b.relation))
        .then_with(|| {
            a.refs
                .iter()
                .map(|s| ref_digest(s))
                .cmp(b.refs.iter().map(|s| ref_digest(s)))
        })
}

pub(super) fn min_outcome(
    acc: Option<CellOutcome>,
    next: Option<CellOutcome>,
) -> Option<CellOutcome> {
    match (acc, next) {
        (None, b) => b,
        (a, None) => a,
        (Some(a), Some(b)) => {
            if outcome_cmp(&b, &a) == std::cmp::Ordering::Less {
                Some(b)
            } else {
                Some(a)
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct DualOutcome {
    pub confirmed: Option<CellOutcome>,
    pub advisory: Option<CellOutcome>,
}

impl DualOutcome {
    pub(super) fn push(&mut self, next: Option<CellOutcome>) {
        let Some(o) = next else { return };
        if o.soft_override {
            self.advisory = min_outcome(self.advisory.take(), Some(o));
        } else {
            self.confirmed = min_outcome(self.confirmed.take(), Some(o));
        }
    }

    pub(super) fn from_single(o: Option<CellOutcome>) -> Self {
        let mut d = Self::default();
        d.push(o);
        d
    }
}

pub(super) fn format_bps(cell_val: Option<i16>) -> String {
    let Some(bps) = cell_val else {
        return "null".to_string();
    };
    if bps >= 0 {
        let cents = (i32::from(bps) + 5) / 10;
        format!("+{}.{:02}", cents / 100, cents % 100)
    } else {
        let cents = ((-i32::from(bps) + 5) / 10).max(1);
        format!("-{}.{:02}", cents / 100, cents % 100)
    }
}

pub(super) fn bps_json(cell_val: Option<i16>) -> Value {
    cell_val
        .and_then(|bps| Number::from_f64(f64::from(bps) / 1000.0).map(Value::Number))
        .unwrap_or(Value::Null)
}

pub(super) fn metric_json(value: f64) -> Value {
    let clean = if value.abs() < 0.0005 {
        0.0
    } else {
        (value * 1000.0).round() / 1000.0
    };
    Number::from_f64(clean)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

pub(super) fn format_metric(value: f64) -> String {
    format!("{:.2}", if value.abs() < 0.0005 { 0.0 } else { value })
}

pub(super) use super::rect_math::{
    ClippedRect, center_distance, cluster_count, edge_gap, intersection_area, median_sorted,
    union_area,
};
