//! Manifold identity/trajectory and coverage/truncation invariant checks for UX baselines.

#![forbid(unsafe_code)]

use super::manifold::MANIFOLD_VERSION;
use super::scene::MAX_NODES_PER_VIEWPORT;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const VP_TIERS: [&str; 4] = ["phone", "tablet", "desktop", "ultrawide"];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineCoverageEntry {
    pub viewport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<f64>,
    pub eligible_nodes: u32,
    pub collected_nodes: u32,
    pub analyzed_nodes: u32,
    pub truncated: bool,
    pub evidence_mode: String,
    pub has_pixels: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineViewportCurve {
    pub viewport: String,
    pub width: f64,
    pub distance: f64,
    pub score: f64,
    pub target: [f64; 6],
    pub residuals: [f64; 6],
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineManifold {
    pub id: String,
    pub manifold_version: u32,
    pub config_digest: String,
    pub viewport_knots_px: [f64; 4],
    pub distance: f64,
    pub score: f64,
    pub hard_gate_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normative_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformity_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_viewport_distance: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst_viewport: Option<String>,
    pub residuals: BTreeMap<String, f64>,
    pub viewports: Vec<BaselineViewportCurve>,
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_score(v: f64) -> bool {
    v.is_finite() && (-1.0..=1.0).contains(&v)
}

fn valid_ev_mode(s: &str) -> bool {
    matches!(
        s,
        "dom" | "hybrid" | "pixel" | "pixel_mismatched" | "unverified"
    )
}

pub(super) fn valid_manifold_block(m: &BaselineManifold) -> bool {
    let knots_ok = m
        .viewport_knots_px
        .iter()
        .all(|k| k.is_finite() && *k > 0.0)
        && m.viewport_knots_px.windows(2).all(|p| p[0] < p[1]);
    let head_ok = [
        super::spec::valid_spec_id(&m.id),
        m.manifold_version == MANIFOLD_VERSION,
        valid_hex64(&m.config_digest),
        knots_ok,
        m.distance.is_finite(),
        m.distance >= 0.0,
        valid_score(m.score),
        !m.viewports.is_empty(),
        m.residuals.values().all(|v| v.is_finite()),
    ]
    .into_iter()
    .all(|ok| ok);
    head_ok && valid_manifold_viewports(&m.viewports)
}

fn valid_manifold_viewports(vps: &[BaselineViewportCurve]) -> bool {
    let mut seen = BTreeSet::new();
    vps.iter().all(|v| {
        [
            VP_TIERS.contains(&v.viewport.as_str()),
            seen.insert(v.viewport.as_str()),
            v.width.is_finite(),
            v.width > 0.0,
            v.distance.is_finite(),
            v.distance >= 0.0,
            valid_score(v.score),
            v.target.iter().all(|x| x.is_finite()),
            v.residuals.iter().all(|x| x.is_finite()),
        ]
        .into_iter()
        .all(|ok| ok)
    })
}

fn check_coverage_entry<'a>(
    c: &'a BaselineCoverageEntry,
    seen: &mut BTreeSet<&'a str>,
    vp_ev: &BTreeMap<String, String>,
) -> Result<(), &'static str> {
    let tier_ok = VP_TIERS.contains(&c.viewport.as_str()) && seen.insert(c.viewport.as_str());
    let counts_ok = [
        c.collected_nodes <= MAX_NODES_PER_VIEWPORT as u32,
        c.eligible_nodes >= c.collected_nodes,
        c.analyzed_nodes <= c.collected_nodes,
        c.collected_nodes == c.eligible_nodes || c.truncated,
    ]
    .into_iter()
    .all(|ok| ok);
    let px_expected = matches!(c.evidence_mode.as_str(), "hybrid" | "pixel");
    let dims_ok = [c.width, c.height]
        .into_iter()
        .flatten()
        .all(|v| v.is_finite() && (1.0..=16_384.0).contains(&v));
    let checks = [
        (tier_ok, "invalid coverage viewport entry"),
        (dims_ok, "invalid coverage viewport dimensions"),
        (counts_ok, "coverage counts violate truncation invariant"),
        (
            valid_ev_mode(&c.evidence_mode) && c.has_pixels == px_expected,
            "coverage evidence_mode contradicts has_pixels",
        ),
        (
            vp_ev.get(&c.viewport) == Some(&c.evidence_mode),
            "coverage evidence_mode contradicts viewport_evidence",
        ),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        Some((_, err)) => Err(err),
        None => Ok(()),
    }
}

fn check_pixel_summary_consistency(b: &super::baseline::UxBaseline) -> Result<(), &'static str> {
    let px_status = b.pixel_coverage_status.as_deref();
    let all_px = !b.viewport_evidence.is_empty()
        && b.viewport_evidence
            .values()
            .all(|m| matches!(m.as_str(), "hybrid" | "pixel"))
        && b.coverage.iter().all(|c| c.has_pixels);
    let all_dom =
        !b.viewport_evidence.is_empty() && b.viewport_evidence.values().all(|m| m == "dom");
    let has_bad = b
        .viewport_evidence
        .values()
        .any(|m| matches!(m.as_str(), "pixel_mismatched" | "unverified"));
    let checks = [
        (
            px_status != Some("complete") || all_px,
            "pixel_coverage_status complete without verified pixel evidence",
        ),
        (
            !(all_dom && matches!(px_status, Some("complete" | "viewport_only"))),
            "dom-only evidence cannot claim pixel coverage",
        ),
        (
            !(has_bad && (b.coverage_status == "complete" || px_status == Some("complete"))),
            "unverified or mismatched viewport cannot claim complete coverage",
        ),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        Some((_, err)) => Err(err),
        None => Ok(()),
    }
}

fn trunc_invariants_err(b: &super::baseline::UxBaseline) -> Option<&'static str> {
    let any_trunc = b.coverage.iter().any(|c| c.truncated);
    let any_drop = b
        .coverage
        .iter()
        .any(|c| c.analyzed_nodes < c.collected_nodes);
    let dom_complete = b.dom_coverage_status.as_deref() == Some("complete");
    let scope_bad = b.collected_scope.as_deref() == Some("viewport")
        && b.scope == "full_document"
        && b.coverage_status != "insufficient_scope";
    let rules = [
        (
            any_trunc && !b.truncated,
            "truncated viewport entry missing top-level truncated flag",
        ),
        (
            b.truncated && !b.coverage.is_empty() && !any_trunc,
            "top-level truncated flag contradicts viewport coverage entries",
        ),
        (
            (b.truncated || any_trunc || any_drop)
                && (b.coverage_status == "complete" || dom_complete),
            "truncated or dropped nodes cannot claim complete coverage",
        ),
        (
            scope_bad,
            "viewport-collected full_document baseline must be insufficient_scope",
        ),
    ];
    rules.into_iter().find(|(bad, _)| *bad).map(|(_, msg)| msg)
}

pub(super) fn check_baseline_coverage_invariants(
    b: &super::baseline::UxBaseline,
) -> Result<(), &'static str> {
    let mut seen = BTreeSet::new();
    for c in &b.coverage {
        check_coverage_entry(c, &mut seen, &b.viewport_evidence)?;
    }
    if let Some(err) = trunc_invariants_err(b) {
        return Err(err);
    }
    check_pixel_summary_consistency(b)
}

fn vp_widths_and_targets_match(
    bm: &BaselineManifold,
    cm: &BaselineManifold,
) -> Option<&'static str> {
    if bm.viewports.len() != cm.viewports.len() {
        return Some("manifold mismatch: viewport support count differs");
    }
    let cmap: BTreeMap<&str, &BaselineViewportCurve> = cm
        .viewports
        .iter()
        .map(|v| (v.viewport.as_str(), v))
        .collect();
    for bv in &bm.viewports {
        let Some(cv) = cmap.get(bv.viewport.as_str()) else {
            return Some("manifold mismatch: viewport tier missing in current");
        };
        if (bv.width - cv.width).abs() > 1e-3 {
            return Some("manifold mismatch: viewport width differs");
        }
        let target_diff = bv
            .target
            .iter()
            .zip(cv.target.iter())
            .any(|(x, y)| (x - y).abs() > 1e-3);
        if target_diff {
            return Some("manifold mismatch: trajectory target differs");
        }
    }
    None
}

pub(super) fn check_manifold_mismatches(
    bm: Option<&BaselineManifold>,
    cm: Option<&BaselineManifold>,
    out: &mut Vec<String>,
) {
    let (Some(b), Some(c)) = (bm, cm) else {
        if let Some(b) = bm {
            out.push(format!(
                "manifold mismatch: baseline requires manifold {} (removed in current)",
                b.id
            ));
        } else if let Some(c) = cm {
            out.push(format!(
                "manifold mismatch: current uses manifold {} (missing in baseline; migrate with --curve {} --write-baseline)",
                c.id, c.id
            ));
        }
        return;
    };
    if b.id != c.id {
        out.push(format!(
            "manifold mismatch: id baseline={} current={}",
            b.id, c.id
        ));
    }
    if b.manifold_version != c.manifold_version {
        out.push(format!(
            "manifold mismatch: version baseline={} current={}",
            b.manifold_version, c.manifold_version
        ));
    }
    if b.config_digest != c.config_digest {
        out.push("manifold mismatch: config_digest differs".into());
    }
    let knots_diff = b
        .viewport_knots_px
        .iter()
        .zip(c.viewport_knots_px.iter())
        .any(|(x, y)| (x - y).abs() > 1e-6);
    if knots_diff {
        out.push("manifold mismatch: viewport_knots_px differs".into());
    }
    if let Some(msg) = vp_widths_and_targets_match(b, c) {
        out.push(msg.into());
    }
}
