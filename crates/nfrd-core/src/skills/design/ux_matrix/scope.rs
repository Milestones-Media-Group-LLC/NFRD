//! Analysis-scope types/filtering (`FullDocument` vs `Viewport`), leading directive
//! parsing, and diagnostic metadata (`scope`, `confidence`, `evidence`) for `design.ux-matrix`.

#![forbid(unsafe_code)]

use super::scene::{SceneSource, ViewportSnapshot};
use super::spec::{MatrixSpec, canonical_preset_id};
use super::{UxFormat, UxTone, builtin_matrix_preset, parse_matrix_spec};
use crate::Error;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::skills::design) enum AnalysisScope {
    #[default]
    FullDocument,
    Viewport,
}

impl AnalysisScope {
    pub(in crate::skills::design) const fn as_str(self) -> &'static str {
        match self {
            Self::FullDocument => "full_document",
            Self::Viewport => "viewport",
        }
    }

    pub(in crate::skills::design) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full_document" | "full-document" => Some(Self::FullDocument),
            "viewport" => Some(Self::Viewport),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct Directives {
    pub tone: Option<UxTone>,
    pub format: Option<UxFormat>,
    pub matrix_spec: Option<MatrixSpec>,
    pub scope: Option<AnalysisScope>,
    pub baseline_json: Option<String>,
    pub baseline_tol: Option<f64>,
    pub curve: Option<super::manifold::UxManifold>,
}

fn parse_tone(raw: &str) -> Result<UxTone, Error> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standard" => Ok(UxTone::Standard),
        "barbaric" => Ok(UxTone::Barbaric),
        _ => Err(Error::NotFound("unsupported tone directive".into())),
    }
}

fn parse_format(raw: &str) -> Result<UxFormat, Error> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tsv" => Ok(UxFormat::Tsv),
        "json" => Ok(UxFormat::Json),
        _ => Err(Error::NotFound("unsupported format directive".into())),
    }
}

fn parse_tol(raw: &str) -> Result<f64, Error> {
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| Error::NotFound("invalid baseline-tol directive".into()))?;
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return Err(Error::NotFound("invalid baseline-tol directive".into()));
    }
    Ok(v)
}

fn set_directive<T>(slot: &mut Option<T>, val: T, dup_msg: &str) -> Result<bool, Error> {
    if slot.is_some() {
        return Err(Error::NotFound(dup_msg.into()));
    }
    *slot = Some(val);
    Ok(true)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|p| p.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

fn parse_curve_directive(trimmed: &str, dirs: &mut Directives) -> Result<Option<bool>, Error> {
    if let Some(rest) = strip_prefix_ci(trimmed, "curve:") {
        let m = super::manifold::builtin_ux_manifold(rest.trim())
            .ok_or_else(|| Error::NotFound("unsupported curve directive".into()))?;
        return set_directive(&mut dirs.curve, m, "unsupported curve directive").map(Some);
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "curve-json:") {
        let m = super::manifold::parse_ux_manifold(rest.trim())
            .map_err(|_| Error::NotFound("unsupported curve directive".into()))?;
        return set_directive(&mut dirs.curve, m, "unsupported curve directive").map(Some);
    }
    Ok(None)
}

fn parse_directive(trimmed: &str, dirs: &mut Directives) -> Result<bool, Error> {
    if let Some(hit) = parse_curve_directive(trimmed, dirs)? {
        return Ok(hit);
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "tone:") {
        return set_directive(
            &mut dirs.tone,
            parse_tone(rest)?,
            "duplicate tone directive",
        );
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "format:") {
        return set_directive(
            &mut dirs.format,
            parse_format(rest)?,
            "duplicate format directive",
        );
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "scope:") {
        let sc = AnalysisScope::parse(rest)
            .ok_or_else(|| Error::NotFound("unsupported scope directive".into()))?;
        return set_directive(&mut dirs.scope, sc, "duplicate scope directive");
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "matrix:") {
        let spec = canonical_preset_id(rest)
            .and_then(builtin_matrix_preset)
            .ok_or_else(|| Error::NotFound("unsupported matrix directive".into()))?;
        return set_directive(&mut dirs.matrix_spec, spec, "unsupported matrix directive");
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "matrix-json:") {
        let spec = parse_matrix_spec(rest.trim())
            .map_err(|_| Error::NotFound("unsupported matrix directive".into()))?;
        return set_directive(&mut dirs.matrix_spec, spec, "unsupported matrix directive");
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "baseline-json:") {
        return set_directive(
            &mut dirs.baseline_json,
            rest.trim().to_string(),
            "duplicate baseline-json directive",
        );
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "baseline-tol:") {
        return set_directive(
            &mut dirs.baseline_tol,
            parse_tol(rest)?,
            "duplicate baseline-tol directive",
        );
    }
    Ok(false)
}

pub(super) fn strip_directives(normalized: &str) -> Result<(Directives, &str), Error> {
    let mut dirs = Directives::default();
    let mut rest = normalized;
    for _ in 0..7 {
        let (line, tail) = rest.split_once('\n').unwrap_or((rest, ""));
        if !parse_directive(line.trim(), &mut dirs)? {
            break;
        }
        rest = tail;
    }
    Ok((dirs, rest))
}

/// Filter each viewport snapshot to active non-`sr_only` nodes intersecting `[0, height]`.
/// Clears dangling `parent_id`/`label_for` references and drops flows with filtered endpoints.
pub(super) fn apply_viewport_scope(viewports: &mut [ViewportSnapshot]) {
    for vp in viewports {
        let h = vp.height;
        vp.nodes
            .retain(|n| !n.is_sr_only() && n.rect.y < h && n.rect.y + n.rect.h > 0.0);
        let kept: BTreeSet<String> = vp.nodes.iter().map(|n| n.id.clone()).collect();
        for n in &mut vp.nodes {
            if n.parent_id
                .as_deref()
                .is_some_and(|pid| !kept.contains(pid))
            {
                n.parent_id = None;
            }
            if n.label_for
                .as_deref()
                .is_some_and(|lid| !kept.contains(lid))
            {
                n.label_for = None;
            }
        }
        vp.flows
            .retain(|e| kept.contains(&e.from) && kept.contains(&e.to));
    }
}

fn finding_scope(
    report_scope: AnalysisScope,
    col_idx: usize,
    relation: &'static str,
) -> &'static str {
    if col_idx == 4 {
        return "cross";
    }
    if matches!(relation, "type_scale" | "type_hierarchy") {
        return "document";
    }
    let vp_wide = matches!(
        relation,
        "below_fold"
            | "whitespace"
            | "centroid_drift"
            | "pixel_clutter"
            | "hick_competition"
            | "thumb_zone"
    );
    if report_scope == AnalysisScope::Viewport || vp_wide {
        "viewport"
    } else {
        "section"
    }
}

pub(super) fn classify_finding_diag(
    report_scope: AnalysisScope,
    col_idx: usize,
    relation: &'static str,
    vp_source: Option<SceneSource>,
) -> (&'static str, f64, &'static str) {
    let f_scope = finding_scope(report_scope, col_idx, relation);
    let pixel_rel = matches!(relation, "halo_noise" | "pixel_clutter");
    let confidence = if vp_source == Some(SceneSource::Screenshot) {
        0.75
    } else if vp_source == Some(SceneSource::Hybrid) && pixel_rel {
        0.85
    } else {
        0.95
    };
    let evidence = if vp_source == Some(SceneSource::Screenshot) || pixel_rel {
        "pixel"
    } else if vp_source == Some(SceneSource::Hybrid) {
        "hybrid"
    } else {
        "dom"
    };
    (f_scope, confidence, evidence)
}

#[derive(Clone, Copy, Debug)]
pub(in crate::skills::design) struct CoverageEntry {
    pub tier: super::scene::ViewportTier,
    pub eligible_nodes: u32,
    pub collected_nodes: u32,
    pub analyzed_nodes: u32,
    pub truncated: bool,
    pub evidence_mode: &'static str,
    pub has_pixels: bool,
}

pub(super) struct CoverageMeta {
    pub entries: Vec<CoverageEntry>,
    pub truncated: bool,
    pub overall_status: &'static str,
    pub dom_status: &'static str,
    pub pixel_status: &'static str,
    pub warning: Option<String>,
}

const TIER_NAMES: [&str; 4] = ["phone", "tablet", "desktop", "ultrawide"];

pub(super) fn validate_viewport_coverage(vp: &ViewportSnapshot) -> Result<(), &'static str> {
    let Some(cov) = vp.coverage else {
        return Ok(());
    };
    let max_nodes = super::scene::MAX_NODES_PER_VIEWPORT as u32;
    let invalid = cov.collected_nodes > max_nodes
        || cov.collected_nodes as usize != vp.nodes.len()
        || cov.eligible_nodes < cov.collected_nodes
        || (cov.collected_nodes < cov.eligible_nodes && !cov.truncated);
    if invalid {
        return Err("invalid_coverage");
    }
    Ok(())
}

fn build_warnings(
    entries: &[CoverageEntry],
    counts: (usize, usize, usize),
    flags: (bool, bool, bool),
    px: &super::pixel_gate::PixelCoverageState,
) -> Option<String> {
    let (pre_total, ana_total, dropped) = counts;
    let (scope_escalated, hybrid_requested, truncated) = flags;
    let mut warns = Vec::new();
    if scope_escalated {
        warns.push("SCOPE ESCALATION: scene was collected with scope=viewport but full_document analysis was requested; below-fold defects cannot be verified. Recapture with --scope full-document.".to_string());
    }
    if !px.mismatched.is_empty() {
        let reason = px.mismatch_reason.unwrap_or("dimension_mismatch");
        warns.push(format!(
            "PIXEL EVIDENCE MISMATCH: invalid screenshot dimensions/aspect/DPR on viewport(s): {} ({reason}); supply matching viewport PNGs.",
            px.mismatched.join(",")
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
    if truncated {
        let col: u32 = entries.iter().map(|c| c.collected_nodes).sum();
        let elig: u32 = entries.iter().map(|c| c.eligible_nodes).sum();
        let tiers: Vec<&str> = entries
            .iter()
            .filter(|c| c.truncated)
            .map(|c| TIER_NAMES[c.tier.column_idx()])
            .collect();
        warns.push(format!(
            "PARTIAL AUDIT: captured {col}/{elig} eligible nodes ({}); re-run with --scope viewport or pass --require-complete to gate.",
            tiers.join(",")
        ));
    } else if dropped > 0 && !scope_escalated {
        warns.push(format!(
            "SCOPED AUDIT: viewport filter analyzed {ana_total}/{pre_total} collected nodes ({dropped} below-fold dropped); capture directly with --scope viewport for complete above-the-fold coverage."
        ));
    }
    (!warns.is_empty()).then(|| warns.join(" | "))
}

fn collect_entries(
    viewports: &[ViewportSnapshot],
    pre_counts: &[usize],
    eff_scope: AnalysisScope,
) -> (Vec<CoverageEntry>, usize, usize, usize) {
    let mut entries = Vec::new();
    let (mut pre_total, mut ana_total, mut dropped) = (0usize, 0usize, 0usize);
    for (vp, &pre) in viewports.iter().zip(pre_counts) {
        let ana = vp.nodes.len();
        pre_total += pre;
        ana_total += ana;
        if eff_scope == AnalysisScope::Viewport {
            dropped += pre.saturating_sub(ana);
        }
        if let Some(c) = vp.coverage {
            let (evidence_mode, has_pixels) = super::pixel_gate::vp_evidence_mode(vp);
            entries.push(CoverageEntry {
                tier: vp.tier,
                eligible_nodes: c.eligible_nodes,
                collected_nodes: c.collected_nodes,
                analyzed_nodes: ana as u32,
                truncated: c.truncated,
                evidence_mode,
                has_pixels,
            });
        }
    }
    (entries, pre_total, ana_total, dropped)
}

fn coverage_statuses(
    scope_escalated: bool,
    incomplete_dom: bool,
    all_present: bool,
    pixel_status: &str,
) -> (&'static str, &'static str) {
    let dom = if scope_escalated {
        "insufficient_scope"
    } else if incomplete_dom {
        "partial"
    } else if all_present {
        "complete"
    } else {
        "unknown"
    };
    let px_bad = matches!(pixel_status, "partial" | "mismatched" | "viewport_only");
    let overall = if scope_escalated {
        "insufficient_scope"
    } else if incomplete_dom || px_bad {
        "partial"
    } else {
        dom
    };
    (overall, dom)
}

pub(super) fn build_coverage_meta(
    viewports: &[ViewportSnapshot],
    pre_counts: &[usize],
    scope_pair: (AnalysisScope, AnalysisScope),
    hybrid_requested: bool,
) -> CoverageMeta {
    let scope_escalated =
        scope_pair.0 == AnalysisScope::Viewport && scope_pair.1 == AnalysisScope::FullDocument;
    let (entries, pre_total, ana_total, dropped) =
        collect_entries(viewports, pre_counts, scope_pair.1);
    let truncated = entries.iter().any(|c| c.truncated);
    let px = super::pixel_gate::evaluate_pixel_coverage(
        viewports,
        scope_pair.1 == AnalysisScope::FullDocument,
        hybrid_requested,
    );
    let all_present = entries.len() == viewports.len() && !viewports.is_empty();
    let (overall_status, dom_status) = coverage_statuses(
        scope_escalated,
        truncated || dropped > 0,
        all_present,
        px.status,
    );
    let warning = build_warnings(
        &entries,
        (pre_total, ana_total, dropped),
        (scope_escalated, hybrid_requested, truncated),
        &px,
    );
    CoverageMeta {
        entries,
        truncated,
        overall_status,
        dom_status,
        pixel_status: px.status,
        warning,
    }
}
