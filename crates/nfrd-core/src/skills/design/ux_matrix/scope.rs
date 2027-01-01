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

fn parse_directive(trimmed: &str, dirs: &mut Directives) -> Result<bool, Error> {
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
    Ok(false)
}

pub(super) fn strip_directives(normalized: &str) -> Result<(Directives, &str), Error> {
    let mut dirs = Directives::default();
    let mut rest = normalized;
    for _ in 0..4 {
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

pub(super) fn summarize_coverage(
    coverage: &[CoverageEntry],
    vp_count: usize,
    pre_total: usize,
    ana_total: usize,
    scope_dropped: usize,
) -> (bool, &'static str, Option<String>) {
    let truncated = coverage.iter().any(|c| c.truncated);
    let status = if truncated || scope_dropped > 0 {
        "partial"
    } else if coverage.len() == vp_count && vp_count > 0 {
        "complete"
    } else {
        "unknown"
    };
    let warning = if truncated {
        let col: u32 = coverage.iter().map(|c| c.collected_nodes).sum();
        let elig: u32 = coverage.iter().map(|c| c.eligible_nodes).sum();
        let tiers: Vec<&str> = coverage
            .iter()
            .filter(|c| c.truncated)
            .map(|c| TIER_NAMES[c.tier.column_idx()])
            .collect();
        Some(format!(
            "PARTIAL AUDIT: captured {col}/{elig} eligible nodes ({}); re-run with --scope viewport or pass --require-complete to gate.",
            tiers.join(",")
        ))
    } else if scope_dropped > 0 {
        Some(format!(
            "SCOPED AUDIT: viewport filter analyzed {ana_total}/{pre_total} collected nodes ({scope_dropped} below-fold dropped); capture directly with --scope viewport for complete above-the-fold coverage."
        ))
    } else {
        None
    };
    (truncated, status, warning)
}
