//! Multi-viewport UX fit matrix evaluator (`design.ux-matrix`).
//! Pure, deterministic, fail-closed, and zero-input-reflection.

#![forbid(unsafe_code)]

mod continuity;
mod ergonomics;
mod fit;
mod geometry;
mod perception;
mod render;
pub(super) mod scene;
mod scope;
mod spec;

#[cfg(feature = "design-vision")]
pub(super) use spec::canonical_preset_id;
pub use spec::{
    MATRIX_SPEC_VERSION, MatrixSpec, builtin_matrix_preset, calibrate_matrix_spec,
    parse_matrix_spec,
};

use super::super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use fit::{CellOutcome, RULES, barbaric_action, profile_bands};
use render::{render_json, render_tsv};
use scene::{
    AnalysisScope, SceneError, SceneSource, UxSceneBundle, ValidatedScene, validate_bundle,
};
use scope::{
    CoverageEntry, apply_viewport_scope, classify_finding_diag, strip_directives,
    summarize_coverage,
};

const MAX_FINDINGS: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum UxTone {
    Standard,
    Barbaric,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum UxFormat {
    Tsv,
    Json,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum UxVerdict {
    Clean,
    Review,
    High,
    Incomplete,
}

impl UxVerdict {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Review => "Review",
            Self::High => "High",
            Self::Incomplete => "Incomplete",
        }
    }
}

pub(super) struct FindingEntry {
    pub rule: &'static str,
    pub is_high: bool,
    pub category: &'static str,
    pub col_idx: usize,
    pub score_bps: i16,
    pub value: f64,
    pub threshold: f64,
    pub relation: &'static str,
    pub refs: Vec<String>,
    pub scope: &'static str,
    pub confidence: f64,
    pub evidence: &'static str,
    pub action: &'static str,
}

pub(super) struct UxReport {
    pub profile: &'static str,
    pub matrix_preset: Option<String>,
    pub scope: AnalysisScope,
    pub truncated: bool,
    pub coverage_status: &'static str,
    pub coverage_warning: Option<String>,
    pub coverage: Vec<CoverageEntry>,
    pub verdict: UxVerdict,
    pub tone: UxTone,
    pub incomplete_reason: Option<&'static str>,
    pub min_hard: Option<i16>,
    pub min_soft: Option<i16>,
    pub min_cell: Option<i16>,
    pub bell_state: &'static str,
    pub cells: [[Option<i16>; 5]; 8],
    pub findings: Vec<FindingEntry>,
}

fn incomplete_report(
    profile: &'static str,
    matrix_preset: Option<String>,
    scope: AnalysisScope,
    reason: &'static str,
    tone: UxTone,
) -> UxReport {
    UxReport {
        profile,
        matrix_preset,
        scope,
        truncated: false,
        coverage_status: "unknown",
        coverage_warning: None,
        coverage: Vec::new(),
        verdict: UxVerdict::Incomplete,
        tone,
        incomplete_reason: Some(reason),
        min_hard: None,
        min_soft: None,
        min_cell: None,
        bell_state: "incomplete",
        cells: [[None; 5]; 8],
        findings: Vec::new(),
    }
}

struct EvalState {
    tone: UxTone,
    scope: AnalysisScope,
    vp_sources: [Option<SceneSource>; 4],
    cells: [[Option<i16>; 5]; 8],
    soft_overrides: [[bool; 5]; 8],
    findings: Vec<FindingEntry>,
}

impl EvalState {
    fn record(&mut self, row_idx: usize, col_idx: usize, outcome: Option<CellOutcome>) {
        let Some(o) = outcome else { return };
        self.cells[row_idx][col_idx] = Some(o.score);
        self.soft_overrides[row_idx][col_idx] = o.soft_override;
        if o.score < 0 {
            let spec = RULES[row_idx];
            let vp_src = self.vp_sources.get(col_idx).copied().flatten();
            let (f_scope, confidence, evidence) =
                classify_finding_diag(self.scope, col_idx, o.relation, vp_src);
            let action = if self.tone == UxTone::Barbaric {
                barbaric_action(spec.rule)
            } else {
                o.action
            };
            self.findings.push(FindingEntry {
                rule: spec.rule,
                is_high: (spec.is_hard && !o.soft_override) || o.score <= -500,
                category: spec.category,
                col_idx,
                score_bps: o.score,
                value: o.value,
                threshold: o.threshold,
                relation: o.relation,
                refs: o.refs,
                scope: f_scope,
                confidence,
                evidence,
                action,
            });
        }
    }
}

struct Summary {
    min_hard: Option<i16>,
    min_soft: Option<i16>,
    min_cell: Option<i16>,
    verdict: UxVerdict,
    reason: Option<&'static str>,
    bell_state: &'static str,
}

fn verdict_and_bell(
    min_hard: Option<i16>,
    min_cell: Option<i16>,
    soft_count: usize,
    soft_high: usize,
) -> (UxVerdict, Option<&'static str>, &'static str) {
    let Some(c) = min_cell else {
        return (
            UxVerdict::Incomplete,
            Some("no_evaluable_cells"),
            "incomplete",
        );
    };
    if min_hard.is_some_and(|h| h < 0) || c <= -500 {
        return (UxVerdict::High, None, "skew_negative");
    }
    if c < 0 {
        return (UxVerdict::Review, None, "skew_negative");
    }
    let bell = if soft_count >= 4 && soft_high == soft_count {
        "saturated_high"
    } else {
        "healthy_bell"
    };
    (UxVerdict::Clean, None, bell)
}

fn summarize_cells(cells: &[[Option<i16>; 5]; 8], soft_overrides: &[[bool; 5]; 8]) -> Summary {
    let (mut min_hard, mut min_soft, mut min_cell) = (None, None, None);
    let (mut soft_count, mut soft_high) = (0usize, 0usize);
    for (idx, row) in cells.iter().enumerate() {
        for (col, cell) in row.iter().enumerate() {
            let Some(&val) = cell.as_ref() else { continue };
            min_cell = Some(min_cell.map_or(val, |cur: i16| cur.min(val)));
            if RULES[idx].is_hard && !soft_overrides[idx][col] {
                min_hard = Some(min_hard.map_or(val, |cur: i16| cur.min(val)));
            } else {
                min_soft = Some(min_soft.map_or(val, |cur: i16| cur.min(val)));
                soft_count += 1;
                soft_high += usize::from(val >= 980);
            }
        }
    }
    let (verdict, reason, bell_state) = verdict_and_bell(min_hard, min_cell, soft_count, soft_high);
    Summary {
        min_hard,
        min_soft,
        min_cell,
        verdict,
        reason,
        bell_state,
    }
}

fn collect_sources(scene: &ValidatedScene) -> ([Option<SceneSource>; 4], Vec<usize>) {
    let mut vp_sources = [None; 4];
    let mut pre_counts = Vec::with_capacity(scene.viewports.len());
    for vp in &scene.viewports {
        vp_sources[vp.tier.column_idx()] = Some(vp.source);
        pre_counts.push(vp.nodes.len());
    }
    (vp_sources, pre_counts)
}

fn build_coverage_report(
    scene: &ValidatedScene,
    pre_counts: &[usize],
    eff_scope: AnalysisScope,
) -> (Vec<CoverageEntry>, bool, &'static str, Option<String>) {
    let mut coverage = Vec::new();
    let (mut pre_total, mut ana_total, mut dropped) = (0usize, 0usize, 0usize);
    for (vp, &pre) in scene.viewports.iter().zip(pre_counts) {
        let ana = vp.nodes.len();
        pre_total += pre;
        ana_total += ana;
        if eff_scope == AnalysisScope::Viewport {
            dropped += pre.saturating_sub(ana);
        }
        if let Some(c) = vp.coverage {
            coverage.push(CoverageEntry {
                tier: vp.tier,
                eligible_nodes: c.eligible_nodes,
                collected_nodes: c.collected_nodes,
                analyzed_nodes: ana as u32,
                truncated: c.truncated,
            });
        }
    }
    let (truncated, status, warning) = summarize_coverage(
        &coverage,
        scene.viewports.len(),
        pre_total,
        ana_total,
        dropped,
    );
    (coverage, truncated, status, warning)
}

fn run_eval_rules(scene: &ValidatedScene, bands: fit::ProfileBands, st: &mut EvalState) {
    for vp in &scene.viewports {
        let col = vp.tier.column_idx();
        st.record(0, col, geometry::eval_dsn015(vp));
        st.record(1, col, ergonomics::eval_dsn017(vp, bands));
        st.record(2, col, ergonomics::eval_dsn018(vp));
        st.record(3, col, perception::eval_dsn020(vp, bands));
        st.record(4, col, geometry::eval_dsn021(vp, bands));
        st.record(5, col, geometry::eval_dsn023(vp, bands));
        st.record(6, col, perception::eval_dsn024(vp, bands));
    }
    st.record(7, 4, continuity::eval_dsn026(&scene.viewports, bands));
    st.findings.sort_by(|a, b| {
        b.is_high
            .cmp(&a.is_high)
            .then_with(|| a.score_bps.cmp(&b.score_bps))
            .then_with(|| a.rule.cmp(b.rule))
            .then_with(|| a.col_idx.cmp(&b.col_idx))
    });
    st.findings.truncate(MAX_FINDINGS);
}

fn evaluate_scene(
    scene: &mut ValidatedScene,
    tone: UxTone,
    scope_override: Option<AnalysisScope>,
    custom_spec: Option<MatrixSpec>,
) -> UxReport {
    let eff_scope = scope_override.unwrap_or(scene.scope);
    let (vp_sources, pre_counts) = collect_sources(scene);
    if eff_scope == AnalysisScope::Viewport {
        apply_viewport_scope(&mut scene.viewports);
    }
    let (coverage, truncated, coverage_status, coverage_warning) =
        build_coverage_report(scene, &pre_counts, eff_scope);
    let bands = custom_spec.as_ref().map_or_else(
        || profile_bands(scene.profile),
        MatrixSpec::to_profile_bands,
    );
    let mut st = EvalState {
        tone,
        scope: eff_scope,
        vp_sources,
        cells: [[None; 5]; 8],
        soft_overrides: [[false; 5]; 8],
        findings: Vec::new(),
    };
    run_eval_rules(scene, bands, &mut st);
    let sum = summarize_cells(&st.cells, &st.soft_overrides);
    UxReport {
        profile: scene.profile,
        matrix_preset: custom_spec.map(|s| s.id),
        scope: eff_scope,
        truncated,
        coverage_status,
        coverage_warning,
        coverage,
        verdict: sum.verdict,
        tone: st.tone,
        incomplete_reason: sum.reason,
        min_hard: sum.min_hard,
        min_soft: sum.min_soft,
        min_cell: sum.min_cell,
        bell_state: sum.bell_state,
        cells: st.cells,
        findings: st.findings,
    }
}

pub(super) fn parse_scene_bundle(body: &str) -> Result<UxSceneBundle, SceneError> {
    serde_json::from_str(body).map_err(|_| SceneError {
        profile: "unknown",
        reason: "invalid_json",
    })
}

#[cfg(feature = "design-vision")]
pub(super) fn evaluate_ux_bundle(
    bundle: UxSceneBundle,
    custom_spec: Option<MatrixSpec>,
    barbaric: bool,
    json_output: bool,
) -> Result<String, Error> {
    let tone = if barbaric {
        UxTone::Barbaric
    } else {
        UxTone::Standard
    };
    let fallback_scope = bundle.scope.unwrap_or(AnalysisScope::FullDocument);
    let report = match validate_bundle(bundle) {
        Ok(mut scene) => evaluate_scene(&mut scene, tone, None, custom_spec),
        Err(err) => incomplete_report(
            err.profile,
            custom_spec.map(|s| s.id),
            fallback_scope,
            err.reason,
            tone,
        ),
    };
    if json_output {
        render_json(&report)
    } else {
        Ok(render_tsv(&report))
    }
}

/// Evaluate a multi-viewport `UxSceneBundle` JSON payload into the deterministic
/// 8-rule UX fit matrix (`DSN-015`..`DSN-026`) in TSV or JSON format.
/// Enforces `MAX_SCAN_BYTES` and fails closed with zero input reflection.
pub fn audit_ux_matrix(input: &str) -> Result<String, Error> {
    if input.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);
    let (dirs, body) = strip_directives(&normalized)?;
    let tone = dirs.tone.unwrap_or(UxTone::Standard);
    let format = dirs.format.unwrap_or(UxFormat::Tsv);
    let report = match parse_scene_bundle(body).and_then(validate_bundle) {
        Ok(mut scene) => evaluate_scene(&mut scene, tone, dirs.scope, dirs.matrix_spec),
        Err(err) => incomplete_report(
            err.profile,
            dirs.matrix_spec.map(|s| s.id),
            dirs.scope.unwrap_or(AnalysisScope::FullDocument),
            err.reason,
            tone,
        ),
    };
    match format {
        UxFormat::Tsv => Ok(render_tsv(&report)),
        UxFormat::Json => render_json(&report),
    }
}
