//! Multi-viewport UX fit matrix evaluator (`design.ux-matrix`).
//! Pure, deterministic, fail-closed, and zero-input-reflection.

#![forbid(unsafe_code)]

mod baseline;
mod baseline_check;
mod baseline_diff;
mod baseline_manifold;
mod confidence;
mod continuity;
mod ergonomics;
pub(super) mod evidence_model;
mod fit;
mod geometry;
pub(super) mod golden;
pub(super) mod golden_accuracy;
pub(super) mod golden_provenance;
pub(super) mod manifold;
mod manifold_linalg;
pub(super) mod measurement;
mod measurement_vp;
mod perception;
pub(super) mod pixel_gate;
mod rect_math;
mod render;
mod report_contract;
pub(super) mod scene;
mod scope;
mod spec;

pub use baseline::{
    BASELINE_VERSION, BaselineCells, BaselineCoverageEntry, BaselineDelta, BaselineDiffReport,
    BaselineManifold, BaselineRow, BaselineViewportCurve, DEFAULT_BASELINE_TOLERANCE, UxBaseline,
    baseline_from_report_json, compare_ux_baseline, parse_ux_baseline, render_baseline_diff_json,
    render_baseline_diff_tsv, render_ux_baseline_json,
};
pub use manifold::{
    CRAFT_AXES, MANIFOLD_VERSION, ManifoldProjection, UxManifold, VIEWPORT_KNOTS_PX,
    ViewportCurveFit, builtin_ux_manifold, distill_ux_manifold, manifold_config_digest,
    parse_ux_manifold, phi_basis,
};
pub use measurement::{BaselineMeasurements, RuleMeasurement, RuleMeasurementState};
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
use render::{incomplete_report, render_json, render_tsv};
use scene::{
    AnalysisScope, SceneError, SceneSource, UxSceneBundle, ValidatedScene, validate_bundle,
};
use scope::{
    CoverageEntry, apply_viewport_scope, build_coverage_meta, classify_finding_diag,
    strip_directives,
};

const MAX_FINDINGS: usize = 128;

pub(super) use measurement::{UxFormat, UxTone, UxVerdict};

#[cfg(feature = "design-vision")]
pub(super) struct BundleEvalOpts {
    pub custom_spec: Option<MatrixSpec>,
    pub scope_override: Option<AnalysisScope>,
    pub curve: Option<manifold::UxManifold>,
    pub hybrid_requested: bool,
    pub barbaric: bool,
    pub json_output: bool,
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
    pub declared_value: Option<f64>,
    pub measured_value: Option<f64>,
    pub conflicting_evidence: bool,
    pub action: &'static str,
}

pub(super) struct UxReport {
    pub profile: &'static str,
    pub matrix_preset: Option<String>,
    pub(in crate::skills::design::ux_matrix) effective_bands: Option<fit::ProfileBands>,
    pub scope: AnalysisScope,
    pub collected_scope: AnalysisScope,
    pub truncated: bool,
    pub coverage_status: &'static str,
    pub dom_coverage_status: &'static str,
    pub pixel_coverage_status: &'static str,
    pub coverage_warning: Option<String>,
    pub coverage: Vec<CoverageEntry>,
    pub verdict: UxVerdict,
    pub tone: UxTone,
    pub incomplete_reason: Option<&'static str>,
    pub min_hard: Option<i16>,
    pub min_soft: Option<i16>,
    pub min_cell: Option<i16>,
    pub bell_state: &'static str,
    pub curve: Option<manifold::ManifoldProjection>,
    pub(in crate::skills::design::ux_matrix) measurements: measurement::SceneMeasurementSummary,
    pub cells: [[Option<i16>; 5]; 8],
    pub findings: Vec<FindingEntry>,
}

struct EvalState {
    tone: UxTone,
    scope: AnalysisScope,
    vp_sources: [Option<(SceneSource, bool)>; 4],
    ch: render::CellChannels,
    findings: Vec<FindingEntry>,
}

impl EvalState {
    fn new(
        tone: UxTone,
        scope: AnalysisScope,
        vp_sources: [Option<(SceneSource, bool)>; 4],
    ) -> Self {
        Self {
            tone,
            scope,
            vp_sources,
            ch: render::CellChannels {
                cells: [[None; 5]; 8],
                hard_cells: [[None; 5]; 8],
                confirmed_soft_cells: [[None; 5]; 8],
                soft_cells: [[None; 5]; 8],
            },
            findings: Vec::new(),
        }
    }

    fn push_finding(&mut self, row_idx: usize, col_idx: usize, o: CellOutcome, is_high: bool) {
        let spec = RULES[row_idx];
        let vp_src = self.vp_sources.get(col_idx).copied().flatten();
        let (f_scope, base_conf, base_ev) =
            classify_finding_diag(self.scope, col_idx, o.relation, vp_src);
        let action = if self.tone == UxTone::Barbaric {
            barbaric_action(spec.rule)
        } else {
            o.action
        };
        self.findings.push(FindingEntry {
            rule: spec.rule,
            is_high,
            category: spec.category,
            col_idx,
            score_bps: o.score,
            value: o.value,
            threshold: o.threshold,
            relation: o.relation,
            refs: o.refs,
            scope: f_scope,
            confidence: o.confidence_override.unwrap_or(base_conf),
            evidence: o.evidence_override.unwrap_or(base_ev),
            declared_value: o.declared_value,
            measured_value: o.measured_value,
            conflicting_evidence: o.conflicting_evidence,
            action,
        });
    }

    fn record_dual(&mut self, row_idx: usize, col_idx: usize, dual: fit::DualOutcome) {
        let spec = RULES[row_idx];
        let c_score = dual.confirmed.as_ref().map(|o| o.score);
        let a_score = dual.advisory.as_ref().map(|o| o.score);
        let cell_min = match (c_score, a_score) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if cell_min.is_none() {
            return;
        }
        self.ch.cells[row_idx][col_idx] = cell_min;
        if spec.is_hard {
            self.ch.hard_cells[row_idx][col_idx] = c_score;
            self.ch.soft_cells[row_idx][col_idx] = a_score;
        } else {
            self.ch.confirmed_soft_cells[row_idx][col_idx] = c_score;
            self.ch.soft_cells[row_idx][col_idx] = cell_min;
        }
        if let Some(c) = dual.confirmed
            && c.score < 0
        {
            let is_high = spec.is_hard || c.score <= -500;
            self.push_finding(row_idx, col_idx, c, is_high);
        }
        if let Some(a) = dual.advisory
            && a.score < 0
        {
            self.push_finding(row_idx, col_idx, a, false);
        }
    }

    fn record(&mut self, row_idx: usize, col_idx: usize, outcome: Option<CellOutcome>) {
        self.record_dual(row_idx, col_idx, fit::DualOutcome::from_single(outcome));
    }
}

use render::summarize_cells;

fn run_eval_rules(
    scene: &ValidatedScene,
    bands: fit::ProfileBands,
    st: &mut EvalState,
) -> Vec<measurement_vp::ViewportRuleMeasurements> {
    let mut vp_meas = Vec::with_capacity(scene.viewports.len());
    for vp in &scene.viewports {
        let col = vp.tier.column_idx();
        let d15 = geometry::eval_dsn015(vp);
        let (d17, tgt, tgt_r) = ergonomics::eval_dsn017_with_evidence(vp, bands);
        let (d24, ctr, ctr_r) = perception::eval_dsn024_with_evidence(vp, bands);
        vp_meas.push(measurement_vp::build_vp_measurements(
            vp,
            d15.as_ref(),
            (tgt, tgt_r),
            (ctr, ctr_r),
        ));
        st.record(0, col, d15);
        st.record_dual(1, col, d17);
        st.record_dual(2, col, ergonomics::eval_dsn018(vp, bands));
        st.record_dual(3, col, perception::eval_dsn020(vp, bands));
        st.record_dual(4, col, geometry::eval_dsn021(vp, bands));
        st.record_dual(5, col, geometry::eval_dsn023(vp, bands));
        st.record_dual(6, col, d24);
    }
    st.record_dual(7, 4, continuity::eval_dsn026(&scene.viewports, bands));
    st.findings.sort_by(|a, b| {
        (b.is_high, a.score_bps, a.rule, a.col_idx, a.relation).cmp(&(
            a.is_high,
            b.score_bps,
            b.rule,
            b.col_idx,
            b.relation,
        ))
    });
    st.findings.truncate(MAX_FINDINGS);
    vp_meas
}

struct SceneEvalParams<'a> {
    tone: UxTone,
    scope_override: Option<AnalysisScope>,
    custom_spec: Option<MatrixSpec>,
    curve: Option<&'a manifold::UxManifold>,
    hybrid_requested: bool,
}

fn evaluate_scene(scene: &mut ValidatedScene, p: SceneEvalParams<'_>) -> UxReport {
    let collected_scope = scene.scope;
    let eff_scope = p.scope_override.unwrap_or(collected_scope);
    let (vp_sources, pre_counts) = pixel_gate::collect_vp_sources(scene);
    if eff_scope == AnalysisScope::Viewport {
        apply_viewport_scope(&mut scene.viewports);
    }
    let meta = build_coverage_meta(
        &scene.viewports,
        &pre_counts,
        (collected_scope, eff_scope),
        p.hybrid_requested,
    );
    let bands = p.custom_spec.as_ref().map_or_else(
        || profile_bands(scene.profile),
        MatrixSpec::to_profile_bands,
    );
    let mut st = EvalState::new(p.tone, eff_scope, vp_sources);
    let vp_meas = run_eval_rules(scene, bands, &mut st);
    let sum = summarize_cells(&st.ch);
    let dims_ok = evidence_model::scene_has_canonical_tier_dims(scene);
    let measurements =
        measurement::summarize_measurements(vp_meas, &st.ch.cells, &st.findings, dims_ok);
    let (verdict, incomplete_reason, bell_state) =
        measurement::apply_verdict(sum.verdict, sum.reason, sum.bell_state, &measurements);
    let curve = p.curve.map(|m| {
        manifold::project_scene_onto_manifold(
            scene,
            bands,
            m,
            sum.min_hard,
            verdict == UxVerdict::High,
        )
    });
    UxReport {
        profile: scene.profile,
        matrix_preset: p.custom_spec.map(|s| s.id),
        effective_bands: Some(bands),
        scope: eff_scope,
        collected_scope,
        truncated: meta.truncated,
        coverage_status: meta.overall_status,
        dom_coverage_status: meta.dom_status,
        pixel_coverage_status: meta.pixel_status,
        coverage_warning: meta.warning,
        coverage: meta.entries,
        verdict,
        tone: st.tone,
        incomplete_reason,
        min_hard: sum.min_hard,
        min_soft: sum.min_soft,
        min_cell: sum.min_cell,
        bell_state,
        curve,
        measurements,
        cells: st.ch.cells,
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
    opts: BundleEvalOpts,
) -> Result<String, Error> {
    let tone = if opts.barbaric {
        UxTone::Barbaric
    } else {
        UxTone::Standard
    };
    let fallback_scope = bundle.scope.unwrap_or(AnalysisScope::FullDocument);
    let report = match validate_bundle(bundle) {
        Ok(mut scene) => evaluate_scene(
            &mut scene,
            SceneEvalParams {
                tone,
                scope_override: opts.scope_override,
                custom_spec: opts.custom_spec,
                curve: opts.curve.as_ref(),
                hybrid_requested: opts.hybrid_requested,
            },
        ),
        Err(err) => incomplete_report(
            err.profile,
            opts.custom_spec.map(|s| s.id),
            fallback_scope,
            err.reason,
            tone,
        ),
    };
    if opts.json_output {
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
        Ok(mut scene) => evaluate_scene(
            &mut scene,
            SceneEvalParams {
                tone,
                scope_override: dirs.scope,
                custom_spec: dirs.matrix_spec,
                curve: dirs.curve.as_ref(),
                hybrid_requested: false,
            },
        ),
        Err(err) => incomplete_report(
            err.profile,
            dirs.matrix_spec.map(|s| s.id),
            dirs.scope.unwrap_or(AnalysisScope::FullDocument),
            err.reason,
            tone,
        ),
    };
    let rendered = match format {
        UxFormat::Tsv => render_tsv(&report),
        UxFormat::Json => render_json(&report)?,
    };
    let Some(base_json) = dirs.baseline_json.as_deref() else {
        return Ok(rendered);
    };
    let json_rep = if format == UxFormat::Json {
        rendered.clone()
    } else {
        render_json(&report)?
    };
    let tol = dirs.baseline_tol.unwrap_or(DEFAULT_BASELINE_TOLERANCE);
    baseline_check::attach_baseline_diff(
        rendered,
        &json_rep,
        base_json,
        tol,
        format == UxFormat::Json,
    )
}
