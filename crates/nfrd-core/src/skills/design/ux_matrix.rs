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
mod spec;

pub use spec::{
    MATRIX_SPEC_VERSION, MatrixSpec, builtin_matrix_preset, calibrate_matrix_spec,
    parse_matrix_spec,
};

use super::super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use fit::{CellOutcome, RULES, barbaric_action, profile_bands};
use render::{render_json, render_tsv};
use scene::{SceneError, UxSceneBundle, ValidatedScene, validate_bundle};
use spec::canonical_preset_id;

const MAX_FINDINGS: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum UxTone {
    Standard,
    Barbaric,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum UxFormat {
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
    pub action: &'static str,
}

pub(super) struct UxReport {
    pub profile: &'static str,
    pub matrix_preset: Option<String>,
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
    reason: &'static str,
    tone: UxTone,
) -> UxReport {
    UxReport {
        profile,
        matrix_preset,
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

#[derive(Default)]
struct Directives {
    tone: Option<UxTone>,
    format: Option<UxFormat>,
    matrix_spec: Option<MatrixSpec>,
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

fn strip_directives(
    normalized: &str,
) -> Result<(UxTone, UxFormat, Option<MatrixSpec>, &str), Error> {
    let mut dirs = Directives::default();
    let mut rest = normalized;
    for _ in 0..3 {
        let (line, tail) = rest.split_once('\n').unwrap_or((rest, ""));
        if !parse_directive(line.trim(), &mut dirs)? {
            break;
        }
        rest = tail;
    }
    Ok((
        dirs.tone.unwrap_or(UxTone::Standard),
        dirs.format.unwrap_or(UxFormat::Tsv),
        dirs.matrix_spec,
        rest,
    ))
}

fn min_opt(a: Option<i16>, b: i16) -> Option<i16> {
    Some(a.map_or(b, |cur| cur.min(b)))
}

struct EvalState {
    tone: UxTone,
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
            min_cell = min_opt(min_cell, val);
            if RULES[idx].is_hard && !soft_overrides[idx][col] {
                min_hard = min_opt(min_hard, val);
            } else {
                min_soft = min_opt(min_soft, val);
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

fn evaluate_scene(
    scene: &ValidatedScene,
    tone: UxTone,
    custom_spec: Option<MatrixSpec>,
) -> UxReport {
    let bands = custom_spec.as_ref().map_or_else(
        || profile_bands(scene.profile),
        MatrixSpec::to_profile_bands,
    );
    let mut st = EvalState {
        tone,
        cells: [[None; 5]; 8],
        soft_overrides: [[false; 5]; 8],
        findings: Vec::new(),
    };
    for vp in &scene.viewports {
        let col = vp.tier.column_idx();
        st.record(0, col, geometry::eval_dsn015(vp));
        st.record(1, col, ergonomics::eval_dsn017(vp, bands));
        st.record(2, col, ergonomics::eval_dsn018(vp));
        st.record(3, col, perception::eval_dsn020(vp));
        st.record(4, col, geometry::eval_dsn021(vp, bands));
        st.record(5, col, geometry::eval_dsn023(vp, bands));
        st.record(6, col, perception::eval_dsn024(vp, bands));
    }
    st.record(7, 4, continuity::eval_dsn026(&scene.viewports, bands));
    let sum = summarize_cells(&st.cells, &st.soft_overrides);
    st.findings.sort_by(|a, b| {
        b.is_high
            .cmp(&a.is_high)
            .then_with(|| a.score_bps.cmp(&b.score_bps))
            .then_with(|| a.rule.cmp(b.rule))
            .then_with(|| a.col_idx.cmp(&b.col_idx))
    });
    st.findings.truncate(MAX_FINDINGS);
    UxReport {
        profile: scene.profile,
        matrix_preset: custom_spec.map(|s| s.id),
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
    let report = match validate_bundle(bundle) {
        Ok(scene) => evaluate_scene(&scene, tone, custom_spec),
        Err(err) => incomplete_report(err.profile, custom_spec.map(|s| s.id), err.reason, tone),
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
    let (tone, format, custom_spec, body) = strip_directives(&normalized)?;
    let report = match parse_scene_bundle(body).and_then(validate_bundle) {
        Ok(scene) => evaluate_scene(&scene, tone, custom_spec),
        Err(err) => incomplete_report(err.profile, custom_spec.map(|s| s.id), err.reason, tone),
    };
    match format {
        UxFormat::Tsv => Ok(render_tsv(&report)),
        UxFormat::Json => render_json(&report),
    }
}
