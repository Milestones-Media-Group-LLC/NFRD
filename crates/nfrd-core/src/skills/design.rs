//! Compiled pure-Rust UI/UX design profiler and static HTML/CSS/SVG/DTCG auditor.
//! Backed by `lattice_graph::semantic::Bm25Index` and bounded `lattice_extract::ast`
//! Tree-sitter traversal. Emits only static profile guidance, rule IDs, line numbers,
//! numeric metrics/ratios, and actions; never reflects raw untrusted input.

#![forbid(unsafe_code)]

mod color;
mod css;
mod dtcg;
mod html;
mod profiles;
mod props;
mod ux_matrix;
#[cfg(feature = "design-vision")]
pub mod vision;

pub use profiles::recommend_ui_ux;
pub use ux_matrix::golden::{
    GOLDEN_MANIFEST_HEADER, GoldenManifestEntry, GoldenSplit, MAX_GOLDEN_ENTRIES,
    filter_golden_entries, parse_golden_manifest, render_golden_manifest,
    select_reference_for_calibration, upsert_golden_entry,
    validate_complete_controlled_scene_for_preset, validate_complete_controlled_scene_json,
    validate_complete_ux_scene_json, validate_golden_entry,
};
pub use ux_matrix::golden_accuracy::{
    AccuracyCaseResult, ConfusionMatrix, ExpectedGroundTruth, GROUND_TRUTH_SCHEMA_VERSION,
    GroundTruthAccuracyReport, GroundTruthCase, GroundTruthSuite, evaluate_ground_truth_accuracy,
    parse_ground_truth_suite, render_ground_truth_accuracy_tsv,
};
pub use ux_matrix::golden_provenance::{
    ExpectedMeasurementStates, GROUND_TRUTH_SCHEMA_VERSION_V2, GroundTruthProvenance,
    ViewportCaptureSpec, compute_ground_truth_provenance_sha256, expected_measurement_for_case,
    validate_scene_capture_contract, validate_scene_provenance_contract,
};
pub use ux_matrix::{
    BASELINE_VERSION, BaselineCells, BaselineCoverageEntry, BaselineDelta, BaselineDiffReport,
    BaselineManifold, BaselineMeasurements, BaselineRow, BaselineViewportCurve, CRAFT_AXES,
    DEFAULT_BASELINE_TOLERANCE, MANIFOLD_VERSION, MATRIX_SPEC_VERSION, ManifoldProjection,
    MatrixSpec, RuleMeasurement, RuleMeasurementState, UxBaseline, UxManifold, VIEWPORT_KNOTS_PX,
    ViewportCurveFit, audit_ux_matrix, baseline_from_report_json, builtin_matrix_preset,
    builtin_ux_manifold, calibrate_matrix_spec, compare_ux_baseline, distill_ux_manifold,
    manifold_config_digest, parse_matrix_spec, parse_ux_baseline, parse_ux_manifold, phi_basis,
    render_baseline_diff_json, render_baseline_diff_tsv, render_ux_baseline_json,
};

use super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use lattice_extract::ast::{self, AstError};
use std::fmt::Write as _;

const MAX_FINDINGS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Severity {
    Review,
    High,
}

impl Severity {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "Review",
            Self::High => "High",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    Clean,
    Review,
    High,
    Incomplete,
}

impl Verdict {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Review => "Review",
            Self::High => "High",
            Self::Incomplete => "Incomplete",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UiLang {
    Html,
    Css,
    Svg,
    Dtcg,
}

impl UiLang {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Css => "css",
            Self::Svg => "svg",
            Self::Dtcg => "dtcg",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AuditFinding {
    rule: &'static str,
    severity: Severity,
    category: &'static str,
    line: usize,
    value: usize,
    threshold: usize,
    action: &'static str,
}

fn node_text<'a>(node: ast::tree_sitter::Node<'_>, bytes: &'a [u8]) -> &'a str {
    let range = node.byte_range();
    let end = range.end.min(bytes.len());
    let start = range.start.min(end);
    std::str::from_utf8(&bytes[start..end]).unwrap_or("")
}

fn direct_child<'a>(
    node: ast::tree_sitter::Node<'a>,
    kind: &str,
) -> Option<ast::tree_sitter::Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| child.kind() == kind)
}

fn push_finding(findings: &mut Vec<AuditFinding>, finding: AuditFinding) {
    if findings.len() >= MAX_FINDINGS {
        return;
    }
    if !findings
        .iter()
        .any(|f| f.rule == finding.rule && f.line == finding.line)
    {
        findings.push(finding);
    }
}

fn dsn_finding(
    rule: &'static str,
    severity: Severity,
    category: &'static str,
    line: usize,
    action: &'static str,
) -> AuditFinding {
    AuditFinding {
        rule,
        severity,
        category,
        line,
        value: 1,
        threshold: 0,
        action,
    }
}

fn push_slop_purple_finding(findings: &mut Vec<AuditFinding>, line: usize) {
    push_finding(
        findings,
        dsn_finding(
            "DSN-006",
            Severity::Review,
            "slop_palette",
            line,
            "Replace generic indigo/violet AI gradient hues with a restrained perceptual palette.",
        ),
    );
}

fn push_harsh_bw_finding(findings: &mut Vec<AuditFinding>, line: usize) {
    push_finding(
        findings,
        dsn_finding(
            "DSN-006",
            Severity::Review,
            "slop_palette",
            line,
            "Soften harsh #000000/#ffffff pairing with tinted charcoal ink and off-white surface tones.",
        ),
    );
}

fn map_ast_err(err: AstError) -> Result<bool, Error> {
    match err {
        AstError::InputTooLarge { .. } => Err(Error::InputLimit),
        AstError::Grammar => Err(Error::InvalidCatalog(
            "grammar initialization failed".into(),
        )),
        _ => Ok(true),
    }
}

fn parse_lang_spec(spec: &str) -> Result<UiLang, Error> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "html" | "htm" => Ok(UiLang::Html),
        "css" => Ok(UiLang::Css),
        "svg" => Ok(UiLang::Svg),
        "dtcg" => Ok(UiLang::Dtcg),
        _ => Err(Error::NotFound("unsupported language directive".into())),
    }
}

fn infer_ui_lang(src: &str) -> UiLang {
    const HTML_MARKERS: &[&str] = &["<!doctype", "<html", "<body", "<div", "<button", "<img"];
    let trimmed = src.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let is_dtcg = src.contains('{') && ["\"$value\"", "\"$type\""].iter().any(|k| src.contains(k));
    if trimmed.starts_with('{') && is_dtcg {
        return UiLang::Dtcg;
    }
    if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
        return UiLang::Svg;
    }
    if HTML_MARKERS.iter().any(|m| lower.contains(m)) {
        return UiLang::Html;
    }
    if lower.contains("<svg") {
        return UiLang::Svg;
    }
    if is_dtcg { UiLang::Dtcg } else { UiLang::Css }
}

fn parse_ui_lang_header(normalized: &str) -> Result<(UiLang, &str, usize), Error> {
    if let Some((first_line, rest)) = normalized.split_once('\n') {
        let trimmed = first_line.trim();
        if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("lang:") {
            return Ok((parse_lang_spec(&trimmed[5..])?, rest, 1));
        }
    } else {
        let trimmed = normalized.trim();
        if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("lang:") {
            return Ok((parse_lang_spec(&trimmed[5..])?, "", 1));
        }
    }
    Ok((infer_ui_lang(normalized), normalized, 0))
}

/// Audit HTML, CSS, SVG, or W3C DTCG JSON for accessibility, contrast, craft,
/// token structure, and active-SVG-script hazards.
/// Enforces `MAX_SCAN_BYTES` and `WalkLimits::DEFAULT`; never reflects raw input.
pub fn audit_ui(input: &str) -> Result<String, Error> {
    if input.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);
    let (lang, body, line_offset) = parse_ui_lang_header(&normalized)?;

    let mut findings: Vec<AuditFinding> = Vec::new();
    let incomplete = match lang {
        UiLang::Css => css::audit_css_body(body, line_offset, &mut findings)?,
        UiLang::Html | UiLang::Svg => {
            html::audit_html_or_svg(lang, body, line_offset, &mut findings)?
        }
        UiLang::Dtcg => dtcg::audit_dtcg(body, line_offset, &mut findings),
    };

    findings.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.rule.cmp(b.rule)));
    findings.truncate(MAX_FINDINGS);

    let verdict = if incomplete {
        Verdict::Incomplete
    } else if findings.iter().any(|f| f.severity == Severity::High) {
        Verdict::High
    } else if !findings.is_empty() {
        Verdict::Review
    } else {
        Verdict::Clean
    };

    let mut out = String::new();
    let _ = writeln!(out, "skill: design.ui-audit");
    let _ = writeln!(out, "lang: {}", lang.as_str());
    let _ = writeln!(out, "verdict: {}", verdict.as_str());
    let _ = writeln!(out, "findings: {}", findings.len());
    let _ = writeln!(
        out,
        "rule\tseverity\tcategory\tline\tvalue\tthreshold\taction"
    );
    for f in findings {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            f.rule,
            f.severity.as_str(),
            f.category,
            f.line,
            f.value,
            f.threshold,
            f.action
        );
    }
    Ok(out)
}
