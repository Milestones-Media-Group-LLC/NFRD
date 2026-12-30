//! Compiled pure-Rust Barberism complexity evaluator backed by the unified
//! `lattice-extract` Core Spine (`ExtractorRegistry::analyze_file` -> `FileComplexityMetrics`).
//!
//! Evaluates `BRB-001..BRB-010` purely from numeric `FileComplexityMetrics` without
//! per-language Tree-sitter walkers and without reflecting untrusted identifiers or snippets.

use super::barberism_diff::audit_oversized;
use super::barberism_lang::parse_lang_header;
use super::barberism_tone::{render_findings_table, strip_tone_header, write_tone_header};
use super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use lattice_core::{
    AdapterCapability, AdapterRuntime, CallableMetrics, FileComplexityMetrics, FileExtractor,
    FileInput,
};
use lattice_extract::ast::AstError;
use lattice_extract::{ExtractorRegistry, GenericFallbackStrategy, SpineAdapter};
use std::fmt::Write as _;
use std::sync::OnceLock;

pub use super::barberism_diff::audit_diff;
pub use super::barberism_lang::infer_lang_for_ext;
pub use super::barberism_tone::BarberismTone;

/// Upper byte ceiling for line-scanning oversized files into a structured `BRB-000` finding.
pub const MAX_OVERSIZED_SCAN_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Severity {
    Review,
    High,
}

impl Severity {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Review => "Review",
            Self::High => "High",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AuditFinding {
    pub(crate) rule: &'static str,
    pub(crate) severity: Severity,
    pub(crate) category: &'static str,
    pub(crate) line: usize,
    pub(crate) value: usize,
    pub(crate) threshold: usize,
    pub(crate) action: &'static str,
}

#[derive(Clone, Copy)]
pub(crate) struct ThresholdRule {
    pub(crate) rule: &'static str,
    pub(crate) category: &'static str,
    pub(crate) review: usize,
    pub(crate) high: usize,
    pub(crate) action: &'static str,
}

pub(crate) fn push_if_exceeds(
    out: &mut Vec<AuditFinding>,
    spec: ThresholdRule,
    line: usize,
    value: usize,
) {
    if value <= spec.review {
        return;
    }
    let severity = if value > spec.high {
        Severity::High
    } else {
        Severity::Review
    };
    out.push(AuditFinding {
        rule: spec.rule,
        severity,
        category: spec.category,
        line,
        value,
        threshold: spec.review,
        action: spec.action,
    });
}

const RULE_FN_LEN: ThresholdRule = ThresholdRule {
    rule: "BRB-001",
    category: "oversized_function",
    review: 60,
    high: 120,
    action: "Split oversized function into cohesive single-purpose helpers or remove dead branches.",
};
const RULE_NESTING: ThresholdRule = ThresholdRule {
    rule: "BRB-002",
    category: "deep_control_nesting",
    review: 4,
    high: 6,
    action: "Flatten deep nesting with early returns, guard clauses, or small helpers.",
};
const RULE_BRANCHES: ThresholdRule = ThresholdRule {
    rule: "BRB-003",
    category: "high_branch_complexity",
    review: 10,
    high: 20,
    action: "Replace tangled branching with lookup tables, state enums, or focused functions.",
};
const RULE_PARAMS: ThresholdRule = ThresholdRule {
    rule: "BRB-004",
    category: "excessive_parameters",
    review: 5,
    high: 8,
    action: "Group related parameters into a typed config or request struct.",
};
const RULE_IMPORTS: ThresholdRule = ThresholdRule {
    rule: "BRB-008",
    category: "import_sprawl",
    review: 15,
    high: 30,
    action: "Trim unused or overly fragmented imports to reduce module coupling.",
};
const RULE_FILE_LOC: ThresholdRule = ThresholdRule {
    rule: "BRB-009",
    category: "oversized_file",
    review: 400,
    high: 800,
    action: "Decompose oversized file along cohesive domain boundaries.",
};

fn shared_registry() -> &'static ExtractorRegistry {
    static REGISTRY: OnceLock<ExtractorRegistry> = OnceLock::new();
    REGISTRY.get_or_init(ExtractorRegistry::default_builtin)
}

fn is_trivial_wrapper(c: &CallableMetrics) -> bool {
    let body_small = (1..=3).contains(&c.body_nonblank_lines) && c.stmt_count <= 1;
    let linear_single_call =
        c.branch_complexity == 1 && c.max_control_nesting == 0 && c.call_count == 1;
    c.is_concrete && !c.in_trait_or_interface && !c.in_test && body_small && linear_single_call
}

struct EvalCtx<'a> {
    lang: &'a str,
    lines: &'a [&'a str],
    line_offset: usize,
}

fn evaluate_callable(c: &CallableMetrics, ctx: &EvalCtx<'_>, findings: &mut Vec<AuditFinding>) {
    let line = c.line as usize + ctx.line_offset;
    push_if_exceeds(findings, RULE_FN_LEN, line, c.span_lines as usize);
    push_if_exceeds(findings, RULE_NESTING, line, c.max_control_nesting as usize);
    push_if_exceeds(findings, RULE_BRANCHES, line, c.branch_complexity as usize);
    push_if_exceeds(findings, RULE_PARAMS, line, c.params as usize);
    if is_trivial_wrapper(c)
        && !super::barberism_lang::callable_body_has_computation(
            ctx.lang,
            ctx.lines,
            c.line,
            c.span_lines,
        )
    {
        findings.push(AuditFinding {
            rule: "BRB-006",
            severity: Severity::Review,
            category: "trivial_wrapper",
            line,
            value: c.body_nonblank_lines as usize,
            threshold: 3,
            action: "Inline single-call pass-through wrappers unless required by a public contract.",
        });
    }
}

fn push_line_findings(
    m: &FileComplexityMetrics,
    line_offset: usize,
    findings: &mut Vec<AuditFinding>,
) {
    for &line in &m.single_method_interface_lines {
        findings.push(AuditFinding {
            rule: "BRB-005",
            severity: Severity::Review,
            category: "single_method_abstraction",
            line: line as usize + line_offset,
            value: 1,
            threshold: 1,
            action: "Replace single-method trait/interface with a concrete type or function unless multiple impls exist.",
        });
    }
    for &line in &m.empty_catch_lines {
        findings.push(AuditFinding {
            rule: "BRB-010",
            severity: Severity::Review,
            category: "swallowed_error_or_panic_density",
            line: line as usize + line_offset,
            value: 1,
            threshold: 0,
            action: "Handle, wrap, or propagate errors explicitly instead of silently swallowing them.",
        });
    }
}

fn evaluate_file_metrics(
    m: &FileComplexityMetrics,
    ctx: &EvalCtx<'_>,
) -> (Vec<AuditFinding>, usize) {
    let line_offset = ctx.line_offset;
    let mut findings = Vec::new();
    for c in &m.callables {
        evaluate_callable(c, ctx, &mut findings);
    }
    push_line_findings(m, line_offset, &mut findings);
    let code_lines = m.code_lines as usize;
    let comment_lines = m.comment_lines as usize;
    let comment_ratio_pct = (comment_lines * 100)
        .checked_div(code_lines + comment_lines)
        .unwrap_or(0);
    let first_banner = m.banner_comment_lines.first().copied();
    if (code_lines >= 20 && comment_ratio_pct > 45) || first_banner.is_some() {
        findings.push(AuditFinding {
            rule: "BRB-007",
            severity: Severity::Review,
            category: "comment_noise",
            line: first_banner.map_or(1 + line_offset, |l| l as usize + line_offset),
            value: comment_ratio_pct.max(usize::from(first_banner.is_some())),
            threshold: 45,
            action: "Remove redundant narration and ASCII banner dividers; document only non-obvious invariants.",
        });
    }
    push_if_exceeds(
        &mut findings,
        RULE_IMPORTS,
        1 + line_offset,
        m.imports_count as usize,
    );
    push_if_exceeds(&mut findings, RULE_FILE_LOC, 1 + line_offset, code_lines);
    if m.unwrap_or_panic_count >= 5 {
        let line = if m.unwrap_first_line > 0 {
            m.unwrap_first_line as usize + line_offset
        } else {
            1 + line_offset
        };
        findings.push(AuditFinding {
            rule: "BRB-010",
            severity: if m.unwrap_or_panic_count >= 10 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "swallowed_error_or_panic_density",
            line,
            value: m.unwrap_or_panic_count as usize,
            threshold: 5,
            action: "Replace production panic calls with typed Result propagation.",
        });
    }
    findings.sort_by(|a, b| a.rule.cmp(b.rule).then_with(|| a.line.cmp(&b.line)));
    (findings, comment_ratio_pct)
}

struct ReportCtx<'a> {
    lang: &'a str,
    mode: AdapterRuntime,
    tone: BarberismTone,
    comment_ratio_pct: usize,
}

fn format_audit_report(
    ctx: &ReportCtx<'_>,
    m: &FileComplexityMetrics,
    findings: &[AuditFinding],
) -> String {
    let verdict = if findings.is_empty() {
        "Trim"
    } else if findings.iter().any(|f| f.severity == Severity::High) || findings.len() >= 4 {
        "Bloated"
    } else {
        "Review"
    };
    let mode_label = match ctx.mode {
        AdapterRuntime::BuiltinAst => "builtin_ast",
        AdapterRuntime::GenericFallback => "generic_fallback",
        AdapterRuntime::Subprocess => "subprocess",
        _ => "other",
    };
    let max_fn_lines = m.callables.iter().map(|c| c.span_lines).max().unwrap_or(0);
    let max_branch = m
        .callables
        .iter()
        .map(|c| c.branch_complexity)
        .max()
        .unwrap_or(0);
    let max_nest = m
        .callables
        .iter()
        .map(|c| c.max_control_nesting)
        .max()
        .unwrap_or(0);
    let max_params = m.callables.iter().map(|c| c.params).max().unwrap_or(0);
    let mut out = String::new();
    let _ = writeln!(out, "skill: barberism.audit");
    let _ = writeln!(out, "lang: {}", ctx.lang);
    let _ = writeln!(out, "mode: {mode_label}");
    let _ = writeln!(out, "verdict: {verdict}");
    write_tone_header(&mut out, ctx.tone, verdict);
    let _ = writeln!(out, "syntax_errors: {}", m.has_syntax_errors);
    let _ = writeln!(out, "total_lines: {}", m.total_lines);
    let _ = writeln!(out, "code_lines: {}", m.code_lines);
    let _ = writeln!(out, "blank_lines: {}", m.blank_lines);
    let _ = writeln!(out, "comment_lines: {}", m.comment_lines);
    let _ = writeln!(out, "comment_ratio_pct: {}", ctx.comment_ratio_pct);
    let _ = writeln!(out, "ast_nodes: {}", m.ast_nodes);
    let _ = writeln!(out, "max_ast_depth: {}", m.max_ast_depth);
    let _ = writeln!(out, "functions: {}", m.callables.len());
    let _ = writeln!(out, "max_fn_lines: {max_fn_lines}");
    let _ = writeln!(out, "max_branch_complexity: {max_branch}");
    let _ = writeln!(out, "max_control_nesting: {max_nest}");
    let _ = writeln!(out, "max_params: {max_params}");
    let _ = writeln!(out, "imports: {}", m.imports_count);
    render_findings_table(&mut out, findings, ctx.tone);
    out
}

fn handle_analysis_error(
    ast_err: Option<&AstError>,
    lang: &str,
    src: &str,
    line_offset: usize,
    tone: BarberismTone,
) -> Result<String, Error> {
    let Some(ast_err) = ast_err else {
        return Err(Error::InputLimit);
    };
    match ast_err {
        AstError::InputTooLarge { .. } | AstError::VisitLimit { .. } => {
            Ok(audit_oversized(lang, src.len(), src, line_offset, tone))
        }
        AstError::Grammar => Err(Error::InvalidCatalog(
            "grammar initialization failed".into(),
        )),
        AstError::ParseFailed | AstError::DepthLimit { .. } => Err(Error::InputLimit),
    }
}

fn parse_audit_headers(
    normalized: &str,
) -> Result<(BarberismTone, &'static str, &'static str, &str, usize), Error> {
    let (tone_first, after_t1, off1) = strip_tone_header(normalized)?;
    let (lang, synth_path, after_lang, off_lang) = parse_lang_header(after_t1)?;
    let (tone_second, src, off2) = if tone_first.is_none() && off_lang > 0 {
        strip_tone_header(after_lang)?
    } else {
        (None, after_lang, 0)
    };
    let tone = tone_first.or(tone_second).unwrap_or_default();
    Ok((tone, lang, synth_path, src, off1 + off_lang + off2))
}

/// Audit source code complexity and structural bloat via the unified `lattice-extract` spine.
/// Supports optional leading `lang:<name>` and `tone:<standard|barbaric>` directives (either order),
/// enforces `MAX_SCAN_BYTES` + `WalkLimits::DEFAULT`, and never reflects raw identifiers.
pub fn audit_source(input: &str) -> Result<String, Error> {
    if input.len() > MAX_OVERSIZED_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);
    let (tone, lang, synth_path, src, line_offset) = parse_audit_headers(&normalized)?;
    let bytes = src.as_bytes();
    if input.len() > MAX_SCAN_BYTES || bytes.len() > MAX_SCAN_BYTES {
        return Ok(audit_oversized(lang, bytes.len(), src, line_offset, tone));
    }
    let file_input = FileInput {
        rel_path: synth_path,
        content_hash: "",
        bytes,
    };
    let requested = [AdapterCapability::Complexity];
    let analysis_res = if lang == "generic" {
        SpineAdapter::new(GenericFallbackStrategy::catch_all())
            .analyze(&file_input, &requested)
            .map(Some)
    } else {
        shared_registry().analyze_file(&file_input, &requested)
    };
    let analysis = match analysis_res {
        Ok(Some(a)) => a,
        Ok(None) => return Err(Error::NotFound("no matching adapter".into())),
        Err(err) => {
            return handle_analysis_error(
                err.downcast_ref::<AstError>(),
                lang,
                src,
                line_offset,
                tone,
            );
        }
    };
    let Some(metrics) = analysis.complexity else {
        return Err(Error::InvalidCatalog("adapter omitted complexity".into()));
    };
    let src_lines: Vec<&str> = src.lines().collect();
    let ctx = EvalCtx {
        lang,
        lines: &src_lines,
        line_offset,
    };
    let (findings, comment_ratio_pct) = evaluate_file_metrics(&metrics, &ctx);
    let report = ReportCtx {
        lang,
        mode: analysis.mode,
        tone,
        comment_ratio_pct,
    };
    Ok(format_audit_report(&report, &metrics, &findings))
}
