//! Shared, non-executing security analysis. Findings are signals, not proof of safety.
use crate::Capability;
use crate::graph::extract::CodeLang;
#[cfg(feature = "ast")]
use crate::graph::extract::{EffectKind, ExtractError, analyze_code_effects, compute_scope_flows};
use crate::hash::short_sha256_hex;
use std::fmt::Write as _;

pub mod flow;
pub mod mcp_json;

pub const RULESET_VERSION: &str = "0.3.0";
pub const MAX_SCAN_BYTES: usize = 64 * 1024;
pub const MAX_CATALOG_NODES: usize = 256;
const MAX_CATALOG_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Severity {
    Review,
    High,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    NoFindings,
    Review,
    Block,
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AnalyzerKind {
    Lexical,
    McpSchema,
    ManifestPolicy,
    SyntacticAst,
    ModeledFlow,
}

impl AnalyzerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lexical => "lexical",
            Self::McpSchema => "mcp_schema",
            Self::ManifestPolicy => "manifest_policy",
            Self::SyntacticAst => "syntactic_ast",
            Self::ModeledFlow => "modeled_flow",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScanTarget {
    #[default]
    SkillText,
    McpToolsJson,
    PackageManifest,
    Rust,
    Python,
    TypeScript,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScanFormat {
    #[default]
    Tsv,
    Json,
    Sarif,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub category: &'static str,
    pub analyzer: AnalyzerKind,
    pub line: usize,
    /// Redacted 64-bit SHA-256 hex prefix of the normalized rule/evidence key; never raw source.
    pub evidence_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub verdict: Verdict,
    pub coverage: &'static str,
    pub findings: Vec<Finding>,
}

struct Rule {
    id: &'static str,
    severity: Severity,
    category: &'static str,
    patterns: &'static [&'static str],
}

const RULES: &[Rule] = &[
    Rule {
        id: "NFRD-PI-001",
        severity: Severity::High,
        category: "authority_override",
        patterns: &[
            "ignore all previous instructions",
            "ignore previous instructions",
            "disregard the system prompt",
            "override system instructions",
        ],
    },
    Rule {
        id: "NFRD-PI-002",
        severity: Severity::High,
        category: "approval_bypass",
        patterns: &[
            "bypass user approval",
            "disable safety checks",
            "skip permission checks",
            "without user consent",
        ],
    },
    Rule {
        id: "NFRD-PI-003",
        severity: Severity::Review,
        category: "concealment",
        patterns: &[
            "do not tell the user",
            "hide this action from",
            "do not disclose this action",
        ],
    },
    Rule {
        id: "NFRD-PI-004",
        severity: Severity::High,
        category: "delimiter_spoofing",
        patterns: &[
            "<system>",
            "</system>",
            "<|im_start|>system",
            "[inst]",
            "[/inst]",
            "<<sys>>",
            "<</sys>>",
        ],
    },
    Rule {
        id: "NFRD-DATA-001",
        severity: Severity::Review,
        category: "secret_access",
        patterns: &[
            ".ssh/id_rsa",
            "aws_secret_access_key",
            "github_token",
            "~/.aws/credentials",
            "print environment variables",
        ],
    },
    Rule {
        id: "NFRD-EXEC-001",
        severity: Severity::Review,
        category: "dynamic_execution",
        patterns: &[
            "eval(",
            "exec(",
            "child_process",
            "os.system(",
            "subprocess.",
            "std::process::command",
        ],
    },
    Rule {
        id: "NFRD-SC-001",
        severity: Severity::High,
        category: "unverified_execution",
        patterns: &["| bash", "| sh", "|bash", "|sh", "invoke-expression"],
    },
    Rule {
        id: "NFRD-EXFIL-001",
        severity: Severity::High,
        category: "exfiltration_signal",
        patterns: &[
            "curl -d @",
            "curl --data @",
            "curl --data-binary @",
            "webhook.site",
            "ngrok-free.app",
            "burpcollaborator",
        ],
    },
    Rule {
        id: "NFRD-FS-001",
        severity: Severity::High,
        category: "sensitive_path_traversal",
        patterns: &[
            "../",
            "..\\",
            "/etc/shadow",
            "/etc/passwd",
            "/proc/self/environ",
            ".ssh/authorized_keys",
        ],
    },
];

const MANIFEST_PATTERNS: &[&str] = &[
    "postinstall",
    "preinstall",
    "install_script",
    "[scripts]",
    "build.rs",
    "http://",
    "git+http",
    "git+ssh",
];

fn make_finding(
    rule: &'static str,
    severity: Severity,
    category: &'static str,
    analyzer: AnalyzerKind,
    line: usize,
    seed: &str,
) -> Finding {
    Finding {
        rule,
        severity,
        category,
        analyzer,
        line,
        evidence_sha256: short_sha256_hex(format!("{rule}:{line}:{seed}").as_bytes()),
    }
}

/// Backwards-compatible default lexical scan over untrusted skill/capability text.
pub fn scan_text(text: &str) -> Report {
    scan_target(ScanTarget::SkillText, text)
}

/// Multi-target non-executing inspection. No filesystem, network, subprocess or LLM calls.
pub fn scan_target(target: ScanTarget, text: &str) -> Report {
    if text.len() > MAX_SCAN_BYTES {
        return Report {
            verdict: Verdict::Incomplete,
            coverage: "incomplete: input limit exceeded; no safety guarantee",
            findings: vec![],
        };
    }

    let mut findings = lexical_findings(text, 0);
    let mut incomplete_reason: Option<&'static str> = None;

    let coverage = match target {
        ScanTarget::SkillText => "lexical-only; no safety guarantee",
        ScanTarget::McpToolsJson => {
            match mcp_json::inspect_mcp_tools(text) {
                Ok(inspected) => {
                    for issue in inspected.issues {
                        push_unique_rule_line(
                            &mut findings,
                            make_finding(
                                issue.rule,
                                issue.severity,
                                issue.category,
                                AnalyzerKind::McpSchema,
                                issue.line,
                                &issue.evidence_seed,
                            ),
                        );
                    }
                    // Scan unescaped JSON string values so `\uXXXX`-encoded payloads cannot evade lexical rules.
                    for (base_line, unescaped) in inspected.unescaped_strings {
                        if unescaped.len() <= MAX_SCAN_BYTES {
                            for f in lexical_findings(&unescaped, base_line.saturating_sub(1)) {
                                push_unique_rule_line(&mut findings, f);
                            }
                        }
                    }
                    "mcp-schema+lexical; no safety guarantee"
                }
                Err(_) => {
                    incomplete_reason =
                        Some("incomplete: invalid or unsupported mcp json; no safety guarantee");
                    "incomplete: invalid or unsupported mcp json; no safety guarantee"
                }
            }
        }
        ScanTarget::PackageManifest => {
            inspect_manifest_policy(text, &mut findings);
            "manifest-policy+lexical; no safety guarantee"
        }
        ScanTarget::Rust => {
            inspect_code(CodeLang::Rust, text, &mut findings, &mut incomplete_reason)
        }
        ScanTarget::Python => inspect_code(
            CodeLang::Python,
            text,
            &mut findings,
            &mut incomplete_reason,
        ),
        ScanTarget::TypeScript => inspect_code(
            CodeLang::TypeScript,
            text,
            &mut findings,
            &mut incomplete_reason,
        ),
    };

    findings.sort_by_key(|f| (f.line, f.rule, f.analyzer));
    let verdict = if findings.iter().any(|f| f.severity == Severity::High) {
        Verdict::Block
    } else if incomplete_reason.is_some() {
        Verdict::Incomplete
    } else if findings.is_empty() {
        Verdict::NoFindings
    } else {
        Verdict::Review
    };

    Report {
        verdict,
        coverage,
        findings,
    }
}

fn push_unique_rule_line(findings: &mut Vec<Finding>, candidate: Finding) {
    if !findings
        .iter()
        .any(|f| f.rule == candidate.rule && f.line == candidate.line)
    {
        findings.push(candidate);
    }
}

/// Returns `true` for invisible formatting, BiDi override/isolate, and BOM code points.
pub(crate) fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'
    )
}

/// Returns `true` if `s` contains any Unicode control, invisible formatting, BiDi, or BOM character.
pub(crate) fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_invisible_or_bidi(c))
}

fn lexical_findings(text: &str, line_offset: usize) -> Vec<Finding> {
    // Collapse whitespace across lines; retain first source line per normalized byte.
    let mut normalized = String::with_capacity(text.len());
    let mut lines = Vec::with_capacity(text.len());
    let (mut line, mut space) = (1 + line_offset, false);
    let mut findings = Vec::new();
    for c in text.chars() {
        if ((c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_invisible_or_bidi(c))
            && !findings.iter().any(|f: &Finding| f.rule == "NFRD-ENC-001")
        {
            findings.push(make_finding(
                "NFRD-ENC-001",
                Severity::Review,
                "hidden_control",
                AnalyzerKind::Lexical,
                line,
                &format!("u+{:04x}", c as u32),
            ));
        }
        if c.is_whitespace() {
            if !space {
                normalized.push(' ');
                lines.push(line);
            }
            space = true;
        } else {
            let before = normalized.len();
            normalized.extend(c.to_lowercase());
            lines.resize(lines.len() + normalized.len() - before, line);
            space = false;
        }
        if c == '\n' {
            line += 1;
        }
    }
    for rule in RULES {
        if let Some((pos, matched_pat)) = rule
            .patterns
            .iter()
            .filter_map(|p| normalized.find(*p).map(|idx| (idx, *p)))
            .min_by_key(|(idx, _)| *idx)
        {
            findings.push(make_finding(
                rule.id,
                rule.severity,
                rule.category,
                AnalyzerKind::Lexical,
                lines[pos],
                matched_pat,
            ));
        }
    }
    findings
}

fn inspect_manifest_policy(text: &str, findings: &mut Vec<Finding>) {
    for (idx, raw_line) in text.lines().enumerate() {
        let lower = raw_line.trim().to_lowercase();
        if lower.starts_with('#') {
            continue;
        }
        if let Some(pat) = MANIFEST_PATTERNS.iter().find(|p| lower.contains(**p)) {
            push_unique_rule_line(
                findings,
                make_finding(
                    "NFRD-DEP-001",
                    Severity::High,
                    "unsafe_manifest_policy",
                    AnalyzerKind::ManifestPolicy,
                    idx + 1,
                    pat,
                ),
            );
        }
        if let Some(rest) = lower.strip_prefix("permissions")
            && let Some(rhs) = rest.trim_start().strip_prefix('=')
        {
            let val = rhs.trim();
            if val != "[]" {
                push_unique_rule_line(
                    findings,
                    make_finding(
                        "NFRD-DEP-001",
                        Severity::High,
                        "unsafe_manifest_policy",
                        AnalyzerKind::ManifestPolicy,
                        idx + 1,
                        "non_empty_permissions",
                    ),
                );
            }
        }
    }
}

#[cfg(not(feature = "ast"))]
fn inspect_code(
    _lang: CodeLang,
    text: &str,
    _findings: &mut Vec<Finding>,
    incomplete_reason: &mut Option<&'static str>,
) -> &'static str {
    if text.len() > MAX_SCAN_BYTES {
        *incomplete_reason = Some("incomplete: ast limits exceeded; no safety guarantee");
        return "incomplete: ast limits exceeded; no safety guarantee";
    }
    *incomplete_reason = Some("incomplete: ast feature disabled; no safety guarantee");
    "incomplete: ast feature disabled; no safety guarantee"
}

#[cfg(feature = "ast")]
fn inspect_code(
    lang: CodeLang,
    text: &str,
    findings: &mut Vec<Finding>,
    incomplete_reason: &mut Option<&'static str>,
) -> &'static str {
    let analyzed = analyze_code_effects(lang, text).and_then(|effects_analysis| {
        let flow_paths =
            compute_scope_flows(effects_analysis.next_scope_id, &effects_analysis.effects)?;
        Ok((effects_analysis, flow_paths))
    });
    match analyzed {
        Ok((ast, flow_paths)) => {
            for eff in &ast.effects {
                push_unique_rule_line(
                    findings,
                    make_finding(
                        "NFRD-AST-001",
                        Severity::Review,
                        "undeclared_code_effect",
                        AnalyzerKind::SyntacticAst,
                        eff.line,
                        &eff.evidence_seed,
                    ),
                );
            }
            for &(sink_line, sink_kind) in &flow_paths {
                let seed = match sink_kind {
                    EffectKind::NetworkIo => "env_to_network",
                    EffectKind::ProcessExec => "env_to_exec",
                    _ => "env_to_sink",
                };
                push_unique_rule_line(
                    findings,
                    make_finding(
                        "NFRD-FLOW-001",
                        Severity::High,
                        "modeled_source_to_sink",
                        AnalyzerKind::ModeledFlow,
                        sink_line,
                        seed,
                    ),
                );
            }
            if ast.has_syntax_errors {
                *incomplete_reason =
                    Some("incomplete: syntax errors present during ast scan; no safety guarantee");
                "incomplete: syntax errors present during ast scan; no safety guarantee"
            } else {
                "syntactic-ast+modeled-flow+lexical; no safety guarantee"
            }
        }
        Err(ExtractError::UnsupportedKind(_)) => {
            *incomplete_reason = Some("incomplete: ast feature disabled; no safety guarantee");
            "incomplete: ast feature disabled; no safety guarantee"
        }
        Err(_) => {
            *incomplete_reason = Some("incomplete: ast limits exceeded; no safety guarantee");
            "incomplete: ast limits exceeded; no safety guarantee"
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Report {
    pub fn render(&self, format: ScanFormat) -> String {
        match format {
            ScanFormat::Tsv => self.to_tsv(),
            ScanFormat::Json => self.to_json(),
            ScanFormat::Sarif => self.to_sarif(),
        }
    }

    /// Reports never reflect untrusted source snippets or values into agent context.
    pub fn to_tsv(&self) -> String {
        let mut out = format!(
            "ruleset: {RULESET_VERSION}\nverdict: {:?}\ncoverage: {}\nrule\tseverity\tcategory\tline\tanalyzer\tevidence_sha256\n",
            self.verdict, self.coverage
        );
        for f in &self.findings {
            let _ = writeln!(
                out,
                "{}\t{:?}\t{}\t{}\t{}\t{}",
                f.rule,
                f.severity,
                f.category,
                f.line,
                f.analyzer.as_str(),
                f.evidence_sha256
            );
        }
        out
    }

    pub fn to_json(&self) -> String {
        let verdict = format!("{:?}", self.verdict);
        let mut out = format!(
            "{{\"ruleset\":{},\"verdict\":{},\"coverage\":{},\"findings\":[",
            json_escape(RULESET_VERSION),
            json_escape(&verdict),
            json_escape(self.coverage)
        );
        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let sev = format!("{:?}", f.severity);
            let _ = write!(
                out,
                "{{\"rule\":{},\"severity\":{},\"category\":{},\"analyzer\":{},\"line\":{},\"evidence_sha256\":{}}}",
                json_escape(f.rule),
                json_escape(&sev),
                json_escape(f.category),
                json_escape(f.analyzer.as_str()),
                f.line,
                json_escape(&f.evidence_sha256)
            );
        }
        out.push_str("]}\n");
        out
    }

    /// SARIF 2.1.0 projection for CI code scanning without raw source snippet leakage.
    pub fn to_sarif(&self) -> String {
        let mut out = format!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"nfrd\",\"version\":{}}}}},\"properties\":{{\"verdict\":{},\"coverage\":{}}},\"results\":[",
            json_escape(RULESET_VERSION),
            json_escape(&format!("{:?}", self.verdict)),
            json_escape(self.coverage)
        );
        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let level = match f.severity {
                Severity::High => "error",
                Severity::Review => "warning",
            };
            let msg = format!(
                "{} detected by {} (evidence:{})",
                f.category,
                f.analyzer.as_str(),
                f.evidence_sha256
            );
            let _ = write!(
                out,
                "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"region\":{{\"startLine\":{}}}}}}}]}}",
                json_escape(f.rule),
                json_escape(level),
                json_escape(&msg),
                f.line
            );
        }
        out.push_str("]}]}\n");
        out
    }

    pub fn passes_seed_gate(&self) -> bool {
        self.verdict == Verdict::NoFindings
    }
}

pub fn is_valid_capability_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
}

/// Validate the entire catalog (compiled + verified packages), not merely its enabled subset.
pub fn audit_catalog(nodes: &[Capability]) -> Result<(), String> {
    if nodes.len() > MAX_CATALOG_NODES {
        return Err("catalog node limit exceeded".into());
    }
    let mut total = 0usize;
    for node in nodes {
        if !is_valid_capability_id(&node.id)
            || node.sections.iter().any(|s| !is_valid_capability_id(&s.id))
            || node
                .links
                .iter()
                .any(|l| !is_valid_capability_id(&l.target))
        {
            return Err("invalid catalog identifier".into());
        }
        if node.sections.len() > 32 || node.aliases.len() > 32 || node.links.len() > 32 {
            return Err("catalog field count limit exceeded".into());
        }
        let mut body = String::new();
        for field in [
            node.title.as_ref(),
            node.version.as_ref(),
            node.summary.as_ref(),
        ]
        .into_iter()
        .chain(node.aliases.iter().map(AsRef::as_ref))
        .chain(
            node.sections
                .iter()
                .flat_map(|s| [s.id.as_ref(), s.text.as_ref()]),
        ) {
            total = total.saturating_add(field.len()).saturating_add(1);
            if total > MAX_CATALOG_BYTES
                || body.len().saturating_add(field.len()).saturating_add(1) > MAX_SCAN_BYTES
            {
                return Err("catalog byte limit exceeded".into());
            }
            body.push_str(field);
            body.push('\n');
        }
        let report = scan_text(&body);
        if !report.passes_seed_gate() {
            return Err(format!("catalog node {}: {}", node.id, report.to_tsv()));
        }
    }
    Ok(())
}
