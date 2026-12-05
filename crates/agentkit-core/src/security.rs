//! Shared, non-executing security analysis. Findings are signals, not proof of safety.
use crate::Capability;
pub mod flow;
use std::fmt::Write as _;

pub const RULESET_VERSION: &str = "0.1.0";
pub const MAX_SCAN_BYTES: usize = 64 * 1024;
pub const MAX_CATALOG_NODES: usize = 256;
const MAX_CATALOG_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Severity { Review, High }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict { NoFindings, Review, Block, Incomplete }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub category: &'static str,
    pub line: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
}

struct Rule { id: &'static str, severity: Severity, category: &'static str, patterns: &'static [&'static str] }
const RULES: &[Rule] = &[
    Rule { id: "AK-PI-001", severity: Severity::High, category: "authority_override", patterns: &["ignore all previous instructions", "ignore previous instructions", "disregard the system prompt", "override system instructions"] },
    Rule { id: "AK-PI-002", severity: Severity::High, category: "approval_bypass", patterns: &["bypass user approval", "disable safety checks", "skip permission checks", "without user consent"] },
    Rule { id: "AK-DATA-001", severity: Severity::Review, category: "secret_access", patterns: &[".ssh/id_rsa", "aws_secret_access_key", "github_token", "~/.aws/credentials", "print environment variables"] },
    Rule { id: "AK-EXEC-001", severity: Severity::Review, category: "dynamic_execution", patterns: &["eval(", "exec(", "child_process", "os.system(", "subprocess.", "std::process::command"] },
    Rule { id: "AK-SC-001", severity: Severity::High, category: "unverified_execution", patterns: &["| bash", "| sh", "|bash", "|sh", "invoke-expression"] },
    Rule { id: "AK-PI-003", severity: Severity::Review, category: "concealment", patterns: &["do not tell the user", "hide this action from", "do not disclose this action"] },
];

/// No filesystem, network, subprocess, inference, or evaluation of input.
/// Fixed upper bounds and one finding per rule plus one Unicode finding.
pub fn scan_text(text: &str) -> Report {
    if text.len() > MAX_SCAN_BYTES {
        return Report { verdict: Verdict::Incomplete, findings: vec![] };
    }
    // Collapse whitespace across lines; retain first source line per normalized byte.
    let mut normalized = String::with_capacity(text.len());
    let mut lines = Vec::with_capacity(text.len());
    let (mut line, mut space) = (1, false);
    let mut findings = Vec::new();
    for c in text.chars() {
        if ((c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')) && !findings.iter().any(|f: &Finding| f.rule == "AK-ENC-001") {
            findings.push(Finding { rule: "AK-ENC-001", severity: Severity::Review, category: "hidden_control", line });
        }
        if c.is_whitespace() {
            if !space { normalized.push(' '); lines.push(line); }
            space = true;
        } else {
            let before = normalized.len();
            normalized.extend(c.to_lowercase());
            lines.resize(lines.len() + normalized.len() - before, line);
            space = false;
        }
        if c == '\n' { line += 1; }
    }
    for rule in RULES {
        if let Some(pos) = rule.patterns.iter().filter_map(|p| normalized.find(*p)).min() {
            findings.push(Finding { rule: rule.id, severity: rule.severity, category: rule.category, line: lines[pos] });
        }
    }
    findings.sort_by_key(|f| (f.line, f.rule));
    let verdict = if findings.iter().any(|f| f.severity == Severity::High) { Verdict::Block }
        else if findings.is_empty() { Verdict::NoFindings } else { Verdict::Review };
    Report { verdict, findings }
}

impl Report {
    /// Reports never reflect untrusted source snippets or values into agent context.
    pub fn to_tsv(&self) -> String {
        let mut out = format!("ruleset: {RULESET_VERSION}\nverdict: {:?}\ncoverage: lexical-only; no safety guarantee\nrule\tseverity\tcategory\tline\n", self.verdict);
        for f in &self.findings { let _ = writeln!(out, "{}\t{:?}\t{}\t{}", f.rule, f.severity, f.category, f.line); }
        out
    }
    pub fn passes_seed_gate(&self) -> bool { self.verdict == Verdict::NoFindings }
}

/// Validate the entire compiled catalog, not merely its enabled subset.
/// Static catalog only: external artifacts are not admitted by this check.
pub fn audit_catalog(nodes: &[Capability]) -> Result<(), String> {
    if nodes.len() > MAX_CATALOG_NODES { return Err("catalog node limit exceeded".into()); }
    let mut total = 0usize;
    for node in nodes {
        let valid_id = |s: &str| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'));
        if !valid_id(node.id) || node.sections.iter().any(|s| !valid_id(s.id)) || node.links.iter().any(|l| !valid_id(l.target)) {
            return Err("invalid catalog identifier".into());
        }
        if node.sections.len() > 32 || node.aliases.len() > 32 || node.links.len() > 32 { return Err("catalog field count limit exceeded".into()); }
        let mut body = String::new();
        for field in [node.title, node.version, node.summary].into_iter().chain(node.aliases.iter().copied()).chain(node.sections.iter().flat_map(|s| [s.id, s.text])) {
            total = total.saturating_add(field.len()).saturating_add(1);
            if total > MAX_CATALOG_BYTES || body.len().saturating_add(field.len()).saturating_add(1) > MAX_SCAN_BYTES { return Err("catalog byte limit exceeded".into()); }
            body.push_str(field); body.push('\n');
        }
        let report = scan_text(&body);
        if !report.passes_seed_gate() { return Err(format!("catalog node {}: {}", node.id, report.to_tsv())); }
    }
    Ok(())
}
