//! Oversized-file (`BRB-000`) line-scanner and unified-diff (`barberism.diff-audit`) evaluator.

use super::barberism::{AuditFinding, Severity, ThresholdRule, push_if_exceeds};
use super::barberism_tone::{
    BarberismTone, render_findings_table, strip_tone_header, write_tone_header,
};
use super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use std::collections::BTreeSet;
use std::fmt::Write as _;

const MAX_OVERSIZED_SECTIONS: usize = 32;

const DART_DECLS: &[(&str, &str)] = &[
    ("class ", "class"),
    ("abstract class ", "class"),
    ("final class ", "class"),
    ("sealed class ", "class"),
    ("base class ", "class"),
    ("mixin ", "mixin"),
    ("extension ", "extension"),
    ("enum ", "enum"),
    ("typedef ", "typedef"),
];
const RUST_DECLS: &[(&str, &str)] = &[
    ("fn ", "fn"),
    ("pub fn ", "fn"),
    ("pub(crate) fn ", "fn"),
    ("async fn ", "fn"),
    ("pub async fn ", "fn"),
    ("struct ", "struct"),
    ("pub struct ", "struct"),
    ("enum ", "enum"),
    ("pub enum ", "enum"),
    ("impl ", "impl"),
    ("impl<", "impl"),
    ("trait ", "trait"),
    ("pub trait ", "trait"),
    ("mod ", "mod"),
    ("pub mod ", "mod"),
];
const GO_DECLS: &[(&str, &str)] = &[("func ", "func"), ("type ", "type")];
const PY_DECLS: &[(&str, &str)] = &[("class ", "class"), ("def ", "def"), ("async def ", "def")];
const JS_DECLS: &[(&str, &str)] = &[
    ("class ", "class"),
    ("abstract class ", "class"),
    ("function ", "function"),
    ("async function ", "function"),
    ("interface ", "interface"),
    ("type ", "type"),
    ("enum ", "enum"),
];
const FALLBACK_DECLS: &[(&str, &str)] = &[
    ("class ", "class"),
    ("struct ", "struct"),
    ("interface ", "interface"),
    ("enum ", "enum"),
    ("fun ", "fun"),
    ("func ", "func"),
    ("def ", "def"),
];

const RULE_DIFF_FILES: ThresholdRule = ThresholdRule {
    rule: "BRD-001",
    category: "diff_sprawl",
    review: 12,
    high: 25,
    action: "Split sprawling multi-file diff into focused single-purpose changes.",
};
const RULE_DIFF_VOLUME: ThresholdRule = ThresholdRule {
    rule: "BRD-002",
    category: "large_diff_volume",
    review: 400,
    high: 1000,
    action: "Trim speculative code or stage large additions as minimal incremental PRs.",
};

fn has_banner_divider(line: &str) -> bool {
    let mut run = 0usize;
    let mut prev: Option<char> = None;
    for ch in line.chars() {
        let div = matches!(ch, '=' | '-' | '#' | '~' | '*');
        if div && Some(ch) == prev {
            run += 1;
            if run >= 8 {
                return true;
            }
        } else if div {
            prev = Some(ch);
            run = 1;
        } else {
            prev = None;
            run = 0;
        }
    }
    false
}

const DECL_TABLES: &[(&str, &[(&str, &str)])] = &[
    ("dart", DART_DECLS),
    ("rust", RUST_DECLS),
    ("go", GO_DECLS),
    ("python", PY_DECLS),
    ("javascript", JS_DECLS),
    ("typescript", JS_DECLS),
    ("tsx", JS_DECLS),
];

fn classify_top_level_decl(lang: &str, line: &str) -> Option<&'static str> {
    let indent = line
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    let t = line.trim_start();
    if indent > 2 || t.is_empty() {
        return None;
    }
    if t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") {
        return has_banner_divider(t).then_some("section");
    }
    let table = DECL_TABLES
        .iter()
        .find_map(|&(l, tbl)| (l == lang).then_some(tbl))
        .unwrap_or(FALLBACK_DECLS);
    let candidate = if matches!(lang, "javascript" | "typescript" | "tsx") {
        let s = t.strip_prefix("export ").unwrap_or(t);
        s.strip_prefix("default ").unwrap_or(s)
    } else {
        t
    };
    table
        .iter()
        .find_map(|&(pfx, kind)| candidate.starts_with(pfx).then_some(kind))
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("*/")
        || trimmed.starts_with("<!--")
}

struct OversizedScan {
    total_lines: usize,
    blank_lines: usize,
    comment_lines: usize,
    top_decls: usize,
    sections: Vec<String>,
}

fn scan_oversized_lines(lang: &str, src: &str, line_offset: usize) -> OversizedScan {
    let mut scan = OversizedScan {
        total_lines: 0,
        blank_lines: 0,
        comment_lines: 0,
        top_decls: 0,
        sections: Vec::new(),
    };
    if src.is_empty() {
        return scan;
    }
    for (idx, line) in src.split('\n').enumerate() {
        scan.total_lines += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            scan.blank_lines += 1;
            continue;
        }
        if is_comment_line(trimmed) {
            scan.comment_lines += 1;
        }
        if let Some(kind) = classify_top_level_decl(lang, line) {
            scan.top_decls += 1;
            if scan.sections.len() < MAX_OVERSIZED_SECTIONS {
                scan.sections
                    .push(format!("{kind}@{}", idx + 1 + line_offset));
            }
        }
    }
    scan
}

/// Emit a structured `BRB-000` oversized-file report using a bounded O(N) line scan.
pub(crate) fn audit_oversized(
    lang: &str,
    bytes_len: usize,
    src: &str,
    line_offset: usize,
    tone: BarberismTone,
) -> String {
    let s = scan_oversized_lines(lang, src, line_offset);
    let code_lines = s
        .total_lines
        .saturating_sub(s.blank_lines + s.comment_lines);
    let mut findings = vec![AuditFinding {
        rule: "BRB-000",
        severity: Severity::High,
        category: "exceeds_input_limit",
        line: 1 + line_offset,
        value: bytes_len,
        threshold: MAX_SCAN_BYTES,
        action: "File exceeds AST audit byte limit; decompose along top-level declaration boundaries before re-auditing.",
    }];
    push_if_exceeds(
        &mut findings,
        ThresholdRule {
            rule: "BRB-009",
            category: "oversized_file",
            review: 400,
            high: 800,
            action: "Decompose oversized file along cohesive domain boundaries.",
        },
        1 + line_offset,
        code_lines,
    );
    let mut out = String::new();
    let _ = writeln!(out, "skill: barberism.audit");
    let _ = writeln!(out, "lang: {lang}");
    let _ = writeln!(out, "verdict: Bloated");
    write_tone_header(&mut out, tone, "Bloated");
    let _ = writeln!(out, "oversized: true");
    let _ = writeln!(out, "bytes: {bytes_len}");
    let _ = writeln!(out, "limit: {MAX_SCAN_BYTES}");
    let _ = writeln!(out, "loc: {}", s.total_lines);
    let _ = writeln!(out, "total_lines: {}", s.total_lines);
    let _ = writeln!(out, "code_lines: {code_lines}");
    let _ = writeln!(out, "blank_lines: {}", s.blank_lines);
    let _ = writeln!(out, "comment_lines: {}", s.comment_lines);
    let _ = writeln!(out, "top_level_decls: {}", s.top_decls);
    if !s.sections.is_empty() {
        let _ = writeln!(out, "sections: {}", s.sections.join(","));
    }
    render_findings_table(&mut out, &findings, tone);
    out
}

fn is_test_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("/test_")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}

fn normalize_diff_path(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed);
    (!stripped.is_empty() && stripped != "/dev/null").then_some(stripped)
}

fn has_residue_marker(added_body: &str) -> bool {
    let upper = added_body.to_ascii_uppercase();
    let lower = added_body.to_ascii_lowercase();
    upper.contains("TODO")
        || upper.contains("FIXME")
        || lower.contains("dbg!(")
        || lower.contains("println!(")
        || lower.contains("eprintln!(")
        || lower.contains("console.log(")
}

struct DiffStats {
    files: BTreeSet<String>,
    roots: BTreeSet<String>,
    hunks: usize,
    added: usize,
    removed: usize,
    added_comments: usize,
    residue_count: usize,
    first_residue_line: Option<usize>,
}

fn record_diff_path(path: &str, files: &mut BTreeSet<String>, roots: &mut BTreeSet<String>) {
    files.insert(path.to_string());
    if let Some(root) = path.split('/').find(|s| !s.is_empty()) {
        roots.insert(root.to_string());
    }
}

fn scan_diff_line(s: &mut DiffStats, line: &str, line_no: usize) {
    if let Some(rest) = line.strip_prefix("diff --git ") {
        if let Some(path) = rest.split_whitespace().nth(1).and_then(normalize_diff_path) {
            record_diff_path(path, &mut s.files, &mut s.roots);
        }
        return;
    }
    if let Some(path) = line.strip_prefix("+++ ").and_then(normalize_diff_path) {
        record_diff_path(path, &mut s.files, &mut s.roots);
        return;
    }
    if line.starts_with("@@ ") {
        s.hunks += 1;
        return;
    }
    if let Some(body) = line.strip_prefix('+')
        && !line.starts_with("+++")
    {
        s.added += 1;
        if is_comment_line(body.trim()) {
            s.added_comments += 1;
        }
        if has_residue_marker(body) {
            s.residue_count += 1;
            s.first_residue_line.get_or_insert(line_no);
        }
    } else if line.starts_with('-') && !line.starts_with("---") {
        s.removed += 1;
    }
}

fn collect_diff_findings(s: &DiffStats, test_files: usize) -> Vec<AuditFinding> {
    let files_changed = s.files.len();
    let roots_count = s.roots.len();
    let mut findings = Vec::new();
    push_if_exceeds(&mut findings, RULE_DIFF_FILES, 1, files_changed);
    push_if_exceeds(&mut findings, RULE_DIFF_VOLUME, 1, s.added);
    if s.added > 150 && s.removed == 0 && test_files == 0 {
        findings.push(AuditFinding {
            rule: "BRD-003",
            severity: Severity::Review,
            category: "unbalanced_growth",
            line: 1,
            value: s.added,
            threshold: 150,
            action: "Add regression tests and simplify or prune redundant scaffolding before merging.",
        });
    }
    if roots_count >= 3 && files_changed >= 3 {
        findings.push(AuditFinding {
            rule: "BRD-004",
            severity: Severity::Review,
            category: "mixed_concerns",
            line: 1,
            value: roots_count,
            threshold: 3,
            action: "Avoid mixing unrelated subsystems in one patch; isolate cross-cutting edits.",
        });
    }
    if s.added >= 30 && (s.added_comments * 100) / s.added > 40 {
        findings.push(AuditFinding {
            rule: "BRD-005",
            severity: Severity::Review,
            category: "comment_heavy_addition",
            line: 1,
            value: (s.added_comments * 100) / s.added,
            threshold: 40,
            action: "Cut narrative line comments; let clear names and contracts carry intent.",
        });
    }
    if s.residue_count > 0
        && let Some(line) = s.first_residue_line
    {
        findings.push(AuditFinding {
            rule: "BRD-006",
            severity: Severity::Review,
            category: "debug_or_todo_residue",
            line,
            value: s.residue_count,
            threshold: 0,
            action: "Remove temporary print debugging and unresolved TODO/FIXME markers from diff.",
        });
    }
    findings
}

/// Audit a unified diff for scope sprawl, unbalanced growth, and debug residue.
/// Supports optional leading `tone:<standard|barbaric>` directive, enforces `MAX_SCAN_BYTES`,
/// and never reflects filenames or diff snippets.
pub fn audit_diff(input: &str) -> Result<String, Error> {
    if input.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);
    let (tone_opt, body, line_offset) = strip_tone_header(&normalized)?;
    let tone = tone_opt.unwrap_or_default();
    let mut stats = DiffStats {
        files: BTreeSet::new(),
        roots: BTreeSet::new(),
        hunks: 0,
        added: 0,
        removed: 0,
        added_comments: 0,
        residue_count: 0,
        first_residue_line: None,
    };
    for (idx, line) in body.split('\n').enumerate() {
        scan_diff_line(&mut stats, line, idx + 1 + line_offset);
    }
    let files_changed = stats.files.len();
    let test_files = stats.files.iter().filter(|p| is_test_path(p)).count();
    let non_test_files = files_changed.saturating_sub(test_files);
    let roots_count = stats.roots.len();
    let net_lines = stats.added as isize - stats.removed as isize;
    let findings = collect_diff_findings(&stats, test_files);
    let verdict = if findings.is_empty() {
        "Trim"
    } else if findings.iter().any(|f| f.severity == Severity::High) || findings.len() >= 3 {
        "Bloated"
    } else {
        "Review"
    };
    let mut out = String::new();
    let _ = writeln!(out, "skill: barberism.diff-audit");
    let _ = writeln!(out, "verdict: {verdict}");
    write_tone_header(&mut out, tone, verdict);
    let _ = writeln!(out, "files_changed: {files_changed}");
    let _ = writeln!(out, "hunks: {}", stats.hunks);
    let _ = writeln!(out, "added: {}", stats.added);
    let _ = writeln!(out, "removed: {}", stats.removed);
    let _ = writeln!(out, "net_lines: {net_lines}");
    let _ = writeln!(out, "test_files: {test_files}");
    let _ = writeln!(out, "non_test_files: {non_test_files}");
    let _ = writeln!(out, "top_level_roots: {roots_count}");
    render_findings_table(&mut out, &findings, tone);
    Ok(out)
}
