//! Compiled pure-Rust Barberism AST simplicity auditor and unified-diff scope auditor.
//! Backed by `lattice_extract::ast` bounded iterative Tree-sitter traversal.
//! Emits only static rule IDs, line numbers, numeric counts/thresholds, and actions;
//! never reflects untrusted identifiers, filenames, or code snippets.

use super::normalize_newlines;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use lattice_extract::ast::{self, AstError, Lang, WalkLimits};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Upper byte ceiling for line-scanning oversized files into a structured `BRB-000` finding.
pub const MAX_OVERSIZED_SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_OVERSIZED_SECTIONS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Severity {
    Review,
    High,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Review => "Review",
            Self::High => "High",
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

#[derive(Clone, Debug)]
struct ActiveFn {
    depth: usize,
    end_byte: usize,
    line: usize,
    fn_lines: usize,
    params: usize,
    body_nonblank_lines: usize,
    stmt_count: usize,
    branch_complexity: usize,
    max_control_nesting: usize,
    control_depths: Vec<(usize, usize)>,
    call_count: usize,
    is_concrete: bool,
    in_trait_or_interface: bool,
    in_test: bool,
}

impl ActiveFn {
    fn pop_finished_control(&mut self, depth: usize, start_byte: usize) {
        while let Some(&(cd, c_end)) = self.control_depths.last() {
            if depth <= cd || start_byte >= c_end {
                self.control_depths.pop();
            } else {
                break;
            }
        }
    }
}

fn node_text<'a>(node: ast::tree_sitter::Node<'_>, bytes: &'a [u8]) -> &'a str {
    let range = node.byte_range();
    let end = range.end.min(bytes.len());
    let start = range.start.min(end);
    std::str::from_utf8(&bytes[start..end]).unwrap_or("")
}

fn has_test_attribute(node: ast::tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let mut prev = node.prev_named_sibling();
    while let Some(p) = prev {
        if matches!(p.kind(), "line_comment" | "block_comment" | "comment") {
            prev = p.prev_named_sibling();
            continue;
        }
        if p.kind() != "attribute_item" {
            break;
        }
        let txt = node_text(p, bytes);
        if txt.contains("cfg(test)") || txt.contains("test]") {
            return true;
        }
        prev = p.prev_named_sibling();
    }
    false
}

fn has_dart_override_annotation(node: ast::tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    fn prev_has_override(start: ast::tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
        let mut prev = start.prev_named_sibling();
        while let Some(p) = prev {
            if matches!(
                p.kind(),
                "comment" | "documentation_comment" | "line_comment" | "block_comment"
            ) {
                prev = p.prev_named_sibling();
                continue;
            }
            if p.kind() != "annotation" {
                break;
            }
            if node_text(p, bytes).contains("override") {
                return true;
            }
            prev = p.prev_named_sibling();
        }
        false
    }
    prev_has_override(node, bytes)
        || node
            .parent()
            .filter(|p| p.kind() == "method_signature")
            .is_some_and(|p| prev_has_override(p, bytes))
}

fn has_banner_divider(comment_text: &str) -> bool {
    for line in comment_text.split('\n') {
        let mut run = 0usize;
        let mut prev: Option<char> = None;
        for ch in line.chars() {
            if matches!(ch, '=' | '-' | '#' | '~' | '*') && Some(ch) == prev {
                run += 1;
                if run >= 8 {
                    return true;
                }
            } else if matches!(ch, '=' | '-' | '#' | '~' | '*') {
                prev = Some(ch);
                run = 1;
            } else {
                prev = None;
                run = 0;
            }
        }
    }
    false
}

fn line_prefix_is_whitespace(lines: &[&str], row: usize, col: usize) -> bool {
    let Some(line) = lines.get(row) else {
        return false;
    };
    let clamped = col.min(line.len());
    line.as_bytes()[..clamped]
        .iter()
        .all(|b| b.is_ascii_whitespace())
}

fn count_parameters(fn_node: ast::tree_sitter::Node<'_>) -> usize {
    let sig_node = if fn_node.kind() == "method_signature" {
        let mut c = fn_node.walk();
        fn_node
            .named_children(&mut c)
            .find(|ch| {
                matches!(
                    ch.kind(),
                    "function_signature"
                        | "constructor_signature"
                        | "factory_constructor_signature"
                        | "operator_signature"
                        | "setter_signature"
                )
            })
            .unwrap_or(fn_node)
    } else {
        fn_node
    };
    let params_node = sig_node
        .child_by_field_name("parameters")
        .filter(|p| p.kind() != "type_parameters")
        .or_else(|| sig_node.child_by_field_name("formal_parameters"))
        .or_else(|| {
            let mut c = sig_node.walk();
            sig_node
                .named_children(&mut c)
                .find(|ch| matches!(ch.kind(), "formal_parameter_list" | "parameter_list"))
        });
    let Some(pnode) = params_node else {
        return 0;
    };
    let mut count = 0usize;
    let mut cursor = pnode.walk();
    for child in pnode.named_children(&mut cursor) {
        let k = child.kind();
        if k == "optional_formal_parameters" {
            let mut oc = child.walk();
            for opt in child.named_children(&mut oc) {
                if opt.kind() == "formal_parameter" {
                    count += 1;
                }
            }
        } else if !matches!(
            k,
            "self_parameter" | "comment" | "line_comment" | "block_comment"
        ) {
            count += 1;
        }
    }
    count
}

fn body_stats(
    lang: Lang,
    fn_node: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
) -> (usize, usize, bool) {
    let body = if lang == Lang::Dart {
        fn_node
            .next_named_sibling()
            .filter(|s| s.kind() == "function_body")
            .or_else(|| fn_node.child_by_field_name("body"))
    } else {
        fn_node.child_by_field_name("body")
    };
    let Some(body) = body else {
        return (0, 0, false);
    };
    let dart_block = if lang == Lang::Dart && body.kind() == "function_body" {
        let mut c = body.walk();
        body.named_children(&mut c).find(|ch| ch.kind() == "block")
    } else {
        None
    };
    let body_txt = node_text(body, bytes);
    let is_dart_arrow =
        lang == Lang::Dart && (body_txt.trim_start().starts_with("=>") || dart_block.is_none());
    let stats_node = dart_block.unwrap_or(body);
    let is_block = matches!(
        stats_node.kind(),
        "block" | "statement_block" | "function_body"
    );
    let mut stmts = 0usize;
    let mut cursor = stats_node.walk();
    for child in stats_node.named_children(&mut cursor) {
        if !matches!(
            child.kind(),
            "comment" | "line_comment" | "block_comment" | "documentation_comment"
        ) {
            stmts += 1;
        }
    }
    let stats_txt = node_text(stats_node, bytes);
    let inner = match lang {
        Lang::Rust | Lang::Go | Lang::Dart | Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
            stats_txt
                .trim()
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .unwrap_or(stats_txt)
        }
        _ => stats_txt,
    };
    let body_lines = inner
        .split('\n')
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("//")
                && !l.starts_with('#')
                && !l.starts_with("/*")
                && !l.starts_with('*')
                && !l.starts_with("*/")
        })
        .count();
    (
        body_lines,
        stmts,
        (is_block || lang == Lang::Python) && !is_dart_arrow,
    )
}

fn infer_language(src: &str) -> Lang {
    let lower = src.to_lowercase();
    if lower.contains("fn ")
        || lower.contains("pub fn ")
        || lower.contains("impl ")
        || lower.contains("trait ")
        || lower.contains("use std::")
        || lower.contains("#[cfg(")
        || lower.contains("#[test]")
    {
        return Lang::Rust;
    }
    if lower.contains("package ") && lower.contains("func ") {
        return Lang::Go;
    }
    if lower.contains("import 'package:")
        || lower.contains("import \"package:")
        || lower.contains("extends statelesswidget")
        || lower.contains("extends statefulwidget")
        || lower.contains("widget build(")
    {
        return Lang::Dart;
    }
    if lower.contains("struct ") {
        return Lang::Rust;
    }
    if lower.contains("def ")
        || lower.contains("elif ")
        || lower.contains("except:")
        || lower.contains("except ")
    {
        return Lang::Python;
    }
    if lower.contains("interface ")
        || lower.contains("export ")
        || lower.contains("function ")
        || lower.contains("const ")
        || lower.contains("=>")
    {
        return Lang::TypeScript;
    }
    if lower.contains("<!doctype")
        || lower.contains("<html")
        || lower.contains("<svg")
        || lower.contains("<body")
        || lower.contains("</div>")
    {
        return Lang::Html;
    }
    if lower.contains('{') && lower.contains(':') && lower.contains(';') {
        return Lang::Css;
    }
    Lang::Rust
}

fn parse_lang_spec(spec: &str) -> Result<Lang, Error> {
    match spec {
        "rust" | "rs" => Ok(Lang::Rust),
        "dart" | "flutter" => Ok(Lang::Dart),
        "go" | "golang" => Ok(Lang::Go),
        "python" | "py" => Ok(Lang::Python),
        "typescript" | "ts" => Ok(Lang::TypeScript),
        "tsx" => Ok(Lang::Tsx),
        "javascript" | "js" => Ok(Lang::JavaScript),
        "html" | "htm" | "svg" => Ok(Lang::Html),
        "css" => Ok(Lang::Css),
        _ => Err(Error::NotFound("unsupported language directive".into())),
    }
}

fn parse_lang_header(normalized: &str) -> Result<(Lang, &str, usize), Error> {
    if let Some((first_line, rest)) = normalized.split_once('\n') {
        let trimmed = first_line.trim();
        if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("lang:") {
            let spec = trimmed[5..].trim().to_ascii_lowercase();
            return Ok((parse_lang_spec(&spec)?, rest, 1));
        }
    } else {
        let trimmed = normalized.trim();
        if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("lang:") {
            let spec = trimmed[5..].trim().to_ascii_lowercase();
            return Ok((parse_lang_spec(&spec)?, "", 1));
        }
    }
    Ok((infer_language(normalized), normalized, 0))
}

fn single_method_trait_or_interface(lang: Lang, node: ast::tree_sitter::Node<'_>) -> Option<usize> {
    match lang {
        Lang::Rust if node.kind() == "trait_item" => {
            let body = node.child_by_field_name("body")?;
            let mut fn_count = 0usize;
            let mut other_items = 0usize;
            let mut cursor = body.walk();
            for child in body.named_children(&mut cursor) {
                match child.kind() {
                    "function_signature_item" | "function_item" => fn_count += 1,
                    "comment" | "line_comment" | "block_comment" => {}
                    _ => other_items += 1,
                }
            }
            if fn_count == 1 && other_items == 0 {
                Some(1)
            } else {
                None
            }
        }
        Lang::TypeScript | Lang::Tsx if node.kind() == "interface_declaration" => {
            let body = node.child_by_field_name("body")?;
            let mut method_count = 0usize;
            let mut other_members = 0usize;
            let mut cursor = body.walk();
            for child in body.named_children(&mut cursor) {
                match child.kind() {
                    "method_signature" | "call_signature" => method_count += 1,
                    "comment" => {}
                    _ => other_members += 1,
                }
            }
            if method_count == 1 && other_members == 0 {
                Some(1)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn finalize_function(
    f: ActiveFn,
    functions_count: &mut usize,
    max_fn_lines: &mut usize,
    max_branch_complexity: &mut usize,
    max_control_nesting: &mut usize,
    max_params: &mut usize,
    findings: &mut Vec<AuditFinding>,
) {
    *functions_count += 1;
    *max_fn_lines = (*max_fn_lines).max(f.fn_lines);
    *max_branch_complexity = (*max_branch_complexity).max(f.branch_complexity);
    *max_control_nesting = (*max_control_nesting).max(f.max_control_nesting);
    *max_params = (*max_params).max(f.params);

    if f.fn_lines > 60 {
        findings.push(AuditFinding {
            rule: "BRB-001",
            severity: if f.fn_lines > 120 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "oversized_function",
            line: f.line,
            value: f.fn_lines,
            threshold: 60,
            action: "Split oversized function into cohesive single-purpose helpers or remove dead branches.",
        });
    }
    if f.max_control_nesting > 4 {
        findings.push(AuditFinding {
            rule: "BRB-002",
            severity: if f.max_control_nesting > 6 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "deep_control_nesting",
            line: f.line,
            value: f.max_control_nesting,
            threshold: 4,
            action: "Flatten deep nesting with early returns, guard clauses, or small helpers.",
        });
    }
    if f.branch_complexity > 10 {
        findings.push(AuditFinding {
            rule: "BRB-003",
            severity: if f.branch_complexity > 20 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "high_branch_complexity",
            line: f.line,
            value: f.branch_complexity,
            threshold: 10,
            action: "Replace tangled branching with lookup tables, state enums, or focused functions.",
        });
    }
    if f.params > 5 {
        findings.push(AuditFinding {
            rule: "BRB-004",
            severity: if f.params > 8 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "excessive_parameters",
            line: f.line,
            value: f.params,
            threshold: 5,
            action: "Group related parameters into a typed config or request struct.",
        });
    }
    if f.is_concrete
        && !f.in_trait_or_interface
        && !f.in_test
        && (1..=3).contains(&f.body_nonblank_lines)
        && f.stmt_count <= 1
        && f.branch_complexity == 1
        && f.max_control_nesting == 0
        && f.call_count == 1
    {
        findings.push(AuditFinding {
            rule: "BRB-006",
            severity: Severity::Review,
            category: "trivial_wrapper",
            line: f.line,
            value: f.body_nonblank_lines,
            threshold: 3,
            action: "Inline single-call pass-through wrappers unless required by a public contract.",
        });
    }
}

fn classify_top_level_decl(lang: Lang, line: &str) -> Option<&'static str> {
    let indent = line
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    if indent > 2 {
        return None;
    }
    let t = line.trim_start();
    if t.is_empty() {
        return None;
    }
    if t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") {
        return has_banner_divider(t).then_some("section");
    }
    match lang {
        Lang::Dart => {
            if t.starts_with("class ")
                || t.starts_with("abstract class ")
                || t.starts_with("final class ")
                || t.starts_with("sealed class ")
                || t.starts_with("base class ")
            {
                Some("class")
            } else if t.starts_with("mixin ") {
                Some("mixin")
            } else if t.starts_with("extension ") {
                Some("extension")
            } else if t.starts_with("enum ") {
                Some("enum")
            } else if t.starts_with("typedef ") {
                Some("typedef")
            } else {
                None
            }
        }
        Lang::Rust => {
            if t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("pub(crate) fn ")
                || t.starts_with("async fn ")
                || t.starts_with("pub async fn ")
            {
                Some("fn")
            } else if t.starts_with("struct ") || t.starts_with("pub struct ") {
                Some("struct")
            } else if t.starts_with("enum ") || t.starts_with("pub enum ") {
                Some("enum")
            } else if t.starts_with("impl ") || t.starts_with("impl<") {
                Some("impl")
            } else if t.starts_with("trait ") || t.starts_with("pub trait ") {
                Some("trait")
            } else if t.starts_with("mod ") || t.starts_with("pub mod ") {
                Some("mod")
            } else {
                None
            }
        }
        Lang::Go => {
            if t.starts_with("func ") {
                Some("func")
            } else if t.starts_with("type ") {
                Some("type")
            } else {
                None
            }
        }
        Lang::Python => {
            if t.starts_with("class ") {
                Some("class")
            } else if t.starts_with("def ") || t.starts_with("async def ") {
                Some("def")
            } else {
                None
            }
        }
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
            let s = t.strip_prefix("export ").unwrap_or(t);
            let s = s.strip_prefix("default ").unwrap_or(s);
            if s.starts_with("class ") || s.starts_with("abstract class ") {
                Some("class")
            } else if s.starts_with("function ") || s.starts_with("async function ") {
                Some("function")
            } else if s.starts_with("interface ") {
                Some("interface")
            } else if s.starts_with("type ") {
                Some("type")
            } else if s.starts_with("enum ") {
                Some("enum")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("*/")
        || trimmed.starts_with("<!--")
}

/// Emit a structured `BRB-000` oversized-file report using a bounded O(N) line scan.
/// Never reflects untrusted identifiers, filenames, or source snippets.
fn audit_oversized(lang: Lang, bytes_len: usize, src: &str, line_offset: usize) -> String {
    let mut total_lines = 0usize;
    let mut blank_lines = 0usize;
    let mut comment_lines = 0usize;
    let mut top_level_decls = 0usize;
    let mut sections: Vec<String> = Vec::new();

    if !src.is_empty() {
        for (idx, line) in src.split('\n').enumerate() {
            total_lines += 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                blank_lines += 1;
                continue;
            }
            if is_comment_line(trimmed) {
                comment_lines += 1;
            }
            if let Some(kind) = classify_top_level_decl(lang, line) {
                top_level_decls += 1;
                if sections.len() < MAX_OVERSIZED_SECTIONS {
                    sections.push(format!("{kind}@{}", idx + 1 + line_offset));
                }
            }
        }
    }

    let code_lines = total_lines.saturating_sub(blank_lines + comment_lines);
    let mut findings = vec![AuditFinding {
        rule: "BRB-000",
        severity: Severity::High,
        category: "exceeds_input_limit",
        line: 1 + line_offset,
        value: bytes_len,
        threshold: MAX_SCAN_BYTES,
        action: "File exceeds AST audit byte limit; decompose along top-level declaration boundaries before re-auditing.",
    }];
    if code_lines > 400 {
        findings.push(AuditFinding {
            rule: "BRB-009",
            severity: if code_lines > 800 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "oversized_file",
            line: 1 + line_offset,
            value: code_lines,
            threshold: 400,
            action: "Decompose oversized file along cohesive domain boundaries.",
        });
    }

    let mut out = String::new();
    let _ = writeln!(out, "skill: barberism.audit");
    let _ = writeln!(out, "lang: {}", lang.name());
    let _ = writeln!(out, "verdict: Bloated");
    let _ = writeln!(out, "oversized: true");
    let _ = writeln!(out, "bytes: {bytes_len}");
    let _ = writeln!(out, "limit: {MAX_SCAN_BYTES}");
    let _ = writeln!(out, "loc: {total_lines}");
    let _ = writeln!(out, "total_lines: {total_lines}");
    let _ = writeln!(out, "code_lines: {code_lines}");
    let _ = writeln!(out, "blank_lines: {blank_lines}");
    let _ = writeln!(out, "comment_lines: {comment_lines}");
    let _ = writeln!(out, "top_level_decls: {top_level_decls}");
    if !sections.is_empty() {
        let _ = writeln!(out, "sections: {}", sections.join(","));
    }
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
    out
}

/// Audit source code complexity and structural bloat using Lattice Tree-sitter ASTs.
/// Supports optional first-line `lang:<name>` directive and enforces `MAX_SCAN_BYTES` +
/// `WalkLimits::DEFAULT`. Files exceeding `MAX_SCAN_BYTES` (up to `MAX_OVERSIZED_SCAN_BYTES`)
/// return a structured `BRB-000` (`exceeds_input_limit`) finding instead of aborting.
/// Never reflects untrusted identifiers or snippets.
pub fn audit_source(input: &str) -> Result<String, Error> {
    if input.len() > MAX_OVERSIZED_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);
    let (lang, src, line_offset) = parse_lang_header(&normalized)?;
    let bytes = src.as_bytes();

    if input.len() > MAX_SCAN_BYTES || bytes.len() > MAX_SCAN_BYTES {
        return Ok(audit_oversized(lang, bytes.len(), src, line_offset));
    }

    let tree = match ast::parse_with_limit(lang, bytes, MAX_SCAN_BYTES) {
        Ok(t) => t,
        Err(AstError::InputTooLarge { .. }) => {
            return Ok(audit_oversized(lang, bytes.len(), src, line_offset));
        }
        Err(_) => return Err(Error::InputLimit),
    };
    let syntax_errors = tree.root_node().has_error();

    let src_lines: Vec<&str> = if src.is_empty() {
        Vec::new()
    } else {
        src.split('\n').collect()
    };
    let total_lines = src_lines.len();
    let blank_lines = src_lines.iter().filter(|l| l.trim().is_empty()).count();

    let mut comment_line_rows: BTreeSet<usize> = BTreeSet::new();
    let mut banner_comment_line: Option<usize> = None;
    let mut functions_count = 0usize;
    let mut max_fn_lines = 0usize;
    let mut max_branch_complexity = 0usize;
    let mut max_control_nesting = 0usize;
    let mut max_params = 0usize;
    let mut imports_count = 0usize;
    let mut first_import_line: Option<usize> = None;
    let mut unwrap_count = 0usize;
    let mut first_unwrap_line: Option<usize> = None;

    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut fn_stack: Vec<ActiveFn> = Vec::new();
    let mut test_scopes: Vec<(usize, usize)> = Vec::new();
    let mut trait_scopes: Vec<(usize, usize)> = Vec::new();
    let mut web_nesting: Vec<(usize, usize)> = Vec::new();

    let walk_stats = ast::walk_tree(&tree, WalkLimits::DEFAULT, |node, depth| {
        let start_byte = node.start_byte();
        let end_byte = node.end_byte();
        let kind = node.kind();
        let line = node.start_position().row + 1 + line_offset;

        while let Some(&(td, t_end)) = test_scopes.last() {
            if depth <= td || start_byte >= t_end {
                test_scopes.pop();
            } else {
                break;
            }
        }
        while let Some(&(td, t_end)) = trait_scopes.last() {
            if depth <= td || start_byte >= t_end {
                trait_scopes.pop();
            } else {
                break;
            }
        }
        while let Some(&(wd, w_end)) = web_nesting.last() {
            if depth <= wd || start_byte >= w_end {
                web_nesting.pop();
            } else {
                break;
            }
        }
        while let Some(top) = fn_stack.last() {
            if depth <= top.depth || start_byte >= top.end_byte {
                let popped = fn_stack.pop().unwrap();
                finalize_function(
                    popped,
                    &mut functions_count,
                    &mut max_fn_lines,
                    &mut max_branch_complexity,
                    &mut max_control_nesting,
                    &mut max_params,
                    &mut findings,
                );
            } else {
                break;
            }
        }

        if let Some(active) = fn_stack.last_mut() {
            active.pop_finished_control(depth, start_byte);
        }

        if lang == Lang::Rust && has_test_attribute(node, bytes) {
            test_scopes.push((depth, end_byte));
        }

        if (lang == Lang::Rust && kind == "trait_item")
            || (lang == Lang::Rust
                && kind == "impl_item"
                && node.child_by_field_name("trait").is_some())
            || (matches!(lang, Lang::TypeScript | Lang::Tsx) && kind == "interface_declaration")
        {
            trait_scopes.push((depth, end_byte));
        }

        // Comment metrics
        if matches!(kind, "line_comment" | "block_comment" | "comment") {
            let start_row = node.start_position().row;
            let start_col = node.start_position().column;
            let end_row = node.end_position().row;
            if line_prefix_is_whitespace(&src_lines, start_row, start_col) {
                for r in start_row..=end_row {
                    if src_lines.get(r).is_some_and(|l| !l.trim().is_empty()) {
                        comment_line_rows.insert(r);
                    }
                }
            }
            if banner_comment_line.is_none() && has_banner_divider(node_text(node, bytes)) {
                banner_comment_line = Some(line);
            }
            return Ok::<(), AstError>(());
        }

        // Imports
        if matches!(
            kind,
            "use_declaration"
                | "import_statement"
                | "import_from_statement"
                | "import_spec"
                | "import_or_export"
        ) {
            imports_count += 1;
            first_import_line.get_or_insert(line);
        }

        // Single-method trait / interface
        if let Some(methods) = single_method_trait_or_interface(lang, node) {
            findings.push(AuditFinding {
                rule: "BRB-005",
                severity: Severity::Review,
                category: "single_method_abstraction",
                line,
                value: methods,
                threshold: 1,
                action: "Replace single-method trait/interface with a concrete type or function unless multiple impls exist.",
            });
        }

        // Swallowed catch / except clauses
        if lang == Lang::Python && kind == "except_clause" {
            if let Some(block) = node
                .children(&mut node.walk())
                .find(|c| c.kind() == "block")
            {
                let mut cursor = block.walk();
                let stmts: Vec<_> = block
                    .named_children(&mut cursor)
                    .filter(|c| c.kind() != "comment")
                    .collect();
                if stmts.len() == 1
                    && (stmts[0].kind() == "pass_statement"
                        || (stmts[0].kind() == "expression_statement"
                            && node_text(stmts[0], bytes).trim() == "..."))
                {
                    findings.push(AuditFinding {
                        rule: "BRB-010",
                        severity: Severity::Review,
                        category: "swallowed_error_or_panic_density",
                        line,
                        value: 1,
                        threshold: 0,
                        action: "Handle, wrap, or propagate errors explicitly instead of silently swallowing them.",
                    });
                }
            }
        } else if matches!(lang, Lang::JavaScript | Lang::TypeScript | Lang::Tsx)
            && kind == "catch_clause"
            && let Some(block) = node.child_by_field_name("body")
        {
            let mut cursor = block.walk();
            let non_comment = block
                .named_children(&mut cursor)
                .filter(|c| c.kind() != "comment")
                .count();
            if non_comment == 0 {
                findings.push(AuditFinding {
                    rule: "BRB-010",
                    severity: Severity::Review,
                    category: "swallowed_error_or_panic_density",
                    line,
                    value: 1,
                    threshold: 0,
                    action: "Handle or rethrow errors explicitly instead of leaving empty catch blocks.",
                });
            }
        } else if lang == Lang::Dart
            && kind == "catch_clause"
            && let Some(block) = node.next_named_sibling().filter(|s| s.kind() == "block")
        {
            let mut cursor = block.walk();
            let non_comment = block
                .named_children(&mut cursor)
                .filter(|c| !matches!(c.kind(), "comment" | "documentation_comment"))
                .count();
            if non_comment == 0 {
                findings.push(AuditFinding {
                    rule: "BRB-010",
                    severity: Severity::Review,
                    category: "swallowed_error_or_panic_density",
                    line,
                    value: 1,
                    threshold: 0,
                    action: "Handle or rethrow errors explicitly instead of leaving empty catch blocks.",
                });
            }
        }

        // Rust unwrap / expect outside test scopes
        if lang == Lang::Rust
            && kind == "call_expression"
            && test_scopes.is_empty()
            && let Some(func) = node.child_by_field_name("function")
            && func.kind() == "field_expression"
            && let Some(field) = func.child_by_field_name("field")
        {
            let m = node_text(field, bytes).trim();
            if matches!(m, "unwrap" | "expect") {
                unwrap_count += 1;
                first_unwrap_line.get_or_insert(line);
            }
        }

        // HTML / CSS structural nesting
        if matches!(lang, Lang::Html | Lang::Css) {
            let is_web_nest = (lang == Lang::Html
                && matches!(kind, "element" | "script_element" | "style_element"))
                || (lang == Lang::Css
                    && matches!(
                        kind,
                        "rule_set" | "media_statement" | "supports_statement" | "at_rule"
                    ));
            if is_web_nest {
                web_nesting.push((depth, end_byte));
                max_control_nesting = max_control_nesting.max(web_nesting.len());
            }
            return Ok(());
        }

        // Function scopes (Rust, Dart, Go, Python, JS/TS/TSX)
        let is_fn = match lang {
            Lang::Rust => kind == "function_item",
            Lang::Go => matches!(kind, "function_declaration" | "method_declaration"),
            Lang::Dart => {
                kind == "method_signature"
                    || (matches!(
                        kind,
                        "function_signature" | "getter_signature" | "setter_signature"
                    ) && !node
                        .parent()
                        .is_some_and(|p| p.kind() == "method_signature"))
            }
            Lang::Python => kind == "function_definition",
            Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
                matches!(kind, "function_declaration" | "method_definition")
                    || (kind == "arrow_function"
                        && (node
                            .end_position()
                            .row
                            .saturating_sub(node.start_position().row)
                            >= 3
                            || node
                                .parent()
                                .is_some_and(|p| p.kind() == "variable_declarator")))
            }
            Lang::Html | Lang::Css => false,
            #[allow(unreachable_patterns)]
            _ => false,
        };

        if is_fn {
            let dart_body = if lang == Lang::Dart {
                node.next_named_sibling()
                    .filter(|s| s.kind() == "function_body")
            } else {
                None
            };
            let end_row =
                dart_body.map_or_else(|| node.end_position().row, |b| b.end_position().row);
            let fn_end_byte = dart_body.map_or(end_byte, |b| b.end_byte());
            let fn_depth = if dart_body.is_some() {
                depth.saturating_sub(1)
            } else {
                depth
            };
            let fn_lines = end_row.saturating_sub(node.start_position().row) + 1;
            let params = count_parameters(node);
            let (body_nonblank_lines, stmt_count, is_concrete) = body_stats(lang, node, bytes);
            fn_stack.push(ActiveFn {
                depth: fn_depth,
                end_byte: fn_end_byte,
                line,
                fn_lines,
                params,
                body_nonblank_lines,
                stmt_count,
                branch_complexity: 1,
                max_control_nesting: 0,
                control_depths: Vec::new(),
                call_count: 0,
                is_concrete,
                in_trait_or_interface: !trait_scopes.is_empty()
                    || (lang == Lang::Dart && has_dart_override_annotation(node, bytes)),
                in_test: !test_scopes.is_empty(),
            });
            return Ok(());
        }

        if let Some(active) = fn_stack.last_mut() {
            if matches!(
                kind,
                "call_expression" | "call" | "macro_invocation" | "argument_part"
            ) {
                active.call_count += 1;
            }
            let is_else_if = node.parent().is_some_and(|p| p.kind() == "else_clause");
            if matches!(
                kind,
                "if_expression"
                    | "if_statement"
                    | "match_expression"
                    | "switch_statement"
                    | "expression_switch_statement"
                    | "type_switch_statement"
                    | "select_statement"
                    | "for_expression"
                    | "for_statement"
                    | "for_in_statement"
                    | "while_expression"
                    | "while_statement"
                    | "do_statement"
                    | "loop_expression"
                    | "try_statement"
                    | "with_statement"
            ) && !is_else_if
            {
                active.control_depths.push((depth, end_byte));
                active.max_control_nesting =
                    active.max_control_nesting.max(active.control_depths.len());
            }

            let is_branch = matches!(
                kind,
                "if_expression"
                    | "if_statement"
                    | "elif_clause"
                    | "match_arm"
                    | "switch_case"
                    | "switch_statement_case"
                    | "switch_expression_case"
                    | "expression_case"
                    | "type_case"
                    | "communication_case"
                    | "for_expression"
                    | "for_statement"
                    | "for_in_statement"
                    | "while_expression"
                    | "while_statement"
                    | "do_statement"
                    | "loop_expression"
                    | "catch_clause"
                    | "except_clause"
                    | "ternary_expression"
                    | "conditional_expression"
                    | "logical_and_expression"
                    | "logical_or_expression"
            ) || (matches!(kind, "binary_expression" | "boolean_operator")
                && matches!(
                    node.child_by_field_name("operator")
                        .map(|o| node_text(o, bytes)),
                    Some("&&" | "||" | "and" | "or")
                ));
            if is_branch {
                active.branch_complexity += 1;
            }
        }

        Ok(())
    });
    let walk_stats = match walk_stats {
        Ok(stats) => stats,
        Err(AstError::InputTooLarge { .. } | AstError::VisitLimit { .. }) => {
            return Ok(audit_oversized(lang, bytes.len(), src, line_offset));
        }
        Err(AstError::ParseFailed | AstError::DepthLimit { .. }) => {
            return Err(Error::InputLimit);
        }
        Err(AstError::Grammar) => {
            return Err(Error::InvalidCatalog(
                "grammar initialization failed".into(),
            ));
        }
    };

    while let Some(popped) = fn_stack.pop() {
        finalize_function(
            popped,
            &mut functions_count,
            &mut max_fn_lines,
            &mut max_branch_complexity,
            &mut max_control_nesting,
            &mut max_params,
            &mut findings,
        );
    }

    if matches!(lang, Lang::Html | Lang::Css) && max_control_nesting > 8 {
        findings.push(AuditFinding {
            rule: "BRB-002",
            severity: if max_control_nesting > 12 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "deep_control_nesting",
            line: 1 + line_offset,
            value: max_control_nesting,
            threshold: 8,
            action: "Flatten deeply nested DOM/CSS wrapper elements or selectors.",
        });
    }

    let comment_lines = comment_line_rows.len();
    let code_lines = total_lines.saturating_sub(blank_lines + comment_lines);
    let comment_ratio_pct = (comment_lines * 100)
        .checked_div(code_lines + comment_lines)
        .unwrap_or(0);

    if (code_lines >= 20 && comment_ratio_pct > 45) || banner_comment_line.is_some() {
        findings.push(AuditFinding {
            rule: "BRB-007",
            severity: Severity::Review,
            category: "comment_noise",
            line: banner_comment_line.unwrap_or(1 + line_offset),
            value: comment_ratio_pct.max(usize::from(banner_comment_line.is_some())),
            threshold: 45,
            action: "Remove redundant narration and ASCII banner dividers; document only non-obvious invariants.",
        });
    }

    if imports_count > 15 {
        findings.push(AuditFinding {
            rule: "BRB-008",
            severity: if imports_count > 30 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "import_sprawl",
            line: first_import_line.unwrap_or(1 + line_offset),
            value: imports_count,
            threshold: 15,
            action: "Trim unused or overly fragmented imports to reduce module coupling.",
        });
    }

    if code_lines > 400 {
        findings.push(AuditFinding {
            rule: "BRB-009",
            severity: if code_lines > 800 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "oversized_file",
            line: 1 + line_offset,
            value: code_lines,
            threshold: 400,
            action: "Decompose oversized file along cohesive domain boundaries.",
        });
    }

    if unwrap_count >= 5
        && let Some(line) = first_unwrap_line
    {
        findings.push(AuditFinding {
            rule: "BRB-010",
            severity: if unwrap_count >= 10 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "swallowed_error_or_panic_density",
            line,
            value: unwrap_count,
            threshold: 5,
            action: "Replace production panic calls with typed Result propagation.",
        });
    }

    findings.sort_by(|a, b| a.rule.cmp(b.rule).then_with(|| a.line.cmp(&b.line)));

    let verdict = if findings.is_empty() {
        "Trim"
    } else if findings.iter().any(|f| f.severity == Severity::High) || findings.len() >= 4 {
        "Bloated"
    } else {
        "Review"
    };

    let mut out = String::new();
    let _ = writeln!(out, "skill: barberism.audit");
    let _ = writeln!(out, "lang: {}", lang.name());
    let _ = writeln!(out, "verdict: {verdict}");
    let _ = writeln!(out, "syntax_errors: {syntax_errors}");
    let _ = writeln!(out, "total_lines: {total_lines}");
    let _ = writeln!(out, "code_lines: {code_lines}");
    let _ = writeln!(out, "blank_lines: {blank_lines}");
    let _ = writeln!(out, "comment_lines: {comment_lines}");
    let _ = writeln!(out, "comment_ratio_pct: {comment_ratio_pct}");
    let _ = writeln!(out, "ast_nodes: {}", walk_stats.visited);
    let _ = writeln!(out, "max_ast_depth: {}", walk_stats.max_depth);
    let _ = writeln!(out, "functions: {functions_count}");
    let _ = writeln!(out, "max_fn_lines: {max_fn_lines}");
    let _ = writeln!(out, "max_branch_complexity: {max_branch_complexity}");
    let _ = writeln!(out, "max_control_nesting: {max_control_nesting}");
    let _ = writeln!(out, "max_params: {max_params}");
    let _ = writeln!(out, "imports: {imports_count}");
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
    if stripped.is_empty() || stripped == "/dev/null" {
        None
    } else {
        Some(stripped)
    }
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

/// Audit a unified diff for scope sprawl, unbalanced growth, and debug residue.
/// Enforces `MAX_SCAN_BYTES` and never reflects filenames or diff snippets.
pub fn audit_diff(input: &str) -> Result<String, Error> {
    if input.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let normalized = normalize_newlines(input);

    let mut files: BTreeSet<String> = BTreeSet::new();
    let mut top_level_roots: BTreeSet<String> = BTreeSet::new();
    let mut hunks = 0usize;
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut added_comment_lines = 0usize;
    let mut residue_count = 0usize;
    let mut first_residue_line: Option<usize> = None;

    for (idx, line) in normalized.split('\n').enumerate() {
        let line_no = idx + 1;
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(rhs) = rest.split_whitespace().nth(1)
                && let Some(path) = normalize_diff_path(rhs)
            {
                files.insert(path.to_string());
                if let Some(root) = path.split('/').find(|s| !s.is_empty()) {
                    top_level_roots.insert(root.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(path) = normalize_diff_path(rest) {
                files.insert(path.to_string());
                if let Some(root) = path.split('/').find(|s| !s.is_empty()) {
                    top_level_roots.insert(root.to_string());
                }
            }
        } else if line.starts_with("@@ ") {
            hunks += 1;
        } else if let Some(added_body) = line.strip_prefix('+')
            && !line.starts_with("+++")
        {
            added += 1;
            let trimmed = added_body.trim();
            if trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("<!--")
            {
                added_comment_lines += 1;
            }
            if has_residue_marker(added_body) {
                residue_count += 1;
                first_residue_line.get_or_insert(line_no);
            }
        } else if line.starts_with('-') && !line.starts_with("---") {
            removed += 1;
        }
    }

    let files_changed = files.len();
    let test_files = files.iter().filter(|p| is_test_path(p)).count();
    let non_test_files = files_changed.saturating_sub(test_files);
    let roots_count = top_level_roots.len();
    let net_lines = added as isize - removed as isize;

    let mut findings = Vec::new();
    if files_changed > 12 {
        findings.push(AuditFinding {
            rule: "BRD-001",
            severity: if files_changed > 25 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "diff_sprawl",
            line: 1,
            value: files_changed,
            threshold: 12,
            action: "Split sprawling multi-file diff into focused single-purpose changes.",
        });
    }
    if added > 400 {
        findings.push(AuditFinding {
            rule: "BRD-002",
            severity: if added > 1000 {
                Severity::High
            } else {
                Severity::Review
            },
            category: "large_diff_volume",
            line: 1,
            value: added,
            threshold: 400,
            action: "Trim speculative code or stage large additions as minimal incremental PRs.",
        });
    }
    if added > 150 && removed == 0 && test_files == 0 {
        findings.push(AuditFinding {
            rule: "BRD-003",
            severity: Severity::Review,
            category: "unbalanced_growth",
            line: 1,
            value: added,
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
    if added >= 30 && (added_comment_lines * 100) / added > 40 {
        let pct = (added_comment_lines * 100) / added;
        findings.push(AuditFinding {
            rule: "BRD-005",
            severity: Severity::Review,
            category: "comment_heavy_addition",
            line: 1,
            value: pct,
            threshold: 40,
            action: "Cut narrative line comments; let clear names and contracts carry intent.",
        });
    }
    if residue_count > 0
        && let Some(line) = first_residue_line
    {
        findings.push(AuditFinding {
            rule: "BRD-006",
            severity: Severity::Review,
            category: "debug_or_todo_residue",
            line,
            value: residue_count,
            threshold: 0,
            action: "Remove temporary print debugging and unresolved TODO/FIXME markers from diff.",
        });
    }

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
    let _ = writeln!(out, "files_changed: {files_changed}");
    let _ = writeln!(out, "hunks: {hunks}");
    let _ = writeln!(out, "added: {added}");
    let _ = writeln!(out, "removed: {removed}");
    let _ = writeln!(out, "net_lines: {net_lines}");
    let _ = writeln!(out, "test_files: {test_files}");
    let _ = writeln!(out, "non_test_files: {non_test_files}");
    let _ = writeln!(out, "top_level_roots: {roots_count}");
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
