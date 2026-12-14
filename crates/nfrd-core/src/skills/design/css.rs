#![forbid(unsafe_code)]

use super::color::{
    ColorRepr, is_ai_slop_purple, is_pure_black, is_pure_white, parse_color_expr,
    parse_oklch_color, parse_rgb_color, wcag_contrast_ratio,
};
use super::props::{
    extract_solid_bg_expr, has_font_family_issue, is_active_motion_decl, is_outline_suppression,
    parse_font_size_px, resolve_css_color, strip_important_suffix,
};
use super::{
    AuditFinding, Severity, direct_child, dsn_finding, map_ast_err, node_text, push_finding,
    push_harsh_bw_finding, push_slop_purple_finding,
};
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use lattice_extract::ast::{self, AstError, Lang, WalkLimits};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
struct CssRuleFrame {
    depth: usize,
    end_byte: usize,
    is_root: bool,
    fg: Option<(String, usize)>,
    bg: Option<(String, usize)>,
}

struct CssAuditState {
    custom_vars: BTreeMap<String, String>,
    rule_pairs: Vec<(usize, String, String)>,
    rule_stack: Vec<CssRuleFrame>,
    decl_stack: Vec<(usize, usize, bool)>,
    important_count: usize,
    first_important_line: Option<usize>,
    has_focus_visible: bool,
    has_prefers_reduced_motion: bool,
    first_motion_line: Option<usize>,
    outline_suppress_lines: Vec<usize>,
    seen_pure_black: Option<usize>,
    seen_pure_white: Option<usize>,
    findings: Vec<AuditFinding>,
}

impl CssAuditState {
    fn new() -> Self {
        Self {
            custom_vars: BTreeMap::new(),
            rule_pairs: Vec::new(),
            rule_stack: Vec::new(),
            decl_stack: Vec::new(),
            important_count: 0,
            first_important_line: None,
            has_focus_visible: false,
            has_prefers_reduced_motion: false,
            first_motion_line: None,
            outline_suppress_lines: Vec::new(),
            seen_pure_black: None,
            seen_pure_white: None,
            findings: Vec::new(),
        }
    }

    fn record_color_slop(&mut self, color: ColorRepr, line: usize) {
        if is_pure_black(&color) {
            self.seen_pure_black.get_or_insert(line);
        }
        if is_pure_white(&color) {
            self.seen_pure_white.get_or_insert(line);
        }
        if is_ai_slop_purple(&color) {
            push_slop_purple_finding(&mut self.findings, line);
        }
    }

    fn pop_frames(&mut self, depth: usize, start_byte: usize) {
        while let Some(&(dd, d_end, _)) = self.decl_stack.last() {
            if depth <= dd || start_byte >= d_end {
                self.decl_stack.pop();
            } else {
                break;
            }
        }
        while let Some(top) = self.rule_stack.last() {
            if depth <= top.depth || start_byte >= top.end_byte {
                let frame = self.rule_stack.pop().unwrap();
                if let (Some((fg, fg_line)), Some((bg, _))) = (frame.fg, frame.bg) {
                    self.rule_pairs.push((fg_line, fg, bg));
                }
            } else {
                break;
            }
        }
    }
}

fn record_css_rule_pair(
    prop_lower: &str,
    val_raw: &str,
    line: usize,
    rule_stack: &mut [CssRuleFrame],
) {
    let Some(frame) = rule_stack.last_mut() else {
        return;
    };
    let val_clean = strip_important_suffix(val_raw);
    if prop_lower == "color" {
        frame.fg = Some((val_clean.to_string(), line));
    } else if prop_lower == "background-color" {
        frame.bg = Some((val_clean.to_string(), line));
    } else if prop_lower == "background"
        && frame.bg.is_none()
        && let Some(bg_tok) = extract_solid_bg_expr(val_raw)
    {
        frame.bg = Some((bg_tok.to_string(), line));
    }
}

fn process_css_declaration(
    node: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
    line: usize,
    state: &mut CssAuditState,
) {
    let Some(prop_node) = direct_child(node, "property_name") else {
        return;
    };
    let prop_raw = node_text(prop_node, bytes).trim();
    let prop_lower = prop_raw.to_ascii_lowercase();
    let val_raw = node_text(node, bytes)
        .split_once(':')
        .map_or("", |(_, rhs)| rhs.trim());

    if prop_raw.starts_with("--") {
        state.custom_vars.insert(
            prop_raw.to_string(),
            strip_important_suffix(val_raw).to_string(),
        );
    }
    if prop_lower == "font-family" && has_font_family_issue(val_raw) {
        push_finding(
            &mut state.findings,
            dsn_finding(
                "DSN-002",
                Severity::Review,
                "typography_cliche",
                line,
                "Pair distinctive display/body fonts and include a generic CSS fallback family.",
            ),
        );
    }
    if prop_lower == "font-size"
        && let Some(px) = parse_font_size_px(val_raw)
        && px < 10.0
    {
        push_finding(
            &mut state.findings,
            AuditFinding {
                rule: "DSN-011",
                severity: Severity::Review,
                category: "diagram_micro_type",
                line,
                value: px.max(0.0).floor() as usize,
                threshold: 10,
                action: "Raise micro typography to at least 10px (12px+ recommended for diagrams/labels).",
            },
        );
    }
    if is_active_motion_decl(&prop_lower, val_raw) {
        state.first_motion_line.get_or_insert(line);
    }
    if is_outline_suppression(&prop_lower, val_raw) {
        state.outline_suppress_lines.push(line);
    }
    record_css_rule_pair(&prop_lower, val_raw, line, &mut state.rule_stack);
}

fn push_hardcoded_color_finding(findings: &mut Vec<AuditFinding>, line: usize) {
    push_finding(
        findings,
        dsn_finding(
            "DSN-001",
            Severity::Review,
            "hardcoded_color",
            line,
            "Move raw hex/rgb color literal into a :root custom property or OKLCH token.",
        ),
    );
}

fn inspect_css_color_node(
    node: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
    line: usize,
    state: &mut CssAuditState,
) {
    let in_root = state.rule_stack.last().is_some_and(|f| f.is_root);
    let in_custom_prop = state.decl_stack.last().is_some_and(|d| d.2);
    if node.kind() == "color_value" {
        if let Some(c) = parse_color_expr(node_text(node, bytes)) {
            state.record_color_slop(c, line);
            if !in_root && !in_custom_prop {
                push_hardcoded_color_finding(&mut state.findings, line);
            }
        }
        return;
    }
    let Some(fn_node) = direct_child(node, "function_name") else {
        return;
    };
    let fn_name = node_text(fn_node, bytes).trim().to_ascii_lowercase();
    let raw = node_text(node, bytes);
    if matches!(fn_name.as_str(), "rgb" | "rgba") {
        if let Some(c) = parse_rgb_color(raw) {
            state.record_color_slop(c, line);
        }
        if !in_root && !in_custom_prop {
            push_hardcoded_color_finding(&mut state.findings, line);
        }
    } else if fn_name == "oklch"
        && let Some(c) = parse_oklch_color(raw)
    {
        state.record_color_slop(c, line);
    }
}

fn check_css_contrast_pairs(state: &mut CssAuditState) {
    for (line, fg_expr, bg_expr) in &state.rule_pairs {
        let Some(fg) = resolve_css_color(fg_expr, &state.custom_vars) else {
            continue;
        };
        let Some(bg) = resolve_css_color(bg_expr, &state.custom_vars) else {
            continue;
        };
        if let Some(ratio) = wcag_contrast_ratio(fg, bg)
            && ratio < 4.5
        {
            let scaled = (ratio * 100.0).floor().max(0.0) as usize;
            push_finding(
                &mut state.findings,
                AuditFinding {
                    rule: "DSN-005",
                    severity: Severity::High,
                    category: "wcag_contrast",
                    line: *line,
                    value: scaled,
                    threshold: 450,
                    action: "Increase foreground/background contrast to at least 4.5:1 (450 scaled).",
                },
            );
        }
    }
}

fn finalize_css_state(state: &mut CssAuditState) {
    if state.important_count >= 3
        && let Some(line) = state.first_important_line
    {
        push_finding(
            &mut state.findings,
            AuditFinding {
                rule: "DSN-003",
                severity: Severity::Review,
                category: "specificity_override",
                line,
                value: state.important_count,
                threshold: 3,
                action: "Remove repeated !important overrides and structure cascade layers cleanly.",
            },
        );
    }
    if !state.has_focus_visible
        && let Some(&line) = state.outline_suppress_lines.first()
    {
        push_finding(
            &mut state.findings,
            AuditFinding {
                rule: "DSN-007",
                severity: Severity::Review,
                category: "a11y_motion",
                line,
                value: state.outline_suppress_lines.len(),
                threshold: 0,
                action: "Restore keyboard focus visibility using :focus-visible instead of removing outlines.",
            },
        );
    }
    if !state.has_prefers_reduced_motion
        && let Some(line) = state.first_motion_line
    {
        push_finding(
            &mut state.findings,
            AuditFinding {
                rule: "DSN-007",
                severity: Severity::Review,
                category: "a11y_motion",
                line,
                value: 1,
                threshold: 0,
                action: "Guard CSS animations and transitions with @media (prefers-reduced-motion: reduce).",
            },
        );
    }
    if let (Some(b_line), Some(w_line)) = (state.seen_pure_black, state.seen_pure_white) {
        push_harsh_bw_finding(&mut state.findings, b_line.min(w_line));
    }
    check_css_contrast_pairs(state);
}

fn visit_css_at_or_selector(
    node: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
    line: usize,
    state: &mut CssAuditState,
) {
    match node.kind() {
        "pseudo_class_selector" => {
            if node_text(node, bytes)
                .to_ascii_lowercase()
                .contains("focus-visible")
            {
                state.has_focus_visible = true;
            }
        }
        "media_statement" => {
            if node_text(node, bytes)
                .to_ascii_lowercase()
                .contains("prefers-reduced-motion")
            {
                state.has_prefers_reduced_motion = true;
            }
        }
        "keyframes_statement" => {
            state.first_motion_line.get_or_insert(line);
        }
        "at_rule" => {
            let lower = node_text(node, bytes).to_ascii_lowercase();
            if lower.starts_with("@keyframes") {
                state.first_motion_line.get_or_insert(line);
            } else if lower.contains("prefers-reduced-motion") {
                state.has_prefers_reduced_motion = true;
            }
        }
        _ => {}
    }
}

fn visit_css_node(
    node: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
    depth: usize,
    line: usize,
    state: &mut CssAuditState,
) {
    let kind = node.kind();
    let end_byte = node.end_byte();
    state.pop_frames(depth, node.start_byte());
    if matches!(kind, "comment" | "js_comment") {
        return;
    }
    match kind {
        "rule_set" => {
            let is_root = direct_child(node, "selectors").is_some_and(|s| {
                let txt = node_text(s, bytes).trim().to_ascii_lowercase();
                txt == ":root" || txt.starts_with(":root,") || txt.contains(":root ")
            });
            state.rule_stack.push(CssRuleFrame {
                depth,
                end_byte,
                is_root,
                fg: None,
                bg: None,
            });
        }
        "important" | "important_value" => {
            state.important_count += 1;
            state.first_important_line.get_or_insert(line);
        }
        "declaration" => {
            let is_custom = direct_child(node, "property_name")
                .is_some_and(|p| node_text(p, bytes).trim().starts_with("--"));
            state.decl_stack.push((depth, end_byte, is_custom));
            process_css_declaration(node, bytes, line, state);
        }
        "color_value" | "call_expression" => inspect_css_color_node(node, bytes, line, state),
        _ => visit_css_at_or_selector(node, bytes, line, state),
    }
}

pub(super) fn audit_css_body(
    body: &str,
    line_offset: usize,
    out_findings: &mut Vec<AuditFinding>,
) -> Result<bool, Error> {
    let bytes = body.as_bytes();
    let tree = match ast::parse_with_limit(Lang::Css, bytes, MAX_SCAN_BYTES) {
        Ok(t) => t,
        Err(e) => return map_ast_err(e),
    };
    let syntax_errors = tree.root_node().has_error();
    let mut state = CssAuditState::new();
    let walk_res = ast::walk_tree(&tree, WalkLimits::DEFAULT, |node, depth| {
        let line = node.start_position().row + 1 + line_offset;
        visit_css_node(node, bytes, depth, line, &mut state);
        Ok::<(), AstError>(())
    });
    if let Err(e) = walk_res {
        return map_ast_err(e);
    }
    state.pop_frames(0, usize::MAX);
    finalize_css_state(&mut state);
    for f in state.findings {
        push_finding(out_findings, f);
    }
    Ok(syntax_errors)
}
