#![forbid(unsafe_code)]

use super::color::{is_ai_slop_purple, parse_color_expr};
use super::css::audit_css_body;
use super::props::{has_font_family_issue, parse_font_size_px};
use super::{
    AuditFinding, Severity, UiLang, direct_child, dsn_finding, map_ast_err, node_text,
    push_finding, push_slop_purple_finding,
};
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use lattice_extract::ast::{self, AstError, Lang, WalkLimits};

#[derive(Clone, Debug)]
struct HtmlAttr {
    name_lower: String,
    value: Option<String>,
    line: usize,
}

#[derive(Clone, Debug)]
struct SvgFrame {
    depth: usize,
    end_byte: usize,
    line: usize,
    has_aria_label: bool,
    has_role_img: bool,
    has_aria_hidden: bool,
    has_title: bool,
}

#[derive(Clone, Debug)]
struct ButtonFrame {
    depth: usize,
    end_byte: usize,
    line: usize,
    has_aria_label: bool,
    has_text: bool,
}

fn has_non_empty_attr(attrs: &[HtmlAttr], names: &[&str]) -> bool {
    attrs.iter().any(|a| {
        names.contains(&a.name_lower.as_str())
            && a.value.as_deref().is_some_and(|v| !v.trim().is_empty())
    })
}

fn attr_eq_ignore_ascii_case(attrs: &[HtmlAttr], name: &str, expected: &str) -> bool {
    attrs.iter().any(|a| {
        a.name_lower == name
            && a.value
                .as_deref()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case(expected))
    })
}

fn extract_html_attr_value(attr: ast::tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut cursor = attr.walk();
    for child in attr.named_children(&mut cursor) {
        match child.kind() {
            "attribute_value" => return Some(node_text(child, bytes).trim().to_string()),
            "quoted_attribute_value" => {
                if let Some(inner) = direct_child(child, "attribute_value") {
                    return Some(node_text(inner, bytes).trim().to_string());
                }
                let raw = node_text(child, bytes).trim();
                let unquoted = raw
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .unwrap_or(raw);
                return Some(unquoted.trim().to_string());
            }
            _ => {}
        }
    }
    None
}

fn parse_tag_info(
    element: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
    line_offset: usize,
) -> Option<(String, Vec<HtmlAttr>)> {
    let mut tcur = element.walk();
    let tag = element
        .named_children(&mut tcur)
        .find(|child| matches!(child.kind(), "start_tag" | "self_closing_tag"))?;
    let tag_node = direct_child(tag, "tag_name")?;
    let tag_lower = node_text(tag_node, bytes).trim().to_ascii_lowercase();
    if tag_lower.is_empty() {
        return None;
    }
    let mut attrs = Vec::new();
    let mut cursor = tag.walk();
    for child in tag.named_children(&mut cursor) {
        if child.kind() == "attribute"
            && let Some(name_node) = direct_child(child, "attribute_name")
        {
            attrs.push(HtmlAttr {
                name_lower: node_text(name_node, bytes).trim().to_ascii_lowercase(),
                value: extract_html_attr_value(child, bytes),
                line: child.start_position().row + 1 + line_offset,
            });
        }
    }
    Some((tag_lower, attrs))
}

fn is_svg_event_attr(name_lower: &str) -> bool {
    name_lower.starts_with("on")
        && name_lower.len() >= 5
        && name_lower.as_bytes().iter().all(u8::is_ascii_alphabetic)
}

fn is_javascript_uri(val: &str) -> bool {
    let compact: String = val.chars().filter(|c| !c.is_whitespace()).collect();
    compact.to_ascii_lowercase().starts_with("javascript:")
}

fn audit_svg_attr(attr: &HtmlAttr, findings: &mut Vec<AuditFinding>) {
    if is_svg_event_attr(&attr.name_lower)
        || (matches!(attr.name_lower.as_str(), "href" | "xlink:href")
            && attr.value.as_deref().is_some_and(is_javascript_uri))
    {
        push_finding(
            findings,
            dsn_finding(
                "DSN-012",
                Severity::High,
                "svg_active_script",
                attr.line,
                "Strip active scripting, event handlers, and javascript: URIs from SVG assets.",
            ),
        );
    }
    if matches!(
        attr.name_lower.as_str(),
        "fill" | "stroke" | "stop-color" | "color"
    ) && let Some(val) = &attr.value
        && let Some(c) = parse_color_expr(val)
        && is_ai_slop_purple(&c)
    {
        push_slop_purple_finding(findings, attr.line);
    }
}

fn audit_single_attr(attr: &HtmlAttr, in_svg_scope: bool, findings: &mut Vec<AuditFinding>) {
    if attr.name_lower == "style" {
        push_finding(
            findings,
            dsn_finding(
                "DSN-004",
                Severity::Review,
                "inline_style_attr",
                attr.line,
                "Move inline style= attributes into tokenized CSS classes or stylesheets.",
            ),
        );
    }
    if attr.name_lower == "font-family"
        && let Some(val) = &attr.value
        && has_font_family_issue(val)
    {
        push_finding(
            findings,
            dsn_finding(
                "DSN-002",
                Severity::Review,
                "typography_cliche",
                attr.line,
                "Avoid overused font-family defaults and include a generic fallback family.",
            ),
        );
    }
    if attr.name_lower == "font-size"
        && let Some(val) = &attr.value
        && let Some(px) = parse_font_size_px(val)
        && px < 10.0
    {
        push_finding(
            findings,
            AuditFinding {
                rule: "DSN-011",
                severity: Severity::Review,
                category: "diagram_micro_type",
                line: attr.line,
                value: px.max(0.0).floor() as usize,
                threshold: 10,
                action: "Raise SVG/HTML font-size to at least 10px (12px+ recommended for legibility).",
            },
        );
    }
    if in_svg_scope {
        audit_svg_attr(attr, findings);
    }
}

fn audit_element_attrs(
    tag_lower: &str,
    attrs: &[HtmlAttr],
    in_svg_scope: bool,
    line: usize,
    findings: &mut Vec<AuditFinding>,
) {
    for attr in attrs {
        audit_single_attr(attr, in_svg_scope, findings);
    }
    if tag_lower == "img" && !has_non_empty_attr(attrs, &["alt"]) {
        push_finding(
            findings,
            dsn_finding(
                "DSN-008",
                Severity::High,
                "semantic_a11y",
                line,
                "Provide meaningful non-empty alt text on <img> elements.",
            ),
        );
    } else if matches!(tag_lower, "div" | "span") && attrs.iter().any(|a| a.name_lower == "onclick")
    {
        push_finding(
            findings,
            dsn_finding(
                "DSN-008",
                Severity::High,
                "semantic_a11y",
                line,
                "Replace clickable <div>/<span> handlers with native <button> or <a> elements.",
            ),
        );
    }
}

struct HtmlAuditState {
    lang: UiLang,
    findings: Vec<AuditFinding>,
    svg_stack: Vec<SvgFrame>,
    button_stack: Vec<ButtonFrame>,
    title_stack: Vec<(usize, usize)>,
    style_blocks: Vec<(String, usize)>,
}

fn finalize_svg_frame(frame: SvgFrame, findings: &mut Vec<AuditFinding>) {
    if !frame.has_aria_hidden && !frame.has_aria_label && !frame.has_role_img && !frame.has_title {
        push_finding(
            findings,
            AuditFinding {
                rule: "DSN-010",
                severity: Severity::Review,
                category: "svg_a11y",
                line: frame.line,
                value: 0,
                threshold: 1,
                action: "Add a <title> child, aria-label, or role=\"img\" metadata to <svg>.",
            },
        );
    }
}

fn finalize_button_frame(frame: ButtonFrame, findings: &mut Vec<AuditFinding>) {
    if !frame.has_aria_label && !frame.has_text {
        push_finding(
            findings,
            dsn_finding(
                "DSN-008",
                Severity::High,
                "semantic_a11y",
                frame.line,
                "Give every <button> visible text content or a descriptive aria-label.",
            ),
        );
    }
}

impl HtmlAuditState {
    fn new(lang: UiLang) -> Self {
        Self {
            lang,
            findings: Vec::new(),
            svg_stack: Vec::new(),
            button_stack: Vec::new(),
            title_stack: Vec::new(),
            style_blocks: Vec::new(),
        }
    }

    fn pop_frames(&mut self, depth: usize, start_byte: usize) {
        while let Some(&(td, t_end)) = self.title_stack.last() {
            if depth <= td || start_byte >= t_end {
                self.title_stack.pop();
            } else {
                break;
            }
        }
        while let Some(top) = self.svg_stack.last() {
            if depth <= top.depth || start_byte >= top.end_byte {
                let frame = self.svg_stack.pop().unwrap();
                finalize_svg_frame(frame, &mut self.findings);
            } else {
                break;
            }
        }
        while let Some(top) = self.button_stack.last() {
            if depth <= top.depth || start_byte >= top.end_byte {
                let frame = self.button_stack.pop().unwrap();
                finalize_button_frame(frame, &mut self.findings);
            } else {
                break;
            }
        }
    }
}

fn push_svg_frame(
    attrs: &[HtmlAttr],
    depth: usize,
    end_byte: usize,
    line: usize,
    state: &mut HtmlAuditState,
) {
    if !has_non_empty_attr(attrs, &["viewbox"]) {
        push_finding(
            &mut state.findings,
            AuditFinding {
                rule: "DSN-009",
                severity: Severity::Review,
                category: "svg_viewbox",
                line,
                value: 0,
                threshold: 1,
                action: "Declare an explicit viewBox attribute on every <svg> root.",
            },
        );
    }
    state.svg_stack.push(SvgFrame {
        depth,
        end_byte,
        line,
        has_aria_label: has_non_empty_attr(attrs, &["aria-label", "aria-labelledby"]),
        has_role_img: attr_eq_ignore_ascii_case(attrs, "role", "img"),
        has_aria_hidden: attr_eq_ignore_ascii_case(attrs, "aria-hidden", "true"),
        has_title: false,
    });
}

fn push_svg_script_finding(findings: &mut Vec<AuditFinding>, line: usize) {
    push_finding(
        findings,
        dsn_finding(
            "DSN-012",
            Severity::High,
            "svg_active_script",
            line,
            "Remove embedded <script> elements from SVG documents.",
        ),
    );
}

fn visit_html_text(node: ast::tree_sitter::Node<'_>, bytes: &[u8], state: &mut HtmlAuditState) {
    if node_text(node, bytes).trim().is_empty() {
        return;
    }
    if !state.title_stack.is_empty()
        && let Some(svg) = state.svg_stack.last_mut()
    {
        svg.has_title = true;
    }
    if state.svg_stack.is_empty()
        && let Some(btn) = state.button_stack.last_mut()
    {
        btn.has_text = true;
    }
}

fn visit_html_element(
    node: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
    depth: usize,
    line_offset: usize,
    state: &mut HtmlAuditState,
) {
    let Some((tag_lower, attrs)) = parse_tag_info(node, bytes, line_offset) else {
        return;
    };
    let end_byte = node.end_byte();
    let line = node.start_position().row + 1 + line_offset;
    let entering_svg = tag_lower == "svg";
    let in_svg = state.lang == UiLang::Svg || entering_svg || !state.svg_stack.is_empty();
    audit_element_attrs(&tag_lower, &attrs, in_svg, line, &mut state.findings);
    if entering_svg {
        push_svg_frame(&attrs, depth, end_byte, line, state);
    } else if tag_lower == "title" && !state.svg_stack.is_empty() {
        state.title_stack.push((depth, end_byte));
    } else if tag_lower == "button" {
        state.button_stack.push(ButtonFrame {
            depth,
            end_byte,
            line,
            has_aria_label: has_non_empty_attr(&attrs, &["aria-label", "aria-labelledby"]),
            has_text: false,
        });
    } else if tag_lower == "script" && in_svg {
        push_svg_script_finding(&mut state.findings, line);
    }
}

fn visit_html_node(
    node: ast::tree_sitter::Node<'_>,
    bytes: &[u8],
    depth: usize,
    line_offset: usize,
    state: &mut HtmlAuditState,
) {
    let kind = node.kind();
    let line = node.start_position().row + 1 + line_offset;
    state.pop_frames(depth, node.start_byte());
    match kind {
        "text" | "entity" => visit_html_text(node, bytes, state),
        "script_element" if state.lang == UiLang::Svg || !state.svg_stack.is_empty() => {
            push_svg_script_finding(&mut state.findings, line);
        }
        "style_element" => {
            if let Some(raw) = direct_child(node, "raw_text") {
                let css_txt = node_text(raw, bytes);
                state
                    .style_blocks
                    .push((css_txt.to_string(), raw.start_position().row + line_offset));
            }
        }
        "element" => visit_html_element(node, bytes, depth, line_offset, state),
        _ => {}
    }
}

pub(super) fn audit_html_or_svg(
    lang: UiLang,
    body: &str,
    line_offset: usize,
    out_findings: &mut Vec<AuditFinding>,
) -> Result<bool, Error> {
    let bytes = body.as_bytes();
    let tree = match ast::parse_with_limit(Lang::Html, bytes, MAX_SCAN_BYTES) {
        Ok(t) => t,
        Err(e) => return map_ast_err(e),
    };
    let mut incomplete = tree.root_node().has_error();
    let mut state = HtmlAuditState::new(lang);
    let walk_res = ast::walk_tree(&tree, WalkLimits::DEFAULT, |node, depth| {
        visit_html_node(node, bytes, depth, line_offset, &mut state);
        Ok::<(), AstError>(())
    });
    if let Err(e) = walk_res {
        return map_ast_err(e);
    }
    state.pop_frames(0, usize::MAX);
    for f in state.findings {
        push_finding(out_findings, f);
    }
    for (css_txt, css_offset) in state.style_blocks {
        if audit_css_body(&css_txt, css_offset, out_findings)? {
            incomplete = true;
        }
    }
    Ok(incomplete)
}
