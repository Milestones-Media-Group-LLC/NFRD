#![forbid(unsafe_code)]

use super::color::{ColorRepr, extract_fn_args, parse_color_expr};
use std::collections::BTreeMap;

pub(super) fn strip_important_suffix(raw: &str) -> &str {
    let trimmed = raw.trim().trim_end_matches(';').trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.rfind("!important")
        && lower[pos + 10..].trim().is_empty()
    {
        return trimmed[..pos].trim();
    }
    trimmed
}

fn extract_var_name(expr: &str) -> Option<&str> {
    let inner = extract_fn_args(expr, &["var"])?;
    let name = inner.split(',').next()?.trim();
    name.starts_with("--").then_some(name)
}

pub(super) fn resolve_css_color(expr: &str, vars: &BTreeMap<String, String>) -> Option<ColorRepr> {
    let mut current = strip_important_suffix(expr);
    for _ in 0..8 {
        if let Some(c) = parse_color_expr(current) {
            return Some(c);
        }
        if let Some(var_name) = extract_var_name(current)
            && let Some(next) = vars.get(var_name)
        {
            current = strip_important_suffix(next);
            continue;
        }
        break;
    }
    None
}

pub(super) fn extract_solid_bg_expr(raw: &str) -> Option<&str> {
    let val = strip_important_suffix(raw);
    let lower = val.to_ascii_lowercase();
    if lower.contains("gradient(") || lower.contains("url(") {
        return None;
    }
    if let Some(c_pos) = val.find('#') {
        let end = val[c_pos..]
            .find(|ch: char| ch.is_whitespace() || ch == ',')
            .map_or(val.len(), |idx| c_pos + idx);
        return Some(&val[c_pos..end]);
    }
    for prefix in ["oklch(", "rgba(", "rgb(", "var("] {
        if let Some(start) = lower.find(prefix)
            && let Some(rel_end) = val[start..].find(')')
        {
            return Some(&val[start..=start + rel_end]);
        }
    }
    val.split_whitespace()
        .find(|word| word.eq_ignore_ascii_case("black") || word.eq_ignore_ascii_case("white"))
}

fn is_cliche_font_name(family_lower: &str) -> bool {
    const CLICHES: &[&str] = &["inter", "roboto", "arial", "helvetica", "poppins"];
    CLICHES.iter().any(|&c| {
        family_lower == c
            || family_lower
                .strip_prefix(c)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('-'))
    })
}

fn is_generic_font_family(family_lower: &str) -> bool {
    const GENERICS: &[&str] = &[
        "sans-serif",
        "serif",
        "monospace",
        "ui-sans-serif",
        "ui-serif",
        "ui-monospace",
        "system-ui",
        "cursive",
        "fantasy",
        "math",
        "fangsong",
    ];
    GENERICS.contains(&family_lower)
}

pub(super) fn has_font_family_issue(raw: &str) -> bool {
    let val = strip_important_suffix(raw);
    if val.is_empty() {
        return false;
    }
    let lower = val.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "inherit" | "initial" | "unset" | "revert" | "revert-layer"
    ) || lower.starts_with("var(")
    {
        return false;
    }
    let mut has_generic = false;
    let mut non_empty = 0usize;
    for part in val.split(',') {
        let cleaned = part
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .trim()
            .to_ascii_lowercase();
        if cleaned.is_empty() {
            continue;
        }
        non_empty += 1;
        if is_cliche_font_name(&cleaned) {
            return true;
        }
        if is_generic_font_family(&cleaned) {
            has_generic = true;
        }
    }
    non_empty > 0 && !has_generic
}

pub(super) fn parse_font_size_px(raw: &str) -> Option<f64> {
    let val = strip_important_suffix(raw);
    let lower = val.to_ascii_lowercase();
    if lower.starts_with("var(") || lower.starts_with("clamp(") || lower.starts_with("calc(") {
        return None;
    }
    if let Some(num) = lower.strip_suffix("px") {
        let v = num.trim().parse::<f64>().ok()?;
        return v.is_finite().then_some(v);
    }
    if let Some(num) = lower.strip_suffix("rem") {
        let v = num.trim().parse::<f64>().ok()?;
        return v.is_finite().then_some(v * 16.0);
    }
    if let Some(num) = lower.strip_suffix("pt") {
        let v = num.trim().parse::<f64>().ok()?;
        return v.is_finite().then_some(v * (96.0 / 72.0));
    }
    if lower
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        let v = lower.parse::<f64>().ok()?;
        return v.is_finite().then_some(v);
    }
    None
}

pub(super) fn is_active_motion_decl(prop_lower: &str, raw_val: &str) -> bool {
    const MOTION_PROPS: &[&str] = &[
        "animation",
        "animation-name",
        "animation-duration",
        "transition",
        "transition-duration",
        "transition-property",
    ];
    if !MOTION_PROPS.contains(&prop_lower) {
        return false;
    }
    let val = strip_important_suffix(raw_val).to_ascii_lowercase();
    !matches!(
        val.as_str(),
        "" | "none" | "0" | "0s" | "0ms" | "inherit" | "initial" | "unset"
    )
}

pub(super) fn is_outline_suppression(prop_lower: &str, raw_val: &str) -> bool {
    if !matches!(prop_lower, "outline" | "outline-style" | "outline-width") {
        return false;
    }
    let val = strip_important_suffix(raw_val).to_ascii_lowercase();
    matches!(val.as_str(), "none" | "0" | "0px")
}
