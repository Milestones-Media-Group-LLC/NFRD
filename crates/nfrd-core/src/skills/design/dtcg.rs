#![forbid(unsafe_code)]

use super::color::{
    ColorRepr, is_ai_slop_purple, is_pure_black, is_pure_white, make_oklch_color, make_srgb_color,
    parse_color_expr, wcag_contrast_ratio,
};
use super::{
    AuditFinding, Severity, dsn_finding, push_finding, push_harsh_bw_finding,
    push_slop_purple_finding,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
struct DtcgToken {
    path: String,
    group_path: String,
    leaf_key: String,
    line: usize,
    eff_type: Option<String>,
    value: Value,
}

struct DtcgAuditState<'a> {
    by_path: BTreeMap<String, &'a DtcgToken>,
    leaf_colors: BTreeMap<(i32, i32, i32, i32), usize>,
    resolved_colors: BTreeMap<String, ColorRepr>,
    seen_pure_black: Option<usize>,
    seen_pure_white: Option<usize>,
    findings: Vec<AuditFinding>,
}

fn push_dsn013(findings: &mut Vec<AuditFinding>, line: usize, action: &'static str) {
    push_finding(
        findings,
        dsn_finding("DSN-013", Severity::Review, "dtcg_structure", line, action),
    );
}

fn push_dsn014(
    findings: &mut Vec<AuditFinding>,
    line: usize,
    value: usize,
    threshold: usize,
    action: &'static str,
) {
    push_finding(
        findings,
        AuditFinding {
            rule: "DSN-014",
            severity: Severity::Review,
            category: "dtcg_perceptual_color",
            line,
            value,
            threshold,
            action,
        },
    );
}

fn find_json_key_line(lines: &[&str], key: &str, line_offset: usize) -> usize {
    let needle = format!("\"{key}\"");
    for (idx, line) in lines.iter().enumerate() {
        if line.contains(&needle) {
            return idx + 1 + line_offset;
        }
    }
    1 + line_offset
}

fn parse_dtcg_alias(raw: &str) -> Option<Result<&str, ()>> {
    if !raw.contains('{') && !raw.contains('}') {
        return None;
    }
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Some(Err(()));
    };
    if inner.is_empty()
        || inner.contains('{')
        || inner.contains('}')
        || inner.chars().any(char::is_whitespace)
        || inner.split('.').any(|s| s.is_empty() || s.starts_with('$'))
    {
        return Some(Err(()));
    }
    Some(Ok(inner))
}

fn collect_dtcg_tokens(root: &Value, lines: &[&str], line_offset: usize) -> Vec<DtcgToken> {
    let mut tokens = Vec::new();
    let mut stack: Vec<(String, String, String, Option<String>, &Value)> = Vec::new();
    stack.push((String::new(), String::new(), String::new(), None, root));

    while let Some((path, group_path, leaf_key, inherited_type, val)) = stack.pop() {
        let Some(obj) = val.as_object() else {
            continue;
        };
        let local_type = obj
            .get("$type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let eff_type = local_type.or(inherited_type);

        if let Some(tok_val) = obj.get("$value") {
            let line = if leaf_key.is_empty() {
                1 + line_offset
            } else {
                find_json_key_line(lines, &leaf_key, line_offset)
            };
            tokens.push(DtcgToken {
                path,
                group_path,
                leaf_key,
                line,
                eff_type,
                value: tok_val.clone(),
            });
            continue;
        }

        for (k, child) in obj.iter().rev() {
            if k.starts_with('$') {
                continue;
            }
            let next_path = if path.is_empty() {
                k.clone()
            } else {
                format!("{path}.{k}")
            };
            stack.push((next_path, path.clone(), k.clone(), eff_type.clone(), child));
        }
    }
    tokens
}

fn resolve_dtcg_value<'a>(
    tok: &'a DtcgToken,
    by_path: &'a BTreeMap<String, &'a DtcgToken>,
) -> Option<&'a Value> {
    let mut curr = &tok.value;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    seen.insert(&tok.path);
    for _ in 0..8 {
        let Some(s) = curr.as_str() else {
            return Some(curr);
        };
        match parse_dtcg_alias(s) {
            None => return Some(curr),
            Some(Err(())) => return None,
            Some(Ok(target)) => {
                if !seen.insert(target) {
                    return None;
                }
                curr = &by_path.get(target)?.value;
            }
        }
    }
    None
}

fn check_alias_str(
    s: &str,
    line: usize,
    by_path: &BTreeMap<String, &DtcgToken>,
    self_path: &str,
    findings: &mut Vec<AuditFinding>,
) {
    match parse_dtcg_alias(s) {
        None => {}
        Some(Err(())) => {
            push_dsn013(
                findings,
                line,
                "Fix malformed {group.token} DTCG alias syntax.",
            );
        }
        Some(Ok(target)) if target == self_path || !by_path.contains_key(target) => {
            push_dsn013(
                findings,
                line,
                "Ensure DTCG {group.token} alias resolves to an existing non-cyclic token.",
            );
        }
        Some(Ok(_)) => {}
    }
}

fn check_dtcg_value_aliases(
    val: &Value,
    line: usize,
    by_path: &BTreeMap<String, &DtcgToken>,
    self_path: &str,
    findings: &mut Vec<AuditFinding>,
) {
    let mut stack = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::String(s) => check_alias_str(s, line, by_path, self_path, findings),
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(map) => stack.extend(map.values()),
            _ => {}
        }
    }
}

fn dtcg_color_from_value(val: &Value) -> Option<(ColorRepr, bool)> {
    if let Some(s) = val.as_str() {
        let parsed = parse_color_expr(s)?;
        let is_oklch = s.trim().to_ascii_lowercase().starts_with("oklch(");
        return Some((parsed, is_oklch));
    }
    let obj = val.as_object()?;
    let space = obj.get("colorSpace").and_then(Value::as_str)?;
    let comps = obj.get("components").and_then(Value::as_array)?;
    if comps.len() < 3 {
        return None;
    }
    let (c0, c1, c2) = (comps[0].as_f64()?, comps[1].as_f64()?, comps[2].as_f64()?);
    let alpha = obj.get("alpha").and_then(Value::as_f64).unwrap_or(1.0);
    if space.eq_ignore_ascii_case("oklch") {
        Some((make_oklch_color(c0, c1, c2, alpha), true))
    } else if space.eq_ignore_ascii_case("srgb") {
        Some((make_srgb_color(c0, c1, c2, alpha, true), false))
    } else {
        None
    }
}

fn is_dtcg_fg_key(key_lower: &str) -> bool {
    const FG: &[&str] = &[
        "foreground",
        "fg",
        "ink",
        "ink-muted",
        "ink_muted",
        "text",
        "text-primary",
        "ink-primary",
    ];
    FG.contains(&key_lower)
}

fn is_dtcg_bg_key(key_lower: &str) -> bool {
    const BG: &[&str] = &[
        "background",
        "bg",
        "surface",
        "surface-base",
        "surface_base",
        "canvas",
    ];
    BG.contains(&key_lower)
}

fn check_group_contrast(
    group_tokens: &[&DtcgToken],
    resolved_colors: &BTreeMap<String, ColorRepr>,
    findings: &mut Vec<AuditFinding>,
) {
    let fgs: Vec<&DtcgToken> = group_tokens
        .iter()
        .copied()
        .filter(|t| is_dtcg_fg_key(&t.leaf_key.to_ascii_lowercase()))
        .collect();
    let bgs: Vec<&DtcgToken> = group_tokens
        .iter()
        .copied()
        .filter(|t| is_dtcg_bg_key(&t.leaf_key.to_ascii_lowercase()))
        .collect();
    for fg_tok in fgs {
        let Some(&fg) = resolved_colors.get(fg_tok.path.as_str()) else {
            continue;
        };
        for bg_tok in &bgs {
            if let Some(&bg) = resolved_colors.get(bg_tok.path.as_str())
                && let Some(ratio) = wcag_contrast_ratio(fg, bg)
                && ratio < 4.5
            {
                let scaled = (ratio * 100.0).floor().max(0.0) as usize;
                push_finding(
                    findings,
                    AuditFinding {
                        rule: "DSN-005",
                        severity: Severity::High,
                        category: "wcag_contrast",
                        line: fg_tok.line,
                        value: scaled,
                        threshold: 450,
                        action: "Adjust DTCG foreground/background color lightness to achieve >= 4.5:1 contrast.",
                    },
                );
            }
        }
    }
}

fn check_dtcg_contrast_pairs(
    tokens: &[DtcgToken],
    resolved_colors: &BTreeMap<String, ColorRepr>,
    findings: &mut Vec<AuditFinding>,
) {
    let mut by_group: BTreeMap<&str, Vec<&DtcgToken>> = BTreeMap::new();
    for tok in tokens {
        by_group
            .entry(tok.group_path.as_str())
            .or_default()
            .push(tok);
    }
    for group_tokens in by_group.values() {
        check_group_contrast(group_tokens, resolved_colors, findings);
    }
}

fn audit_dtcg_color_leaf(tok: &DtcgToken, state: &mut DtcgAuditState<'_>) {
    let Some((c, is_oklch)) = dtcg_color_from_value(&tok.value) else {
        push_dsn014(
            &mut state.findings,
            tok.line,
            1,
            0,
            "Use valid perceptual oklch(...) syntax for DTCG color tokens.",
        );
        return;
    };
    if !is_oklch || c.is_raw_hex_or_rgb {
        push_dsn014(
            &mut state.findings,
            tok.line,
            1,
            0,
            "Express DTCG color leaf tokens in perceptual oklch(...) notation.",
        );
    }
    if state
        .leaf_colors
        .insert(c.quantized_key, tok.line)
        .is_some()
    {
        push_dsn014(
            &mut state.findings,
            tok.line,
            2,
            1,
            "Deduplicate identical leaf color values by referencing a canonical {group.token} alias.",
        );
    }
}

fn record_dtcg_resolved_color(tok: &DtcgToken, state: &mut DtcgAuditState<'_>) {
    let Some(res_val) = resolve_dtcg_value(tok, &state.by_path) else {
        return;
    };
    let Some((c, _)) = dtcg_color_from_value(res_val) else {
        return;
    };
    if is_pure_black(&c) {
        state.seen_pure_black.get_or_insert(tok.line);
    }
    if is_pure_white(&c) {
        state.seen_pure_white.get_or_insert(tok.line);
    }
    if is_ai_slop_purple(&c) {
        push_slop_purple_finding(&mut state.findings, tok.line);
    }
    state.resolved_colors.insert(tok.path.clone(), c);
}

fn audit_dtcg_token(tok: &DtcgToken, state: &mut DtcgAuditState<'_>) {
    if tok.eff_type.is_none() || tok.value.is_null() {
        push_dsn013(
            &mut state.findings,
            tok.line,
            "Add explicit or inherited $type and non-null $value to every DTCG token.",
        );
    }
    check_dtcg_value_aliases(
        &tok.value,
        tok.line,
        &state.by_path,
        &tok.path,
        &mut state.findings,
    );
    let is_alias = tok.value.as_str().and_then(parse_dtcg_alias).is_some();
    if is_alias && resolve_dtcg_value(tok, &state.by_path).is_none() {
        push_dsn013(
            &mut state.findings,
            tok.line,
            "Resolve cyclic or broken DTCG {group.token} alias chain.",
        );
    }
    if tok
        .eff_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("color"))
    {
        if !is_alias {
            audit_dtcg_color_leaf(tok, state);
        }
        record_dtcg_resolved_color(tok, state);
    }
}

pub(super) fn audit_dtcg(
    body: &str,
    line_offset: usize,
    out_findings: &mut Vec<AuditFinding>,
) -> bool {
    let Ok(root) = serde_json::from_str::<Value>(body) else {
        return true;
    };
    let lines: Vec<&str> = body.split('\n').collect();
    let tokens = collect_dtcg_tokens(&root, &lines, line_offset);
    let mut state = DtcgAuditState {
        by_path: tokens.iter().map(|t| (t.path.clone(), t)).collect(),
        leaf_colors: BTreeMap::new(),
        resolved_colors: BTreeMap::new(),
        seen_pure_black: None,
        seen_pure_white: None,
        findings: Vec::new(),
    };
    for tok in &tokens {
        audit_dtcg_token(tok, &mut state);
    }
    if let (Some(b_line), Some(w_line)) = (state.seen_pure_black, state.seen_pure_white) {
        push_harsh_bw_finding(&mut state.findings, b_line.min(w_line));
    }
    check_dtcg_contrast_pairs(&tokens, &state.resolved_colors, &mut state.findings);
    for f in state.findings {
        push_finding(out_findings, f);
    }
    false
}
