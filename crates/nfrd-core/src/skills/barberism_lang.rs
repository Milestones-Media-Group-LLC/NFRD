//! Language directive parsing and signal-fusion inference for `barberism.audit`.
//!
//! Delegates extensionless language identification directly to `lattice-extract`'s
//! 6-ridge Dempster-Shafer [`RidgeIdentifier`] so `lattice`, `NFRD`, and downstream
//! consumers share one calibrated, abstention-safe identifier with zero duplicated tables.

use crate::Error;
use lattice_extract::{RidgeIdentifier, fallback_language_for_ext, fallback_language_for_name};

const AST_SPECS: &[(&str, &str, &str)] = &[
    ("rust", "rust", "snippet.rs"),
    ("rs", "rust", "snippet.rs"),
    ("dart", "dart", "snippet.dart"),
    ("flutter", "dart", "snippet.dart"),
    ("go", "go", "snippet.go"),
    ("golang", "go", "snippet.go"),
    ("python", "python", "snippet.py"),
    ("py", "python", "snippet.py"),
    ("typescript", "typescript", "snippet.ts"),
    ("ts", "typescript", "snippet.ts"),
    ("tsx", "tsx", "snippet.tsx"),
    ("javascript", "javascript", "snippet.js"),
    ("js", "javascript", "snippet.js"),
    ("html", "html", "snippet.html"),
    ("htm", "html", "snippet.html"),
    ("svg", "html", "snippet.svg"),
    ("css", "css", "snippet.css"),
];

const FALLBACK_SYNTH_PATHS: &[(&str, &str)] = &[
    ("c", "snippet.c"),
    ("cpp", "snippet.cpp"),
    ("java", "snippet.java"),
    ("kotlin", "snippet.kt"),
    ("csharp", "snippet.cs"),
    ("ruby", "snippet.rb"),
    ("swift", "snippet.swift"),
    ("zig", "snippet.zig"),
    ("sql", "snippet.sql"),
    ("shell", "snippet.sh"),
    ("hcl", "snippet.tf"),
    ("scala", "snippet.scala"),
    ("php", "snippet.php"),
    ("lua", "snippet.lua"),
    ("elixir", "snippet.ex"),
    ("graphql", "snippet.graphql"),
    ("nix", "snippet.nix"),
    ("toml", "snippet.toml"),
    ("xml", "snippet.xml"),
];

/// Map a file extension (without dot) to a Barberism language name, covering both Tier 1 AST
/// languages and Tier 3 curated polyglot fallback languages.
pub fn infer_lang_for_ext(ext: &str) -> Option<&'static str> {
    let lower = ext.trim_start_matches('.').to_ascii_lowercase();
    if let Some(&(_, lang, _)) = AST_SPECS.iter().find(|&&(k, _, _)| k == lower) {
        return Some(lang);
    }
    match lower.as_str() {
        "mts" | "cts" => Some("typescript"),
        "jsx" | "mjs" | "cjs" => Some("javascript"),
        "pyi" => Some("python"),
        _ => fallback_language_for_ext(&lower),
    }
}

fn infer_language(src: &str) -> (&'static str, &'static str) {
    let fused = RidgeIdentifier::builtin().identify(None, src);
    if !fused.abstained
        && let Ok(pair) = resolve_lang_spec(&fused.language)
    {
        return pair;
    }
    // Lightweight guard for ultra-short (<4 line) inline Rust/HTML/CSS unit snippets.
    let lower = src.to_ascii_lowercase();
    if lower.contains("fn ") && lower.contains('{') {
        return ("rust", "snippet.rs");
    }
    if lower.contains("<!doctype") || lower.contains("<html") || lower.contains("<svg") {
        return ("html", "snippet.html");
    }
    ("generic", "snippet.generic")
}

fn resolve_lang_spec(spec: &str) -> Result<(&'static str, &'static str), Error> {
    if let Some(&(_, lang, path)) = AST_SPECS.iter().find(|&&(k, _, _)| k == spec) {
        return Ok((lang, path));
    }
    let fb = fallback_language_for_name(spec)
        .ok_or_else(|| Error::NotFound("unsupported language directive".into()))?;
    let path = FALLBACK_SYNTH_PATHS
        .iter()
        .find_map(|&(l, p)| (l == fb).then_some(p))
        .unwrap_or("snippet.generic");
    Ok((fb, path))
}

pub(crate) fn parse_lang_header(
    normalized: &str,
) -> Result<(&'static str, &'static str, &str, usize), Error> {
    let (first_line, rest) = normalized.split_once('\n').unwrap_or((normalized, ""));
    let trimmed = first_line.trim();
    if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("lang:") {
        let spec = trimmed[5..].trim().to_ascii_lowercase();
        let (lang, path) = resolve_lang_spec(&spec)?;
        return Ok((lang, path, rest, 1));
    }
    let (lang, path) = infer_language(normalized);
    Ok((lang, path, normalized, 0))
}

fn extract_callable_body(lang: &str, lines: &[&str], line: u32, span_lines: u32) -> String {
    let start = line.saturating_sub(1) as usize;
    let end = start
        .saturating_add(span_lines.max(1) as usize)
        .min(lines.len());
    if start >= end {
        return String::new();
    }
    let joined = lines[start..end].join("\n");
    if lang == "python" {
        return joined
            .find(')')
            .and_then(|rp| joined[rp..].find(':').map(|c| &joined[rp + c + 1..]))
            .unwrap_or("")
            .to_string();
    }
    if let Some(open) = joined.find('{') {
        let rest = &joined[open + 1..];
        let body = rest.rfind('}').map_or(rest, |close| &rest[..close]);
        return body.to_string();
    }
    joined
        .find("=>")
        .map_or_else(String::new, |arrow| joined[arrow + 2..].to_string())
}

fn skip_quoted(b: &[u8], start: usize, quote: u8, stop_at_newline: bool) -> Option<usize> {
    let mut i = start + 1;
    while i < b.len() {
        if stop_at_newline && b[i] == b'\n' {
            return None;
        }
        if b[i] == b'\\' {
            i = (i + 2).min(b.len());
            continue;
        }
        if b[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    (!stop_at_newline).then_some(b.len())
}

fn skip_comment(b: &[u8], i: usize, hash_comments: bool) -> Option<usize> {
    match (b[i], b.get(i + 1).copied()) {
        (b'/', Some(b'/')) => Some(
            b[i + 2..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |off| i + 2 + off),
        ),
        (b'/', Some(b'*')) => Some(
            b[i + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .map_or(b.len(), |off| i + 4 + off),
        ),
        (b'#', _) if hash_comments => Some(
            b[i + 1..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |off| i + 1 + off),
        ),
        _ => None,
    }
}

fn strip_comments_and_strings(body: &str, hash_comments: bool) -> String {
    let b = body.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let Some(next) = skip_comment(b, i, hash_comments) {
            out.push(' ');
            i = next;
            continue;
        }
        if matches!(b[i], b'"' | b'`')
            && let Some(next) = skip_quoted(b, i, b[i], false)
        {
            out.push('0');
            i = next;
            continue;
        }
        if b[i] == b'\''
            && let Some(next) = skip_quoted(b, i, b'\'', true)
        {
            out.push('0');
            i = next;
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn is_expr_prefix_keyword(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "yield"
            | "await"
            | "in"
            | "not"
            | "and"
            | "or"
            | "let"
            | "var"
            | "const"
            | "mut"
            | "ref"
            | "move"
            | "pub"
            | "as"
    )
}

fn binary_op_at(b: &[u8], i: usize) -> bool {
    let next = b.get(i + 1).copied();
    let pair = (b[i], next);
    if matches!(
        pair,
        (b'=', Some(b'='))
            | (b'!', Some(b'='))
            | (b'<', Some(b'='))
            | (b'>', Some(b'='))
            | (b'<', Some(b'<'))
            | (b'>', Some(b'>'))
            | (b'&', Some(b'&'))
            | (b'|', Some(b'|'))
    ) {
        return true;
    }
    match b[i] {
        b'+' | b'*' | b'/' | b'%' | b'^' | b'&' | b'|' => true,
        b'-' => next != Some(b'>'),
        b'<' | b'>' => next.is_some_and(|c| c.is_ascii_whitespace()),
        _ => false,
    }
}

fn has_binary_computation_op(code: &str) -> bool {
    let b = code.as_bytes();
    let mut prev_ends_expr = false;
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b[i].is_ascii_alphanumeric() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let word = &code[start..i];
            prev_ends_expr = !is_expr_prefix_keyword(word);
            continue;
        }
        if prev_ends_expr && binary_op_at(b, i) {
            return true;
        }
        prev_ends_expr = matches!(b[i], b')' | b']' | b'?');
        i += 1;
    }
    false
}

/// Returns `true` when a callable's body contains a binary arithmetic, bitwise, logical, or
/// comparison operator outside strings and comments, distinguishing one-line computations from
/// pure pass-through wrappers (`BRB-006`).
pub(crate) fn callable_body_has_computation(
    lang: &str,
    lines: &[&str],
    line: u32,
    span_lines: u32,
) -> bool {
    let body = extract_callable_body(lang, lines, line, span_lines);
    let stripped = strip_comments_and_strings(&body, lang == "python");
    has_binary_computation_op(&stripped)
}
