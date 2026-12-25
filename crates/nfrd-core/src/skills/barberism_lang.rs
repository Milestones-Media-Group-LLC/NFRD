//! Language directive parsing and extension inference for `barberism.audit`.

use crate::Error;
use lattice_extract::{fallback_language_for_ext, fallback_language_for_name};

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

const LANG_SIGNALS: &[(&[&str], &str, &str)] = &[
    (
        &[
            "fn ",
            "pub fn ",
            "impl ",
            "trait ",
            "use std::",
            "#[cfg(",
            "#[test]",
        ],
        "rust",
        "snippet.rs",
    ),
    (
        &[
            "import 'package:",
            "import \"package:",
            "extends statelesswidget",
            "extends statefulwidget",
            "widget build(",
        ],
        "dart",
        "snippet.dart",
    ),
    (&["struct "], "rust", "snippet.rs"),
    (
        &["def ", "elif ", "except:", "except "],
        "python",
        "snippet.py",
    ),
    (
        &["interface ", "export ", "function ", "const ", "=>"],
        "typescript",
        "snippet.ts",
    ),
    (&["<!doctype", "<html", "<svg"], "html", "snippet.html"),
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
    let lower = src.to_lowercase();
    if LANG_SIGNALS[0].0.iter().any(|s| lower.contains(s)) {
        return ("rust", "snippet.rs");
    }
    if lower.contains("package ") && lower.contains("func ") {
        return ("go", "snippet.go");
    }
    for &(needles, lang, path) in &LANG_SIGNALS[1..] {
        if needles.iter().any(|s| lower.contains(s)) {
            return (lang, path);
        }
    }
    if lower.contains('{') && lower.contains(':') && lower.contains(';') {
        return ("css", "snippet.css");
    }
    ("rust", "snippet.rs")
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
