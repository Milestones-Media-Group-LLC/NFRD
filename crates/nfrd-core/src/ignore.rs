//! Additive-only `.nfrd.ignore` parser and path exclusion matcher.
//! Pure, deterministic, `#![forbid(unsafe_code)]`, and `std`-only.
#![forbid(unsafe_code)]

use std::fmt;

pub const MAX_IGNORE_BYTES: usize = 32 * 1024;
pub const MAX_IGNORE_RULES: usize = 256;
const MAX_WILDCARDS_PER_PATTERN: usize = 4;

pub const DEFAULT_NFRD_IGNORE: &str = "\
# .nfrd.ignore - project-local context and indexing exclusions
# Rules are additive only: negation ('!') is unsupported, and built-in
# sensitive files and ignored directories cannot be un-ignored.
# Use trailing '/' for directory-only rules and leading '**/' for recursive paths.
*.log
*.tmp
*.swp
.DS_Store
coverage/
.scratch/
";

const SENSITIVE_EXACT: &[&str] = &[
    ".env",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    ".npmrc",
    ".pypirc",
];
const SENSITIVE_EXTS: &[&str] = &[".pem", ".key", ".p12", ".pfx"];

/// Returns `true` for hardcoded sensitive filenames that must always be excluded.
pub fn is_sensitive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_EXACT.contains(&lower.as_str())
        || lower.starts_with(".env.")
        || SENSITIVE_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// Returns `true` for hardcoded directory names that must always be excluded.
pub fn is_hardcoded_ignored_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | ".hg"
            | ".svn"
            | ".nfrd"
            | ".agentkit"
            | "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "dist"
            | "build"
            | ".next"
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IgnoreError {
    InputLimit,
    TooManyRules,
    InvalidRule { line: usize, reason: &'static str },
    NegationUnsupported { line: usize },
}

impl fmt::Display for IgnoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputLimit => write!(f, ".nfrd.ignore exceeds {MAX_IGNORE_BYTES} byte limit"),
            Self::TooManyRules => write!(f, ".nfrd.ignore exceeds {MAX_IGNORE_RULES} rule limit"),
            Self::InvalidRule { line, reason } => {
                write!(f, "invalid ignore rule on line {line}: {reason}")
            }
            Self::NegationUnsupported { line } => write!(
                f,
                "negation ('!') is unsupported on line {line}: ignore rules are additive only"
            ),
        }
    }
}

impl std::error::Error for IgnoreError {}

#[derive(Clone, Debug, Eq, PartialEq)]
struct IgnoreRule {
    anchored: bool,
    dir_only: bool,
    segments: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IgnoreRules {
    rules: Vec<IgnoreRule>,
}

impl IgnoreRules {
    pub fn parse(raw: &str) -> Result<Self, IgnoreError> {
        if raw.len() > MAX_IGNORE_BYTES {
            return Err(IgnoreError::InputLimit);
        }

        let mut rules = Vec::new();
        for (idx, line_str) in raw.lines().enumerate() {
            let line = idx + 1;
            if has_control_or_bidi(line_str) {
                return Err(IgnoreError::InvalidRule {
                    line,
                    reason: "control, NUL, or BiDi override characters are forbidden",
                });
            }
            let trimmed = line_str.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if rules.len() >= MAX_IGNORE_RULES {
                return Err(IgnoreError::TooManyRules);
            }
            rules.push(parse_rule_line(line, trimmed)?);
        }

        Ok(Self { rules })
    }

    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let norm = normalize_rel_path(rel_path);
        let segments: Vec<&str> = norm
            .split('/')
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect();
        if segments.is_empty() {
            return false;
        }
        if segments.iter().any(|seg| is_sensitive_filename(seg)) {
            return true;
        }

        let dir_len = if is_dir {
            segments.len()
        } else {
            segments.len().saturating_sub(1)
        };
        let dir_segments = &segments[..dir_len];
        if dir_segments.iter().any(|seg| is_hardcoded_ignored_dir(seg)) {
            return true;
        }

        self.rules
            .iter()
            .any(|rule| rule_matches(rule, &segments, dir_segments))
    }
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{feff}'
            )
    })
}

fn parse_rule_line(line: usize, rule: &str) -> Result<IgnoreRule, IgnoreError> {
    if rule.starts_with('!') {
        return Err(IgnoreError::NegationUnsupported { line });
    }
    if rule.contains('\\') {
        return Err(IgnoreError::InvalidRule {
            line,
            reason: "backslash '\\' is unsupported; use '/'",
        });
    }

    let (has_globstar, body) = rule
        .strip_prefix("**/")
        .map_or((false, rule), |r| (true, r));
    if body.contains("**") {
        return Err(IgnoreError::InvalidRule {
            line,
            reason: "'**' is only allowed as a leading '**/' prefix",
        });
    }

    let (leading_slash, body) = if has_globstar {
        (false, body)
    } else {
        body.strip_prefix('/').map_or((false, body), |r| (true, r))
    };
    let (dir_only, pattern) = body.strip_suffix('/').map_or((false, body), |r| (true, r));

    let segments = validate_rule_segments(line, pattern)?;
    let anchored = !has_globstar && (leading_slash || segments.len() > 1);
    Ok(IgnoreRule {
        anchored,
        dir_only,
        segments,
    })
}

fn validate_rule_segments(line: usize, pattern: &str) -> Result<Vec<String>, IgnoreError> {
    if pattern.is_empty() {
        return Err(IgnoreError::InvalidRule {
            line,
            reason: "empty ignore pattern",
        });
    }
    if pattern.bytes().filter(|&b| b == b'*').count() > MAX_WILDCARDS_PER_PATTERN {
        return Err(IgnoreError::InvalidRule {
            line,
            reason: "too many '*' wildcards in pattern",
        });
    }

    let mut segments = Vec::new();
    for seg in pattern.split('/') {
        if seg.is_empty() {
            return Err(IgnoreError::InvalidRule {
                line,
                reason: "empty path segment in rule",
            });
        }
        if seg == ".." {
            return Err(IgnoreError::InvalidRule {
                line,
                reason: "'..' path segments are forbidden",
            });
        }
        segments.push(seg.to_string());
    }
    Ok(segments)
}

fn normalize_rel_path(rel_path: &str) -> String {
    let replaced = rel_path.replace('\\', "/");
    let mut s = replaced.as_str();
    loop {
        if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else {
            break;
        }
    }
    s.trim_end_matches('/').to_string()
}

fn rule_matches(rule: &IgnoreRule, segments: &[&str], dir_segments: &[&str]) -> bool {
    if rule.dir_only {
        matches_dir_only(rule, dir_segments)
    } else {
        matches_non_dir(rule, segments)
    }
}

fn matches_dir_only(rule: &IgnoreRule, dir_segments: &[&str]) -> bool {
    let n = rule.segments.len();
    if dir_segments.len() < n {
        return false;
    }
    if rule.anchored {
        return segments_match(&rule.segments, &dir_segments[..n]);
    }
    dir_segments
        .windows(n)
        .any(|window| segments_match(&rule.segments, window))
}

fn matches_non_dir(rule: &IgnoreRule, segments: &[&str]) -> bool {
    let n = rule.segments.len();
    if rule.anchored {
        return segments_match(&rule.segments, segments);
    }
    if n == 1 {
        let pat = &rule.segments[0];
        return segments.iter().any(|seg| wildcard_match_segment(pat, seg));
    }
    segments.len() >= n && segments_match(&rule.segments, &segments[segments.len() - n..])
}

fn segments_match(patterns: &[String], candidates: &[&str]) -> bool {
    patterns.len() == candidates.len()
        && patterns
            .iter()
            .zip(candidates.iter())
            .all(|(pat, seg)| wildcard_match_segment(pat, seg))
}

fn wildcard_match_segment(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut match_ti) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
