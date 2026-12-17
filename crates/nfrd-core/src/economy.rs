//! Context economy primitives: offline token budgeting, projection tiers, workspace facts,
//! capability pruning selectors, and session hydration deduplication (`F3.2`).
//! Pure, deterministic, `#![forbid(unsafe_code)]`, and zero external dependencies.
#![forbid(unsafe_code)]

mod session;
pub use session::{
    HydrationHit, HydrationKey, HydrationLedger, LedgerStats, PruningPolicy, SelectorKind,
};

use crate::security::{MAX_SCAN_BYTES, scan_text};

pub const MAX_LEDGER_ENTRIES: usize = 512;
pub const MAX_WORKSPACE_FACTS: usize = 32;
pub const MAX_PRUNE_SELECTORS: usize = 64;
pub const MAX_FACT_ID_LEN: usize = 64;
pub const MAX_FACT_SUMMARY_LEN: usize = 256;
pub const MAX_FACT_CMD_LEN: usize = 256;
pub const MAX_FACT_PATH_LEN: usize = 256;

/// Deterministic, offline, conservative token estimator.
/// Counts runs of alphanumeric/underscore characters and isolated punctuation characters,
/// bounded below by `text.len().div_ceil(4)` for non-empty input.
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut tokens = 0usize;
    let mut in_word = false;
    for c in text.chars() {
        if c.is_alphanumeric() || c == '_' {
            if !in_word {
                tokens += 1;
                in_word = true;
            }
        } else {
            in_word = false;
            if !c.is_whitespace() {
                tokens += 1;
            }
        }
    }
    tokens.max(text.len().div_ceil(4))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum ProjectionTier {
    #[default]
    Full,
    Compact,
    Index,
    ReferenceOnly,
}

impl ProjectionTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Compact => "compact",
            Self::Index => "index",
            Self::ReferenceOnly => "reference-only",
        }
    }

    pub const fn step_down(self) -> Option<Self> {
        match self {
            Self::Full => Some(Self::Compact),
            Self::Compact => Some(Self::Index),
            Self::Index => Some(Self::ReferenceOnly),
            Self::ReferenceOnly => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenBudget {
    pub max_bytes: usize,
    pub max_tokens: Option<usize>,
}

impl TokenBudget {
    pub const fn bytes_only(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            max_tokens: None,
        }
    }

    pub const fn new(max_bytes: usize, max_tokens: Option<usize>) -> Self {
        Self {
            max_bytes,
            max_tokens,
        }
    }

    pub const fn clamped_bytes(self) -> usize {
        if self.max_bytes < MAX_SCAN_BYTES {
            self.max_bytes
        } else {
            MAX_SCAN_BYTES
        }
    }

    pub fn fits(self, text: &str) -> bool {
        text.len() <= self.clamped_bytes()
            && self.max_tokens.is_none_or(|t| estimate_tokens(text) <= t)
    }

    pub fn excess_error(self, text: &str) -> crate::Error {
        let byte_budget = self.clamped_bytes();
        if text.len() > byte_budget {
            crate::Error::BudgetExceeded {
                required: text.len(),
                budget: byte_budget,
            }
        } else {
            crate::Error::BudgetExceeded {
                required: estimate_tokens(text),
                budget: self.max_tokens.unwrap_or(0),
            }
        }
    }
}

/// Formats a deterministic 1-line meter trailer whose `bytes=` and `est_tokens=`
/// self-consistently include the trailer itself.
fn append_meter(body: &str, prefix: &str, suffix: &str) -> String {
    let sep = if body.is_empty() || body.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let mut b = body.len();
    let mut tok = estimate_tokens(body);
    for _ in 0..8 {
        let candidate = format!("{body}{sep}{prefix} bytes={b} est_tokens={tok}{suffix}\n");
        let next_b = candidate.len();
        let next_tok = estimate_tokens(&candidate);
        if next_b == b && next_tok == tok {
            return candidate;
        }
        b = next_b;
        tok = next_tok;
    }
    format!("{body}{sep}{prefix} bytes={b} est_tokens={tok}{suffix}\n")
}

/// Appends the always-on 1-line `# projection:` meter to `body`.
/// Includes `omitted=<n>` only when `omitted_count > 0` and session savings only when `dedup_hits > 0`.
pub fn append_projection_meter(
    body: &str,
    tier: ProjectionTier,
    omitted_count: usize,
    stats: Option<&LedgerStats>,
) -> String {
    let prefix = format!("# projection: tier={}", tier.as_str());
    let mut suffix = String::new();
    if omitted_count > 0 {
        use std::fmt::Write as _;
        let _ = write!(suffix, " omitted={omitted_count}");
    }
    if let Some(s) = stats
        && s.dedup_hits > 0
    {
        use std::fmt::Write as _;
        let _ = write!(
            suffix,
            " dedup_hits={} saved_tokens={}",
            s.dedup_hits, s.saved_tokens
        );
    }
    append_meter(body, &prefix, &suffix)
}

/// Appends the always-on 1-line `# search:` meter to `body`.
/// Includes session savings only when `dedup_hits > 0`.
pub fn append_search_meter(body: &str, matches: usize, stats: Option<&LedgerStats>) -> String {
    let prefix = format!("# search: matches={matches}");
    let suffix = match stats {
        Some(s) if s.dedup_hits > 0 => {
            format!(
                " dedup_hits={} saved_tokens={}",
                s.dedup_hits, s.saved_tokens
            )
        }
        _ => String::new(),
    };
    append_meter(body, &prefix, &suffix)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionReport {
    pub tier: ProjectionTier,
    pub bytes: usize,
    pub estimated_tokens: usize,
    pub omitted_optional: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedOutput {
    pub text: String,
    pub report: ProjectionReport,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceFact {
    pub id: String,
    pub summary: String,
    pub command_hint: Option<String>,
    pub source_path: Option<String>,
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

fn is_valid_fact_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_FACT_ID_LEN
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
        && !id.starts_with('.')
        && !id.ends_with('.')
        && !id.contains("..")
}

fn strip_fact_path_root(path: &str) -> Option<(bool, &str)> {
    let b = path.as_bytes();
    let has_win_drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    let colon_start = if has_win_drive { 2 } else { 0 };
    if path[colon_start..].contains(':') {
        return None;
    }
    if has_win_drive {
        Some((true, &path[3..]))
    } else if let Some(rest) = path.strip_prefix('/') {
        Some((true, rest))
    } else {
        Some((false, path))
    }
}

fn has_forbidden_path_tokens(path: &str) -> bool {
    const BAD_PATTERNS: &[&str] = &["://", "\\\\", "//"];
    BAD_PATTERNS.iter().any(|p| path.contains(p))
        || path.starts_with('\\')
        || path.split(['/', '\\']).any(|seg| seg == "..")
}

fn is_valid_fact_source_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > MAX_FACT_PATH_LEN
        || path.trim() != path
        || !path.bytes().all(|b| (0x20..=0x7E).contains(&b))
        || has_forbidden_path_tokens(path)
    {
        return false;
    }
    let Some((rooted, rest)) = strip_fact_path_root(path) else {
        return false;
    };
    if rooted && rest.is_empty() {
        return true;
    }
    let body = rest
        .strip_suffix('/')
        .or_else(|| rest.strip_suffix('\\'))
        .unwrap_or(rest);
    !body.is_empty() && !body.split(['/', '\\']).any(str::is_empty)
}

fn validate_fact_text(
    fact_id: &str,
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("fact '{fact_id}' {field} must be non-empty"));
    }
    if value.len() > max_len {
        return Err(format!("fact '{fact_id}' {field} exceeds {max_len} bytes"));
    }
    if has_control_or_bidi(value) {
        return Err(format!(
            "fact '{fact_id}' {field} contains forbidden control or BiDi characters"
        ));
    }
    Ok(())
}

fn scan_fact_fields(fact: &WorkspaceFact) -> Result<(), String> {
    let mut combined = String::with_capacity(
        fact.id.len()
            + fact.summary.len()
            + fact.command_hint.as_ref().map_or(0, String::len)
            + fact.source_path.as_ref().map_or(0, String::len)
            + 4,
    );
    combined.push_str(&fact.id);
    combined.push('\n');
    combined.push_str(&fact.summary);
    if let Some(cmd) = &fact.command_hint {
        combined.push('\n');
        combined.push_str(cmd);
    }
    if let Some(path) = &fact.source_path {
        combined.push('\n');
        combined.push_str(path);
    }
    for field in [
        Some(combined.as_str()),
        Some(fact.id.as_str()),
        Some(fact.summary.as_str()),
        fact.command_hint.as_deref(),
        fact.source_path.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let report = scan_text(field);
        if !report.passes_seed_gate() {
            return Err(format!(
                "fact '{}' rejected by security scanner: {}",
                fact.id,
                report.to_tsv()
            ));
        }
    }
    Ok(())
}

pub fn validate_workspace_fact(fact: &WorkspaceFact) -> Result<(), String> {
    if !is_valid_fact_id(&fact.id) {
        return Err(format!(
            "invalid fact id '{}': must be 1..={MAX_FACT_ID_LEN} chars in [a-z0-9._-] without leading/trailing '.' or '..'",
            fact.id
        ));
    }
    validate_fact_text(&fact.id, "summary", &fact.summary, MAX_FACT_SUMMARY_LEN)?;
    if let Some(cmd) = &fact.command_hint {
        validate_fact_text(&fact.id, "command_hint", cmd, MAX_FACT_CMD_LEN)?;
    }
    if let Some(path) = &fact.source_path
        && !is_valid_fact_source_path(path)
    {
        return Err(format!(
            "fact '{}' source_path is invalid: must be 1..={MAX_FACT_PATH_LEN} printable ASCII chars without traversal, URL schemes, UNC prefixes, or control/BiDi chars",
            fact.id
        ));
    }
    scan_fact_fields(fact)
}
