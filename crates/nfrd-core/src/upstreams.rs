//! Declarative F4 `[[upstreams]]` MCP aggregator configuration & fail-closed validation.
//! Pure and non-executing: zero filesystem IO, subprocesses, clocks, env reads, or network calls.
#![forbid(unsafe_code)]

#[cfg(feature = "package")]
use crate::workspace_config::{WorkspaceConfigError, is_valid_scope_id};
#[cfg(feature = "package")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "package")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;

pub const MAX_WORKSPACE_UPSTREAMS: usize = 32;
pub const MAX_UPSTREAM_ARGS: usize = 32;
pub const MAX_UPSTREAM_ARG_LEN: usize = 512;
pub const MAX_UPSTREAM_ENV_KEYS: usize = 32;
pub const MAX_UPSTREAM_HEADER_NAME_LEN: usize = 64;
pub const MAX_UPSTREAM_HEADER_VAL_LEN: usize = 512;
pub const MAX_UPSTREAM_URL_LEN: usize = 1024;
pub const MIN_UPSTREAM_BYTES: usize = 1024;
pub const MAX_UPSTREAM_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MIN_UPSTREAM_TIMEOUT_MS: u64 = 100;
pub const MAX_UPSTREAM_TIMEOUT_MS: u64 = 120_000;

/// Streamable HTTP upstream calls must never follow redirects, preventing
/// cross-origin leakage of `Authorization` or session headers.
pub const UPSTREAM_HTTP_FOLLOW_REDIRECTS: bool = false;

/// Hard upper bound on `tools/list` pages fetched from a single upstream.
pub const MAX_TOOLS_LIST_PAGES: usize = 64;

/// Byte threshold at which non-text binary upstream payloads offload to a
/// mode `0600` temp file instead of inline context.
pub const OFFLOAD_MEDIA_BYTES: usize = 16 * 1024;

/// Returns `true` when an ambient host environment variable name looks like a
/// credential or secret and must be scrubbed before spawning a stdio upstream.
pub fn should_scrub_ambient_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "KEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "CREDENTIAL",
        "AUTHORIZATION",
        "COOKIE",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PaginationError {
    PageCapExceeded,
    CursorCycle(String),
    EmptyCursor,
}

impl fmt::Display for PaginationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PageCapExceeded => {
                f.write_str("upstream tools/list pagination exceeded page cap")
            }
            Self::CursorCycle(cursor) => {
                write!(f, "upstream tools/list pagination cursor cycle: {cursor}")
            }
            Self::EmptyCursor => {
                f.write_str("upstream tools/list returned empty pagination cursor")
            }
        }
    }
}

impl std::error::Error for PaginationError {}

/// Pure cursor-cycle and page-cap guard for upstream `tools/list` pagination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaginationGuard {
    pages: usize,
    max_pages: usize,
    seen_cursors: BTreeSet<String>,
}

impl Default for PaginationGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PaginationGuard {
    pub fn new() -> Self {
        Self::with_max_pages(MAX_TOOLS_LIST_PAGES)
    }

    pub fn with_max_pages(max_pages: usize) -> Self {
        Self {
            pages: 0,
            max_pages,
            seen_cursors: BTreeSet::new(),
        }
    }

    pub fn pages(&self) -> usize {
        self.pages
    }

    /// Records a received `tools/list` page and validates its optional `nextCursor`.
    /// Returns `Ok(true)` if the caller may fetch another page, or `Ok(false)` when done.
    pub fn record_page(&mut self, next_cursor: Option<&str>) -> Result<bool, PaginationError> {
        self.pages = self.pages.saturating_add(1);
        if self.pages > self.max_pages {
            return Err(PaginationError::PageCapExceeded);
        }
        let Some(cursor) = next_cursor else {
            return Ok(false);
        };
        if cursor.trim().is_empty() {
            return Err(PaginationError::EmptyCursor);
        }
        if !self.seen_cursors.insert(cursor.to_string()) {
            return Err(PaginationError::CursorCycle(cursor.to_string()));
        }
        if self.pages >= self.max_pages {
            return Err(PaginationError::PageCapExceeded);
        }
        Ok(true)
    }
}

fn is_text_mime(media: &str) -> bool {
    media.starts_with("text/")
        || matches!(
            media,
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/ecmascript"
                | "application/yaml"
                | "application/toml"
        )
        || media.ends_with("+json")
        || media.ends_with("+xml")
}

/// Returns `true` when an upstream payload should be offloaded to a `0600` temp
/// file instead of flooding model context with inline base64.
pub fn should_offload_media(mime_type: &str, byte_len: usize) -> bool {
    if byte_len == 0 {
        return false;
    }
    let media = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media.starts_with("image/") || media.starts_with("audio/") {
        return true;
    }
    !is_text_mime(&media) && byte_len >= OFFLOAD_MEDIA_BYTES
}

#[cfg(feature = "package")]
fn default_true() -> bool {
    true
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamTransport {
    Stdio,
    StreamableHttp,
}

#[cfg(feature = "package")]
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceUpstream {
    pub id: String,
    pub transport: UpstreamTransport,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_env: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_env: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[cfg(feature = "package")]
fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

#[cfg(feature = "package")]
fn is_valid_stdio_command(cmd: &str) -> bool {
    !cmd.is_empty()
        && cmd.len() <= MAX_UPSTREAM_ARG_LEN
        && !crate::security::has_control_or_bidi(cmd)
        && !cmd.chars().any(char::is_whitespace)
        && !cmd.contains("..")
        && !cmd.contains([';', '|', '&', '$', '`', '>', '<'])
}

#[cfg(feature = "package")]
fn is_valid_upstream_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > MAX_UPSTREAM_URL_LEN
        || crate::security::has_control_or_bidi(url)
        || url.chars().any(char::is_whitespace)
    {
        return false;
    }
    let (rest, is_tls) = if let Some(r) = url.strip_prefix("https://") {
        (r, true)
    } else if let Some(r) = url.strip_prefix("http://") {
        (r, false)
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if is_tls {
        return !authority.starts_with(':');
    }
    matches_loopback_authority(authority)
}

#[cfg(feature = "package")]
fn matches_loopback_authority(authority: &str) -> bool {
    if let Some(after) = authority.strip_prefix("[::1]") {
        return after.is_empty() || after.starts_with(':');
    }
    for host in ["localhost", "127.0.0.1"] {
        if let Some(after) = authority.strip_prefix(host)
            && (after.is_empty() || after.starts_with(':'))
        {
            return true;
        }
    }
    false
}

#[cfg(feature = "package")]
fn is_forbidden_auth_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "api-key"
    )
}

#[cfg(feature = "package")]
fn value_contains_secret_token(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.contains("ghp_")
        || lower.contains("github_pat_")
        || lower.contains("sk-")
        || lower.contains("aiza")
}

#[cfg(feature = "package")]
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_UPSTREAM_HEADER_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[cfg(feature = "package")]
fn validate_upstream_headers(
    id: &str,
    headers: &BTreeMap<String, String>,
) -> Result<(), WorkspaceConfigError> {
    if headers.len() > MAX_UPSTREAM_ENV_KEYS {
        return Err(WorkspaceConfigError::InputLimit);
    }
    for (name, val) in headers {
        if !is_valid_header_name(name) {
            return Err(WorkspaceConfigError::InvalidIdentifier(name.clone()));
        }
        if is_forbidden_auth_header(name) || value_contains_secret_token(val) {
            return Err(WorkspaceConfigError::SecurityRejected(format!(
                "upstream {id} must not store auth credentials in header {name}"
            )));
        }
        if val.is_empty()
            || val.len() > MAX_UPSTREAM_HEADER_VAL_LEN
            || crate::security::has_control_or_bidi(val)
        {
            return Err(WorkspaceConfigError::Malformed(format!(
                "invalid header value for {name} in upstream {id}"
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "package")]
fn validate_pass_env(id: &str, pass_env: &[String]) -> Result<(), WorkspaceConfigError> {
    if pass_env.len() > MAX_UPSTREAM_ENV_KEYS {
        return Err(WorkspaceConfigError::InputLimit);
    }
    let mut seen = BTreeSet::new();
    for var in pass_env {
        if !is_valid_env_name(var) {
            return Err(WorkspaceConfigError::InvalidIdentifier(var.clone()));
        }
        if !seen.insert(var.as_str()) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "duplicate pass_env {var} in upstream {id}"
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "package")]
fn validate_stdio_upstream(u: &WorkspaceUpstream) -> Result<(), WorkspaceConfigError> {
    let Some(cmd) = u.command.as_deref() else {
        return Err(WorkspaceConfigError::Malformed(format!(
            "stdio upstream {} requires command",
            u.id
        )));
    };
    if !is_valid_stdio_command(cmd) {
        return Err(WorkspaceConfigError::InvalidPath(cmd.to_string()));
    }
    if u.url.is_some() || u.auth_token_env.is_some() || !u.headers.is_empty() {
        return Err(WorkspaceConfigError::Malformed(format!(
            "stdio upstream {} must not set url, auth_token_env, or headers",
            u.id
        )));
    }
    if u.args.len() > MAX_UPSTREAM_ARGS {
        return Err(WorkspaceConfigError::InputLimit);
    }
    for arg in &u.args {
        if arg.len() > MAX_UPSTREAM_ARG_LEN || crate::security::has_control_or_bidi(arg) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "invalid argument in stdio upstream {}",
                u.id
            )));
        }
    }
    validate_pass_env(&u.id, &u.pass_env)
}

#[cfg(feature = "package")]
fn validate_http_upstream(u: &WorkspaceUpstream) -> Result<(), WorkspaceConfigError> {
    let Some(url) = u.url.as_deref() else {
        return Err(WorkspaceConfigError::Malformed(format!(
            "streamable-http upstream {} requires url",
            u.id
        )));
    };
    if !is_valid_upstream_url(url) {
        return Err(WorkspaceConfigError::InvalidPath(url.to_string()));
    }
    if u.command.is_some() || !u.args.is_empty() || !u.pass_env.is_empty() {
        return Err(WorkspaceConfigError::Malformed(format!(
            "streamable-http upstream {} must not set command, args, or pass_env",
            u.id
        )));
    }
    if let Some(env_var) = u.auth_token_env.as_deref()
        && !is_valid_env_name(env_var)
    {
        return Err(WorkspaceConfigError::InvalidIdentifier(env_var.to_string()));
    }
    validate_upstream_headers(&u.id, &u.headers)
}

#[cfg(feature = "package")]
pub(crate) fn validate_upstreams(
    upstreams: &[WorkspaceUpstream],
) -> Result<(), WorkspaceConfigError> {
    if upstreams.len() > MAX_WORKSPACE_UPSTREAMS {
        return Err(WorkspaceConfigError::InputLimit);
    }
    let mut seen_ids = BTreeSet::new();
    for u in upstreams {
        if !is_valid_scope_id(&u.id) {
            return Err(WorkspaceConfigError::InvalidIdentifier(u.id.clone()));
        }
        if !seen_ids.insert(u.id.as_str()) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "duplicate upstream id: {}",
                u.id
            )));
        }
        if let Some(max_b) = u.max_bytes
            && !(MIN_UPSTREAM_BYTES..=MAX_UPSTREAM_RESPONSE_BYTES).contains(&max_b)
        {
            return Err(WorkspaceConfigError::InputLimit);
        }
        if let Some(ms) = u.timeout_ms
            && !(MIN_UPSTREAM_TIMEOUT_MS..=MAX_UPSTREAM_TIMEOUT_MS).contains(&ms)
        {
            return Err(WorkspaceConfigError::InputLimit);
        }
        match u.transport {
            UpstreamTransport::Stdio => validate_stdio_upstream(u)?,
            UpstreamTransport::StreamableHttp => validate_http_upstream(u)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_redirect_policy_is_disabled() {
        const { assert!(!UPSTREAM_HTTP_FOLLOW_REDIRECTS) };
    }

    #[test]
    fn ambient_env_scrubbing_catches_secrets_and_preserves_baseline() {
        for sensitive in [
            "OPENAI_API_KEY",
            "aws_secret_access_key",
            "GITHUB_TOKEN",
            "db_password",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "Authorization",
            "HTTP_AUTHORIZATION",
            "Cookie",
            "SESSION_COOKIE",
        ] {
            assert!(
                should_scrub_ambient_env(sensitive),
                "expected {sensitive} to be scrubbed"
            );
        }

        for benign in [
            "PATH", "HOME", "USER", "LANG", "TERM", "TMPDIR", "RUST_LOG", "",
        ] {
            assert!(
                !should_scrub_ambient_env(benign),
                "expected {benign} not to be scrubbed"
            );
        }
    }

    #[test]
    fn pagination_guard_allows_bounded_unique_pages() {
        let mut guard = PaginationGuard::with_max_pages(3);
        assert_eq!(guard.record_page(Some("c1")), Ok(true));
        assert_eq!(guard.record_page(Some("c2")), Ok(true));
        assert_eq!(guard.record_page(None), Ok(false));
        assert_eq!(guard.pages(), 3);
    }

    #[test]
    fn pagination_guard_rejects_empty_cycles_and_page_cap() {
        let mut empty = PaginationGuard::new();
        assert_eq!(
            empty.record_page(Some("")),
            Err(PaginationError::EmptyCursor)
        );

        let mut whitespace = PaginationGuard::new();
        assert_eq!(
            whitespace.record_page(Some("   ")),
            Err(PaginationError::EmptyCursor)
        );

        let mut cycle = PaginationGuard::new();
        assert_eq!(cycle.record_page(Some("c1")), Ok(true));
        assert_eq!(
            cycle.record_page(Some("c1")),
            Err(PaginationError::CursorCycle("c1".into()))
        );

        let mut runaway = PaginationGuard::with_max_pages(2);
        assert_eq!(runaway.record_page(Some("p1")), Ok(true));
        assert_eq!(
            runaway.record_page(Some("p2")),
            Err(PaginationError::PageCapExceeded)
        );

        let mut zero_cap = PaginationGuard::with_max_pages(0);
        assert_eq!(
            zero_cap.record_page(None),
            Err(PaginationError::PageCapExceeded)
        );
    }

    #[test]
    fn media_offloading_policy_offloads_media_and_large_binary_only() {
        assert!(should_offload_media("image/png", 128));
        assert!(should_offload_media("Image/JPEG; charset=binary", 1));
        assert!(should_offload_media("audio/wav", 64));
        assert!(!should_offload_media("image/png", 0));

        assert!(!should_offload_media(
            "application/octet-stream",
            OFFLOAD_MEDIA_BYTES - 1
        ));
        assert!(should_offload_media(
            "application/octet-stream",
            OFFLOAD_MEDIA_BYTES
        ));
        assert!(should_offload_media("application/pdf", OFFLOAD_MEDIA_BYTES));
        assert!(should_offload_media("", OFFLOAD_MEDIA_BYTES));

        assert!(!should_offload_media("text/plain", OFFLOAD_MEDIA_BYTES * 4));
        assert!(!should_offload_media(
            "application/json; charset=utf-8",
            OFFLOAD_MEDIA_BYTES * 4
        ));
        assert!(!should_offload_media(
            "application/problem+json",
            OFFLOAD_MEDIA_BYTES * 4
        ));
    }
}
