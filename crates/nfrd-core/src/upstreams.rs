//! Declarative F4 `[[upstreams]]` MCP aggregator configuration & fail-closed validation.
//! Pure and non-executing: zero filesystem IO, subprocesses, clocks, env reads, or network calls.
#![forbid(unsafe_code)]

use crate::workspace_config::{WorkspaceConfigError, is_valid_scope_id};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamTransport {
    Stdio,
    StreamableHttp,
}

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_env: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    })
}

fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn is_valid_stdio_command(cmd: &str) -> bool {
    !cmd.is_empty()
        && cmd.len() <= MAX_UPSTREAM_ARG_LEN
        && !has_control_or_bidi(cmd)
        && !cmd.chars().any(char::is_whitespace)
        && !cmd.contains("..")
        && !cmd.contains([';', '|', '&', '$', '`', '>', '<'])
}

fn is_valid_upstream_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > MAX_UPSTREAM_URL_LEN
        || has_control_or_bidi(url)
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

fn value_contains_secret_token(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.contains("ghp_")
        || lower.contains("github_pat_")
        || lower.contains("sk-")
        || lower.contains("aiza")
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_UPSTREAM_HEADER_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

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
        if val.is_empty() || val.len() > MAX_UPSTREAM_HEADER_VAL_LEN || has_control_or_bidi(val) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "invalid header value for {name} in upstream {id}"
            )));
        }
    }
    Ok(())
}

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
    if u.url.is_some() || !u.headers.is_empty() {
        return Err(WorkspaceConfigError::Malformed(format!(
            "stdio upstream {} must not set url or headers",
            u.id
        )));
    }
    if u.args.len() > MAX_UPSTREAM_ARGS {
        return Err(WorkspaceConfigError::InputLimit);
    }
    for arg in &u.args {
        if arg.len() > MAX_UPSTREAM_ARG_LEN || has_control_or_bidi(arg) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "invalid argument in stdio upstream {}",
                u.id
            )));
        }
    }
    validate_pass_env(&u.id, &u.pass_env)
}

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
    validate_upstream_headers(&u.id, &u.headers)
}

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
