//! Opt-in F4 Streamable HTTP MCP upstream client with zero redirects,
//! `auth_token_env` bearer forwarding without logging, bounded frames, and
//! `NFRD-*` tool admission quarantine.
#![forbid(unsafe_code)]

use crate::upstream_stdio::{DEFAULT_UPSTREAM_BYTES, DEFAULT_UPSTREAM_TIMEOUT_MS, TransportError};
use nfrd_core::Capability;
use nfrd_core::upstream_catalog::{UpstreamAdmissionAccumulator, UpstreamAdmissionSummary};
use nfrd_core::upstreams::{
    MAX_UPSTREAM_RESPONSE_BYTES, MIN_UPSTREAM_BYTES, MIN_UPSTREAM_TIMEOUT_MS, PaginationGuard,
    UPSTREAM_HTTP_FOLLOW_REDIRECTS, WorkspaceUpstream,
};
use serde_json::{Value, json};
use std::io::Read;
use std::time::Duration;

fn valid_session_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()
        && trimmed.len() <= 256
        && trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)))
    .then(|| trimmed.to_string())
}

fn extract_sse_rpc_message(raw: &str, expected_id: u64) -> Result<Value, TransportError> {
    let normalized = raw.replace("\r\n", "\n");
    let mut saw_json = false;
    for block in normalized.split("\n\n") {
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        let payload = data_lines.join("\n");
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        saw_json = true;
        if msg.get("id").and_then(Value::as_u64) == Some(expected_id) {
            return Ok(msg);
        }
    }
    Err(TransportError::Protocol(
        if saw_json {
            "mismatched_rpc_id"
        } else {
            "empty_sse_response"
        }
        .into(),
    ))
}

fn parse_rpc_body(
    raw: &str,
    content_type: &str,
    expected_id: u64,
) -> Result<Value, TransportError> {
    let msg = if content_type
        .to_ascii_lowercase()
        .contains("text/event-stream")
    {
        extract_sse_rpc_message(raw, expected_id)?
    } else {
        let parsed: Value = serde_json::from_str(raw.trim())
            .map_err(|_| TransportError::Protocol("invalid_jsonrpc".into()))?;
        if parsed.get("id").and_then(Value::as_u64) != Some(expected_id) {
            return Err(TransportError::Protocol("mismatched_rpc_id".into()));
        }
        parsed
    };
    if msg.get("error").is_some() {
        return Err(TransportError::Protocol("jsonrpc_error".into()));
    }
    msg.get("result")
        .cloned()
        .ok_or_else(|| TransportError::Protocol("missing_result".into()))
}

fn read_bounded_body(resp: ureq::Response, max_bytes: usize) -> Result<String, TransportError> {
    let mut reader = resp.into_reader().take((max_bytes + 1) as u64);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| TransportError::Protocol(e.kind().to_string()))?;
    if buf.len() > max_bytes {
        return Err(TransportError::FrameLimit);
    }
    String::from_utf8(buf).map_err(|_| TransportError::Protocol("invalid_utf8_body".into()))
}

fn build_request(
    agent: &ureq::Agent,
    upstream: &WorkspaceUpstream,
    url: &str,
    session_id: Option<&str>,
) -> Result<ureq::Request, TransportError> {
    let mut req = agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("Accept", "application/json, text/event-stream");
    for (name, val) in &upstream.headers {
        req = req.set(name, val);
    }
    if let Some(env_name) = upstream.auth_token_env.as_deref() {
        let token = std::env::var(env_name)
            .map_err(|_| TransportError::Protocol("missing_auth_env".into()))?;
        if token.trim().is_empty() {
            return Err(TransportError::Protocol("empty_auth_env".into()));
        }
        req = req.set("Authorization", &format!("Bearer {}", token.trim()));
    }
    if let Some(sid) = session_id {
        req = req.set("Mcp-Session-Id", sid);
    }
    Ok(req)
}

struct HttpRpcClient<'a> {
    agent: ureq::Agent,
    upstream: &'a WorkspaceUpstream,
    url: &'a str,
    max_bytes: usize,
    session_id: Option<String>,
}

impl<'a> HttpRpcClient<'a> {
    fn post_rpc(&mut self, payload: &Value) -> Result<Option<Value>, TransportError> {
        let req = build_request(
            &self.agent,
            self.upstream,
            self.url,
            self.session_id.as_deref(),
        )?;
        let resp = req.send_json(payload.clone()).map_err(|e| match e {
            ureq::Error::Status(300..=399, _) => {
                TransportError::Protocol("http_redirect_blocked".into())
            }
            ureq::Error::Status(code, _) => TransportError::Protocol(format!("http_status_{code}")),
            ureq::Error::Transport(_) => TransportError::Protocol("http_transport_error".into()),
        })?;
        if (300..=399).contains(&resp.status()) {
            return Err(TransportError::Protocol("http_redirect_blocked".into()));
        }
        if self.session_id.is_none() {
            self.session_id = resp.header("Mcp-Session-Id").and_then(valid_session_id);
        }
        let Some(expected_id) = payload.get("id").and_then(Value::as_u64) else {
            return Ok(None);
        };
        let ct = resp.content_type().to_string();
        let body = read_bounded_body(resp, self.max_bytes)?;
        parse_rpc_body(&body, &ct, expected_id).map(Some)
    }

    fn handshake(&mut self) -> Result<(), TransportError> {
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "nfrd", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let _ = self.post_rpc(&init_req)?;
        let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        let _ = self.post_rpc(&initialized);
        Ok(())
    }

    fn list_all_tools(
        &mut self,
        max_tools: usize,
    ) -> Result<(Vec<Capability>, UpstreamAdmissionSummary), TransportError> {
        let mut acc = UpstreamAdmissionAccumulator::with_limit(&self.upstream.id, max_tools);
        let mut paginator = PaginationGuard::new();
        let mut cursor: Option<String> = None;
        let mut req_id = 2u64;
        loop {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let list_req = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/list",
                "params": params
            });
            let result_val = self
                .post_rpc(&list_req)?
                .ok_or_else(|| TransportError::Protocol("missing_result".into()))?;
            req_id += 1;
            let result_json =
                serde_json::to_string(&result_val).map_err(|_| TransportError::MalformedPage)?;
            let next_cursor = acc
                .ingest_page_json(&result_json)
                .map_err(|_| TransportError::MalformedPage)?;
            if !paginator
                .record_page(next_cursor.as_deref())
                .map_err(|e| TransportError::Pagination(e.to_string()))?
            {
                break;
            }
            cursor = next_cursor;
        }
        Ok(acc.finish())
    }
}

pub(crate) fn probe_http_upstream(
    upstream: &WorkspaceUpstream,
    max_tools: usize,
) -> Result<(Vec<Capability>, UpstreamAdmissionSummary), TransportError> {
    let url = upstream
        .url
        .as_deref()
        .ok_or_else(|| TransportError::Protocol("missing_url".into()))?;
    let max_bytes = upstream
        .max_bytes
        .unwrap_or(DEFAULT_UPSTREAM_BYTES)
        .clamp(MIN_UPSTREAM_BYTES, MAX_UPSTREAM_RESPONSE_BYTES);
    let timeout_ms = upstream
        .timeout_ms
        .unwrap_or(DEFAULT_UPSTREAM_TIMEOUT_MS)
        .max(MIN_UPSTREAM_TIMEOUT_MS);
    let redirects = if UPSTREAM_HTTP_FOLLOW_REDIRECTS { 3 } else { 0 };
    let agent = ureq::AgentBuilder::new()
        .redirects(redirects)
        .timeout(Duration::from_millis(timeout_ms))
        .build();
    let mut client = HttpRpcClient {
        agent,
        upstream,
        url,
        max_bytes,
        session_id: None,
    };
    client.handshake()?;
    client.list_all_tools(max_tools)
}
