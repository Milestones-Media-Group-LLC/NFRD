//! Opt-in F4 stdio MCP upstream client with zero-touch auth transparency,
//! ambient env scrubbing, bounded frames, timeouts, pagination guards, and clean reaping.
#![forbid(unsafe_code)]

use nfrd_core::Capability;
use nfrd_core::hash::short_sha256_hex;
use nfrd_core::security::MAX_CATALOG_NODES;
use nfrd_core::upstream_catalog::{
    MAX_UPSTREAM_TOOLS_PER_SERVER, UpstreamAdmissionAccumulator, UpstreamAdmissionSummary,
    UpstreamFailure, UpstreamSessionReport,
};
use nfrd_core::upstreams::{
    MAX_UPSTREAM_RESPONSE_BYTES, MIN_UPSTREAM_BYTES, MIN_UPSTREAM_TIMEOUT_MS, PaginationGuard,
    UpstreamTransport, WorkspaceUpstream, should_scrub_ambient_env,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const DEFAULT_UPSTREAM_BYTES: usize = 256 * 1024;
pub(crate) const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 5_000;
const MAX_SKIPPED_FRAMES: usize = 64;

#[derive(Debug)]
pub(crate) enum TransportError {
    #[cfg(not(feature = "proxy-http"))]
    UnsupportedTransport(&'static str),
    SpawnFailed(String),
    Timeout,
    FrameLimit,
    Protocol(String),
    Pagination(String),
    MalformedPage,
}

impl TransportError {
    fn into_failure(self, upstream_id: &str) -> UpstreamFailure {
        let (category, seed) = match self {
            #[cfg(not(feature = "proxy-http"))]
            Self::UnsupportedTransport(msg) => ("unsupported_transport", msg.to_string()),
            Self::SpawnFailed(msg) => ("spawn_failed", msg),
            Self::Timeout => ("timeout", "upstream_timeout".into()),
            Self::FrameLimit => ("frame_limit", "upstream_frame_limit".into()),
            Self::Protocol(msg) => ("protocol_error", msg),
            Self::Pagination(msg) => ("pagination_error", msg),
            Self::MalformedPage => ("malformed_page", "malformed_tools_list_page".into()),
        };
        UpstreamFailure {
            upstream_id: upstream_id.to_string(),
            category,
            detail_sha256: short_sha256_hex(seed.as_bytes()),
        }
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum LineEvent {
    Line(String),
    FrameTooLarge,
    Eof,
    Io(String),
}

fn finish_utf8_frame(buf: Vec<u8>) -> LineEvent {
    match String::from_utf8(buf) {
        Ok(s) => LineEvent::Line(s),
        Err(_) => LineEvent::Io("invalid_utf8_frame".into()),
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> LineEvent {
    let mut buf = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) => return LineEvent::Io(e.to_string()),
        };
        if avail.is_empty() {
            return if buf.is_empty() {
                LineEvent::Eof
            } else {
                finish_utf8_frame(buf)
            };
        }
        let nl_pos = avail.iter().position(|&b| b == b'\n');
        let take = nl_pos.map_or(avail.len(), |i| i + 1);
        if buf.len().saturating_add(take) > max_bytes {
            reader.consume(take);
            return LineEvent::FrameTooLarge;
        }
        buf.extend_from_slice(&avail[..take]);
        reader.consume(take);
        if nl_pos.is_some() {
            return finish_utf8_frame(buf);
        }
    }
}

fn spawn_bounded_reader(
    stdout: std::process::ChildStdout,
    max_bytes: usize,
) -> Receiver<LineEvent> {
    let (tx, rx) = mpsc::sync_channel(8);
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let ev = read_bounded_line(&mut reader, max_bytes);
            let done = !matches!(ev, LineEvent::Line(_));
            if tx.send(ev).is_err() || done {
                break;
            }
        }
    });
    rx
}

fn resolve_command_path(raw_cmd: &str, repo_root: Option<&Path>) -> PathBuf {
    let path = Path::new(raw_cmd);
    if path.is_relative()
        && (raw_cmd.contains('/') || raw_cmd.contains('\\'))
        && let Some(root) = repo_root
    {
        return root.join(path);
    }
    path.to_path_buf()
}

fn spawn_stdio_child(
    upstream: &WorkspaceUpstream,
    repo_root: Option<&Path>,
) -> Result<ChildGuard, TransportError> {
    let cmd_str = upstream
        .command
        .as_deref()
        .ok_or_else(|| TransportError::SpawnFailed("missing_command".into()))?;
    let program = resolve_command_path(cmd_str, repo_root);
    let mut cmd = Command::new(&program);
    cmd.args(&upstream.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    if let Some(root) = repo_root {
        cmd.current_dir(root);
    }
    let allowlist: BTreeSet<&str> = upstream.pass_env.iter().map(String::as_str).collect();
    for (k, v) in std::env::vars_os() {
        let key_str = k.to_string_lossy();
        if !should_scrub_ambient_env(&key_str) || allowlist.contains(key_str.as_ref()) {
            cmd.env(&k, &v);
        }
    }
    cmd.spawn()
        .map(ChildGuard)
        .map_err(|e| TransportError::SpawnFailed(e.kind().to_string()))
}

fn send_json_line(stdin: &mut ChildStdin, payload: &Value) -> Result<(), TransportError> {
    let mut line =
        serde_json::to_string(payload).map_err(|e| TransportError::Protocol(e.to_string()))?;
    line.push('\n');
    stdin
        .write_all(line.as_bytes())
        .and_then(|()| stdin.flush())
        .map_err(|e| TransportError::Protocol(e.kind().to_string()))
}

fn recv_line_within_deadline(
    rx: &Receiver<LineEvent>,
    deadline: Instant,
) -> Result<String, TransportError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(TransportError::Timeout)?;
    match rx.recv_timeout(remaining) {
        Ok(LineEvent::Line(s)) => Ok(s),
        Ok(LineEvent::FrameTooLarge) => Err(TransportError::FrameLimit),
        Ok(LineEvent::Eof) => Err(TransportError::Protocol("unexpected_eof".into())),
        Ok(LineEvent::Io(e)) => Err(TransportError::Protocol(e)),
        Err(RecvTimeoutError::Timeout) => Err(TransportError::Timeout),
        Err(RecvTimeoutError::Disconnected) => {
            Err(TransportError::Protocol("reader_disconnected".into()))
        }
    }
}

fn recv_rpc_result(
    rx: &Receiver<LineEvent>,
    expected_id: u64,
    deadline: Instant,
) -> Result<Value, TransportError> {
    for _ in 0..MAX_SKIPPED_FRAMES {
        let line = recv_line_within_deadline(rx, deadline)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(trimmed)
            .map_err(|_| TransportError::Protocol("invalid_jsonrpc".into()))?;
        if msg.get("id").and_then(Value::as_u64) != Some(expected_id) {
            continue;
        }
        if msg.get("error").is_some() {
            return Err(TransportError::Protocol("jsonrpc_error".into()));
        }
        return msg
            .get("result")
            .cloned()
            .ok_or_else(|| TransportError::Protocol("missing_result".into()));
    }
    Err(TransportError::Protocol("too_many_skipped_frames".into()))
}

fn fetch_tools_pages(
    stdin: &mut ChildStdin,
    rx: &Receiver<LineEvent>,
    deadline: Instant,
    upstream_id: &str,
    max_tools: usize,
) -> Result<(Vec<Capability>, UpstreamAdmissionSummary), TransportError> {
    let mut acc = UpstreamAdmissionAccumulator::with_limit(upstream_id, max_tools);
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
        send_json_line(stdin, &list_req)?;
        let result_val = recv_rpc_result(rx, req_id, deadline)?;
        req_id += 1;
        let result_json =
            serde_json::to_string(&result_val).map_err(|_| TransportError::MalformedPage)?;
        let next_cursor = acc
            .ingest_page_json(&result_json)
            .map_err(|_| TransportError::MalformedPage)?;
        let more = paginator
            .record_page(next_cursor.as_deref())
            .map_err(|e| TransportError::Pagination(e.to_string()))?;
        if !more {
            break;
        }
        cursor = next_cursor;
    }

    Ok(acc.finish())
}

fn probe_stdio_upstream(
    upstream: &WorkspaceUpstream,
    repo_root: Option<&Path>,
    max_tools: usize,
) -> Result<(Vec<Capability>, UpstreamAdmissionSummary), TransportError> {
    if upstream.transport != UpstreamTransport::Stdio {
        return Err(TransportError::Protocol("expected_stdio_transport".into()));
    }
    let max_bytes = upstream
        .max_bytes
        .unwrap_or(DEFAULT_UPSTREAM_BYTES)
        .clamp(MIN_UPSTREAM_BYTES, MAX_UPSTREAM_RESPONSE_BYTES);
    let timeout_ms = upstream
        .timeout_ms
        .unwrap_or(DEFAULT_UPSTREAM_TIMEOUT_MS)
        .max(MIN_UPSTREAM_TIMEOUT_MS);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    let mut guard = spawn_stdio_child(upstream, repo_root)?;
    let mut stdin = guard
        .0
        .stdin
        .take()
        .ok_or_else(|| TransportError::SpawnFailed("missing_stdin".into()))?;
    let stdout = guard
        .0
        .stdout
        .take()
        .ok_or_else(|| TransportError::SpawnFailed("missing_stdout".into()))?;
    let rx = spawn_bounded_reader(stdout, max_bytes);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "nfrd", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    send_json_line(&mut stdin, &init_req)?;
    let _ = recv_rpc_result(&rx, 1, deadline)?;
    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    send_json_line(&mut stdin, &initialized)?;

    let out = fetch_tools_pages(&mut stdin, &rx, deadline, &upstream.id, max_tools)?;
    drop(stdin);
    Ok(out)
}

/// Probe all enabled workspace `[[upstreams]]`, admitting only `NFRD-*`-screened tools.
/// Fails closed per upstream without exposing raw payloads or credentials.
pub(crate) fn discover_workspace_upstreams(
    upstreams: &[WorkspaceUpstream],
    repo_root: Option<&Path>,
    existing_node_count: usize,
) -> (Vec<Capability>, UpstreamSessionReport) {
    let mut capabilities = Vec::new();
    let mut report = UpstreamSessionReport::default();
    let mut remaining_slots = MAX_CATALOG_NODES.saturating_sub(existing_node_count);

    for upstream in upstreams {
        if !upstream.enabled {
            continue;
        }
        let budget = remaining_slots.min(MAX_UPSTREAM_TOOLS_PER_SERVER);
        let outcome = match upstream.transport {
            UpstreamTransport::Stdio => probe_stdio_upstream(upstream, repo_root, budget),
            #[cfg(feature = "proxy-http")]
            UpstreamTransport::StreamableHttp => {
                crate::upstream_http::probe_http_upstream(upstream, budget)
            }
            #[cfg(not(feature = "proxy-http"))]
            UpstreamTransport::StreamableHttp => Err(TransportError::UnsupportedTransport(
                "streamable_http_feature_disabled",
            )),
        };
        match outcome {
            Ok((caps, summary)) => {
                remaining_slots = remaining_slots.saturating_sub(caps.len());
                capabilities.extend(caps);
                report.summaries.push(summary);
            }
            Err(err) => {
                report.failures.push(err.into_failure(&upstream.id));
            }
        }
    }
    (capabilities, report)
}
