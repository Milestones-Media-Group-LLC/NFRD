//! Bounded, env-scrubbed, zero-tool CLI subprocess driver for Antigravity, Junie,
//! Grok, and OpenAI (Codex) CLIs.

use crate::config::{ProviderSpec, VendorKind};
use crate::policy::AssistRequest;
use crate::router::{DriverResult, RouterError};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT_MS: u32 = 20_000;
const MAX_CLI_STDOUT_BYTES: usize = 64 * 1024;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn should_scrub_env(name: &str) -> bool {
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

/// Table-driven CLI arguments per vendor. Operators may override via `provider.args`.
pub fn vendor_cli_args(provider: &ProviderSpec) -> Vec<String> {
    if !provider.args.is_empty() {
        return provider.args.clone();
    }
    let mut args = match provider.vendor {
        VendorKind::Antigravity => vec!["--no-tools".into()],
        VendorKind::Junie => vec!["--headless".into()],
        VendorKind::Grok => vec!["--no-tools".into()],
        VendorKind::OpenAi => vec!["exec".into()],
        VendorKind::LocalOpenaiCompat | VendorKind::McpHost => Vec::new(),
    };
    if let Some(model) = provider.model.as_deref() {
        if !model.is_empty() {
            args.push("--model".into());
            args.push(model.to_string());
        }
    }
    args
}

fn build_prompt_packet(req: &AssistRequest<'_>) -> String {
    format!(
        "{} Do not execute tools.\n{}\n",
        crate::policy::system_prompt_for_schema(req.output_schema_id),
        req.dossier_json
    )
}

fn read_bounded_stdout(stdout: std::process::ChildStdout) -> Result<String, RouterError> {
    let mut reader = stdout.take((MAX_CLI_STDOUT_BYTES + 1) as u64);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| RouterError::DriverFailed(e.kind().to_string()))?;
    if buf.len() > MAX_CLI_STDOUT_BYTES {
        return Err(RouterError::ResponseLimit);
    }
    String::from_utf8(buf).map_err(|_| RouterError::DriverFailed("invalid_utf8_stdout".into()))
}

fn spawn_scrubbed_cli(provider: &ProviderSpec) -> Result<ChildGuard, RouterError> {
    let program = provider
        .command
        .as_deref()
        .or_else(|| provider.vendor.default_command())
        .ok_or_else(|| RouterError::DriverFailed("missing_cli_command".into()))?;
    let mut cmd = Command::new(program);
    cmd.args(vendor_cli_args(provider))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    let allowlist: BTreeSet<&str> = provider.pass_env.iter().map(String::as_str).collect();
    for (k, v) in std::env::vars_os() {
        let key_str = k.to_string_lossy();
        if !should_scrub_env(&key_str) || allowlist.contains(key_str.as_ref()) {
            cmd.env(&k, &v);
        }
    }
    cmd.spawn()
        .map(ChildGuard)
        .map_err(|e| RouterError::DriverFailed(format!("spawn_{:?}", e.kind())))
}

fn wait_until_deadline(
    child: &mut Child,
    deadline: Instant,
) -> Result<std::process::ExitStatus, RouterError> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(RouterError::Timeout);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(RouterError::DriverFailed(e.kind().to_string())),
        }
    }
}

pub fn invoke_cli(
    provider: &ProviderSpec,
    req: &AssistRequest<'_>,
) -> Result<DriverResult, RouterError> {
    let mut guard = spawn_scrubbed_cli(provider)?;
    let Some(mut stdin) = guard.0.stdin.take() else {
        return Err(RouterError::DriverFailed("missing_stdin".into()));
    };
    let Some(stdout) = guard.0.stdout.take() else {
        return Err(RouterError::DriverFailed("missing_stdout".into()));
    };
    let packet = build_prompt_packet(req);
    let in_est = packet.len().div_ceil(4) as u64;

    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = tx.send(read_bounded_stdout(stdout));
    });
    thread::spawn(move || {
        let _ = stdin.write_all(packet.as_bytes());
    });

    let timeout =
        Duration::from_millis(u64::from(provider.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS)));
    let deadline = Instant::now() + timeout;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .unwrap_or_default();
    let raw_json = rx
        .recv_timeout(remaining)
        .map_err(|_| RouterError::Timeout)??;
    let status = wait_until_deadline(&mut guard.0, deadline)?;
    if !status.success() {
        return Err(RouterError::DriverFailed("cli_nonzero_exit".into()));
    }
    Ok(DriverResult {
        input_tokens: in_est,
        output_tokens: raw_json.len().div_ceil(4) as u64,
        raw_json,
    })
}
