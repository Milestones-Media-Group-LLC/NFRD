//! Vendor-neutral trace format parsers for Antigravity, Grok, and OpenAI (Codex)
//! plus unused-tool pruning suggestions and redacted friction dossier export.

use super::recovery::{RecoveryCounter, SessionScratch, command_is_safe};
use super::{
    CommandCounter, TerminalOutcome, TraceAggregator, normalize_command, record_completed_tool,
};
use crate::ignore::IgnoreRules;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TraceFormat {
    #[default]
    Ndjson,
    Antigravity,
    Grok,
    OpenAi,
    Junie,
}

impl TraceFormat {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::Antigravity => "antigravity",
            Self::Grok => "grok",
            Self::OpenAi => "openai",
            Self::Junie => "junie",
        }
    }
}

fn outcome_from_exit(code: Option<i64>, ok: Option<bool>, raw: Option<&str>) -> TerminalOutcome {
    if let Some(c) = code {
        return if c == 0 {
            TerminalOutcome::Completed
        } else {
            TerminalOutcome::Failed
        };
    }
    if let Some(flag) = ok {
        return if flag {
            TerminalOutcome::Completed
        } else {
            TerminalOutcome::Failed
        };
    }
    raw.map_or(TerminalOutcome::Completed, TerminalOutcome::from_wire)
}

fn ingest_usage_obj(agg: &mut TraceAggregator, val: &Value) {
    let usage = val.get("usage").unwrap_or(val);
    let input = usage
        .get("input_tokens")
        .or_else(|| usage.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = usage
        .get("output_tokens")
        .or_else(|| usage.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cost = usage.get("cost_usd").and_then(Value::as_f64).unwrap_or(0.0);
    if input > 0 || output > 0 || cost > 0.0 {
        agg.record_usage(input, output, cost);
    }
}

fn extract_harness_tool(val: &Value, format: TraceFormat) -> Option<&str> {
    match format {
        TraceFormat::Antigravity => val.get("tool").or_else(|| val.get("tool_name")),
        TraceFormat::Grok => val.get("tool_name").or_else(|| val.get("name")),
        TraceFormat::OpenAi => val
            .get("name")
            .or_else(|| val.pointer("/payload/name"))
            .or_else(|| val.get("tool")),
        TraceFormat::Ndjson | TraceFormat::Junie => None,
    }
    .and_then(Value::as_str)
    .map(str::trim)
    .filter(|t| !t.is_empty())
}

fn record_harness_command(val: &Value, step_id: Option<String>, scratch: &mut SessionScratch) {
    let raw_cmd = val
        .get("command")
        .or_else(|| val.pointer("/arguments/command"))
        .or_else(|| val.pointer("/arguments/CommandLine"))
        .or_else(|| val.pointer("/input/command"))
        .or_else(|| val.pointer("/payload/command"))
        .and_then(Value::as_str);
    let Some(cmd_str) = raw_cmd.and_then(normalize_command) else {
        return;
    };
    let exit = val.get("exit_code").and_then(Value::as_i64);
    let ok = val
        .get("success")
        .or_else(|| val.get("ok"))
        .and_then(Value::as_bool);
    let status = val
        .get("outcome")
        .or_else(|| val.get("status"))
        .and_then(Value::as_str);
    scratch.record_terminal(step_id, cmd_str, outcome_from_exit(exit, ok, status));
}

fn ingest_junie_line(val: &Value, scratch: &mut SessionScratch) {
    if val.get("kind").and_then(Value::as_str) != Some("SessionA2uxEvent") {
        return;
    }
    let Some(ae) = val.pointer("/event/agentEvent") else {
        return;
    };
    let step_id = ae.get("stepId").and_then(Value::as_str).map(str::to_string);
    match ae.get("kind").and_then(Value::as_str).unwrap_or("") {
        "TerminalBlockUpdatedEvent" => {
            if let Some(cmd) = ae
                .get("command")
                .and_then(Value::as_str)
                .and_then(normalize_command)
            {
                let outcome = ae
                    .get("status")
                    .and_then(Value::as_str)
                    .map_or(TerminalOutcome::InProgress, TerminalOutcome::from_wire);
                scratch.record_terminal(step_id, cmd, outcome);
            }
        }
        "ToolBlockUpdatedEvent"
            if ae.get("status").and_then(Value::as_str) == Some("COMPLETED") =>
        {
            let tool = ae
                .get("toolType")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            record_completed_tool(
                &mut scratch.tool_seen,
                &mut scratch.tool_counts,
                step_id,
                tool.to_string(),
            );
        }
        _ => {}
    }
}

fn ingest_generic_harness_line(
    val: &Value,
    format: TraceFormat,
    scratch: &mut SessionScratch,
    agg: &mut TraceAggregator,
) {
    if matches!(format, TraceFormat::Junie) {
        ingest_junie_line(val, scratch);
        return;
    }
    ingest_usage_obj(agg, val);
    let step_id = val
        .get("step_id")
        .or_else(|| val.get("id"))
        .or_else(|| val.get("call_id"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(tool) = extract_harness_tool(val, format) {
        record_completed_tool(
            &mut scratch.tool_seen,
            &mut scratch.tool_counts,
            step_id.clone(),
            tool.to_string(),
        );
    }
    record_harness_command(val, step_id, scratch);
}

/// Ingest Antigravity, Grok, OpenAI (Codex), or Junie JSONL session traces while stripping prompt prose.
pub fn ingest_formatted_jsonl(agg: &mut TraceAggregator, format: TraceFormat, raw: &str) {
    if matches!(format, TraceFormat::Ndjson) {
        agg.ingest_ndjson(raw);
        return;
    }
    let mut sessions: BTreeMap<String, SessionScratch> = BTreeMap::new();
    let mut malformed = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            malformed += 1;
            continue;
        };
        let sid = val
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        let scratch = sessions.entry(sid).or_default();
        ingest_generic_harness_line(&val, format, scratch, agg);
    }
    if sessions.is_empty() && malformed > 0 {
        agg.stats.malformed_lines += malformed;
        return;
    }
    for (idx, (sid, scratch)) in sessions.into_iter().enumerate() {
        let bad = if idx == 0 { malformed } else { 0 };
        let tool_counts = scratch.tool_counts.clone();
        let steps = scratch.into_ordered_steps();
        agg.record_session_events(&sid, steps, tool_counts, bad);
    }
}

pub fn unused_tool_suggestions(
    agg: &TraceAggregator,
    enabled_tools: &[String],
    min_sessions: usize,
) -> Vec<String> {
    if agg.stats.sessions_ingested < min_sessions {
        return Vec::new();
    }
    enabled_tools
        .iter()
        .filter(|tool| {
            agg.stats
                .tool_counts
                .get(tool.as_str())
                .copied()
                .unwrap_or(0)
                == 0
        })
        .cloned()
        .collect()
}

fn collect_recovery_items(agg: &TraceAggregator, ignore: &IgnoreRules) -> Vec<Value> {
    let mut resolved: BTreeMap<(String, String), RecoveryCounter> = BTreeMap::new();
    for ((failed, candidates), counter) in &agg.recovery_windows {
        if !command_is_safe(failed, ignore) {
            continue;
        }
        let Some(recovered) = candidates.iter().find(|cmd| command_is_safe(cmd, ignore)) else {
            continue;
        };
        resolved
            .entry((failed.clone(), recovered.clone()))
            .or_default()
            .merge(counter);
    }
    let mut pairs: Vec<((String, String), RecoveryCounter)> = resolved.into_iter().collect();
    pairs.sort_by(|a, b| {
        b.1.count
            .cmp(&a.1.count)
            .then_with(|| b.1.sessions.len().cmp(&a.1.sessions.len()))
            .then_with(|| a.0.cmp(&b.0))
    });
    pairs
        .into_iter()
        .take(8)
        .map(|((failed, recovered), counter)| {
            json!({
                "failed_command": failed,
                "recovered_command": recovered,
                "count": counter.count,
                "sessions": counter.sessions.len(),
            })
        })
        .collect()
}

pub fn build_friction_dossier(
    agg: &TraceAggregator,
    ignore: &IgnoreRules,
    min_sessions: usize,
    max_bytes: usize,
) -> Option<String> {
    if agg.stats.sessions_ingested < min_sessions || agg.stats.terminal_failed == 0 {
        return None;
    }
    let mut commands: Vec<(&String, &CommandCounter)> = agg
        .commands
        .iter()
        .filter(|(cmd, counts)| counts.failed > 0 && command_is_safe(cmd, ignore))
        .collect();
    if commands.is_empty() {
        return None;
    }
    commands.sort_by(|a, b| b.1.failed.cmp(&a.1.failed).then_with(|| a.0.cmp(b.0)));

    let failed_items: Vec<Value> = commands
        .into_iter()
        .take(16)
        .map(|(cmd, counts)| {
            json!({
                "command": cmd,
                "failed": counts.failed,
                "completed": counts.completed,
                "sessions": counts.sessions.len(),
            })
        })
        .collect();
    let recovery_items = collect_recovery_items(agg, ignore);
    let mut doc = json!({
        "schema_version": 1,
        "sessions": agg.stats.sessions_ingested,
        "terminal_failed": agg.stats.terminal_failed,
        "failed_commands": failed_items,
        "tool_counts": agg.stats.tool_counts,
    });
    if !recovery_items.is_empty() {
        doc["recovery_pairs"] = Value::Array(recovery_items);
    }
    let mut rendered = serde_json::to_string_pretty(&doc).ok()?;
    if rendered.len() > max_bytes {
        let compact = json!({
            "schema_version": 1,
            "sessions": agg.stats.sessions_ingested,
            "terminal_failed": agg.stats.terminal_failed,
            "truncated": true,
        });
        rendered = serde_json::to_string(&compact).ok()?;
    }
    (rendered.len() <= max_bytes).then_some(rendered)
}
