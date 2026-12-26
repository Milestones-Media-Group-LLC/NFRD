//! Pure, vendor-agnostic session trace aggregation and quarantined memory-proposal engine.
//!
//! Operates strictly on structured trace events or canonical NDJSON strings with zero filesystem
//! IO, clocks, network, or LLM APIs. Never copies user prompts or assistant thoughts into memory
//! proposals — only normalized terminal command hints and aggregate tool/usage statistics, each
//! screened through [`crate::memory::validate_entry`] before emission.
#![forbid(unsafe_code)]

mod formats;
mod recovery;
pub use formats::{
    TraceFormat, build_friction_dossier, ingest_formatted_jsonl, unused_tool_suggestions,
};
pub use recovery::{
    MAX_RECOVERY_PAIRS, RECOVERY_WINDOW_STEPS, command_is_safe, extract_session_recoveries,
    extract_session_recoveries_safe, insert_terminal_step, normalize_command,
    record_completed_tool, sanitize_source_slug,
};
use recovery::{RecoveryCounter, SessionScratch, extract_recovery_windows};

use crate::economy::MAX_FACT_ID_LEN;
use crate::hash::sha256_hex;
use crate::ignore::IgnoreRules;
use crate::memory::{MemoryEntry, MemoryKind, MemoryStatus, validate_entry};
use crate::security::RULESET_VERSION;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// Upper bound on a single trace NDJSON payload accepted by the CLI adapter (64 MiB).
pub const MAX_TRACE_EVENTS_BYTES: usize = 64 * 1024 * 1024;
/// Maximum distinct normalized commands tracked per aggregator to bound memory usage.
pub const MAX_TRACE_TRACKED_COMMANDS: usize = 512;
/// Maximum proposals emitted by a single trace import run.
pub const MAX_TRACE_PROPOSALS: usize = 16;
/// Minimum repeated terminal events required before proposing a workflow or gotcha entry.
pub const MIN_REPEAT_COUNT: usize = 2;

/// Final outcome of a terminal command event.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TerminalOutcome {
    InProgress,
    Completed,
    Failed,
    Canceled,
}

impl TerminalOutcome {
    pub fn from_wire(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "COMPLETED" | "OK" | "SUCCESS" => Self::Completed,
            "FAILED" | "ERROR" => Self::Failed,
            "CANCELED" | "CANCELLED" => Self::Canceled,
            _ => Self::InProgress,
        }
    }
}

/// Canonical vendor-neutral NDJSON event accepted by `nfrd memory import-trace`.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TraceEvent {
    Terminal {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        step_id: Option<String>,
        command: String,
        outcome: TerminalOutcome,
    },
    Tool {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        step_id: Option<String>,
        tool: String,
        #[serde(default)]
        completed: Option<bool>,
    },
    Usage {
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        input_tokens: u64,
        #[serde(default)]
        output_tokens: u64,
        #[serde(default)]
        cost_usd: f64,
    },
}

/// Parsed per-session metadata and model token usage.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TraceSessionSummary {
    pub session_id: String,
    pub project_dir: String,
    pub model_usage_count: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_input_tokens: u64,
    pub total_cache_create_tokens: u64,
    pub total_cost_usd: f64,
}

#[derive(Default)]
struct CommandCounter {
    completed: usize,
    failed: usize,
    canceled: usize,
    sessions: BTreeSet<String>,
}

impl CommandCounter {
    fn bump(&mut self, session_id: &str, outcome: TerminalOutcome) {
        self.sessions.insert(session_id.to_string());
        match outcome {
            TerminalOutcome::Completed => self.completed += 1,
            TerminalOutcome::Failed => self.failed += 1,
            TerminalOutcome::Canceled => self.canceled += 1,
            TerminalOutcome::InProgress => {}
        }
    }
}

/// Aggregate statistics emitted by [`TraceAggregator::finalize`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TraceStats {
    pub sessions_ingested: usize,
    pub malformed_lines: usize,
    pub terminal_completed: usize,
    pub terminal_failed: usize,
    pub terminal_canceled: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cost_usd: f64,
    pub tool_counts: BTreeMap<String, usize>,
    pub skipped_security: usize,
}

/// Final output of pure session trace aggregation.
#[derive(Clone, Debug, Default)]
pub struct TraceImportReport {
    pub stats: TraceStats,
    pub proposed_entries: Vec<MemoryEntry>,
}

fn make_fact_id(source_slug: &str, prefix: &str, command: &str) -> String {
    let digest = sha256_hex(command.as_bytes());
    let short = &digest[..10];
    let id = format!("{source_slug}-{prefix}-{short}");
    if id.len() <= MAX_FACT_ID_LEN {
        id
    } else {
        id[..MAX_FACT_ID_LEN].to_string()
    }
}

/// Stateful, pure aggregator over normalized trace events from any harness adapter.
pub struct TraceAggregator {
    source_slug: String,
    source_label: String,
    stats: TraceStats,
    commands: BTreeMap<String, CommandCounter>,
    recovery_windows: BTreeMap<(String, Vec<String>), RecoveryCounter>,
}

impl Default for TraceAggregator {
    fn default() -> Self {
        Self::new("trace", "Trace")
    }
}

impl TraceAggregator {
    pub fn new(source_slug: impl Into<String>, source_label: impl Into<String>) -> Self {
        Self {
            source_slug: source_slug.into(),
            source_label: source_label.into(),
            stats: TraceStats::default(),
            commands: BTreeMap::new(),
            recovery_windows: BTreeMap::new(),
        }
    }

    pub const fn stats(&self) -> &TraceStats {
        &self.stats
    }

    /// Return all normalized commands observed in this trace that pass `IgnoreRules` and `scan_text`.
    pub fn observed_safe_commands(&self, ignore: &IgnoreRules) -> BTreeSet<String> {
        self.commands
            .keys()
            .filter(|cmd| command_is_safe(cmd, ignore))
            .cloned()
            .collect()
    }

    pub fn record_usage(&mut self, input_tokens: u64, output_tokens: u64, cost_usd: f64) {
        self.stats.total_input_tokens = self.stats.total_input_tokens.saturating_add(input_tokens);
        self.stats.total_output_tokens =
            self.stats.total_output_tokens.saturating_add(output_tokens);
        if cost_usd.is_finite() && cost_usd >= 0.0 {
            self.stats.total_cost_usd += cost_usd;
        }
    }

    pub fn ingest_summary(&mut self, summary: &TraceSessionSummary) {
        self.record_usage(
            summary.total_input_tokens,
            summary.total_output_tokens,
            summary.total_cost_usd,
        );
    }

    /// Record deduplicated terminal steps and tool counts for one session.
    pub fn record_session_events(
        &mut self,
        session_id: &str,
        terminal_steps: impl IntoIterator<Item = (String, TerminalOutcome)>,
        tool_counts: impl IntoIterator<Item = (String, usize)>,
        malformed_lines: usize,
    ) {
        self.stats.sessions_ingested += 1;
        self.stats.malformed_lines += malformed_lines;
        for (tool, count) in tool_counts {
            *self.stats.tool_counts.entry(tool).or_insert(0) += count;
        }
        let ordered: Vec<(String, TerminalOutcome)> = terminal_steps.into_iter().collect();
        for window in extract_recovery_windows(&ordered) {
            if self.recovery_windows.contains_key(&window)
                || self.recovery_windows.len() < MAX_RECOVERY_PAIRS
            {
                self.recovery_windows
                    .entry(window)
                    .or_default()
                    .bump(session_id);
            }
        }
        for (cmd, outcome) in ordered {
            self.record_terminal_outcome(session_id, cmd, outcome);
        }
    }

    fn record_terminal_outcome(&mut self, session_id: &str, cmd: String, outcome: TerminalOutcome) {
        match outcome {
            TerminalOutcome::Completed => self.stats.terminal_completed += 1,
            TerminalOutcome::Failed => self.stats.terminal_failed += 1,
            TerminalOutcome::Canceled => self.stats.terminal_canceled += 1,
            TerminalOutcome::InProgress => return,
        }
        if !self.commands.contains_key(&cmd) && self.commands.len() >= MAX_TRACE_TRACKED_COMMANDS {
            return;
        }
        self.commands
            .entry(cmd)
            .or_default()
            .bump(session_id, outcome);
    }

    /// Ingest canonical [`TraceEvent`] NDJSON lines, grouping and deduplicating by session and step.
    pub fn ingest_ndjson(&mut self, ndjson: &str) {
        let mut sessions: BTreeMap<String, SessionScratch> = BTreeMap::new();
        let mut malformed = 0usize;

        for line in ndjson.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(event) = serde_json::from_str::<TraceEvent>(trimmed) else {
                malformed += 1;
                continue;
            };
            self.apply_canonical_event(event, &mut sessions);
        }

        if sessions.is_empty() {
            self.stats.malformed_lines += malformed;
            return;
        }
        for (idx, (session_id, scratch)) in sessions.into_iter().enumerate() {
            let err_lines = if idx == 0 { malformed } else { 0 };
            let tool_counts = scratch.tool_counts.clone();
            let ordered = scratch.into_ordered_steps();
            self.record_session_events(&session_id, ordered, tool_counts, err_lines);
        }
    }

    fn apply_canonical_event(
        &mut self,
        event: TraceEvent,
        sessions: &mut BTreeMap<String, SessionScratch>,
    ) {
        match event {
            TraceEvent::Terminal {
                session_id,
                step_id,
                command,
                outcome,
            } => {
                let Some(cmd) = normalize_command(&command) else {
                    return;
                };
                let sid = session_id.unwrap_or_else(|| "default".to_string());
                let scratch = sessions.entry(sid).or_default();
                scratch.record_terminal(step_id, cmd, outcome);
            }
            TraceEvent::Tool {
                session_id,
                step_id,
                tool,
                completed,
            } => {
                let sid = session_id.unwrap_or_else(|| "default".to_string());
                let scratch = sessions.entry(sid).or_default();
                if completed.unwrap_or(true) {
                    record_completed_tool(
                        &mut scratch.tool_seen,
                        &mut scratch.tool_counts,
                        step_id,
                        tool,
                    );
                }
            }
            TraceEvent::Usage {
                session_id,
                input_tokens,
                output_tokens,
                cost_usd,
            } => {
                let sid = session_id.unwrap_or_else(|| "default".to_string());
                sessions.entry(sid).or_default();
                self.record_usage(input_tokens, output_tokens, cost_usd);
            }
        }
    }

    /// Build scanner-verified quarantined [`MemoryEntry`] proposals from accumulated stats.
    pub fn finalize(self, ignore: &IgnoreRules) -> TraceImportReport {
        let mut candidates = self.collect_candidates();
        let mut stats = self.stats;
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));

        let mut proposed_entries = Vec::new();
        for (_, entry) in candidates {
            if proposed_entries.len() >= MAX_TRACE_PROPOSALS {
                break;
            }
            match validate_entry(&entry, ignore, &[MemoryStatus::Proposed]) {
                Ok(()) => proposed_entries.push(entry),
                Err(_) => stats.skipped_security += 1,
            }
        }
        TraceImportReport {
            stats,
            proposed_entries,
        }
    }

    fn collect_candidates(&self) -> Vec<(usize, MemoryEntry)> {
        let mut candidates = Vec::new();
        for (cmd, counts) in &self.commands {
            let session_count = counts.sessions.len();
            if counts.failed >= MIN_REPEAT_COUNT {
                candidates.push((
                    counts.failed * 10 + session_count,
                    self.build_entry(
                        "fail",
                        MemoryKind::Gotcha,
                        format!(
                            "{} terminal command failed {} time(s) across {} session(s)",
                            self.source_label, counts.failed, session_count
                        ),
                        cmd,
                    ),
                ));
            } else if counts.completed >= MIN_REPEAT_COUNT && counts.failed == 0 {
                candidates.push((
                    counts.completed * 5 + session_count,
                    self.build_entry(
                        "cmd",
                        MemoryKind::Workflow,
                        format!(
                            "{} terminal command succeeded {} time(s) across {} session(s)",
                            self.source_label, counts.completed, session_count
                        ),
                        cmd,
                    ),
                ));
            }
        }
        candidates
    }

    fn build_entry(
        &self,
        prefix: &str,
        kind: MemoryKind,
        summary: String,
        cmd: &str,
    ) -> MemoryEntry {
        MemoryEntry {
            id: make_fact_id(&self.source_slug, prefix, cmd),
            kind,
            summary,
            command_hint: Some(cmd.to_string()),
            anchor: None,
            status: MemoryStatus::Proposed,
            ruleset_version: RULESET_VERSION.to_string(),
        }
    }
}
