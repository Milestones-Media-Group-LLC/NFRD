//! Pure ordered session recovery-pair extraction and safe command filtering.
//!
//! Operates strictly on normalized terminal command sequences without IO,
//! clocks, network, or untrusted stderr/prompt reflection.
#![forbid(unsafe_code)]

use super::TerminalOutcome;
use crate::ignore::IgnoreRules;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum distinct `(failed_command, recovered_command)` pairs tracked per aggregator.
pub const MAX_RECOVERY_PAIRS: usize = 128;
/// Maximum terminal step lookahead within a session to link a failure to its recovery command.
pub const RECOVERY_WINDOW_STEPS: usize = 3;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RecoveryCounter {
    pub(crate) count: usize,
    pub(crate) sessions: BTreeSet<String>,
}

impl RecoveryCounter {
    pub(crate) fn bump(&mut self, session_id: &str) {
        self.count = self.count.saturating_add(1);
        self.sessions.insert(session_id.to_string());
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
        for sid in &other.sessions {
            self.sessions.insert(sid.clone());
        }
    }
}

/// Ordered per-session scratch buffer preserving chronological step order across deduplication.
#[derive(Default)]
pub(crate) struct SessionScratch {
    pub(crate) terminal_by_step: BTreeMap<String, (String, TerminalOutcome)>,
    pub(crate) step_order: Vec<String>,
    pub(crate) tool_seen: BTreeSet<String>,
    pub(crate) tool_counts: BTreeMap<String, usize>,
}

impl SessionScratch {
    pub(crate) fn record_terminal(
        &mut self,
        step_id: Option<String>,
        cmd: String,
        outcome: TerminalOutcome,
    ) {
        let key = step_id
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("anon:{}:{}", self.terminal_by_step.len(), cmd));
        if !self.terminal_by_step.contains_key(&key) {
            self.step_order.push(key.clone());
        }
        let replace = self.terminal_by_step.get(&key).is_none_or(|(_, prev)| {
            matches!(prev, TerminalOutcome::InProgress)
                || !matches!(outcome, TerminalOutcome::InProgress)
        });
        if replace {
            self.terminal_by_step.insert(key, (cmd, outcome));
        }
    }

    pub(crate) fn into_ordered_steps(mut self) -> Vec<(String, TerminalOutcome)> {
        let mut out = Vec::with_capacity(self.step_order.len());
        for key in self.step_order {
            if let Some(step) = self.terminal_by_step.remove(&key) {
                out.push(step);
            }
        }
        out
    }
}

/// Collect ordered candidate `Completed` recovery commands within [`RECOVERY_WINDOW_STEPS`]
/// after each `Failed` step, stopping if the failed command itself succeeds on retry and
/// omitting commands that fail workspace-independent `NFRD-*` lexical scanning.
pub(crate) fn extract_recovery_windows(
    ordered_steps: &[(String, TerminalOutcome)],
) -> Vec<(String, Vec<String>)> {
    let mut windows = Vec::new();
    for (idx, (failed_cmd, outcome)) in ordered_steps.iter().enumerate() {
        if *outcome != TerminalOutcome::Failed {
            continue;
        }
        let end = (idx + 1 + RECOVERY_WINDOW_STEPS).min(ordered_steps.len());
        let mut candidates = Vec::new();
        for (next_cmd, next_outcome) in &ordered_steps[idx + 1..end] {
            if *next_outcome != TerminalOutcome::Completed {
                continue;
            }
            if next_cmd == failed_cmd {
                break;
            }
            if !crate::security::scan_text(next_cmd).findings.is_empty() {
                continue;
            }
            if !candidates.contains(next_cmd) {
                candidates.push(next_cmd.clone());
            }
        }
        if !candidates.is_empty() {
            windows.push((failed_cmd.clone(), candidates));
        }
    }
    windows
}

/// Extract ordered same-session `(failed_cmd, recovered_cmd)` transitions within
/// [`RECOVERY_WINDOW_STEPS`] terminal steps.
pub fn extract_session_recoveries(
    ordered_steps: &[(String, TerminalOutcome)],
) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for (idx, (failed_cmd, outcome)) in ordered_steps.iter().enumerate() {
        if *outcome != TerminalOutcome::Failed {
            continue;
        }
        let end = (idx + 1 + RECOVERY_WINDOW_STEPS).min(ordered_steps.len());
        for (next_cmd, next_outcome) in &ordered_steps[idx + 1..end] {
            if *next_outcome != TerminalOutcome::Completed {
                continue;
            }
            if next_cmd == failed_cmd {
                break;
            }
            pairs.push((failed_cmd.clone(), next_cmd.clone()));
            break;
        }
    }
    pairs
}

/// Extract ordered same-session `(failed_cmd, recovered_cmd)` transitions within
/// [`RECOVERY_WINDOW_STEPS`] terminal steps, skipping intervening `Completed` commands
/// rejected by `ignore` or `NFRD-*` scanning instead of dropping the recovery match.
pub fn extract_session_recoveries_safe(
    ordered_steps: &[(String, TerminalOutcome)],
    ignore: &IgnoreRules,
) -> Vec<(String, String)> {
    extract_recovery_windows(ordered_steps)
        .into_iter()
        .filter(|(failed, _)| command_is_safe(failed, ignore))
        .filter_map(|(failed, candidates)| {
            candidates
                .into_iter()
                .find(|cmd| command_is_safe(cmd, ignore))
                .map(|recovered| (failed, recovered))
        })
        .collect()
}

fn token_hits_ignored(candidate: &str, ignore: &IgnoreRules) -> bool {
    let mut path = candidate.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
    while let Some(rest) = path.strip_prefix("../").or_else(|| path.strip_prefix("./")) {
        path = rest;
    }
    path = path.trim_start_matches('/');
    !path.is_empty()
        && !path.starts_with('-')
        && !path.contains("..")
        && !path.contains(':')
        && ignore.is_ignored(path, false)
}

/// Returns `true` if any whitespace or `key=value` token in `cmd` references an ignored path.
pub(crate) fn command_mentions_ignored_path(cmd: &str, ignore: &IgnoreRules) -> bool {
    cmd.split_whitespace().any(|tok| {
        token_hits_ignored(tok, ignore)
            || tok
                .split_once('=')
                .is_some_and(|(_, rhs)| token_hits_ignored(rhs, ignore))
    })
}

/// Returns `true` iff `cmd` touches no ignored path and triggers zero `NFRD-*` scanner findings.
pub fn command_is_safe(cmd: &str, ignore: &IgnoreRules) -> bool {
    !command_mentions_ignored_path(cmd, ignore)
        && crate::security::scan_text(cmd).findings.is_empty()
}

/// Validate a trace source slug (`2..=24` ASCII lowercase, digits, or `-`) used in fact IDs.
pub fn sanitize_source_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let valid = (2..=24).contains(&trimmed.len())
        && trimmed
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid {
        return Err(format!(
            "invalid trace source '{raw}': expected 2..=24 ASCII lowercase, digit, or '-' characters"
        ));
    }
    Ok(trimmed)
}

/// Collapse whitespace and bound a raw terminal command string to `MAX_FACT_CMD_LEN`.
pub fn normalize_command(raw: &str) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= crate::economy::MAX_FACT_CMD_LEN {
        return Some(trimmed.to_string());
    }
    let mut end = crate::economy::MAX_FACT_CMD_LEN;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let cut = trimmed[..end].trim_end();
    (!cut.is_empty()).then(|| cut.to_string())
}

/// Deduplicate a terminal step update so `in_progress -> completed|failed|canceled` counts once.
pub fn insert_terminal_step(
    by_step: &mut BTreeMap<String, (String, TerminalOutcome)>,
    step_id: Option<String>,
    cmd: String,
    outcome: TerminalOutcome,
) {
    let key = step_id
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("anon:{}:{}", by_step.len(), cmd));
    let replace = by_step.get(&key).is_none_or(|(_, prev)| {
        matches!(prev, TerminalOutcome::InProgress)
            || !matches!(outcome, TerminalOutcome::InProgress)
    });
    if replace {
        by_step.insert(key, (cmd, outcome));
    }
}

/// Deduplicate a completed tool invocation by `step_id` within a single session.
pub fn record_completed_tool(
    tool_seen: &mut BTreeSet<String>,
    tool_counts: &mut BTreeMap<String, usize>,
    step_id: Option<String>,
    tool_name: String,
) {
    let key = step_id
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("tool:{}:{}", tool_seen.len(), tool_name));
    if tool_seen.insert(key) {
        *tool_counts.entry(tool_name).or_insert(0) += 1;
    }
}
