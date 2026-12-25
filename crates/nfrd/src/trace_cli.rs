//! CLI trace import orchestration for canonical NDJSON (`memory import-trace`)
//! and Junie session logs (`memory import-junie`).
#![forbid(unsafe_code)]

use crate::memory_cli::{WorkspacePaths, escape_tsv, load_ignore_rules, load_memory_store_file};
use crate::store;
use nfrd_core::ignore::IgnoreRules;
use nfrd_core::junie::{
    JunieTraceAggregator, MAX_JUNIE_EVENTS_BYTES, MAX_JUNIE_SUMMARY_BYTES, parse_summary,
};
use nfrd_core::memory::{MemoryEntry, MemoryStatus};
use nfrd_core::trace::{TraceAggregator, TraceImportReport, sanitize_source_slug};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) struct ProposalWriteSummary {
    pub(crate) dry_run: bool,
    pub(crate) added: usize,
    pub(crate) duplicates: usize,
}

fn default_junie_sessions_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| {
            "cannot locate home directory; pass --sessions-dir explicitly".to_string()
        })?;
    Ok(PathBuf::from(home).join(".junie").join("sessions"))
}

fn normalize_dir_for_match(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.trim_end_matches(['/', '\\']).to_string()
}

pub(crate) fn commit_trace_proposals(
    paths: &WorkspacePaths,
    ignore: &IgnoreRules,
    entries: &[MemoryEntry],
    dry_run: bool,
) -> Result<ProposalWriteSummary, String> {
    if dry_run || entries.is_empty() {
        return Ok(ProposalWriteSummary {
            dry_run,
            added: 0,
            duplicates: 0,
        });
    }
    let mut proposed =
        load_memory_store_file(&paths.proposed_path, ignore, &[MemoryStatus::Proposed])?;
    let existing_ids: std::collections::BTreeSet<String> =
        proposed.entries.iter().map(|e| e.id.clone()).collect();
    let mut added = 0usize;
    let mut duplicates = 0usize;
    for entry in entries {
        if existing_ids.contains(&entry.id) {
            duplicates += 1;
            continue;
        }
        if proposed.propose(entry.clone(), ignore).is_ok() {
            added += 1;
        }
    }
    if added > 0 {
        let rendered = proposed
            .to_toml(ignore, &[MemoryStatus::Proposed])
            .map_err(|e| e.to_string())?;
        store::atomic_write(&paths.proposed_path, &rendered)?;
    }
    Ok(ProposalWriteSummary {
        dry_run,
        added,
        duplicates,
    })
}

fn append_trace_entries_table(out: &mut String, entries: &[MemoryEntry]) {
    if entries.is_empty() {
        return;
    }
    out.push_str("id\tkind\tsummary\tcommand_hint\n");
    for entry in entries {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}",
            escape_tsv(&entry.id),
            entry.kind.as_str(),
            escape_tsv(&entry.summary),
            escape_tsv(entry.command_hint.as_deref().unwrap_or("-")),
        );
    }
}

fn append_trace_report_body(
    out: &mut String,
    paths: &WorkspacePaths,
    report: &TraceImportReport,
    write_summary: &ProposalWriteSummary,
) {
    let _ = write!(
        out,
        "malformed_lines: {}\n\
         terminal_completed: {}\n\
         terminal_failed: {}\n\
         terminal_canceled: {}\n\
         tokens_input: {}\n\
         tokens_output: {}\n\
         cost_usd: {:.4}\n\
         candidates: {}\n\
         skipped_security: {}\n",
        report.stats.malformed_lines,
        report.stats.terminal_completed,
        report.stats.terminal_failed,
        report.stats.terminal_canceled,
        report.stats.total_input_tokens,
        report.stats.total_output_tokens,
        report.stats.total_cost_usd,
        report.proposed_entries.len(),
        report.stats.skipped_security,
    );
    if !report.stats.tool_counts.is_empty() {
        let tools = report
            .stats
            .tool_counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(out, "tools: {tools}");
    }
    if write_summary.dry_run {
        let _ = writeln!(out, "mode: dry-run (proposed.toml unchanged)");
    } else {
        let _ = writeln!(
            out,
            "proposed_added: {}\nproposed_duplicates: {}\npath: {}",
            write_summary.added,
            write_summary.duplicates,
            paths.proposed_path.display()
        );
    }
    append_trace_entries_table(out, &report.proposed_entries);
}

pub fn import_trace(
    paths: &WorkspacePaths,
    source: &str,
    ndjson: &str,
    dry_run: bool,
) -> Result<String, String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let slug = sanitize_source_slug(source)?;
    let mut agg = TraceAggregator::new(slug.clone(), slug);
    agg.ingest_ndjson(ndjson);
    let report = agg.finalize(&ignore);
    let write_summary = commit_trace_proposals(paths, &ignore, &report.proposed_entries, dry_run)?;
    let mut out = format!("sessions_ingested: {}\n", report.stats.sessions_ingested);
    append_trace_report_body(&mut out, paths, &report, &write_summary);
    Ok(out)
}

fn collect_junie_session_dirs(sessions_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut session_dirs: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(sessions_dir).map_err(|e| format!("{}: {e}", sessions_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("{}: {e}", sessions_dir.display()))?;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|n| n.starts_with("session-"))
        {
            session_dirs.push(path);
        }
    }
    session_dirs.sort();
    session_dirs.reverse();
    Ok(session_dirs)
}

enum SessionIngestOutcome {
    Skipped,
    Scanned,
    Oversize,
    Matched,
}

fn ingest_junie_session_dir(
    dir: &Path,
    target_project: &str,
    agg: &mut JunieTraceAggregator,
) -> Result<SessionIngestOutcome, String> {
    let summary_path = dir.join("summary.json");
    let events_path = dir.join("events.jsonl");
    if !store::path_exists_no_symlink(&summary_path)?
        || !store::path_exists_no_symlink(&events_path)?
    {
        return Ok(SessionIngestOutcome::Skipped);
    }
    let Ok(summary_raw) = store::read_bounded_utf8(&summary_path, MAX_JUNIE_SUMMARY_BYTES) else {
        return Ok(SessionIngestOutcome::Scanned);
    };
    let Ok(summary) = parse_summary(&summary_raw) else {
        return Ok(SessionIngestOutcome::Scanned);
    };
    let session_project = normalize_dir_for_match(Path::new(&summary.project_dir));
    let matches = session_project == target_project
        || session_project.starts_with(&format!("{target_project}/"))
        || session_project.starts_with(&format!("{target_project}\\"));
    if !matches {
        return Ok(SessionIngestOutcome::Scanned);
    }
    let Ok(events_raw) = store::read_bounded_utf8(&events_path, MAX_JUNIE_EVENTS_BYTES) else {
        return Ok(SessionIngestOutcome::Oversize);
    };
    agg.ingest_summary(&summary);
    agg.ingest_events(&summary.session_id, &events_raw);
    Ok(SessionIngestOutcome::Matched)
}

fn resolve_junie_target_project(paths: &WorkspacePaths, project_override: Option<&Path>) -> String {
    match project_override {
        Some(p) => normalize_dir_for_match(p),
        None => {
            let abs =
                fs::canonicalize(&paths.repo_root).unwrap_or_else(|_| paths.repo_root.clone());
            normalize_dir_for_match(&abs)
        }
    }
}

pub fn import_junie(
    paths: &WorkspacePaths,
    sessions_dir_override: Option<&Path>,
    project_override: Option<&Path>,
    max_sessions: usize,
    dry_run: bool,
) -> Result<String, String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;

    let sessions_dir = match sessions_dir_override {
        Some(p) => store::clean_non_empty_path(p)?,
        None => default_junie_sessions_dir()?,
    };
    store::ensure_non_symlink_dir(&sessions_dir)?;

    let target_project = resolve_junie_target_project(paths, project_override);

    let mut agg = JunieTraceAggregator::new();
    let (mut sessions_scanned, mut sessions_matched, mut skipped_oversize) =
        (0usize, 0usize, 0usize);

    for dir in collect_junie_session_dirs(&sessions_dir)? {
        if sessions_matched >= max_sessions {
            break;
        }
        match ingest_junie_session_dir(&dir, &target_project, &mut agg)? {
            SessionIngestOutcome::Skipped => {}
            SessionIngestOutcome::Scanned => sessions_scanned += 1,
            SessionIngestOutcome::Oversize => {
                sessions_scanned += 1;
                skipped_oversize += 1;
            }
            SessionIngestOutcome::Matched => {
                sessions_scanned += 1;
                sessions_matched += 1;
            }
        }
    }

    let report = agg.finalize(&ignore);
    let write_summary = commit_trace_proposals(paths, &ignore, &report.proposed_entries, dry_run)?;
    let mut out = format!(
        "sessions_scanned: {sessions_scanned}\nsessions_matched: {sessions_matched}\nskipped_oversize: {skipped_oversize}\n"
    );
    append_trace_report_body(&mut out, paths, &report, &write_summary);
    Ok(out)
}
