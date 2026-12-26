//! CLI orchestration for multi-harness trace reporting, redacted friction dossiers,
//! and opt-in `nfrd-llm` distillation into quarantined `.nfrd/proposed.toml`.
#![forbid(unsafe_code)]

use crate::memory_cli::{WorkspacePaths, load_ignore_rules};
use crate::store;
use crate::trace_cli::commit_trace_proposals;
#[cfg(feature = "assist")]
use nfrd_core::memory::{MemoryAnchor, MemoryEntry, MemoryKind, MemoryStatus, validate_entry};
use nfrd_core::trace::{
    TraceAggregator, TraceFormat, build_friction_dossier, ingest_formatted_jsonl,
    sanitize_source_slug, unused_tool_suggestions,
};
use std::fmt::Write as _;

const MAX_DOSSIER_BYTES: usize = 16 * 1024;

fn scan_ignore_hints(
    dir: &std::path::Path,
    depth: usize,
    visited: &mut usize,
    flags: &mut [bool; 5],
) {
    const MAX_DEPTH: usize = 4;
    const MAX_DIRS: usize = 256;
    if depth > MAX_DEPTH || *visited >= MAX_DIRS {
        return;
    }
    *visited += 1;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if nfrd_core::ignore::is_hardcoded_ignored_dir(name_str) {
                continue;
            }
            if name_str == "__fixtures__" {
                flags[0] = true;
            } else if name_str == "testdata" {
                flags[1] = true;
            } else {
                scan_ignore_hints(&path, depth + 1, visited, flags);
            }
        } else if meta.is_file() {
            flags[2] |= name_str.ends_with(".g.dart");
            flags[3] |= name_str.ends_with(".freezed.dart");
            flags[4] |= name_str.contains(".pb.");
        }
    }
}

pub(crate) fn build_discovered_ignore(repo_root: &std::path::Path) -> String {
    const HINTS: [&str; 5] = [
        "**/__fixtures__/",
        "**/testdata/",
        "**/*.g.dart",
        "**/*.freezed.dart",
        "**/*.pb.*",
    ];
    let mut flags = [false; 5];
    let mut visited = 0usize;
    scan_ignore_hints(repo_root, 0, &mut visited, &mut flags);
    let mut out = nfrd_core::ignore::DEFAULT_NFRD_IGNORE.to_string();
    for (present, rule) in flags.into_iter().zip(HINTS) {
        if present {
            let _ = writeln!(out, "{rule}");
        }
    }
    out
}

pub fn import_trace_formatted(
    paths: &WorkspacePaths,
    source: &str,
    format: TraceFormat,
    raw: &str,
    dry_run: bool,
) -> Result<String, String> {
    if matches!(format, TraceFormat::Ndjson) {
        return crate::trace_cli::import_trace(paths, source, raw, dry_run);
    }
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let slug = sanitize_source_slug(source)?;
    let mut agg = TraceAggregator::new(slug.clone(), format.slug());
    ingest_formatted_jsonl(&mut agg, format, raw);
    let report = agg.finalize(&ignore);
    let mut out = format!(
        "format: {}\nsessions_ingested: {}\n",
        format.slug(),
        report.stats.sessions_ingested
    );
    let added = commit_trace_proposals(paths, &ignore, &report.proposed_entries, dry_run)?.added;
    let _ = writeln!(
        out,
        "candidates: {}\nproposed_added: {added}",
        report.proposed_entries.len()
    );
    Ok(out)
}

pub fn trace_report(
    paths: &WorkspacePaths,
    format: TraceFormat,
    raw: &str,
    min_sessions: usize,
) -> Result<String, String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let mut agg = TraceAggregator::new("report", format.slug());
    ingest_formatted_jsonl(&mut agg, format, raw);
    let known_tools = [
        "prime", "search", "links", "get", "resolve", "run", "scan", "extract", "status",
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    let unused = unused_tool_suggestions(&agg, &known_tools, min_sessions);
    let report = agg.finalize(&ignore);
    let mut out = format!(
        "format: {}\nsessions_ingested: {}\nterminal_completed: {}\nterminal_failed: {}\ntokens_input: {}\ntokens_output: {}\ncost_usd: {:.4}\n",
        format.slug(),
        report.stats.sessions_ingested,
        report.stats.terminal_completed,
        report.stats.terminal_failed,
        report.stats.total_input_tokens,
        report.stats.total_output_tokens,
        report.stats.total_cost_usd
    );
    if !unused.is_empty() {
        let _ = writeln!(out, "unused_tool_exclude_hints: {}", unused.join(","));
    }
    Ok(out)
}

pub fn assist_dossier(
    paths: &WorkspacePaths,
    format: TraceFormat,
    raw: &str,
    min_sessions: usize,
) -> Result<String, String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let mut agg = TraceAggregator::new("dossier", format.slug());
    ingest_formatted_jsonl(&mut agg, format, raw);
    match build_friction_dossier(&agg, &ignore, min_sessions, MAX_DOSSIER_BYTES) {
        Some(json) => Ok(format!("{json}\n")),
        None => Ok("status: below_friction_threshold\n".to_string()),
    }
}

#[cfg(feature = "assist")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DistillEntry {
    id: String,
    kind: MemoryKind,
    summary: String,
    #[serde(default)]
    command_hint: Option<String>,
    #[serde(default)]
    anchor: Option<MemoryAnchor>,
    #[serde(default)]
    #[allow(dead_code)]
    status: Option<MemoryStatus>,
    #[serde(default)]
    #[allow(dead_code)]
    ruleset_version: Option<String>,
}

#[cfg(feature = "assist")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DistillResponse {
    entries: Vec<DistillEntry>,
}

#[cfg(feature = "assist")]
fn resolve_routes_file(
    paths: &WorkspacePaths,
    routes_path: Option<&std::path::Path>,
) -> Result<std::path::PathBuf, String> {
    if let Some(explicit) = routes_path {
        return Ok(explicit.to_path_buf());
    }
    if store::path_exists_no_symlink(&paths.config_path)? {
        let raw = store::read_bounded_utf8(
            &paths.config_path,
            nfrd_core::workspace_config::MAX_WORKSPACE_CONFIG_BYTES,
        )?;
        let cfg = nfrd_core::workspace_config::WorkspaceConfig::parse(&raw)
            .map_err(|e| format!("{}: {e}", paths.config_path.display()))?;
        if let Some(rel) = cfg.llm_routes {
            return Ok(paths.repo_root.join(rel));
        }
    }
    Ok(paths.nfrd_dir.join("llm-routes.toml"))
}

#[cfg(feature = "assist")]
struct DistillCommitSummary {
    candidates_valid: usize,
    added: usize,
    rejected: usize,
    ungrounded_hints_stripped: usize,
    preview_entries: Vec<MemoryEntry>,
}

#[cfg(feature = "assist")]
fn validate_and_commit_proposals(
    paths: &WorkspacePaths,
    ignore: &nfrd_core::ignore::IgnoreRules,
    observed_safe_cmds: &std::collections::BTreeSet<String>,
    raw_json: &str,
    dry_run: bool,
) -> Result<DistillCommitSummary, String> {
    let parsed: DistillResponse = serde_json::from_str(raw_json)
        .map_err(|e| format!("assist returned invalid proposal JSON: {e}"))?;
    let mut valid = Vec::new();
    let mut rejected = 0usize;
    let mut ungrounded_hints_stripped = 0usize;
    for item in parsed.entries {
        let grounded_hint = match item.command_hint {
            Some(cmd) => {
                let norm = nfrd_core::trace::normalize_command(&cmd);
                match norm {
                    Some(c) if observed_safe_cmds.contains(&c) => Some(c),
                    _ => {
                        ungrounded_hints_stripped += 1;
                        None
                    }
                }
            }
            None => None,
        };
        let entry = MemoryEntry {
            id: item.id,
            kind: item.kind,
            summary: item.summary,
            command_hint: grounded_hint,
            anchor: item.anchor,
            status: MemoryStatus::Proposed,
            ruleset_version: nfrd_core::security::RULESET_VERSION.to_string(),
        };
        if validate_entry(&entry, ignore, &[MemoryStatus::Proposed]).is_ok() {
            valid.push(entry);
        } else {
            rejected += 1;
        }
    }
    let added = commit_trace_proposals(paths, ignore, &valid, dry_run)?.added;
    Ok(DistillCommitSummary {
        candidates_valid: valid.len(),
        added,
        rejected,
        ungrounded_hints_stripped,
        preview_entries: if dry_run { valid } else { Vec::new() },
    })
}

#[cfg(feature = "assist")]
fn render_distill_summary(
    provider_id: &str,
    assist_tokens: u64,
    summary: &DistillCommitSummary,
) -> String {
    let mut out = format!(
        "status: assisted\nprovider: {provider_id}\nassist_tokens: {assist_tokens}\ncandidates_valid: {}\nproposed_added: {}\nrejected_security: {}\nungrounded_hints_stripped: {}\n",
        summary.candidates_valid,
        summary.added,
        summary.rejected,
        summary.ungrounded_hints_stripped
    );
    if !summary.preview_entries.is_empty() {
        out.push_str("id\tkind\tsummary\tcommand_hint\n");
        for entry in &summary.preview_entries {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}",
                crate::memory_cli::escape_tsv(&entry.id),
                entry.kind.as_str(),
                crate::memory_cli::escape_tsv(&entry.summary),
                crate::memory_cli::escape_tsv(entry.command_hint.as_deref().unwrap_or("-")),
            );
        }
    }
    out
}

#[cfg(feature = "assist")]
fn load_route_directory(
    paths: &WorkspacePaths,
    routes_path: Option<&std::path::Path>,
) -> Result<nfrd_llm::RouteDirectory, String> {
    let routes_file = resolve_routes_file(paths, routes_path)?;
    let routes_raw = store::read_bounded_utf8(&routes_file, nfrd_llm::MAX_ROUTE_CONFIG_BYTES)?;
    let routes_cfg =
        nfrd_llm::LlmRoutesConfig::parse_toml(&routes_raw).map_err(|e| e.to_string())?;
    nfrd_llm::RouteDirectory::from_config(&routes_cfg).map_err(|e| e.to_string())
}

#[cfg(feature = "assist")]
struct DistillCommitCtx<'a> {
    paths: &'a WorkspacePaths,
    ignore: &'a nfrd_core::ignore::IgnoreRules,
    observed_safe_cmds: &'a std::collections::BTreeSet<String>,
    dossier: &'a str,
    fallback_mode: nfrd_llm::FallbackMode,
    dry_run: bool,
}

#[cfg(feature = "assist")]
fn finish_distill_outcome(
    outcome: nfrd_llm::AssistOutcome,
    ctx: &DistillCommitCtx<'_>,
) -> Result<String, String> {
    use nfrd_llm::{AssistOutcome, FallbackMode};
    match outcome {
        AssistOutcome::Disabled => Ok("status: assist_disabled\n".to_string()),
        AssistOutcome::Denied(reason) => Ok(format!("status: assist_denied ({reason:?})\n")),
        AssistOutcome::DossierOnly(text) => Ok(format!("status: dossier_only\n{text}\n")),
        AssistOutcome::Assisted {
            provider_id,
            raw_json,
            input_tokens,
            output_tokens,
        } => match validate_and_commit_proposals(
            ctx.paths,
            ctx.ignore,
            ctx.observed_safe_cmds,
            &raw_json,
            ctx.dry_run,
        ) {
            Ok(summary) => Ok(render_distill_summary(
                &provider_id,
                input_tokens.saturating_add(output_tokens),
                &summary,
            )),
            Err(err) if ctx.fallback_mode == FallbackMode::DossierOnly => Ok(format!(
                "status: dossier_only\nprovider: {provider_id}\nfallback_reason: {err}\n{}\n",
                ctx.dossier
            )),
            Err(err) => Err(err),
        },
    }
}

#[cfg(feature = "assist")]
pub fn distill_proposals(
    paths: &WorkspacePaths,
    format: TraceFormat,
    raw: &str,
    routes_path: Option<&std::path::Path>,
    dry_run: bool,
) -> Result<String, String> {
    use nfrd_llm::{AssistRequest, DataClass, DriverBackend, FallbackMode, LlmRouter};
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let directory = load_route_directory(paths, routes_path)?;
    let budget = directory
        .route_budget("nfrd", "nfrd.fact_distill")
        .unwrap_or_default();
    let fallback_mode = directory
        .route_fallback_mode("nfrd", "nfrd.fact_distill")
        .unwrap_or(FallbackMode::Off);
    let mut agg = TraceAggregator::new("distill", format.slug());
    ingest_formatted_jsonl(&mut agg, format, raw);
    let min_sessions = budget.friction_session_threshold.max(1) as usize;
    let Some(dossier) = build_friction_dossier(&agg, &ignore, min_sessions, MAX_DOSSIER_BYTES)
    else {
        return Ok("status: below_friction_threshold\n".to_string());
    };
    let observed_safe_cmds = agg.observed_safe_commands(&ignore);
    let stats = agg.stats();
    let router = LlmRouter::new(directory, DriverBackend::Live);
    router.set_session_tokens(
        stats
            .total_input_tokens
            .saturating_add(stats.total_output_tokens),
    );
    let req = AssistRequest {
        service: "nfrd",
        capability: "nfrd.fact_distill",
        classification: DataClass::Internal,
        dossier_json: &dossier,
        output_schema_id: "urn:nfrd:schema:v1:memory",
        max_output_tokens: (budget.max_tokens_per_call as usize).min(1024),
    };
    let outcome = router.invoke(&req).map_err(|e| e.to_string())?;
    let ctx = DistillCommitCtx {
        paths,
        ignore: &ignore,
        observed_safe_cmds: &observed_safe_cmds,
        dossier: &dossier,
        fallback_mode,
        dry_run,
    };
    finish_distill_outcome(outcome, &ctx)
}
