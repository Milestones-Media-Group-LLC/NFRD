//! User-controlled CLI `.nfrd/` workspace initialization and persistent learning memory
//! management (`.nfrd.ignore`, `.nfrd/memory.toml`, `.nfrd/proposed.toml`).
//! Never auto-loads from CWD for runtime commands and never reads `proposed.toml` for `prime`/`serve`.
#![forbid(unsafe_code)]

use crate::store;
use nfrd_core::WorkspaceFact;
use nfrd_core::ignore::{DEFAULT_NFRD_IGNORE, IgnoreRules, MAX_IGNORE_BYTES};
use nfrd_core::memory::{MAX_MEMORY_BYTES, MemoryEntry, MemoryStatus, MemoryStore};
use nfrd_core::workspace_config::{MAX_WORKSPACE_CONFIG_BYTES, WorkspaceConfig, WorkspaceScope};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

pub const NFRD_DIRNAME: &str = ".nfrd";
pub const NFRD_IGNORE_FILENAME: &str = ".nfrd.ignore";
pub const CONFIG_FILENAME: &str = "config.toml";
pub const MEMORY_FILENAME: &str = "memory.toml";
pub const PROPOSED_FILENAME: &str = "proposed.toml";
pub const SNAPSHOT_FILENAME: &str = "snapshot.json";
pub const STORE_DIRNAME: &str = "store";

const NFRD_GITIGNORE: &str =
    "# Local untracked NFRD runtime and quarantine state\nproposed.toml\nsnapshot.json\nstore/\n";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspacePaths {
    pub repo_root: PathBuf,
    pub nfrd_dir: PathBuf,
    pub config_path: PathBuf,
    pub memory_path: PathBuf,
    pub proposed_path: PathBuf,
    pub snapshot_path: PathBuf,
    pub store_dir: PathBuf,
}

pub fn resolve_workspace_paths(workspace: &Path) -> Result<WorkspacePaths, String> {
    let clean = store::clean_non_empty_path(workspace)?;
    if clean.is_relative()
        && !clean
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        store::ensure_relative_components_no_symlink(Path::new("."), &clean, true)?;
    } else {
        store::ensure_non_symlink_dir(&clean)?;
    }

    let (repo_root, nfrd_dir) = if clean.file_name() == Some(OsStr::new(NFRD_DIRNAME)) {
        let root = clean
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        (root, clean)
    } else {
        let nfrd_dir = clean.join(NFRD_DIRNAME);
        (clean, nfrd_dir)
    };

    store::ensure_non_symlink_dir(&repo_root)?;
    store::ensure_non_symlink_dir(&nfrd_dir)?;

    Ok(WorkspacePaths {
        config_path: nfrd_dir.join(CONFIG_FILENAME),
        memory_path: nfrd_dir.join(MEMORY_FILENAME),
        proposed_path: nfrd_dir.join(PROPOSED_FILENAME),
        snapshot_path: nfrd_dir.join(SNAPSHOT_FILENAME),
        store_dir: nfrd_dir.join(STORE_DIRNAME),
        repo_root,
        nfrd_dir,
    })
}

pub fn load_ignore_rules(repo_root: &Path) -> Result<IgnoreRules, String> {
    let clean_root = store::clean_non_empty_path(repo_root)?;
    store::ensure_non_symlink_dir(&clean_root)?;
    let ignore_path = clean_root.join(NFRD_IGNORE_FILENAME);
    if !store::path_exists_no_symlink(&ignore_path)? {
        return Ok(IgnoreRules::default());
    }
    let raw = store::read_bounded_utf8(&ignore_path, MAX_IGNORE_BYTES)?;
    IgnoreRules::parse(&raw).map_err(|e| format!("{}: {e}", ignore_path.display()))
}

fn ensure_file_if_missing(path: &Path, content: &str) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("symlink rejected: {}", path.display()));
            }
            if !meta.is_file() {
                return Err(format!("expected regular file: {}", path.display()));
            }
            Ok(false)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            store::atomic_write(path, content)?;
            Ok(true)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn init_config_file(
    config_path: &Path,
    discover: bool,
    discovered: Vec<WorkspaceScope>,
) -> Result<String, String> {
    if !store::path_exists_no_symlink(config_path)? {
        let cfg = WorkspaceConfig {
            store: Some(STORE_DIRNAME.to_string()),
            scopes: discovered,
            ..WorkspaceConfig::default()
        };
        let cfg_toml = cfg.to_toml().map_err(|e| e.to_string())?;
        store::atomic_write(config_path, &cfg_toml)?;
        return Ok(format!("created: {}", config_path.display()));
    }

    if discover {
        let raw = store::read_bounded_utf8(config_path, MAX_WORKSPACE_CONFIG_BYTES)?;
        let mut cfg =
            WorkspaceConfig::parse(&raw).map_err(|e| format!("{}: {e}", config_path.display()))?;
        if cfg.scopes.is_empty() && !discovered.is_empty() {
            let count = discovered.len();
            cfg.scopes = discovered;
            let cfg_toml = cfg.to_toml().map_err(|e| e.to_string())?;
            store::atomic_write(config_path, &cfg_toml)?;
            return Ok(format!(
                "updated: {} (scopes={count})",
                config_path.display()
            ));
        }
        return Ok(format!("existing: {}", config_path.display()));
    }

    let meta =
        fs::symlink_metadata(config_path).map_err(|e| format!("{}: {e}", config_path.display()))?;
    if !meta.is_file() {
        return Err(format!("expected regular file: {}", config_path.display()));
    }
    Ok(format!("existing: {}", config_path.display()))
}

pub fn init_workspace(dir: &Path, discover: bool) -> Result<String, String> {
    #[cfg(not(feature = "ast"))]
    if discover {
        return Err("init --discover requires the ast feature".into());
    }

    let paths = resolve_workspace_paths(dir)?;
    store::ensure_non_symlink_dir_creating(&paths.repo_root)?;
    store::ensure_non_symlink_dir_creating(&paths.nfrd_dir)?;

    let ignore_path = paths.repo_root.join(NFRD_IGNORE_FILENAME);
    let ignore_created = ensure_file_if_missing(&ignore_path, DEFAULT_NFRD_IGNORE)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;

    let gitignore_path = paths.nfrd_dir.join(".gitignore");
    let gitignore_created = ensure_file_if_missing(&gitignore_path, NFRD_GITIGNORE)?;

    #[cfg(feature = "ast")]
    let discovered = if discover {
        crate::workspace_cli::discover_workspace_scopes(&paths.repo_root)?
    } else {
        Vec::new()
    };
    #[cfg(not(feature = "ast"))]
    let discovered = Vec::new();

    let config_line = init_config_file(&paths.config_path, discover, discovered)?;

    let mem_toml = MemoryStore::default()
        .to_toml(&ignore, &[MemoryStatus::Verified, MemoryStatus::Stale])
        .map_err(|e| e.to_string())?;
    let memory_created = ensure_file_if_missing(&paths.memory_path, &mem_toml)?;

    let mut out = format!("initialized: {}\n", paths.nfrd_dir.display());
    for (created, path) in [
        (ignore_created, ignore_path),
        (gitignore_created, gitignore_path),
    ] {
        let state = if created { "created" } else { "existing" };
        let _ = writeln!(out, "{state}: {}", path.display());
    }
    let _ = writeln!(out, "{config_line}");
    let mem_state = if memory_created {
        "created"
    } else {
        "existing"
    };
    let _ = writeln!(out, "{mem_state}: {}", paths.memory_path.display());
    Ok(out)
}

fn load_memory_store_file(
    path: &Path,
    ignore: &IgnoreRules,
    allowed_statuses: &[MemoryStatus],
) -> Result<MemoryStore, String> {
    if !store::path_exists_no_symlink(path)? {
        return Ok(MemoryStore::default());
    }
    let raw = store::read_bounded_utf8(path, MAX_MEMORY_BYTES)?;
    MemoryStore::parse(&raw, ignore, allowed_statuses)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub fn load_verified_memory_store(
    paths: &WorkspacePaths,
) -> Result<(MemoryStore, IgnoreRules), String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let memory = load_memory_store_file(
        &paths.memory_path,
        &ignore,
        &[MemoryStatus::Verified, MemoryStatus::Stale],
    )?;
    Ok((memory, ignore))
}

pub fn load_verified_memory_facts(paths: &WorkspacePaths) -> Result<Vec<WorkspaceFact>, String> {
    Ok(load_verified_memory_store(paths)?.0.verified_facts())
}

pub fn propose(paths: &WorkspacePaths, entry: MemoryEntry) -> Result<String, String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir_creating(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let mut proposed =
        load_memory_store_file(&paths.proposed_path, &ignore, &[MemoryStatus::Proposed])?;
    let id = entry.id.clone();
    proposed
        .propose(entry, &ignore)
        .map_err(|e| e.to_string())?;
    let rendered = proposed
        .to_toml(&ignore, &[MemoryStatus::Proposed])
        .map_err(|e| e.to_string())?;
    store::atomic_write(&paths.proposed_path, &rendered)?;
    Ok(format!(
        "proposed: {id}\npath: {}\n",
        paths.proposed_path.display()
    ))
}

fn escape_tsv(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn append_memory_rows(out: &mut String, store_label: &str, entries: &[MemoryEntry]) {
    let mut sorted: Vec<&MemoryEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    for entry in sorted {
        let source_path = entry
            .anchor
            .as_ref()
            .map_or("-", |a| a.source_path.as_str());
        let _ = writeln!(
            out,
            "{store_label}\t{}\t{}\t{}\t{}\t{}",
            escape_tsv(&entry.id),
            entry.kind.as_str(),
            entry.status.as_str(),
            escape_tsv(source_path),
            escape_tsv(&entry.summary),
        );
    }
}

pub fn list(
    paths: &WorkspacePaths,
    include_proposed: bool,
    only_proposed: bool,
) -> Result<String, String> {
    let (verified, ignore) = load_verified_memory_store(paths)?;
    let mut out = String::from("store\tid\tkind\tstatus\tsource_path\tsummary\n");
    if !only_proposed {
        append_memory_rows(&mut out, "memory", &verified.entries);
    }
    if include_proposed || only_proposed {
        let proposed =
            load_memory_store_file(&paths.proposed_path, &ignore, &[MemoryStatus::Proposed])?;
        append_memory_rows(&mut out, "proposed", &proposed.entries);
    }
    Ok(out)
}

pub fn promote(paths: &WorkspacePaths, id: &str) -> Result<String, String> {
    let (mut verified, ignore) = load_verified_memory_store(paths)?;
    let mut proposed =
        load_memory_store_file(&paths.proposed_path, &ignore, &[MemoryStatus::Proposed])?;
    let promoted = MemoryStore::promote(&mut proposed, &mut verified, id, &ignore)
        .map_err(|e| e.to_string())?;
    let verified_toml = verified
        .to_toml(&ignore, &[MemoryStatus::Verified, MemoryStatus::Stale])
        .map_err(|e| e.to_string())?;
    let proposed_toml = proposed
        .to_toml(&ignore, &[MemoryStatus::Proposed])
        .map_err(|e| e.to_string())?;
    store::ensure_non_symlink_dir_creating(&paths.nfrd_dir)?;
    store::atomic_write(&paths.memory_path, &verified_toml)?;
    store::atomic_write(&paths.proposed_path, &proposed_toml)?;
    Ok(format!(
        "promoted: {}\nstatus: {}\n",
        promoted.id,
        promoted.status.as_str()
    ))
}

pub fn reject(paths: &WorkspacePaths, id: &str) -> Result<String, String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    let mut proposed =
        load_memory_store_file(&paths.proposed_path, &ignore, &[MemoryStatus::Proposed])?;
    let rejected = proposed.reject(id).map_err(|e| e.to_string())?;
    let proposed_toml = proposed
        .to_toml(&ignore, &[MemoryStatus::Proposed])
        .map_err(|e| e.to_string())?;
    store::atomic_write(&paths.proposed_path, &proposed_toml)?;
    Ok(format!("rejected: {}\n", rejected.id))
}

#[cfg(feature = "ast")]
pub fn check(
    paths: &WorkspacePaths,
    snapshot_override: Option<&Path>,
    write: bool,
) -> Result<String, String> {
    let snap_path = match snapshot_override {
        Some(p) => store::clean_non_empty_path(p)?,
        None => paths.snapshot_path.clone(),
    };
    let snapshot = crate::workspace_cli::load_snapshot(&snap_path)?;
    let (mut memory, ignore) = load_verified_memory_store(paths)?;
    let report = memory.check_staleness(&snapshot, write);
    if write && !report.stale.is_empty() {
        let mem_toml = memory
            .to_toml(&ignore, &[MemoryStatus::Verified, MemoryStatus::Stale])
            .map_err(|e| e.to_string())?;
        store::atomic_write(&paths.memory_path, &mem_toml)?;
    }
    let mut out = format!(
        "checked: {}\nfresh: {}\nstale: {}\n",
        report.checked,
        report.fresh,
        report.stale.len()
    );
    if !report.stale.is_empty() {
        out.push_str("id\treason\n");
        for item in &report.stale {
            let _ = writeln!(out, "{}\t{}", escape_tsv(&item.id), item.reason);
        }
    }
    Ok(out)
}

#[cfg(not(feature = "ast"))]
pub fn check(
    _paths: &WorkspacePaths,
    _snapshot_override: Option<&Path>,
    _write: bool,
) -> Result<String, String> {
    Err("memory check requires the ast feature".into())
}

pub fn prune(paths: &WorkspacePaths, prune_proposed: bool) -> Result<String, String> {
    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;
    if prune_proposed {
        if !store::path_exists_no_symlink(&paths.proposed_path)? {
            return Ok("pruned_proposed: 0\n".into());
        }
        let mut proposed =
            load_memory_store_file(&paths.proposed_path, &ignore, &[MemoryStatus::Proposed])?;
        let removed = proposed.entries.len();
        if removed > 0 {
            proposed.entries.clear();
            let rendered = proposed
                .to_toml(&ignore, &[MemoryStatus::Proposed])
                .map_err(|e| e.to_string())?;
            store::atomic_write(&paths.proposed_path, &rendered)?;
        }
        return Ok(format!("pruned_proposed: {removed}\n"));
    }

    if !store::path_exists_no_symlink(&paths.memory_path)? {
        return Ok("pruned_stale: 0\n".into());
    }
    let mut memory = load_memory_store_file(
        &paths.memory_path,
        &ignore,
        &[MemoryStatus::Verified, MemoryStatus::Stale],
    )?;
    let removed = memory.prune_stale();
    if removed > 0 {
        let rendered = memory
            .to_toml(&ignore, &[MemoryStatus::Verified, MemoryStatus::Stale])
            .map_err(|e| e.to_string())?;
        store::atomic_write(&paths.memory_path, &rendered)?;
    }
    Ok(format!("pruned_stale: {removed}\n"))
}

fn default_junie_sessions_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "cannot locate home directory; pass --sessions-dir explicitly".to_string())?;
    Ok(PathBuf::from(home).join(".junie").join("sessions"))
}

fn normalize_dir_for_match(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.trim_end_matches(['/', '\\']).to_string()
}

pub fn import_junie(
    paths: &WorkspacePaths,
    sessions_dir_override: Option<&Path>,
    project_override: Option<&Path>,
    max_sessions: usize,
    dry_run: bool,
) -> Result<String, String> {
    use nfrd_core::junie::{
        JunieTraceAggregator, MAX_JUNIE_EVENTS_BYTES, MAX_JUNIE_SUMMARY_BYTES, parse_summary,
    };

    store::ensure_non_symlink_dir(&paths.repo_root)?;
    store::ensure_non_symlink_dir(&paths.nfrd_dir)?;
    let ignore = load_ignore_rules(&paths.repo_root)?;

    let sessions_dir = match sessions_dir_override {
        Some(p) => store::clean_non_empty_path(p)?,
        None => default_junie_sessions_dir()?,
    };
    store::ensure_non_symlink_dir(&sessions_dir)?;

    let target_project = match project_override {
        Some(p) => normalize_dir_for_match(p),
        None => {
            let abs = fs::canonicalize(&paths.repo_root)
                .unwrap_or_else(|_| paths.repo_root.clone());
            normalize_dir_for_match(&abs)
        }
    };

    let mut session_dirs: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&sessions_dir).map_err(|e| format!("{}: {e}", sessions_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("{}: {e}", sessions_dir.display()))?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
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

    let mut agg = JunieTraceAggregator::new();
    let mut sessions_scanned = 0usize;
    let mut sessions_matched = 0usize;
    let mut skipped_oversize = 0usize;

    for dir in session_dirs {
        if sessions_matched >= max_sessions {
            break;
        }
        let summary_path = dir.join("summary.json");
        let events_path = dir.join("events.jsonl");
        if !store::path_exists_no_symlink(&summary_path)?
            || !store::path_exists_no_symlink(&events_path)?
        {
            continue;
        }
        sessions_scanned += 1;
        let summary_raw = match store::read_bounded_utf8(&summary_path, MAX_JUNIE_SUMMARY_BYTES) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let summary = match parse_summary(&summary_raw) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let session_project = normalize_dir_for_match(Path::new(&summary.project_dir));
        let matches = session_project == target_project
            || session_project.starts_with(&format!("{target_project}/"))
            || session_project.starts_with(&format!("{target_project}\\"));
        if !matches {
            continue;
        }
        let events_raw = match store::read_bounded_utf8(&events_path, MAX_JUNIE_EVENTS_BYTES) {
            Ok(s) => s,
            Err(_) => {
                skipped_oversize += 1;
                continue;
            }
        };
        sessions_matched += 1;
        agg.ingest_summary(&summary);
        agg.ingest_events(&summary.session_id, &events_raw);
    }

    let report = agg.finalize(&ignore);
    let mut added = 0usize;
    let mut duplicates = 0usize;

    if !dry_run && !report.proposed_entries.is_empty() {
        let mut proposed =
            load_memory_store_file(&paths.proposed_path, &ignore, &[MemoryStatus::Proposed])?;
        let existing_ids: std::collections::BTreeSet<String> = proposed
            .entries
            .iter()
            .map(|e| e.id.clone())
            .collect();
        for entry in &report.proposed_entries {
            if existing_ids.contains(&entry.id) {
                duplicates += 1;
                continue;
            }
            if proposed.propose(entry.clone(), &ignore).is_ok() {
                added += 1;
            }
        }
        if added > 0 {
            let rendered = proposed
                .to_toml(&ignore, &[MemoryStatus::Proposed])
                .map_err(|e| e.to_string())?;
            store::atomic_write(&paths.proposed_path, &rendered)?;
        }
    }

    let mut out = format!(
        "sessions_scanned: {sessions_scanned}\n\
         sessions_matched: {sessions_matched}\n\
         skipped_oversize: {skipped_oversize}\n\
         malformed_lines: {}\n\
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
    if dry_run {
        let _ = writeln!(out, "mode: dry-run (proposed.toml unchanged)");
    } else {
        let _ = writeln!(
            out,
            "proposed_added: {added}\nproposed_duplicates: {duplicates}\npath: {}",
            paths.proposed_path.display()
        );
    }
    if !report.proposed_entries.is_empty() {
        out.push_str("id\tkind\tsummary\tcommand_hint\n");
        for entry in &report.proposed_entries {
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
    Ok(out)
}
