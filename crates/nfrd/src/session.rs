use crate::cli_args::{Cli, Command};
use crate::cli_io::read_bounded_cli_bytes;
use crate::cli_subcommands::MemoryCmd;
use crate::{memory_cli, store};
use nfrd_core::trace::MAX_TRACE_EVENTS_BYTES;
use nfrd_core::workspace_config::{MAX_WORKSPACE_CONFIG_BYTES, WorkspaceConfig};
use std::path::{Path, PathBuf};

pub(crate) fn clean_optional_store(explicit: Option<&PathBuf>) -> Result<Option<PathBuf>, String> {
    explicit.map(|p| store::clean_non_empty_path(p)).transpose()
}

pub(crate) fn default_store_dir(explicit: Option<&PathBuf>) -> Result<PathBuf, String> {
    match clean_optional_store(explicit)? {
        Some(p) => Ok(p),
        None => Ok(PathBuf::from(".nfrd/store")),
    }
}

pub(crate) struct LoadedWorkspaceConfig {
    pub(crate) config: WorkspaceConfig,
    pub(crate) resolved_store: Option<PathBuf>,
    pub(crate) repo_root: PathBuf,
}

fn validate_config_parent(clean_cfg: &Path) -> Result<&Path, String> {
    let cfg_base = clean_cfg
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if cfg_base != Path::new(".") {
        if clean_cfg.is_relative()
            && !cfg_base
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            store::ensure_relative_components_no_symlink(Path::new("."), cfg_base, true)?;
        } else {
            store::ensure_non_symlink_dir(cfg_base)?;
        }
    }
    Ok(cfg_base)
}

fn resolve_config_store(
    cfg_base: &Path,
    cfg_store: Option<&str>,
    cli_store: Option<&PathBuf>,
) -> Result<Option<PathBuf>, String> {
    if let Some(cfg_store) = cfg_store {
        let store_path = Path::new(cfg_store);
        if store_path.has_root() && !store_path.is_absolute() {
            return Err(format!(
                "ambiguous root-relative store path rejected: {cfg_store}"
            ));
        }
        if store_path.is_relative() {
            store::ensure_relative_components_no_symlink(cfg_base, store_path, true)?;
        }
    }
    if let Some(s) = cli_store {
        return Ok(Some(store::clean_non_empty_path(s)?));
    }
    let Some(cfg_store) = cfg_store else {
        return Ok(None);
    };
    let store_path = Path::new(cfg_store);
    let joined = if store_path.is_absolute() {
        store_path.to_path_buf()
    } else if cfg_base == Path::new(".") {
        Path::new(".").join(store_path)
    } else {
        cfg_base.join(store_path)
    };
    Ok(Some(store::clean_non_empty_path(&joined)?))
}

pub(crate) fn load_workspace_config(
    config_path: &Path,
    cli_store: Option<&PathBuf>,
) -> Result<LoadedWorkspaceConfig, String> {
    let clean_cfg = store::clean_non_empty_path(config_path)?;
    let cfg_base = validate_config_parent(&clean_cfg)?;

    let repo_root = if cfg_base.file_name() == Some(std::ffi::OsStr::new(memory_cli::NFRD_DIRNAME))
    {
        cfg_base
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        cfg_base.to_path_buf()
    };

    let raw = store::read_bounded_utf8(&clean_cfg, MAX_WORKSPACE_CONFIG_BYTES)?;
    let config =
        WorkspaceConfig::parse(&raw).map_err(|e| format!("{}: {e}", clean_cfg.display()))?;
    let resolved_store = resolve_config_store(cfg_base, config.store.as_deref(), cli_store)?;

    Ok(LoadedWorkspaceConfig {
        config,
        resolved_store,
        repo_root,
    })
}

pub(crate) fn merge_enable(cfg: Option<&WorkspaceConfig>, cli_enable: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in cfg
        .into_iter()
        .flat_map(|c| c.enable.iter())
        .chain(cli_enable.iter())
    {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

pub(crate) fn looks_like_explicit_local_path(target: &str) -> bool {
    target.is_empty()
        || target == "."
        || target == ".."
        || target.contains('/')
        || target.contains('\\')
        || target.ends_with(".toml")
        || target.ends_with(".tar")
}

pub(crate) struct SessionContext {
    pub(crate) loaded_cfg: Option<LoadedWorkspaceConfig>,
    pub(crate) resolved_store: Option<PathBuf>,
    pub(crate) verified_memory_count: Option<usize>,
    pub(crate) facts: Vec<nfrd_core::WorkspaceFact>,
    #[cfg(feature = "ast")]
    pub(crate) ws_paths: Option<memory_cli::WorkspacePaths>,
}

fn merge_facts(
    cfg_facts: Vec<nfrd_core::WorkspaceFact>,
    mem_facts: Vec<nfrd_core::WorkspaceFact>,
) -> Result<Vec<nfrd_core::WorkspaceFact>, nfrd_core::Error> {
    let mut merged = Vec::new();
    for fact in cfg_facts.into_iter().chain(mem_facts) {
        if merged
            .iter()
            .any(|existing: &nfrd_core::WorkspaceFact| existing.id == fact.id)
        {
            continue;
        }
        if merged.len() >= nfrd_core::economy::MAX_WORKSPACE_FACTS {
            return Err(nfrd_core::Error::InputLimit);
        }
        merged.push(fact);
    }
    Ok(merged)
}

pub(crate) fn handle_init_or_memory(
    cli: &Cli,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match &cli.command {
        Command::Init { dir, discover } => {
            let target = match cli.workspace.as_deref() {
                Some(ws) if dir == Path::new(".") => ws,
                Some(_) => {
                    return Err(
                        "pass either directory argument or --workspace with init, not both".into(),
                    );
                }
                None => dir.as_path(),
            };
            Ok(Some(memory_cli::init_workspace(target, *discover)?))
        }
        Command::Memory { action } => {
            let ws = cli.workspace.as_deref().unwrap_or_else(|| Path::new("."));
            let clean_ws = store::clean_non_empty_path(ws)?;
            store::ensure_existing_non_symlink_dir(&clean_ws)?;
            let paths = memory_cli::resolve_workspace_paths(&clean_ws)?;
            Ok(Some(run_memory_action(&paths, action)?))
        }
        _ => Ok(None),
    }
}

fn build_memory_anchor(
    source_path: Option<&String>,
    symbol_id: Option<&String>,
    file_sha256: Option<&String>,
) -> Result<Option<nfrd_core::memory::MemoryAnchor>, Box<dyn std::error::Error>> {
    match source_path {
        Some(path) => Ok(Some(nfrd_core::memory::MemoryAnchor {
            source_path: path.clone(),
            symbol_id: symbol_id.cloned(),
            file_sha256: file_sha256.cloned(),
        })),
        None if symbol_id.is_some() || file_sha256.is_some() => {
            Err("--symbol-id and --file-sha256 require --source-path".into())
        }
        None => Ok(None),
    }
}

fn run_import_trace(
    paths: &memory_cli::WorkspacePaths,
    file: Option<&Path>,
    source: &str,
    format: nfrd_core::trace::TraceFormat,
    dry_run: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(file, MAX_TRACE_EVENTS_BYTES)?;
    if bytes.len() > MAX_TRACE_EVENTS_BYTES {
        return Err(format!("trace input exceeds {MAX_TRACE_EVENTS_BYTES} byte limit").into());
    }
    let text = String::from_utf8(bytes)?;
    Ok(crate::assist_cli::import_trace_formatted(
        paths, source, format, &text, dry_run,
    )?)
}

fn read_trace_text(file: Option<&Path>) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(file, MAX_TRACE_EVENTS_BYTES)?;
    if bytes.len() > MAX_TRACE_EVENTS_BYTES {
        return Err(format!("trace input exceeds {MAX_TRACE_EVENTS_BYTES} byte limit").into());
    }
    Ok(String::from_utf8(bytes)?)
}

fn run_memory_trace_action(
    paths: &memory_cli::WorkspacePaths,
    action: &MemoryCmd,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let out = match action {
        MemoryCmd::ImportJunie {
            sessions_dir,
            project,
            max_sessions,
            dry_run,
        } => crate::trace_cli::import_junie(
            paths,
            sessions_dir.as_deref(),
            project.as_deref(),
            *max_sessions,
            *dry_run,
        )?,
        MemoryCmd::ImportTrace {
            file,
            source,
            format,
            dry_run,
        } => run_import_trace(paths, file.as_deref(), source, (*format).into(), *dry_run)?,
        MemoryCmd::TraceReport {
            file,
            format,
            min_sessions,
        } => crate::assist_cli::trace_report(
            paths,
            (*format).into(),
            &read_trace_text(file.as_deref())?,
            *min_sessions,
        )?,
        MemoryCmd::AssistDossier {
            file,
            format,
            min_sessions,
        } => crate::assist_cli::assist_dossier(
            paths,
            (*format).into(),
            &read_trace_text(file.as_deref())?,
            *min_sessions,
        )?,
        #[cfg(feature = "assist")]
        MemoryCmd::Distill {
            file,
            format,
            routes,
            dry_run,
        } => crate::assist_cli::distill_proposals(
            paths,
            (*format).into(),
            &read_trace_text(file.as_deref())?,
            routes.as_deref(),
            *dry_run,
        )?,
        _ => return Ok(None),
    };
    Ok(Some(out))
}

fn run_memory_action(
    paths: &memory_cli::WorkspacePaths,
    action: &MemoryCmd,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(out) = run_memory_trace_action(paths, action)? {
        return Ok(out);
    }
    let out = match action {
        MemoryCmd::Propose {
            id,
            kind,
            summary,
            command_hint,
            source_path,
            symbol_id,
            file_sha256,
        } => {
            let anchor = build_memory_anchor(
                source_path.as_ref(),
                symbol_id.as_ref(),
                file_sha256.as_ref(),
            )?;
            let entry = nfrd_core::memory::MemoryEntry {
                id: id.clone(),
                kind: (*kind).into(),
                summary: summary.clone(),
                command_hint: command_hint.clone(),
                anchor,
                status: nfrd_core::memory::MemoryStatus::Proposed,
                ruleset_version: nfrd_core::security::RULESET_VERSION.to_string(),
            };
            memory_cli::propose(paths, entry)?
        }
        MemoryCmd::List { proposed, all } => memory_cli::list(paths, *all, *proposed)?,
        MemoryCmd::Promote { id } => memory_cli::promote(paths, id)?,
        MemoryCmd::Reject { id } => memory_cli::reject(paths, id)?,
        MemoryCmd::Check { snapshot, write } => {
            memory_cli::check(paths, snapshot.as_deref(), *write)?
        }
        MemoryCmd::Prune { proposed } => memory_cli::prune(paths, *proposed)?,
        _ => unreachable!(),
    };
    Ok(out)
}

pub(crate) fn resolve_session_context(
    cli: &Cli,
) -> Result<SessionContext, Box<dyn std::error::Error>> {
    let ws_paths = if let Some(ws) = cli.workspace.as_deref() {
        let clean_ws = store::clean_non_empty_path(ws)?;
        store::ensure_existing_non_symlink_dir(&clean_ws)?;
        let paths = memory_cli::resolve_workspace_paths(&clean_ws)?;
        store::ensure_existing_non_symlink_dir(&paths.repo_root)?;
        Some(paths)
    } else {
        None
    };

    let loaded_cfg = if let Some(cfg_path) = cli.config.as_ref() {
        Some(load_workspace_config(cfg_path, cli.store.as_ref())?)
    } else if let Some(paths) = ws_paths.as_ref()
        && store::path_exists_no_symlink(&paths.config_path)?
    {
        Some(load_workspace_config(
            &paths.config_path,
            cli.store.as_ref(),
        )?)
    } else {
        None
    };

    let resolved_store = match &loaded_cfg {
        Some(loaded) => loaded.resolved_store.clone(),
        None => clean_optional_store(cli.store.as_ref())?,
    }
    .or_else(|| ws_paths.as_ref().map(|p| p.store_dir.clone()));

    let (verified_memory_count, mem_facts) = if let Some(paths) = ws_paths.as_ref() {
        let facts = memory_cli::load_verified_memory_facts(paths)?;
        (Some(facts.len()), facts)
    } else {
        (None, Vec::new())
    };

    let cfg_facts = loaded_cfg
        .as_ref()
        .map(|c| c.config.core_facts())
        .unwrap_or_default();
    let facts = merge_facts(cfg_facts, mem_facts)?;

    Ok(SessionContext {
        loaded_cfg,
        resolved_store,
        verified_memory_count,
        facts,
        #[cfg(feature = "ast")]
        ws_paths,
    })
}
