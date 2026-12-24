#[cfg(feature = "package")]
use crate::cli_args::Cli;
use crate::cli_subcommands::WorkspaceCmd;
#[cfg(feature = "package")]
use crate::session::SessionContext;
use crate::workspace_cli;
#[cfg(feature = "package")]
use crate::{memory_cli, store};
use std::path::Path;
#[cfg(feature = "package")]
use std::path::PathBuf;

#[cfg(feature = "package")]
fn resolve_scoped_root(scope_id: &str, session: &SessionContext) -> Result<PathBuf, String> {
    let loaded = session.loaded_cfg.as_ref().ok_or_else(|| {
        "--scope requires --workspace or --config with loaded workspace config".to_string()
    })?;
    let scope = loaded
        .config
        .scopes
        .iter()
        .find(|s| s.id == scope_id)
        .ok_or_else(|| format!("unknown workspace scope: {scope_id}"))?;
    let repo_root = session
        .ws_paths
        .as_ref()
        .map(|p| &p.repo_root)
        .unwrap_or(&loaded.repo_root);
    let rel_scope = Path::new(&scope.root);
    if scope.root != "." {
        store::ensure_relative_components_no_symlink(repo_root, rel_scope, true)?;
    }
    let resolved = if scope.root == "." {
        repo_root.clone()
    } else if repo_root == Path::new(".") {
        rel_scope.to_path_buf()
    } else {
        repo_root.join(rel_scope)
    };
    store::ensure_existing_non_symlink_dir(&resolved)?;
    Ok(resolved)
}

#[cfg(feature = "package")]
fn run_workspace_index(
    root: Option<&Path>,
    out: Option<&Path>,
    scope: Option<&str>,
    session: &SessionContext,
) -> Result<String, String> {
    let target_root = match (root, scope) {
        (Some(_), Some(_)) => return Err("cannot combine <root> and --scope".into()),
        (None, None) => {
            return Err("provide <root> or --scope <id> with --workspace/--config".into());
        }
        (Some(r), None) => r.to_path_buf(),
        (None, Some(scope_id)) => resolve_scoped_root(scope_id, session)?,
    };
    let out_path = match out {
        Some(p) => p.to_path_buf(),
        None => session
            .ws_paths
            .as_ref()
            .map(|p| p.snapshot_path.clone())
            .ok_or_else(|| "--out is required unless --workspace is set".to_string())?,
    };
    workspace_cli::index_workspace(&target_root, &out_path)
}

#[cfg(not(feature = "package"))]
fn run_workspace_index(root: Option<&Path>, out: Option<&Path>) -> Result<String, String> {
    let target_root = root.ok_or("provide <root> or --scope <id> with --workspace/--config")?;
    let out_path = out.ok_or("--out is required")?;
    workspace_cli::index_workspace(target_root, out_path)
}

#[cfg(feature = "package")]
fn run_workspace_scopes(
    root: &Path,
    write: bool,
    cli_config: Option<&Path>,
    session: &SessionContext,
) -> Result<String, String> {
    let effective_root = match session.ws_paths.as_ref() {
        Some(paths) if root == Path::new(".") => paths.repo_root.as_path(),
        _ => root,
    };
    let write_cfg = if write {
        if let Some(cfg) = cli_config {
            Some(cfg.to_path_buf())
        } else if let Some(paths) = session.ws_paths.as_ref() {
            Some(paths.config_path.clone())
        } else {
            Some(
                effective_root
                    .join(memory_cli::NFRD_DIRNAME)
                    .join(memory_cli::CONFIG_FILENAME),
            )
        }
    } else {
        None
    };
    workspace_cli::scopes_command(effective_root, write_cfg.as_deref())
}

#[cfg(feature = "package")]
fn append_scope_boundary_audit(
    snap: &nfrd_core::graph::workspace::WorkspaceSnapshot,
    mut out: String,
    budget: usize,
    session: &SessionContext,
) -> Result<String, String> {
    let Some(loaded) = session.loaded_cfg.as_ref() else {
        return Ok(out);
    };
    if loaded.config.scopes.is_empty() {
        return Ok(out);
    }
    const HEADER: &str = "\n# scope_boundaries\n";
    let max_total = budget.min(nfrd_core::security::MAX_SCAN_BYTES);
    let used = out.len().saturating_add(HEADER.len());
    if used > max_total {
        return Err(
            nfrd_core::graph::workspace::WorkspaceError::BudgetExceeded {
                required: used,
                budget: max_total,
            }
            .to_string(),
        );
    }
    let remaining = max_total - used;
    let boundary_out =
        nfrd_core::workspace_config::audit_scope_boundaries(snap, &loaded.config.scopes, remaining)
            .map_err(|e| e.to_string())?;
    out.push_str(HEADER);
    out.push_str(&boundary_out);
    Ok(out)
}

fn run_workspace_audit(
    snapshot: Option<&Path>,
    snapshot_flag: Option<&Path>,
    budget: usize,
    #[cfg(feature = "package")] session: &SessionContext,
) -> Result<String, Box<dyn std::error::Error>> {
    let snap_path = snapshot.or(snapshot_flag).ok_or("snapshot path required")?;
    let snap = workspace_cli::load_snapshot(snap_path)?;
    let out = snap.audit_architecture(budget)?;
    #[cfg(feature = "package")]
    let out = append_scope_boundary_audit(&snap, out, budget, session)?;
    Ok(out)
}

fn run_workspace_query(
    action: &WorkspaceCmd,
    #[cfg(feature = "package")] session: &SessionContext,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let out = match action {
        WorkspaceCmd::Symbols {
            snapshot,
            query,
            limit,
            budget,
        } => workspace_cli::load_snapshot(snapshot)?.query_symbols(query, *limit, *budget)?,
        WorkspaceCmd::Lookup {
            snapshot,
            query,
            limit,
            budget,
        } => {
            #[cfg(feature = "package")]
            let facts: &[nfrd_core::WorkspaceFact] = &session.facts;
            #[cfg(not(feature = "package"))]
            let facts: &[nfrd_core::WorkspaceFact] = &[];
            workspace_cli::load_snapshot(snapshot)?.query_lookup(query, facts, *limit, *budget)?
        }
        WorkspaceCmd::Health { root } => crate::repo_health::check_repo_health(root)?,
        WorkspaceCmd::Neighbors {
            snapshot,
            id,
            depth,
            budget,
        } => workspace_cli::load_snapshot(snapshot)?.query_neighbors(id, *depth, *budget)?,
        WorkspaceCmd::Impact {
            snapshot,
            id,
            budget,
        } => workspace_cli::load_snapshot(snapshot)?.query_impact(id, *budget)?,
        WorkspaceCmd::Path {
            snapshot,
            from,
            to,
            relation,
            budget,
        } => {
            let rel = workspace_cli::parse_ws_relation(relation)?;
            workspace_cli::load_snapshot(snapshot)?.query_path(from, to, rel, *budget)?
        }
        _ => return Ok(None),
    };
    Ok(Some(out))
}

pub(crate) fn run_workspace_command(
    action: &WorkspaceCmd,
    #[cfg(feature = "package")] cli: &Cli,
    #[cfg(feature = "package")] session: &SessionContext,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(out) = run_workspace_query(
        action,
        #[cfg(feature = "package")]
        session,
    )? {
        return Ok(out);
    }
    let out = match action {
        #[cfg(feature = "package")]
        WorkspaceCmd::Index { root, out, scope } => {
            run_workspace_index(root.as_deref(), out.as_deref(), scope.as_deref(), session)?
        }
        #[cfg(not(feature = "package"))]
        WorkspaceCmd::Index { root, out } => run_workspace_index(root.as_deref(), out.as_deref())?,
        #[cfg(feature = "package")]
        WorkspaceCmd::Scopes { root, write } => {
            run_workspace_scopes(root, *write, cli.config.as_deref(), session)?
        }
        WorkspaceCmd::Audit {
            snapshot,
            snapshot_flag,
            budget,
        } => run_workspace_audit(
            snapshot.as_deref(),
            snapshot_flag.as_deref(),
            *budget,
            #[cfg(feature = "package")]
            session,
        )?,
        WorkspaceCmd::Diff { old, new, budget } => {
            nfrd_core::graph::workspace::WorkspaceSnapshot::diff_snapshots(
                &workspace_cli::load_snapshot(old)?,
                &workspace_cli::load_snapshot(new)?,
                *budget,
            )?
        }
        _ => unreachable!(),
    };
    Ok(out)
}
