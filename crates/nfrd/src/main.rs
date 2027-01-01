#![forbid(unsafe_code)]

#[cfg(feature = "package")]
mod assist_cli;
#[cfg(any(feature = "package", feature = "ast"))]
mod atomic_fs;
mod batch_run;
#[cfg(feature = "design")]
mod calibrate_cli;
mod cli_args;
mod cli_io;
#[cfg(any(feature = "package", feature = "ast"))]
mod cli_subcommands;
mod cli_types;
#[cfg(feature = "mcp")]
mod mcp;
#[cfg(feature = "package")]
mod memory_cli;
#[cfg(feature = "package")]
mod pkg_cli;
#[cfg(feature = "package")]
mod pkg_dispatch;
#[cfg(feature = "package")]
mod pkg_install;
#[cfg(feature = "ast")]
mod repo_health;
#[cfg(feature = "package")]
mod session;
#[cfg(feature = "package")]
mod store;
#[cfg(feature = "package")]
mod trace_cli;
#[cfg(feature = "proxy-http")]
mod upstream_http;
#[cfg(feature = "proxy")]
mod upstream_stdio;
#[cfg(feature = "design-vision")]
mod vision_cli;
#[cfg(feature = "ast")]
mod workspace_cli;
#[cfg(feature = "ast")]
mod workspace_dispatch;

use clap::Parser;
use cli_args::{Cli, Command};
use cli_io::{SkillRunRequest, run_extract_command, run_scan_command, run_skill_command};
use cli_types::{resolve_projected, status};
use nfrd_core::{
    Query, Registry, TokenBudget, WorkspaceFact, bounded_index, get_projected, prime_projected,
};
#[cfg(feature = "package")]
use session::{
    LoadedWorkspaceConfig, SessionContext, default_store_dir, handle_init_or_memory, merge_enable,
    resolve_session_context,
};

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "windows")]
    {
        match std::thread::Builder::new()
            .name("nfrd-main".to_string())
            .stack_size(8 * 1024 * 1024)
            .spawn(run_main_exit)
        {
            Ok(handle) => match handle.join() {
                Ok(code) => code,
                Err(payload) => std::panic::resume_unwind(payload),
            },
            Err(err) => {
                eprintln!("Error: {err:?}");
                std::process::ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        run_main_exit()
    }
}

fn run_main_exit() -> std::process::ExitCode {
    match run_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "package")]
fn load_upstream_nodes(
    loaded: &LoadedWorkspaceConfig,
    existing_node_count: usize,
    effective_enable: &mut Vec<String>,
) -> (Vec<nfrd_core::Capability>, String) {
    #[cfg(feature = "proxy")]
    {
        if loaded.config.upstreams.is_empty() {
            return (Vec::new(), String::new());
        }
        let (caps, report) = upstream_stdio::discover_workspace_upstreams(
            &loaded.config.upstreams,
            Some(&loaded.repo_root),
            existing_node_count,
        );
        for summary in &report.summaries {
            if summary.admitted_count > 0 {
                let feat = nfrd_core::Feature::upstream(&summary.upstream_id)
                    .name()
                    .to_string();
                if !effective_enable.contains(&feat) {
                    effective_enable.push(feat);
                }
            }
        }
        (caps, report.render_status())
    }
    #[cfg(not(feature = "proxy"))]
    {
        let _ = (existing_node_count, effective_enable);
        if loaded.config.upstreams.iter().any(|u| u.enabled) {
            (
                Vec::new(),
                "upstreams_note: proxy feature disabled; rebuild with --features proxy to probe [[upstreams]]\n".into(),
            )
        } else {
            (Vec::new(), String::new())
        }
    }
}

fn maybe_auto_enable_run_target(
    command: &Command,
    nodes: &[nfrd_core::Capability],
    effective_enable: &mut Vec<String>,
    #[cfg(feature = "package")] loaded_cfg: Option<&LoadedWorkspaceConfig>,
) {
    let Command::Run { id, .. } = command else {
        return;
    };
    let Some((resolved_id, needed)) = Registry::required_features_for(nodes, id) else {
        return;
    };
    #[cfg(feature = "package")]
    if let Some(loaded) = loaded_cfg
        && let Ok(policy) = loaded.config.pruning_policy()
        && !policy.is_empty()
        && !policy.retains(&resolved_id)
    {
        return;
    }
    #[cfg(not(feature = "package"))]
    let _ = resolved_id;
    for feat in needed {
        if !effective_enable.contains(&feat) {
            effective_enable.push(feat);
        }
    }
}

#[cfg(feature = "package")]
fn build_runtime_registry(
    command: &Command,
    cli_enable: &[String],
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
    resolved_store: Option<&std::path::PathBuf>,
) -> Result<(Registry, String), Box<dyn std::error::Error>> {
    let mut effective_enable = merge_enable(loaded_cfg.map(|c| &c.config), cli_enable);
    let mut upstream_status = String::new();
    let nodes = if let Some(loaded) = loaded_cfg {
        let runtime_store = default_store_dir(resolved_store)?;
        let pkgs = store::load_verified_packages(&runtime_store)?;
        loaded
            .config
            .verify_installed_packages(&pkgs)
            .map_err(|e| e.to_string())?;
        let mut all = nfrd_core::builtin();
        for pkg in pkgs {
            all.extend(pkg.capabilities);
        }
        let (upstream_caps, status_text) =
            load_upstream_nodes(loaded, all.len(), &mut effective_enable);
        all.extend(upstream_caps);
        upstream_status = status_text;
        all
    } else {
        store::load_catalog_with_store(resolved_store.map(std::path::PathBuf::as_path))?
    };
    maybe_auto_enable_run_target(command, &nodes, &mut effective_enable, loaded_cfg);
    let registry = Registry::new(nodes, &effective_enable)?;
    let registry = if let Some(loaded) = loaded_cfg {
        let policy = loaded.config.pruning_policy().map_err(|e| e.to_string())?;
        registry.with_pruning(&policy)?
    } else {
        registry
    };
    Ok((registry, upstream_status))
}

fn run_main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Box::new(Cli::parse());

    #[cfg(feature = "package")]
    if let Some(out) = handle_init_or_memory(&cli)? {
        print!("{out}");
        return Ok(());
    }

    #[cfg(feature = "package")]
    let session = Box::new(resolve_session_context(&cli)?);

    #[cfg(feature = "ast")]
    if let Command::Workspace { action } = &cli.command {
        let out = workspace_dispatch::run_workspace_command(
            action,
            #[cfg(feature = "package")]
            &cli,
            #[cfg(feature = "package")]
            &session,
        )?;
        print!("{out}");
        return Ok(());
    }

    #[cfg(feature = "design-vision")]
    if let Some(out) = vision_cli::dispatch_ux_visual(&cli.command)? {
        print!("{out}");
        return Ok(());
    }

    #[cfg(feature = "design")]
    if let Some(out) = calibrate_cli::dispatch_ux_calibrate(&cli.command)? {
        print!("{out}");
        return Ok(());
    }

    #[cfg(feature = "package")]
    let (registry, facts, upstream_status) = {
        let SessionContext {
            loaded_cfg,
            resolved_store,
            verified_memory_count,
            facts: session_facts,
            ..
        } = *session;
        if let Some(out) = pkg_dispatch::dispatch_package_command(
            &cli,
            resolved_store.as_ref(),
            loaded_cfg.as_ref(),
            verified_memory_count,
        )? {
            print!("{out}");
            return Ok(());
        }
        let (registry, upstream_status) = build_runtime_registry(
            &cli.command,
            &cli.enable,
            loaded_cfg.as_ref(),
            resolved_store.as_ref(),
        )?;
        (registry, session_facts, upstream_status)
    };

    #[cfg(not(feature = "package"))]
    let (registry, facts, upstream_status) = {
        let nodes = nfrd_core::builtin();
        let mut effective_enable = cli.enable.clone();
        maybe_auto_enable_run_target(&cli.command, &nodes, &mut effective_enable);
        (
            Registry::new(nodes, &effective_enable)?,
            Vec::<WorkspaceFact>::new(),
            String::new(),
        )
    };

    dispatch_runtime_command(cli.command, registry, facts, upstream_status)
}

fn dispatch_projected_read(
    command: &Command,
    registry: &Registry,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let output = match command {
        Command::Get {
            id,
            section,
            format,
            budget,
            max_tokens,
            tier,
        } => {
            get_projected(
                registry,
                id,
                section.as_deref(),
                (*format).into(),
                TokenBudget::new(*budget, *max_tokens),
                (*tier).map(Into::into),
            )?
            .text
        }
        Command::Resolve {
            ids,
            format,
            budget,
            max_tokens,
            tier,
        } => {
            resolve_projected(
                registry,
                ids,
                *format,
                TokenBudget::new(*budget, *max_tokens),
                (*tier).map(Into::into),
            )?
            .text
        }
        _ => return Ok(None),
    };
    Ok(Some(output))
}

fn dispatch_query_command(
    command: &Command,
    registry: &Registry,
    facts: &[WorkspaceFact],
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(output) = dispatch_projected_read(command, registry)? {
        return Ok(Some(output));
    }
    let output = match command {
        Command::Prime {
            budget,
            max_tokens,
            tier,
        } => {
            prime_projected(
                registry,
                facts,
                TokenBudget::new(*budget, *max_tokens),
                (*tier).map(Into::into),
            )?
            .text
        }
        Command::Search {
            query,
            limit,
            budget,
        } => bounded_index(
            registry.search(Query {
                text: query,
                limit: *limit,
            })?,
            *budget,
        )?,
        Command::Links { id, mode, budget } => registry.links_mode(id, (*mode).into(), *budget)?,
        _ => return Ok(None),
    };
    Ok(Some(output))
}

fn dispatch_runtime_command(
    command: Command,
    registry: Registry,
    facts: Vec<WorkspaceFact>,
    upstream_status: String,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(output) = dispatch_query_command(&command, &registry, &facts)? {
        print!("{output}");
        return Ok(());
    }
    let output = match command {
        Command::Run {
            id,
            input,
            stdin,
            files,
            dirs,
            changed_since,
            lang,
            tone,
            format,
        } => run_skill_command(
            &registry,
            SkillRunRequest {
                id: &id,
                input,
                stdin,
                files: &files,
                dirs: &dirs,
                changed_since: changed_since.as_deref(),
                lang: lang.as_deref(),
                tone,
                format,
            },
        )?,
        Command::Scan {
            target,
            format,
            file,
        } => {
            return run_scan_command(target, format, file.as_deref());
        }
        Command::Extract { kind, budget } => run_extract_command(kind, budget)?,
        Command::Audit => format!(
            "catalog: passed seed gate\nruleset: {}\ncoverage: lexical and graph checks; no safety guarantee\n",
            nfrd_core::security::RULESET_VERSION
        ),
        Command::Status => format!("{}{upstream_status}", status(&registry)),
        #[cfg(feature = "mcp")]
        Command::Serve { stdio: _ } => {
            return tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(mcp::serve(registry, facts, upstream_status));
        }
        _ => unreachable!(),
    };
    print!("{output}");
    Ok(())
}
