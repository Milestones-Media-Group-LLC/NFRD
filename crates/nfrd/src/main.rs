#![forbid(unsafe_code)]

#[cfg(feature = "package")]
mod assist_cli;
#[cfg(any(feature = "package", feature = "ast"))]
mod atomic_fs;
#[cfg(feature = "design")]
mod baseline_cli;
mod batch_run;
#[cfg(feature = "design")]
mod calibrate_cli;
mod cli_args;
mod cli_help;
mod cli_io;
#[cfg(any(feature = "package", feature = "ast"))]
mod cli_subcommands;
mod cli_types;
#[cfg(feature = "design-vision")]
mod collect_cli;
#[cfg(feature = "package")]
mod doctor_cli;
#[cfg(feature = "package")]
mod doctor_probe;
#[cfg(feature = "design")]
mod golden_cli;
#[cfg(feature = "design")]
mod golden_manifold_cli;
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
mod runtime_dispatch;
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
#[cfg(feature = "design")]
mod ux_defaults_cli;
#[cfg(feature = "design-vision")]
mod vision_cli;
#[cfg(feature = "ast")]
mod workspace_cli;
#[cfg(feature = "ast")]
mod workspace_dispatch;

use clap::Parser;
use cli_args::{Cli, Command};
use nfrd_core::Registry;
#[cfg(feature = "package")]
use nfrd_core::WorkspaceFact;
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
    let Command::Run(run) = command else {
        return;
    };
    let Some((resolved_id, needed)) = Registry::required_features_for(nodes, &run.id) else {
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

fn dispatch_early_command(cli: &Cli) -> Result<bool, Box<dyn std::error::Error>> {
    #[cfg(feature = "design-vision")]
    if let Some(out) = vision_cli::dispatch_ux_visual(cli)? {
        print!("{out}");
        return Ok(true);
    }

    #[cfg(feature = "design-vision")]
    if collect_cli::dispatch_ux_collect(cli)?.is_some() {
        return Ok(true);
    }

    #[cfg(feature = "design")]
    if baseline_cli::dispatch_ux_baseline(&cli.command)?.is_some() {
        return Ok(true);
    }

    #[cfg(feature = "design")]
    if golden_cli::dispatch_ux_golden(cli)?.is_some() {
        return Ok(true);
    }

    #[cfg(feature = "design")]
    if let Some(out) = calibrate_cli::dispatch_ux_calibrate(cli)? {
        print!("{out}");
        return Ok(true);
    }

    let _ = cli;
    Ok(false)
}

#[cfg(feature = "package")]
type RuntimeState = Option<(Registry, Vec<WorkspaceFact>, String)>;

#[cfg(feature = "package")]
fn load_runtime_state(
    cli: &Cli,
    session: SessionContext,
) -> Result<RuntimeState, Box<dyn std::error::Error>> {
    let SessionContext {
        loaded_cfg,
        resolved_store,
        verified_memory_count,
        facts,
        ..
    } = session;
    if let Some(out) = pkg_dispatch::dispatch_package_command(
        cli,
        resolved_store.as_ref(),
        loaded_cfg.as_ref(),
        verified_memory_count,
    )? {
        print!("{out}");
        return Ok(None);
    }
    let (registry, upstream_status) = build_runtime_registry(
        &cli.command,
        &cli.enable,
        loaded_cfg.as_ref(),
        resolved_store.as_ref(),
    )?;
    Ok(Some((registry, facts, upstream_status)))
}

#[cfg(feature = "design")]
fn load_run_ux_defaults(
    cli: &Cli,
) -> Result<Option<ux_defaults_cli::ResolvedUxDefaults>, Box<dyn std::error::Error>> {
    if matches!(cli.command, Command::Run(_)) {
        ux_defaults_cli::load_ux_defaults(cli)
    } else {
        Ok(None)
    }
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
        print!(
            "{}",
            workspace_dispatch::run_workspace_command(
                action,
                #[cfg(feature = "package")]
                &cli,
                #[cfg(feature = "package")]
                &session,
            )?
        );
        return Ok(());
    }
    if dispatch_early_command(&cli)? {
        return Ok(());
    }
    #[cfg(feature = "design")]
    let ux_defaults = load_run_ux_defaults(&cli)?;
    #[cfg(feature = "package")]
    let Some((registry, facts, upstream_status)) = load_runtime_state(&cli, *session)? else {
        return Ok(());
    };
    #[cfg(not(feature = "package"))]
    let (registry, facts, upstream_status) = {
        let nodes = nfrd_core::builtin();
        let mut eff = cli.enable.clone();
        maybe_auto_enable_run_target(&cli.command, &nodes, &mut eff);
        (Registry::new(nodes, &eff)?, Vec::new(), String::new())
    };
    runtime_dispatch::dispatch_runtime_command(
        cli.command,
        runtime_dispatch::RuntimeDispatchCtx {
            registry,
            facts,
            upstream_status,
            #[cfg(feature = "design")]
            ux_defaults: ux_defaults.as_ref(),
            #[cfg(not(feature = "design"))]
            _marker: std::marker::PhantomData,
        },
    )
}
