#![forbid(unsafe_code)]

#[cfg(any(feature = "package", feature = "ast"))]
mod atomic_fs;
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
#[cfg(feature = "package")]
mod session;
#[cfg(feature = "package")]
mod store;
#[cfg(feature = "package")]
mod trace_cli;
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
fn build_runtime_registry(
    cli_enable: &[String],
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
    resolved_store: Option<&std::path::PathBuf>,
) -> Result<Registry, Box<dyn std::error::Error>> {
    let effective_enable = merge_enable(loaded_cfg.map(|c| &c.config), cli_enable);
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
        all
    } else {
        store::load_catalog_with_store(resolved_store.map(std::path::PathBuf::as_path))?
    };
    let registry = Registry::new(nodes, &effective_enable)?;
    if let Some(loaded) = loaded_cfg {
        let policy = loaded.config.pruning_policy().map_err(|e| e.to_string())?;
        Ok(registry.with_pruning(&policy)?)
    } else {
        Ok(registry)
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

    #[cfg(feature = "package")]
    let (registry, facts) = {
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
        let registry =
            build_runtime_registry(&cli.enable, loaded_cfg.as_ref(), resolved_store.as_ref())?;
        (registry, session_facts)
    };

    #[cfg(not(feature = "package"))]
    let (registry, facts) = (
        Registry::new(nfrd_core::builtin(), &cli.enable)?,
        Vec::<WorkspaceFact>::new(),
    );

    dispatch_runtime_command(cli.command, registry, facts)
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
            file,
            lang,
        } => run_skill_command(
            &registry,
            SkillRunRequest {
                id: &id,
                input,
                stdin,
                file: file.as_deref(),
                lang: lang.as_deref(),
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
        Command::Status => status(&registry),
        #[cfg(feature = "mcp")]
        Command::Serve { stdio: _ } => {
            return tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(mcp::serve(registry, facts));
        }
        _ => unreachable!(),
    };
    print!("{output}");
    Ok(())
}
