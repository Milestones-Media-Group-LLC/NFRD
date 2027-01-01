use crate::cli_args::{Cli, Command};
use crate::cli_subcommands::{IndexCmd, PkgCmd, RegistryCmd};
use crate::cli_types::OutdatedEncoding;
use crate::pkg_install::{IndexResolveArgs, run_install, run_upgrade};
use crate::session::{LoadedWorkspaceConfig, default_store_dir, merge_enable};
use crate::{pkg_cli, store};
use std::path::PathBuf;

fn run_pkg_index(action: &IndexCmd) -> Result<String, String> {
    match action {
        IndexCmd::InitTrustRoot {
            out,
            keys,
            threshold,
        } => pkg_cli::index_init_trust_root(out, keys, *threshold),
        IndexCmd::Build {
            dist_dir,
            out,
            key_files,
            key_envs,
            seq,
            package_trust_root,
        } => pkg_cli::index_build(
            dist_dir,
            out,
            key_files,
            key_envs,
            *seq,
            package_trust_root.as_deref(),
        ),
        IndexCmd::Cosign {
            index,
            out,
            key_file,
            key_env,
        } => pkg_cli::index_cosign(index, out, key_file.as_deref(), key_env.as_deref()),
        IndexCmd::Verify {
            index,
            trust_root,
            trusted_key,
            min_seq,
        } => pkg_cli::index_verify(
            index,
            trust_root.as_deref(),
            trusted_key.as_deref(),
            *min_seq,
        ),
    }
}

fn run_pkg_registry(
    action: &RegistryCmd,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
) -> Result<String, String> {
    match action {
        RegistryCmd::Add {
            name,
            index,
            dist,
            trust_root,
        } => {
            let dir = default_store_dir(resolved_store)?;
            store::registry_add(&dir, name, index, dist, trust_root)
        }
        RegistryCmd::List => {
            let list_store = if loaded_cfg.is_some() {
                Some(default_store_dir(resolved_store)?)
            } else {
                resolved_store.cloned()
            };
            store::registry_list(list_store.as_deref())
        }
        RegistryCmd::Remove { name } => {
            let dir = default_store_dir(resolved_store)?;
            store::registry_remove(&dir, name)
        }
    }
}

fn run_pkg_authoring(action: &PkgCmd) -> Result<Option<String>, String> {
    let out = match action {
        PkgCmd::Init { dir, id } => pkg_cli::init(dir, id)?,
        PkgCmd::Check { path } => pkg_cli::check(path)?,
        PkgCmd::Keygen { out } => pkg_cli::keygen(out)?,
        PkgCmd::Stamp {
            path,
            out,
            key_file,
            key_env,
        } => pkg_cli::stamp(path, out, key_file.as_deref(), key_env.as_deref())?,
        PkgCmd::Verify {
            archive,
            stamp,
            trusted_key,
        } => pkg_cli::verify(archive, stamp, trusted_key.as_deref())?,
        PkgCmd::Score { path } => pkg_cli::score(path)?,
        PkgCmd::Schema { kind } => pkg_cli::schema(kind.into_core())?,
        PkgCmd::Workflow => pkg_cli::workflow().to_string(),
        PkgCmd::Index { .. } | PkgCmd::Registry { .. } | PkgCmd::Outdated { .. } => {
            return Ok(None);
        }
    };
    Ok(Some(out))
}

fn run_pkg_action(
    action: &PkgCmd,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
) -> Result<String, String> {
    if let Some(out) = run_pkg_authoring(action)? {
        return Ok(out);
    }
    match action {
        PkgCmd::Index { action } => run_pkg_index(action),
        PkgCmd::Registry { action } => run_pkg_registry(action, resolved_store, loaded_cfg),
        PkgCmd::Outdated {
            index,
            trust_root,
            trusted_key,
            registry,
            min_seq,
            format,
        } => {
            let dir = default_store_dir(resolved_store)?;
            let cfg_default_reg = loaded_cfg.and_then(|c| c.config.default_registry.as_deref());
            let effective_registry = if index.is_some() {
                None
            } else {
                registry.as_deref().or(cfg_default_reg)
            };
            pkg_cli::outdated(
                &dir,
                index.as_deref(),
                trust_root.as_deref(),
                trusted_key.as_deref(),
                effective_registry,
                *min_seq,
                matches!(format, OutdatedEncoding::Json),
            )
        }
        _ => unreachable!(),
    }
}

fn dispatch_install_cmd(
    command: &Command,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Command::Install {
        targets,
        stamp,
        trusted_key,
        from_index,
        dist,
        trust_root,
        registry,
        min_seq,
        package_trust_root,
        dry_run,
    } = command
    else {
        return Ok(None);
    };
    let args = IndexResolveArgs {
        from_index: from_index.as_deref(),
        dist: dist.as_deref(),
        trust_root: trust_root.as_deref(),
        trusted_key: trusted_key.as_deref(),
        registry: registry.as_deref(),
        min_seq: *min_seq,
        package_trust_root: package_trust_root.as_deref(),
        dry_run: *dry_run,
    };
    Ok(Some(run_install(
        targets,
        stamp.as_deref(),
        &args,
        resolved_store,
        loaded_cfg,
    )?))
}

fn dispatch_upgrade_cmd(
    command: &Command,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Command::Upgrade {
        targets,
        from_index,
        dist,
        trust_root,
        trusted_key,
        registry,
        min_seq,
        package_trust_root,
        dry_run,
    } = command
    else {
        return Ok(None);
    };
    let args = IndexResolveArgs {
        from_index: from_index.as_deref(),
        dist: dist.as_deref(),
        trust_root: trust_root.as_deref(),
        trusted_key: trusted_key.as_deref(),
        registry: registry.as_deref(),
        min_seq: *min_seq,
        package_trust_root: package_trust_root.as_deref(),
        dry_run: *dry_run,
    };
    Ok(Some(run_upgrade(
        targets,
        &args,
        resolved_store,
        loaded_cfg,
    )?))
}

fn dispatch_doctor_cmd(
    cli: &Cli,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
    verified_memory_count: Option<usize>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Command::Doctor {
        verbose,
        format,
        strict,
        collector,
        python,
        browser_executable,
    } = &cli.command
    else {
        return Ok(None);
    };
    let legacy = run_doctor(cli, resolved_store, loaded_cfg, verified_memory_count)?;
    let (out, issues) = crate::doctor_cli::build_doctor_report(
        &legacy,
        crate::doctor_cli::DoctorOpts {
            verbose: *verbose,
            json: matches!(format, crate::cli_types::RunEncoding::Json),
            strict: *strict,
            collector: collector.as_deref(),
            python: python.as_deref(),
            browser_executable: browser_executable.as_deref(),
        },
    )?;
    if *strict && issues > 0 {
        print!("{out}");
        std::process::exit(2);
    }
    Ok(Some(out))
}

pub(crate) fn dispatch_package_command(
    cli: &Cli,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
    verified_memory_count: Option<usize>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(out) = dispatch_install_cmd(&cli.command, resolved_store, loaded_cfg)? {
        return Ok(Some(out));
    }
    if let Some(out) = dispatch_upgrade_cmd(&cli.command, resolved_store, loaded_cfg)? {
        return Ok(Some(out));
    }
    if let Some(out) = dispatch_doctor_cmd(cli, resolved_store, loaded_cfg, verified_memory_count)?
    {
        return Ok(Some(out));
    }
    let out = match &cli.command {
        Command::Uninstall { id } => store::uninstall(id, &default_store_dir(resolved_store)?)?,
        Command::List => {
            let list_store = if loaded_cfg.is_some() {
                Some(default_store_dir(resolved_store)?)
            } else {
                resolved_store.cloned()
            };
            store::list(list_store.as_deref())?
        }
        Command::Rollback {
            revision,
            package,
            list,
        } => store::rollback(
            &default_store_dir(resolved_store)?,
            *revision,
            package.as_deref(),
            *list,
        )?,
        Command::Pkg { action } => run_pkg_action(action, resolved_store, loaded_cfg)?,
        _ => return Ok(None),
    };
    Ok(Some(out))
}

fn run_doctor(
    cli: &Cli,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
    verified_memory_count: Option<usize>,
) -> Result<String, String> {
    if let Some(loaded) = loaded_cfg {
        let doctor_store = Some(default_store_dir(resolved_store)?);
        let effective_enable = merge_enable(Some(&loaded.config), &cli.enable);
        store::doctor_with_config(
            doctor_store.as_deref(),
            Some((&loaded.config, effective_enable.as_slice())),
            verified_memory_count,
        )
    } else if verified_memory_count.is_some() {
        store::doctor_with_config(
            resolved_store.map(PathBuf::as_path),
            None,
            verified_memory_count,
        )
    } else {
        store::doctor(resolved_store.map(PathBuf::as_path))
    }
}
