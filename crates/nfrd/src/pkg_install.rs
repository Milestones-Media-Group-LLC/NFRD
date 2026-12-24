use crate::session::{LoadedWorkspaceConfig, default_store_dir, looks_like_explicit_local_path};
use crate::store;
use nfrd_core::solver::{PackageSpec, solve_install, solve_upgrade};
use nfrd_core::workspace_config::WorkspaceConfig;
use std::path::{Path, PathBuf};

pub(crate) struct IndexResolveArgs<'a> {
    pub(crate) from_index: Option<&'a Path>,
    pub(crate) dist: Option<&'a Path>,
    pub(crate) trust_root: Option<&'a Path>,
    pub(crate) trusted_key: Option<&'a str>,
    pub(crate) registry: Option<&'a str>,
    pub(crate) min_seq: Option<u64>,
    pub(crate) package_trust_root: Option<&'a Path>,
    pub(crate) dry_run: bool,
}

fn validate_empty_install_targets(
    cfg_ref: Option<&WorkspaceConfig>,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(cfg) = cfg_ref else {
        return Err("provide a local package path or targets with --from-index/--registry".into());
    };
    if cfg.packages.is_empty() {
        return Err("provide a package path, or configure [packages] in workspace config".into());
    }
    if cfg.default_registry.is_none() {
        return Err(
            "workspace config specifies packages without default_registry; pass --from-index or --registry".into(),
        );
    }
    Ok(())
}

fn decide_solved_install(
    targets: &[String],
    has_explicit_index_or_reg: bool,
    cfg_ref: Option<&WorkspaceConfig>,
) -> Result<bool, Box<dyn std::error::Error>> {
    if has_explicit_index_or_reg {
        return Ok(true);
    }
    let cfg_default_reg = cfg_ref.and_then(|c| c.default_registry.as_deref());
    if targets.is_empty() {
        validate_empty_install_targets(cfg_ref)?;
        return Ok(true);
    }
    if targets.len() > 1 {
        if cfg_default_reg.is_none() {
            return Err(
                "installing multiple targets requires --from-index, --registry, or workspace default_registry".into(),
            );
        }
        return Ok(true);
    }
    let t = &targets[0];
    if looks_like_explicit_local_path(t) {
        Ok(false)
    } else if cfg_default_reg.is_some() && PackageSpec::parse(t).is_ok() {
        Ok(true)
    } else if std::fs::symlink_metadata(Path::new(t)).is_ok() {
        Ok(false)
    } else {
        Ok(cfg_default_reg.is_some())
    }
}

fn apply_solved_plan(
    dir: &Path,
    specs: &[PackageSpec],
    args: &IndexResolveArgs<'_>,
    effective_registry: Option<&str>,
    is_upgrade: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let (verified_index, dist_dir, reg_meta) = store::load_verified_index_and_dist(
        Some(dir),
        args.from_index,
        args.dist,
        args.trust_root,
        args.trusted_key,
        effective_registry,
        args.min_seq.unwrap_or(1),
    )?;
    store::ensure_non_symlink_dir(dir)?;
    let installed = if store::path_exists_no_symlink(dir)? {
        store::load_verified_packages(dir)?
    } else {
        Vec::new()
    };
    let plan = if is_upgrade {
        solve_upgrade(specs, &installed, &verified_index)
    } else {
        solve_install(specs, &installed, &verified_index)
    }
    .map_err(|e| e.to_string())?;
    let reg_update = reg_meta.map(|(state, name)| (state, name, verified_index.index_seq()));
    Ok(store::apply_resolution_plan(
        dir,
        &plan,
        &dist_dir,
        args.package_trust_root,
        reg_update,
        args.dry_run,
    )?)
}

fn run_local_stamp_install(
    targets: &[String],
    dir: &Path,
    stamp: Option<&Path>,
    trusted_key: Option<&str>,
    dry_run: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if dry_run {
        return Err("--dry-run cannot be used with local --stamp install".into());
    }
    if targets.len() != 1 {
        return Err("local --stamp install requires exactly one .nfrd.tar path".into());
    }
    Ok(store::install(
        Path::new(&targets[0]),
        dir,
        stamp,
        trusted_key,
    )?)
}

fn parse_install_specs(
    targets: &[String],
    cfg_ref: Option<&WorkspaceConfig>,
) -> Result<Vec<PackageSpec>, String> {
    if targets.is_empty() {
        let cfg = cfg_ref.ok_or_else(|| "at least one package spec is required".to_string())?;
        return cfg
            .packages
            .iter()
            .map(|(id, req)| PackageSpec::parse(&format!("{id}@{req}")))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string());
    }
    targets
        .iter()
        .map(|t| PackageSpec::parse(t))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub(crate) fn run_install(
    targets: &[String],
    stamp: Option<&Path>,
    args: &IndexResolveArgs<'_>,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
) -> Result<String, Box<dyn std::error::Error>> {
    let dir = default_store_dir(resolved_store)?;
    let cfg_ref = loaded_cfg.map(|c| &c.config);

    if stamp.is_some() {
        return run_local_stamp_install(targets, &dir, stamp, args.trusted_key, args.dry_run);
    }
    if args.trusted_key.is_some() && args.from_index.is_none() {
        return Err("--trusted-key requires --stamp or --from-index".into());
    }

    let has_explicit = args.from_index.is_some() || args.registry.is_some();
    if !decide_solved_install(targets, has_explicit, cfg_ref)? {
        if args.min_seq.is_some() || args.package_trust_root.is_some() || args.dry_run {
            return Err(
                "--min-seq, --package-trust-root, and --dry-run require --from-index, --registry, or workspace default_registry".into(),
            );
        }
        return Ok(store::install(Path::new(&targets[0]), &dir, None, None)?);
    }

    let cfg_default_reg = cfg_ref.and_then(|c| c.default_registry.as_deref());
    let effective_registry = if args.from_index.is_some() {
        None
    } else {
        args.registry.or(cfg_default_reg)
    };
    let specs = parse_install_specs(targets, cfg_ref)?;
    apply_solved_plan(&dir, &specs, args, effective_registry, false)
}

pub(crate) fn run_upgrade(
    targets: &[String],
    args: &IndexResolveArgs<'_>,
    resolved_store: Option<&PathBuf>,
    loaded_cfg: Option<&LoadedWorkspaceConfig>,
) -> Result<String, Box<dyn std::error::Error>> {
    let dir = default_store_dir(resolved_store)?;
    let cfg_default_reg = loaded_cfg.and_then(|c| c.config.default_registry.as_deref());
    let effective_registry = if args.from_index.is_some() {
        None
    } else {
        args.registry.or(cfg_default_reg)
    };
    if args.from_index.is_none() && effective_registry.is_none() {
        return Err(
            "upgrade requires --from-index, --registry, or workspace default_registry".into(),
        );
    }
    let specs: Vec<PackageSpec> = targets
        .iter()
        .map(|t| PackageSpec::parse(t))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    apply_solved_plan(&dir, &specs, args, effective_registry, true)
}
