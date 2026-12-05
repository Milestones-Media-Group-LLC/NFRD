//! User-controlled CLI local package cellar and lockfile adapter (`F2`).
//! Never exposed as MCP tools. Rejects symlinks, verifies SHA-256 against
//! `AgentKit.lock`, and re-runs security + dependency admission at load time.
use agentkit_core::package::{
    Lockfile, PackageError, VerifiedPackage, is_valid_package_id, validate_package,
};
use agentkit_core::security::{MAX_SCAN_BYTES, RULESET_VERSION, audit_catalog};
use agentkit_core::{Capability, Registry, builtin};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const LOCK_FILENAME: &str = "AgentKit.lock";
const MANIFEST_FILENAME: &str = "AgentKit.toml";

pub(crate) fn ensure_non_symlink_dir(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("symlink directory rejected: {}", path.display()));
            }
            if !meta.is_dir() {
                return Err(format!("expected directory: {}", path.display()));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub(crate) fn read_bounded_bytes(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink rejected: {}", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    if meta.len() > limit as u64 {
        return Err(format!(
            "file exceeds {limit} byte limit: {}",
            path.display()
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::with_capacity(meta.len() as usize + 1);
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!(
            "file exceeds {limit} byte limit: {}",
            path.display()
        ));
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_regular_file(path: &Path) -> Result<String, String> {
    let bytes = read_bounded_bytes(path, MAX_SCAN_BYTES)?;
    String::from_utf8(bytes).map_err(|e| format!("{}: invalid utf-8: {e}", path.display()))
}

pub(crate) fn atomic_write_bytes(target: &Path, content: &[u8]) -> Result<(), String> {
    let raw_parent = target
        .parent()
        .ok_or_else(|| format!("missing parent directory for {}", target.display()))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    ensure_non_symlink_dir(parent)?;
    fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    ensure_non_symlink_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(target)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to overwrite symlink: {}",
            target.display()
        ));
    }
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("agentkit"),
        std::process::id()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(content)
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("{}: {e}", tmp.display())
        })?;
    drop(f);
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", target.display())
    })
}

pub(crate) fn atomic_write(target: &Path, content: &str) -> Result<(), String> {
    atomic_write_bytes(target, content.as_bytes())
}

fn cellar_manifest_path(store_dir: &Path, id: &str, version: &str) -> PathBuf {
    store_dir
        .join("cellar")
        .join(id)
        .join(version)
        .join(MANIFEST_FILENAME)
}

fn load_lockfile(store_dir: &Path) -> Result<Lockfile, String> {
    ensure_non_symlink_dir(store_dir)?;
    let lock_path = store_dir.join(LOCK_FILENAME);
    if !lock_path.exists() {
        return Ok(Lockfile::default());
    }
    let raw = read_bounded_regular_file(&lock_path)?;
    Lockfile::parse(&raw).map_err(|e| format!("{}: {e}", lock_path.display()))
}

pub fn load_verified_packages(store_dir: &Path) -> Result<Vec<VerifiedPackage>, String> {
    ensure_non_symlink_dir(store_dir)?;
    let cellar_root = store_dir.join("cellar");
    ensure_non_symlink_dir(&cellar_root)?;
    let lock = load_lockfile(store_dir)?;
    let mut verified = Vec::with_capacity(lock.packages.len());
    for entry in &lock.packages {
        let pkg_dir = cellar_root.join(&entry.id);
        ensure_non_symlink_dir(&pkg_dir)?;
        let ver_dir = pkg_dir.join(&entry.version);
        ensure_non_symlink_dir(&ver_dir)?;
        let manifest_path = cellar_manifest_path(store_dir, &entry.id, &entry.version);
        let raw = read_bounded_regular_file(&manifest_path)?;
        let pkg = validate_package(&raw)
            .map_err(|e| format!("package {}@{}: {e}", entry.id, entry.version))?;
        if pkg.id != entry.id || pkg.version != entry.version {
            return Err(format!(
                "package metadata mismatch for {}@{}",
                entry.id, entry.version
            ));
        }
        if pkg.sha256 != entry.sha256 {
            return Err(format!(
                "{}",
                PackageError::DigestMismatch {
                    expected: entry.sha256.clone(),
                    actual: pkg.sha256,
                }
            ));
        }
        verified.push(pkg);
    }
    Ok(verified)
}

pub fn load_catalog_with_store(store_dir: Option<&Path>) -> Result<Vec<Capability>, String> {
    let mut nodes = builtin();
    if let Some(dir) = store_dir {
        for pkg in load_verified_packages(dir)? {
            nodes.extend(pkg.capabilities);
        }
    }
    Ok(nodes)
}

pub fn install(
    source: &Path,
    store_dir: &Path,
    stamp_path: Option<&Path>,
    trusted_key: Option<&str>,
) -> Result<String, String> {
    use agentkit_core::stamp::{MAX_ARCHIVE_BYTES, Stamp, extract_archive, verify_archive_stamp};

    let meta = fs::symlink_metadata(source).map_err(|e| format!("{}: {e}", source.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink source rejected: {}", source.display()));
    }

    let (raw, pkg, verified_signer) = match (stamp_path, trusted_key) {
        (Some(sp), Some(key)) => {
            if meta.is_dir() {
                return Err("signed install requires a .agentkit.tar package archive".into());
            }
            let archive_bytes = read_bounded_bytes(source, MAX_ARCHIVE_BYTES)?;
            let stamp_raw = read_bounded_regular_file(sp)?;
            let stamp = Stamp::parse(&stamp_raw).map_err(|e| format!("invalid stamp: {e}"))?;
            let verified = verify_archive_stamp(&archive_bytes, &stamp, Some(key))
                .map_err(|e| format!("stamp verification failed: {e}"))?;
            let extracted =
                extract_archive(&archive_bytes).map_err(|e| format!("archive error: {e}"))?;
            (
                extracted.manifest_toml,
                verified.package,
                Some(verified.signer),
            )
        }
        (None, None) => {
            let raw = if meta.is_dir() {
                read_bounded_regular_file(&source.join(MANIFEST_FILENAME))?
            } else if source.extension().and_then(|e| e.to_str()) == Some("tar") {
                let archive_bytes = read_bounded_bytes(source, MAX_ARCHIVE_BYTES)?;
                let extracted =
                    extract_archive(&archive_bytes).map_err(|e| format!("archive error: {e}"))?;
                let fresh_scan = agentkit_core::security::scan_target(
                    agentkit_core::security::ScanTarget::PackageManifest,
                    &extracted.manifest_toml,
                )
                .to_json();
                if extracted.scan_report_json != fresh_scan {
                    return Err(
                        "archive scan-report.json does not match current scanner ruleset".into(),
                    );
                }
                extracted.manifest_toml
            } else {
                read_bounded_regular_file(source)?
            };
            let pkg = validate_package(&raw).map_err(|e| format!("package rejected: {e}"))?;
            (raw, pkg, None)
        }
        _ => {
            return Err("signed install requires both --stamp and --trusted-key".into());
        }
    };

    // Verify full catalog + dependency graph closure before mutating cellar or lockfile.
    let mut existing = if store_dir.exists() {
        load_verified_packages(store_dir)?
    } else {
        Vec::new()
    };
    existing.retain(|p| p.id != pkg.id);
    existing.push(pkg.clone());

    let mut candidate_nodes = builtin();
    for p in &existing {
        candidate_nodes.extend(p.capabilities.clone());
    }
    Registry::new(candidate_nodes, &[])
        .map_err(|e| format!("dependency or catalog admission failed: {e}"))?;

    let target_manifest = cellar_manifest_path(store_dir, &pkg.id, &pkg.version);
    atomic_write(&target_manifest, &raw)?;

    let mut lock = if store_dir.exists() {
        load_lockfile(store_dir)?
    } else {
        Lockfile::default()
    };
    lock.upsert(pkg.to_lock_entry());
    let lock_toml = lock.to_toml().map_err(|e| e.to_string())?;
    atomic_write(&store_dir.join(LOCK_FILENAME), &lock_toml)?;

    let mut out = format!(
        "installed: {}@{}\nsha256: {}\ncapabilities: {}\nmanifest_summary: {}\n",
        pkg.id,
        pkg.version,
        pkg.sha256,
        pkg.capabilities.len(),
        pkg.summary_json().map_err(|e| e.to_string())?
    );
    if let Some(signer) = verified_signer {
        let _ = writeln!(out, "verified_signer: {signer}");
    }
    Ok(out)
}

pub fn uninstall(pkg_id: &str, store_dir: &Path) -> Result<String, String> {
    if !is_valid_package_id(pkg_id) {
        return Err(format!("invalid package id: {pkg_id}"));
    }
    let mut packages = load_verified_packages(store_dir)?;
    let before = packages.len();
    packages.retain(|p| p.id != pkg_id);
    if packages.len() == before {
        return Err(format!("package not installed: {pkg_id}"));
    }

    // Fail closed if another installed package depends on capabilities from `pkg_id`.
    let mut remaining_nodes = builtin();
    for p in &packages {
        remaining_nodes.extend(p.capabilities.clone());
    }
    Registry::new(remaining_nodes, &[])
        .map_err(|e| format!("cannot uninstall {pkg_id}; required by remaining catalog: {e}"))?;

    let mut lock = load_lockfile(store_dir)?;
    lock.remove(pkg_id);
    let lock_toml = lock.to_toml().map_err(|e| e.to_string())?;
    atomic_write(&store_dir.join(LOCK_FILENAME), &lock_toml)?;

    let pkg_cellar = store_dir.join("cellar").join(pkg_id);
    if pkg_cellar.exists() {
        ensure_non_symlink_dir(&pkg_cellar)?;
        fs::remove_dir_all(&pkg_cellar).map_err(|e| format!("{}: {e}", pkg_cellar.display()))?;
    }
    Ok(format!("uninstalled: {pkg_id}\n"))
}

pub fn list(store_dir: Option<&Path>) -> Result<String, String> {
    let mut out = String::from("source\tid\tversion\tcapabilities\tsha256\n");
    let builtins = builtin();
    let mut by_feature: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for cap in &builtins {
        *by_feature.entry(cap.feature.name()).or_default() += 1;
    }
    for (feat, count) in by_feature {
        let _ = writeln!(
            out,
            "builtin\t{feat}\t{}\t{count}\tcompiled",
            env!("CARGO_PKG_VERSION")
        );
    }
    if let Some(dir) = store_dir
        && dir.exists()
    {
        for pkg in load_verified_packages(dir)? {
            let _ = writeln!(
                out,
                "cellar\t{}\t{}\t{}\t{}",
                pkg.id,
                pkg.version,
                pkg.capabilities.len(),
                &pkg.sha256[..16]
            );
        }
    }
    Ok(out)
}

pub fn doctor(store_dir: Option<&Path>) -> Result<String, String> {
    let builtins = builtin();
    audit_catalog(&builtins)?;
    let mut pkg_count = 0usize;
    let nodes = if let Some(dir) = store_dir {
        let pkgs = load_verified_packages(dir)?;
        pkg_count = pkgs.len();
        let mut all = builtins;
        for p in pkgs {
            all.extend(p.capabilities);
        }
        all
    } else {
        builtins
    };
    let registry = Registry::new(nodes, &[]).map_err(|e| e.to_string())?;
    Ok(format!(
        "status: healthy\nruleset: {RULESET_VERSION}\nfeatures_available: {}\ncellar_packages_verified: {pkg_count}\n",
        registry
            .available_features()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ")
    ))
}
