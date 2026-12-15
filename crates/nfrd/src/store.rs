//! User-controlled CLI local package cellar, history, rollback, and lockfile adapter (`F2`).
//! Never exposed as MCP tools. Rejects symlinks, verifies SHA-256 against
//! `AgentKit.lock` and `history.toml`, and re-runs security + dependency admission at load time.
use nfrd_core::hash::sha256_hex;
use nfrd_core::history::{CellarHistory, HistoryAction, MAX_HISTORY_BYTES};
use nfrd_core::index::{
    MAX_INDEX_BYTES, StaticIndex, TrustRoot, VerifiedIndex, is_valid_key_id, verify_static_index,
};
use nfrd_core::package::{
    Lockfile, PackageError, VerifiedPackage, is_valid_package_id, validate_package,
    validate_package_set,
};
use nfrd_core::registries::{
    MAX_REGISTRIES_BYTES, RegistryRecord, RegistryState, is_valid_local_path_str,
};
use nfrd_core::security::{MAX_SCAN_BYTES, RULESET_VERSION, audit_catalog};
use nfrd_core::semver::Version;
use nfrd_core::solver::{PlanAction, ResolutionPlan};
use nfrd_core::stamp::{MAX_ARCHIVE_BYTES, Stamp, extract_archive, verify_archive_stamp};
use nfrd_core::workspace_config::WorkspaceConfig;
use nfrd_core::{Capability, Registry, builtin};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const LOCK_FILENAME: &str = "AgentKit.lock";
const MANIFEST_FILENAME: &str = "AgentKit.toml";
const HISTORY_DIRNAME: &str = "history";
const HISTORY_FILENAME: &str = "history.toml";
const BLOBS_DIRNAME: &str = "blobs";
pub(crate) const REGISTRIES_FILENAME: &str = "registries.toml";
const MAX_TEMP_RETRIES: usize = 16;

static WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn clean_non_empty_path(path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("empty path rejected".into());
    }
    let clean: PathBuf = path.components().collect();
    if clean.as_os_str().is_empty() {
        return Err("empty path rejected".into());
    }
    Ok(clean)
}

pub(crate) fn ensure_non_symlink_dir(path: &Path) -> Result<(), String> {
    let clean = clean_non_empty_path(path)?;
    match fs::symlink_metadata(&clean) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("symlink directory rejected: {}", clean.display()));
            }
            if !meta.is_dir() {
                return Err(format!("expected directory: {}", clean.display()));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", clean.display())),
    }
}

pub(crate) fn ensure_existing_non_symlink_dir(path: &Path) -> Result<(), String> {
    let clean = clean_non_empty_path(path)?;
    let meta = fs::symlink_metadata(&clean).map_err(|e| format!("{}: {e}", clean.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink directory rejected: {}", clean.display()));
    }
    if !meta.is_dir() {
        return Err(format!("expected directory: {}", clean.display()));
    }
    Ok(())
}

pub(crate) fn ensure_relative_components_no_symlink(
    base: &Path,
    rel: &Path,
    leaf_is_dir: bool,
) -> Result<(), String> {
    use std::path::Component;

    if base != Path::new(".") {
        ensure_non_symlink_dir(base)?;
    }

    let mut normals = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => normals.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "non-relative or traversal path rejected: {}",
                    rel.display()
                ));
            }
        }
    }

    let mut cur = if base == Path::new(".") {
        PathBuf::new()
    } else {
        base.to_path_buf()
    };

    let last_idx = normals.len().saturating_sub(1);
    for (idx, seg) in normals.iter().enumerate() {
        cur.push(seg);
        let is_last = idx == last_idx;
        if !is_last || leaf_is_dir {
            ensure_non_symlink_dir(&cur)?;
        } else {
            let _ = path_exists_no_symlink(&cur)?;
        }
    }
    Ok(())
}

pub(crate) fn ensure_non_symlink_dir_creating(dir: &Path) -> Result<(), String> {
    let clean = clean_non_empty_path(dir)?;
    let mut missing = Vec::new();
    let mut cur = clean.as_path();
    loop {
        let check = if cur.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cur
        };
        match fs::symlink_metadata(check) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("symlink directory rejected: {}", check.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("expected directory: {}", check.display()));
                }
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Some(p) = cur.parent() {
                    missing.push(cur.to_path_buf());
                    cur = p;
                } else {
                    return Err(format!("{}: {e}", check.display()));
                }
            }
            Err(e) => return Err(format!("{}: {e}", check.display())),
        }
    }
    for sub in missing.into_iter().rev() {
        match fs::create_dir(&sub) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", sub.display())),
        }
        ensure_non_symlink_dir(&sub)?;
    }
    ensure_non_symlink_dir(&clean)
}

fn reject_symlinks_in_dir(dir: &Path) -> Result<(), String> {
    let clean = clean_non_empty_path(dir)?;
    ensure_non_symlink_dir(&clean)?;
    match fs::symlink_metadata(&clean) {
        Ok(_) => {
            for entry in fs::read_dir(&clean).map_err(|e| format!("{}: {e}", clean.display()))? {
                let entry = entry.map_err(|e| format!("{}: {e}", clean.display()))?;
                let path = entry.path();
                let meta =
                    fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                if meta.file_type().is_symlink() {
                    return Err(format!("symlink rejected: {}", path.display()));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", clean.display())),
    }
}

pub(crate) fn read_bounded_bytes(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let clean = clean_non_empty_path(path)?;
    let meta = fs::symlink_metadata(&clean).map_err(|e| format!("{}: {e}", clean.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink rejected: {}", clean.display()));
    }
    if !meta.is_file() {
        return Err(format!("not a regular file: {}", clean.display()));
    }
    if meta.len() > limit as u64 {
        return Err(format!(
            "file exceeds {limit} byte limit: {}",
            clean.display()
        ));
    }
    let file = fs::File::open(&clean).map_err(|e| format!("{}: {e}", clean.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", clean.display()))?;
    if !opened_meta.is_file() {
        return Err(format!("not a regular file: {}", clean.display()));
    }
    if opened_meta.len() > limit as u64 {
        return Err(format!(
            "file exceeds {limit} byte limit: {}",
            clean.display()
        ));
    }
    let mut bytes = Vec::with_capacity(opened_meta.len() as usize + 1);
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", clean.display()))?;
    if bytes.len() > limit {
        return Err(format!(
            "file exceeds {limit} byte limit: {}",
            clean.display()
        ));
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_utf8(path: &Path, limit: usize) -> Result<String, String> {
    let bytes = read_bounded_bytes(path, limit)?;
    String::from_utf8(bytes).map_err(|e| format!("{}: invalid utf-8: {e}", path.display()))
}

pub(crate) fn read_bounded_regular_file(path: &Path) -> Result<String, String> {
    read_bounded_utf8(path, MAX_SCAN_BYTES)
}

pub(crate) fn atomic_write_bytes(target: &Path, content: &[u8]) -> Result<(), String> {
    let clean = clean_non_empty_path(target)?;
    let raw_parent = clean
        .parent()
        .ok_or_else(|| format!("missing parent directory for {}", clean.display()))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    ensure_non_symlink_dir_creating(parent)?;
    match fs::symlink_metadata(&clean) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to overwrite symlink: {}",
                    clean.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "refusing to overwrite directory: {}",
                    clean.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", clean.display())),
    }

    let base_full = clean
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("nfrd");
    let mut base_end = base_full.len().min(180);
    while !base_full.is_char_boundary(base_end) {
        base_end -= 1;
    }
    let base = &base_full[..base_end];
    let pid = std::process::id();

    let mut opened: Option<(PathBuf, fs::File)> = None;
    for _ in 0..MAX_TEMP_RETRIES {
        let seq = WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{base}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        match opts.open(&tmp) {
            Ok(file) => {
                opened = Some((tmp, file));
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", tmp.display())),
        }
    }

    let (tmp, mut f) = opened.ok_or_else(|| {
        format!(
            "failed to allocate unique temp file for {} after {MAX_TEMP_RETRIES} attempts",
            clean.display()
        )
    })?;

    if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", tmp.display()));
    }
    drop(f);
    fs::rename(&tmp, &clean).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", clean.display())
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

fn history_dir_path(store_dir: &Path) -> PathBuf {
    store_dir.join(HISTORY_DIRNAME)
}

fn history_toml_path(store_dir: &Path) -> PathBuf {
    history_dir_path(store_dir).join(HISTORY_FILENAME)
}

fn blobs_dir_path(store_dir: &Path) -> PathBuf {
    history_dir_path(store_dir).join(BLOBS_DIRNAME)
}

fn blob_manifest_path(store_dir: &Path, sha256: &str) -> PathBuf {
    blobs_dir_path(store_dir).join(format!("{sha256}.toml"))
}

fn ensure_store_dirs(store_dir: &Path) -> Result<(), String> {
    ensure_non_symlink_dir(store_dir)?;
    ensure_non_symlink_dir(&store_dir.join("cellar"))?;
    let hist = history_dir_path(store_dir);
    reject_symlinks_in_dir(&hist)?;
    let blobs = blobs_dir_path(store_dir);
    reject_symlinks_in_dir(&blobs)?;
    Ok(())
}

pub(crate) fn path_exists_no_symlink(path: &Path) -> Result<bool, String> {
    let clean = clean_non_empty_path(path)?;
    match fs::symlink_metadata(&clean) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("symlink rejected: {}", clean.display()));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", clean.display())),
    }
}

fn verify_lock_entry_parity(
    entry: &nfrd_core::package::LockEntry,
    pkg: &VerifiedPackage,
    context: &str,
) -> Result<(), String> {
    if pkg.id != entry.id || pkg.version != entry.version {
        return Err(format!(
            "{context} metadata mismatch for {}@{}",
            entry.id, entry.version
        ));
    }
    if pkg.sha256 != entry.sha256 {
        return Err(format!(
            "{}",
            PackageError::DigestMismatch {
                expected: entry.sha256.clone(),
                actual: pkg.sha256.clone(),
            }
        ));
    }
    if entry.ruleset_version != RULESET_VERSION {
        return Err(format!(
            "{context} ruleset mismatch for {}@{}: expected {RULESET_VERSION}, found {}",
            entry.id, entry.version, entry.ruleset_version
        ));
    }
    if entry.capability_count != pkg.capabilities.len() {
        return Err(format!(
            "{context} capability_count mismatch for {}@{}: expected {}, found {}",
            entry.id,
            entry.version,
            pkg.capabilities.len(),
            entry.capability_count
        ));
    }
    Ok(())
}

fn load_lockfile(store_dir: &Path) -> Result<Lockfile, String> {
    ensure_non_symlink_dir(store_dir)?;
    let lock_path = store_dir.join(LOCK_FILENAME);
    if !path_exists_no_symlink(&lock_path)? {
        return Ok(Lockfile::default());
    }
    let raw = read_bounded_regular_file(&lock_path)?;
    Lockfile::parse(&raw).map_err(|e| format!("{}: {e}", lock_path.display()))
}

fn load_verified_packages_with_raw(
    store_dir: &Path,
) -> Result<Vec<(VerifiedPackage, String)>, String> {
    let store_dir = clean_non_empty_path(store_dir)?;
    ensure_non_symlink_dir(&store_dir)?;
    let cellar_root = store_dir.join("cellar");
    ensure_non_symlink_dir(&cellar_root)?;
    let lock = load_lockfile(&store_dir)?;
    let mut verified = Vec::with_capacity(lock.packages.len());
    for entry in &lock.packages {
        let pkg_dir = cellar_root.join(&entry.id);
        ensure_non_symlink_dir(&pkg_dir)?;
        let ver_dir = pkg_dir.join(&entry.version);
        ensure_non_symlink_dir(&ver_dir)?;
        let manifest_path = cellar_manifest_path(&store_dir, &entry.id, &entry.version);
        let raw = read_bounded_regular_file(&manifest_path)?;
        let pkg = validate_package(&raw)
            .map_err(|e| format!("package {}@{}: {e}", entry.id, entry.version))?;
        verify_lock_entry_parity(entry, &pkg, "lockfile")?;
        verified.push((pkg, raw));
    }
    let pkgs_only: Vec<VerifiedPackage> = verified.iter().map(|(p, _)| p.clone()).collect();
    validate_package_set(&pkgs_only)
        .map_err(|e| format!("package dependency validation failed: {e}"))?;
    Ok(verified)
}

pub fn load_verified_packages(store_dir: &Path) -> Result<Vec<VerifiedPackage>, String> {
    Ok(load_verified_packages_with_raw(store_dir)?
        .into_iter()
        .map(|(pkg, _)| pkg)
        .collect())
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

fn load_verified_history_if_present(
    store_dir: &Path,
    lock: &Lockfile,
) -> Result<Option<CellarHistory>, String> {
    let hist_dir = history_dir_path(store_dir);
    reject_symlinks_in_dir(&hist_dir)?;
    let blobs_dir = blobs_dir_path(store_dir);
    reject_symlinks_in_dir(&blobs_dir)?;
    let hist_path = history_toml_path(store_dir);
    if !path_exists_no_symlink(&hist_path)? {
        return Ok(None);
    }
    let raw = read_bounded_utf8(&hist_path, MAX_HISTORY_BYTES)?;
    let history = CellarHistory::parse(&raw)
        .map_err(|e| format!("cellar history {}: {e}", hist_path.display()))?;
    if history.revisions.is_empty() && !lock.packages.is_empty() {
        return Err("cellar history has 0 revisions while AgentKit.lock is non-empty".into());
    }
    history
        .verify_matches_lockfile(lock)
        .map_err(|e| format!("cellar history mismatch: {e}"))?;
    Ok(Some(history))
}

struct PreparedHistory<'a> {
    history: CellarHistory,
    backfill_blobs: Vec<(&'a str, &'a str)>,
    needs_backfill_write: bool,
}

fn prepare_history_with_backfill<'a>(
    existing_history: Option<CellarHistory>,
    current_lock: &Lockfile,
    existing_pairs: &'a [(VerifiedPackage, String)],
) -> Result<PreparedHistory<'a>, String> {
    if let Some(history) = existing_history {
        return Ok(PreparedHistory {
            history,
            backfill_blobs: Vec::new(),
            needs_backfill_write: false,
        });
    }
    if current_lock.packages.is_empty() {
        return Ok(PreparedHistory {
            history: CellarHistory::default(),
            backfill_blobs: Vec::new(),
            needs_backfill_write: false,
        });
    }
    let target = if current_lock.packages.len() == 1 {
        current_lock.packages[0].id.clone()
    } else {
        "*".to_string()
    };
    let mut history = CellarHistory::default();
    history
        .record(HistoryAction::Install, target, current_lock.clone())
        .map_err(|e| e.to_string())?;
    let backfill_blobs = existing_pairs
        .iter()
        .map(|(p, r)| (p.sha256.as_str(), r.as_str()))
        .collect();
    Ok(PreparedHistory {
        history,
        backfill_blobs,
        needs_backfill_write: true,
    })
}

fn remove_dir_safe(dir: &Path) -> Result<(), String> {
    let clean = clean_non_empty_path(dir)?;
    ensure_non_symlink_dir(&clean)?;
    match fs::symlink_metadata(&clean) {
        Ok(_) => {
            reject_symlinks_recursive(&clean)?;
            fs::remove_dir_all(&clean).map_err(|e| format!("{}: {e}", clean.display()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", clean.display())),
    }
}

fn reject_symlinks_recursive(dir: &Path) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink rejected: {}", path.display()));
        }
        if meta.is_dir() {
            reject_symlinks_recursive(&path)?;
        }
    }
    Ok(())
}

pub fn install(
    source: &Path,
    store_dir: &Path,
    stamp_path: Option<&Path>,
    trusted_key: Option<&str>,
) -> Result<String, String> {
    use nfrd_core::stamp::{MAX_ARCHIVE_BYTES, Stamp, extract_archive, verify_archive_stamp};

    let clean_source = clean_non_empty_path(source)?;
    let store_dir = clean_non_empty_path(store_dir)?;
    let meta = fs::symlink_metadata(&clean_source)
        .map_err(|e| format!("{}: {e}", clean_source.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink source rejected: {}",
            clean_source.display()
        ));
    }

    let (raw, pkg, verified_signer) = match (stamp_path, trusted_key) {
        (Some(sp), Some(key)) => {
            if meta.is_dir() {
                return Err("signed install requires a .agentkit.tar package archive".into());
            }
            let archive_bytes = read_bounded_bytes(&clean_source, MAX_ARCHIVE_BYTES)?;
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
                read_bounded_regular_file(&clean_source.join(MANIFEST_FILENAME))?
            } else if clean_source.extension().and_then(|e| e.to_str()) == Some("tar") {
                let archive_bytes = read_bounded_bytes(&clean_source, MAX_ARCHIVE_BYTES)?;
                let extracted =
                    extract_archive(&archive_bytes).map_err(|e| format!("archive error: {e}"))?;
                let fresh_scan = nfrd_core::security::scan_target(
                    nfrd_core::security::ScanTarget::PackageManifest,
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
                read_bounded_regular_file(&clean_source)?
            };
            let pkg = validate_package(&raw).map_err(|e| format!("package rejected: {e}"))?;
            (raw, pkg, None)
        }
        _ => {
            return Err("signed install requires both --stamp and --trusted-key".into());
        }
    };

    ensure_store_dirs(&store_dir)?;
    let store_exists = path_exists_no_symlink(&store_dir)?;
    let existing_pairs = if store_exists {
        load_verified_packages_with_raw(&store_dir)?
    } else {
        Vec::new()
    };
    let current_lock = if store_exists {
        load_lockfile(&store_dir)?
    } else {
        Lockfile::default()
    };
    let existing_history = if store_exists {
        load_verified_history_if_present(&store_dir, &current_lock)?
    } else {
        None
    };

    let old_entry = current_lock
        .packages
        .iter()
        .find(|e| e.id == pkg.id)
        .map(|e| (e.version.clone(), e.sha256.clone()));

    let mut candidate_pkgs: Vec<VerifiedPackage> = existing_pairs
        .iter()
        .map(|(p, _)| p.clone())
        .filter(|p| p.id != pkg.id)
        .collect();
    candidate_pkgs.push(pkg.clone());

    // Enforce both SemVer package-dependency closure and capability-graph admission BEFORE mutating disk.
    validate_package_set(&candidate_pkgs)
        .map_err(|e| format!("package dependency validation failed: {e}"))?;
    let mut candidate_nodes = builtin();
    for p in &candidate_pkgs {
        candidate_nodes.extend(p.capabilities.clone());
    }
    Registry::new(candidate_nodes, &[])
        .map_err(|e| format!("dependency or catalog admission failed: {e}"))?;

    // Check target cellar dirs and serialize updated lockfile & history IN MEMORY before any disk write.
    let cellar_pkg_dir = store_dir.join("cellar").join(&pkg.id);
    ensure_non_symlink_dir(&cellar_pkg_dir)?;
    ensure_non_symlink_dir(&cellar_pkg_dir.join(&pkg.version))?;
    if let Some((old_ver, _)) = &old_entry
        && old_ver != &pkg.version
    {
        ensure_non_symlink_dir(&cellar_pkg_dir.join(old_ver))?;
    }

    let PreparedHistory {
        mut history,
        backfill_blobs,
        needs_backfill_write,
    } = prepare_history_with_backfill(existing_history, &current_lock, &existing_pairs)?;

    let is_noop = old_entry
        .as_ref()
        .is_some_and(|(old_ver, old_sha)| old_ver == &pkg.version && old_sha == &pkg.sha256);

    let serialized_update = if !is_noop {
        let mut lock = current_lock;
        lock.upsert(pkg.to_lock_entry());
        let action = if old_entry.is_some() {
            HistoryAction::Upgrade
        } else {
            HistoryAction::Install
        };
        history
            .record(action, pkg.id.clone(), lock.clone())
            .map_err(|e| e.to_string())?;
        let lock_toml = lock.to_toml().map_err(|e| e.to_string())?;
        let hist_toml = history.to_toml().map_err(|e| e.to_string())?;
        Some((Some(lock_toml), hist_toml))
    } else if needs_backfill_write {
        let hist_toml = history.to_toml().map_err(|e| e.to_string())?;
        Some((None, hist_toml))
    } else {
        None
    };

    for (sha, blob_raw) in backfill_blobs {
        atomic_write(&blob_manifest_path(&store_dir, sha), blob_raw)?;
    }

    let blob_path = blob_manifest_path(&store_dir, &pkg.sha256);
    atomic_write(&blob_path, &raw)?;
    let target_manifest = cellar_manifest_path(&store_dir, &pkg.id, &pkg.version);
    atomic_write(&target_manifest, &raw)?;

    if let Some((maybe_lock_toml, hist_toml)) = serialized_update {
        if let Some(lock_toml) = maybe_lock_toml {
            atomic_write(&store_dir.join(LOCK_FILENAME), &lock_toml)?;
        }
        atomic_write(&history_toml_path(&store_dir), &hist_toml)?;
    }

    if let Some((old_ver, _)) = old_entry
        && old_ver != pkg.version
    {
        let old_ver_dir = cellar_pkg_dir.join(&old_ver);
        remove_dir_safe(&old_ver_dir)?;
    }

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
    let store_dir = clean_non_empty_path(store_dir)?;
    ensure_store_dirs(&store_dir)?;
    let existing_pairs = load_verified_packages_with_raw(&store_dir)?;
    let current_lock = load_lockfile(&store_dir)?;
    let existing_history = load_verified_history_if_present(&store_dir, &current_lock)?;

    let before = existing_pairs.len();
    let remaining: Vec<VerifiedPackage> = existing_pairs
        .iter()
        .map(|(p, _)| p.clone())
        .filter(|p| p.id != pkg_id)
        .collect();
    if remaining.len() == before {
        return Err(format!("package not installed: {pkg_id}"));
    }

    // Fail closed if another installed package depends on `pkg_id` or its capabilities BEFORE mutating disk.
    validate_package_set(&remaining)
        .map_err(|e| format!("cannot uninstall {pkg_id}; dependency check failed: {e}"))?;
    let mut remaining_nodes = builtin();
    for p in &remaining {
        remaining_nodes.extend(p.capabilities.clone());
    }
    Registry::new(remaining_nodes, &[])
        .map_err(|e| format!("cannot uninstall {pkg_id}; required by remaining catalog: {e}"))?;

    let PreparedHistory {
        mut history,
        backfill_blobs,
        ..
    } = prepare_history_with_backfill(existing_history, &current_lock, &existing_pairs)?;

    let mut lock = current_lock;
    lock.remove(pkg_id);
    history
        .record(HistoryAction::Uninstall, pkg_id.to_string(), lock.clone())
        .map_err(|e| e.to_string())?;
    let lock_toml = lock.to_toml().map_err(|e| e.to_string())?;
    let hist_toml = history.to_toml().map_err(|e| e.to_string())?;

    for (sha, blob_raw) in backfill_blobs {
        atomic_write(&blob_manifest_path(&store_dir, sha), blob_raw)?;
    }
    atomic_write(&store_dir.join(LOCK_FILENAME), &lock_toml)?;
    atomic_write(&history_toml_path(&store_dir), &hist_toml)?;

    let pkg_cellar = store_dir.join("cellar").join(pkg_id);
    remove_dir_safe(&pkg_cellar)?;
    Ok(format!("uninstalled: {pkg_id}\n"))
}

pub fn rollback(
    store_dir: &Path,
    revision: Option<u64>,
    package: Option<&str>,
    list_only: bool,
) -> Result<String, String> {
    if revision.is_some() && package.is_some() {
        return Err("cannot combine --revision and --package".into());
    }
    if list_only && (revision.is_some() || package.is_some()) {
        return Err("cannot combine --list with --revision or --package".into());
    }

    let store_dir = clean_non_empty_path(store_dir)?;
    ensure_store_dirs(&store_dir)?;
    let store_exists = path_exists_no_symlink(&store_dir)?;
    let current_lock = if store_exists {
        load_lockfile(&store_dir)?
    } else {
        Lockfile::default()
    };

    if list_only {
        if let Some(history) = load_verified_history_if_present(&store_dir, &current_lock)? {
            return Ok(history.render_tsv());
        }
        return Ok(CellarHistory::default().render_tsv());
    }

    let mut history = load_verified_history_if_present(&store_dir, &current_lock)?
        .ok_or_else(|| "no cellar history found; cannot rollback".to_string())?;

    let (source_rev, target_lock) = if let Some(pkg_id) = package {
        history
            .resolve_package_rollback(pkg_id, None)
            .map_err(|e| e.to_string())?
    } else {
        let rev = history
            .resolve_store_rollback(revision)
            .map_err(|e| e.to_string())?;
        (rev.revision, rev.lockfile.clone())
    };

    let cellar_root = store_dir.join("cellar");
    let mut restored = Vec::with_capacity(target_lock.packages.len());
    for entry in &target_lock.packages {
        let blob_path = blob_manifest_path(&store_dir, &entry.sha256);
        let raw = if path_exists_no_symlink(&blob_path)? {
            read_bounded_regular_file(&blob_path)?
        } else {
            let pkg_dir = cellar_root.join(&entry.id);
            ensure_non_symlink_dir(&pkg_dir)?;
            let ver_dir = pkg_dir.join(&entry.version);
            ensure_non_symlink_dir(&ver_dir)?;
            let fallback = cellar_manifest_path(&store_dir, &entry.id, &entry.version);
            read_bounded_regular_file(&fallback).map_err(|_| {
                format!(
                    "missing manifest blob for {}@{} ({})",
                    entry.id, entry.version, entry.sha256
                )
            })?
        };
        let pkg = validate_package(&raw).map_err(|e| {
            format!(
                "rollback validation failed for {}@{}: {e}",
                entry.id, entry.version
            )
        })?;
        verify_lock_entry_parity(entry, &pkg, "rollback")?;
        restored.push((pkg, raw));
    }

    let candidate_pkgs: Vec<VerifiedPackage> = restored.iter().map(|(p, _)| p.clone()).collect();
    validate_package_set(&candidate_pkgs)
        .map_err(|e| format!("rollback dependency validation failed: {e}"))?;
    let mut candidate_nodes = builtin();
    for p in &candidate_pkgs {
        candidate_nodes.extend(p.capabilities.clone());
    }
    Registry::new(candidate_nodes, &[])
        .map_err(|e| format!("rollback catalog admission failed: {e}"))?;

    for (pkg, _) in &restored {
        let cellar_pkg_dir = cellar_root.join(&pkg.id);
        ensure_non_symlink_dir(&cellar_pkg_dir)?;
        ensure_non_symlink_dir(&cellar_pkg_dir.join(&pkg.version))?;
    }

    // Record and serialize lockfile + history IN MEMORY before mutating any file on disk.
    let target_pkg = package.unwrap_or("*").to_string();
    let recorded_rev = history
        .record(HistoryAction::Rollback, target_pkg, target_lock.clone())
        .map_err(|e| e.to_string())?;
    let lock_toml = target_lock.to_toml().map_err(|e| e.to_string())?;
    let hist_toml = history.to_toml().map_err(|e| e.to_string())?;

    for (pkg, raw) in &restored {
        atomic_write(&blob_manifest_path(&store_dir, &pkg.sha256), raw)?;
        atomic_write(
            &cellar_manifest_path(&store_dir, &pkg.id, &pkg.version),
            raw,
        )?;
    }

    atomic_write(&store_dir.join(LOCK_FILENAME), &lock_toml)?;
    atomic_write(&history_toml_path(&store_dir), &hist_toml)?;

    prune_stale_cellar_entries(&store_dir, &target_lock)?;

    Ok(format!(
        "rolled_back_to_revision: {source_rev}\nrecorded_revision: {recorded_rev}\npackages: {}\n",
        target_lock.packages.len()
    ))
}

fn prune_stale_cellar_entries(store_dir: &Path, target_lock: &Lockfile) -> Result<(), String> {
    let cellar_root = store_dir.join("cellar");
    if !path_exists_no_symlink(&cellar_root)? {
        return Ok(());
    }
    ensure_non_symlink_dir(&cellar_root)?;
    let active: BTreeMap<&str, &str> = target_lock
        .packages
        .iter()
        .map(|e| (e.id.as_str(), e.version.as_str()))
        .collect();

    for id_entry in
        fs::read_dir(&cellar_root).map_err(|e| format!("{}: {e}", cellar_root.display()))?
    {
        let id_entry = id_entry.map_err(|e| format!("{}: {e}", cellar_root.display()))?;
        let id_path = id_entry.path();
        let id_meta =
            fs::symlink_metadata(&id_path).map_err(|e| format!("{}: {e}", id_path.display()))?;
        if id_meta.file_type().is_symlink() {
            return Err(format!("symlink directory rejected: {}", id_path.display()));
        }
        if !id_meta.is_dir() {
            continue;
        }
        let Some(id_name) = id_entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(&active_ver) = active.get(id_name.as_str()) else {
            remove_dir_safe(&id_path)?;
            continue;
        };

        for ver_entry in
            fs::read_dir(&id_path).map_err(|e| format!("{}: {e}", id_path.display()))?
        {
            let ver_entry = ver_entry.map_err(|e| format!("{}: {e}", id_path.display()))?;
            let ver_path = ver_entry.path();
            let ver_meta = fs::symlink_metadata(&ver_path)
                .map_err(|e| format!("{}: {e}", ver_path.display()))?;
            if ver_meta.file_type().is_symlink() {
                return Err(format!(
                    "symlink directory rejected: {}",
                    ver_path.display()
                ));
            }
            if !ver_meta.is_dir() {
                continue;
            }
            let Some(ver_name) = ver_entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if ver_name != active_ver {
                remove_dir_safe(&ver_path)?;
            }
        }
    }
    Ok(())
}

pub fn list(store_dir: Option<&Path>) -> Result<String, String> {
    let mut out = String::from("source\tid\tversion\tcapabilities\tsha256\n");
    let builtins = builtin();
    let mut by_feature: BTreeMap<&str, usize> = BTreeMap::new();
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
    if let Some(dir) = store_dir {
        let dir = clean_non_empty_path(dir)?;
        if path_exists_no_symlink(&dir)? {
            for pkg in load_verified_packages(&dir)? {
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
    }
    Ok(out)
}

pub fn doctor(store_dir: Option<&Path>) -> Result<String, String> {
    doctor_with_config(store_dir, None, None)
}

pub(crate) fn doctor_with_config(
    store_dir: Option<&Path>,
    config: Option<(&WorkspaceConfig, &[String])>,
    verified_memory_count: Option<usize>,
) -> Result<String, String> {
    let builtins = builtin();
    audit_catalog(&builtins)?;
    let mut pkg_count = 0usize;
    let mut history_revisions = 0usize;
    let mut registries_verified = 0usize;
    let mut installed_pkgs = Vec::new();
    let mut reg_state = RegistryState::default();

    let nodes = if let Some(dir) = store_dir {
        let dir = clean_non_empty_path(dir)?;
        ensure_store_dirs(&dir)?;
        let pkgs = load_verified_packages(&dir)?;
        pkg_count = pkgs.len();
        installed_pkgs = pkgs.clone();
        let lock = if path_exists_no_symlink(&dir)? {
            load_lockfile(&dir)?
        } else {
            Lockfile::default()
        };
        if let Some(history) = load_verified_history_if_present(&dir, &lock)? {
            history_revisions = history.revisions.len();
            let mut checked_blobs = BTreeSet::new();
            for rev in &history.revisions {
                for entry in &rev.lockfile.packages {
                    if !checked_blobs.insert((
                        entry.id.clone(),
                        entry.version.clone(),
                        entry.sha256.clone(),
                    )) {
                        continue;
                    }
                    let blob_path = blob_manifest_path(&dir, &entry.sha256);
                    let raw = read_bounded_regular_file(&blob_path)?;
                    let pkg = validate_package(&raw)
                        .map_err(|e| format!("history blob {}@{}: {e}", entry.id, entry.version))?;
                    verify_lock_entry_parity(entry, &pkg, "history blob")?;
                }
            }
        }
        let reg_path = dir.join(REGISTRIES_FILENAME);
        if path_exists_no_symlink(&reg_path)? {
            reg_state = load_registry_state(&dir)?;
            for rec in &reg_state.registries {
                let tr_path = clean_non_empty_path(Path::new(&rec.trust_root_path))?;
                let tr_bytes = read_bounded_bytes(&tr_path, MAX_SCAN_BYTES)?;
                rec.verify_trust_root_bytes(&tr_bytes)
                    .map_err(|e| e.to_string())?;
                let tr_str = std::str::from_utf8(&tr_bytes)
                    .map_err(|e| format!("{}: invalid utf-8: {e}", tr_path.display()))?;
                let trust_root =
                    TrustRoot::parse(tr_str).map_err(|e| format!("{}: {e}", tr_path.display()))?;

                let dist_path = clean_non_empty_path(Path::new(&rec.dist_dir))?;
                ensure_existing_non_symlink_dir(&dist_path)?;

                let idx_path = clean_non_empty_path(Path::new(&rec.index_path))?;
                let idx_raw = read_bounded_utf8(&idx_path, MAX_INDEX_BYTES)?;
                let idx = StaticIndex::parse(&idx_raw)
                    .map_err(|e| format!("{}: {e}", idx_path.display()))?;
                verify_static_index(&idx, &trust_root, rec.last_verified_seq)
                    .map_err(|e| e.to_string())?;
            }
            registries_verified = reg_state.registries.len();
        }
        let mut all = builtins;
        for p in pkgs {
            all.extend(p.capabilities);
        }
        all
    } else {
        builtins
    };

    let registry = if let Some((cfg, effective_enable)) = config {
        cfg.verify_installed_packages(&installed_pkgs)
            .map_err(|e| e.to_string())?;
        if let Some(default_reg) = &cfg.default_registry
            && reg_state.get(default_reg).is_none()
        {
            return Err(format!(
                "workspace default_registry not configured in store: {default_reg}"
            ));
        }
        let registry = Registry::new(nodes, effective_enable).map_err(|e| e.to_string())?;
        let policy = cfg.pruning_policy().map_err(|e| e.to_string())?;
        registry.with_pruning(&policy).map_err(|e| e.to_string())?
    } else {
        Registry::new(nodes, &[]).map_err(|e| e.to_string())?
    };

    let mut out = format!(
        "status: healthy\nruleset: {RULESET_VERSION}\nfeatures_available: {}\ncellar_packages_verified: {pkg_count}\nhistory_revisions: {history_revisions}\nregistries_verified: {registries_verified}\n",
        registry
            .available_features()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ")
    );
    if config.is_some() {
        out.push_str("workspace_config: verified\n");
    }
    if let Some(count) = verified_memory_count {
        let _ = writeln!(out, "memory_entries_verified: {count}");
    }
    Ok(out)
}

fn to_clean_local_path_str(path: &Path) -> Result<String, String> {
    let clean = clean_non_empty_path(path)?;
    let joined = if clean.is_absolute() {
        clean
    } else {
        std::env::current_dir()
            .map_err(|e| format!("current directory unavailable: {e}"))?
            .join(clean)
    };
    let normalized: PathBuf = joined.components().collect();
    let s = normalized
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 path rejected: {}", normalized.display()))?
        .to_string();
    if !is_valid_local_path_str(&s) {
        return Err(format!("invalid local path: {s}"));
    }
    Ok(s)
}

pub(crate) fn load_registry_state(store_dir: &Path) -> Result<RegistryState, String> {
    let clean_store = clean_non_empty_path(store_dir)?;
    ensure_non_symlink_dir(&clean_store)?;
    let reg_path = clean_store.join(REGISTRIES_FILENAME);
    if !path_exists_no_symlink(&reg_path)? {
        return Ok(RegistryState::default());
    }
    let raw = read_bounded_utf8(&reg_path, MAX_REGISTRIES_BYTES)?;
    RegistryState::parse(&raw).map_err(|e| format!("{}: {e}", reg_path.display()))
}

pub fn registry_add(
    store_dir: &Path,
    name: &str,
    index_path: &Path,
    dist_dir: &Path,
    trust_root_path: &Path,
) -> Result<String, String> {
    if !is_valid_key_id(name) {
        return Err(format!("invalid registry name: {name}"));
    }
    let clean_store = clean_non_empty_path(store_dir)?;
    ensure_non_symlink_dir(&clean_store)?;
    let clean_index = clean_non_empty_path(index_path)?;
    let clean_dist = clean_non_empty_path(dist_dir)?;
    let clean_trust = clean_non_empty_path(trust_root_path)?;

    if clean_index.is_relative() {
        ensure_relative_components_no_symlink(Path::new("."), &clean_index, false)?;
    }
    if clean_dist.is_relative() {
        ensure_relative_components_no_symlink(Path::new("."), &clean_dist, true)?;
    }
    if clean_trust.is_relative() {
        ensure_relative_components_no_symlink(Path::new("."), &clean_trust, false)?;
    }

    ensure_existing_non_symlink_dir(&clean_dist)?;

    let trust_bytes = read_bounded_bytes(&clean_trust, MAX_SCAN_BYTES)?;
    let trust_root_sha256 = sha256_hex(&trust_bytes);
    let trust_str = std::str::from_utf8(&trust_bytes)
        .map_err(|e| format!("{}: invalid utf-8: {e}", clean_trust.display()))?;
    let trust_root =
        TrustRoot::parse(trust_str).map_err(|e| format!("{}: {e}", clean_trust.display()))?;

    let index_raw = read_bounded_utf8(&clean_index, MAX_INDEX_BYTES)?;
    let index =
        StaticIndex::parse(&index_raw).map_err(|e| format!("{}: {e}", clean_index.display()))?;

    let mut state = load_registry_state(&clean_store)?;
    let min_seq = state
        .get(name)
        .map(|r| r.last_verified_seq)
        .unwrap_or(1)
        .max(1);
    let verified = verify_static_index(&index, &trust_root, min_seq).map_err(|e| e.to_string())?;

    let index_str = to_clean_local_path_str(&clean_index)?;
    let dist_str = to_clean_local_path_str(&clean_dist)?;
    let trust_str_path = to_clean_local_path_str(&clean_trust)?;

    state
        .upsert(RegistryRecord {
            name: name.to_string(),
            index_path: index_str,
            dist_dir: dist_str,
            trust_root_path: trust_str_path,
            trust_root_sha256: trust_root_sha256.clone(),
            last_verified_seq: verified.index_seq(),
        })
        .map_err(|e| e.to_string())?;
    let rendered = state.to_toml().map_err(|e| e.to_string())?;
    atomic_write(&clean_store.join(REGISTRIES_FILENAME), &rendered)?;

    Ok(format!(
        "registered: {name}\nseq: {}\ntrust_root_sha256: {trust_root_sha256}\npackages: {}\n",
        verified.index_seq(),
        verified.packages().len()
    ))
}

pub fn registry_list(store_dir: Option<&Path>) -> Result<String, String> {
    let Some(dir) = store_dir else {
        return Ok(RegistryState::default().render_tsv());
    };
    let state = load_registry_state(dir)?;
    Ok(state.render_tsv())
}

pub fn registry_remove(store_dir: &Path, name: &str) -> Result<String, String> {
    if !is_valid_key_id(name) {
        return Err(format!("invalid registry name: {name}"));
    }
    let clean_store = clean_non_empty_path(store_dir)?;
    let mut state = load_registry_state(&clean_store)?;
    if !state.remove(name) {
        return Err(format!("registry not found: {name}"));
    }
    let rendered = state.to_toml().map_err(|e| e.to_string())?;
    atomic_write(&clean_store.join(REGISTRIES_FILENAME), &rendered)?;
    Ok(format!("removed: {name}\n"))
}

pub(crate) type LoadedIndexDist = (VerifiedIndex, PathBuf, Option<(RegistryState, String)>);

pub(crate) fn load_verified_index_and_dist(
    store_dir: Option<&Path>,
    from_index: Option<&Path>,
    dist: Option<&Path>,
    trust_root: Option<&Path>,
    trusted_key: Option<&str>,
    registry: Option<&str>,
    min_seq: u64,
) -> Result<LoadedIndexDist, String> {
    if min_seq == 0 {
        return Err("--min-seq must be >= 1".into());
    }
    match (from_index, registry) {
        (None, Some(reg_name)) => {
            if dist.is_some() || trust_root.is_some() || trusted_key.is_some() {
                return Err(
                    "--dist, --trust-root, and --trusted-key cannot be combined with --registry"
                        .into(),
                );
            }
            if !is_valid_key_id(reg_name) {
                return Err(format!("invalid registry name: {reg_name}"));
            }
            let store = store_dir
                .ok_or_else(|| "store directory is required for --registry".to_string())?;
            let state = load_registry_state(store)?;
            let rec = state
                .get(reg_name)
                .ok_or_else(|| format!("registry not found: {reg_name}"))?
                .clone();

            let trust_path = clean_non_empty_path(Path::new(&rec.trust_root_path))?;
            let trust_bytes = read_bounded_bytes(&trust_path, MAX_SCAN_BYTES)?;
            rec.verify_trust_root_bytes(&trust_bytes)
                .map_err(|e| e.to_string())?;
            let trust_str = std::str::from_utf8(&trust_bytes)
                .map_err(|e| format!("{}: invalid utf-8: {e}", trust_path.display()))?;
            let root = TrustRoot::parse(trust_str)
                .map_err(|e| format!("{}: {e}", trust_path.display()))?;

            let clean_dist = clean_non_empty_path(Path::new(&rec.dist_dir))?;
            ensure_existing_non_symlink_dir(&clean_dist)?;

            let idx_path = clean_non_empty_path(Path::new(&rec.index_path))?;
            let idx_raw = read_bounded_utf8(&idx_path, MAX_INDEX_BYTES)?;
            let idx =
                StaticIndex::parse(&idx_raw).map_err(|e| format!("{}: {e}", idx_path.display()))?;
            let effective_min_seq = rec.last_verified_seq.max(min_seq);
            let verified =
                verify_static_index(&idx, &root, effective_min_seq).map_err(|e| e.to_string())?;
            Ok((verified, clean_dist, Some((state, rec.name))))
        }
        (Some(index_path), None) => {
            let root = match (trust_root, trusted_key) {
                (Some(path), None) => {
                    let raw = read_bounded_regular_file(path)?;
                    TrustRoot::parse(&raw).map_err(|e| format!("{}: {e}", path.display()))?
                }
                (None, Some(key)) => TrustRoot::from_single_key(key).map_err(|e| e.to_string())?,
                _ => return Err("provide exactly one of --trust-root or --trusted-key".into()),
            };
            let clean_idx = clean_non_empty_path(index_path)?;
            let resolved_dist = match dist {
                Some(d) => clean_non_empty_path(d)?,
                None => {
                    let parent = clean_idx.parent().unwrap_or_else(|| Path::new(""));
                    if parent.as_os_str().is_empty() {
                        PathBuf::from(".")
                    } else {
                        clean_non_empty_path(parent)?
                    }
                }
            };
            ensure_existing_non_symlink_dir(&resolved_dist)?;

            let idx_raw = read_bounded_utf8(&clean_idx, MAX_INDEX_BYTES)?;
            let idx = StaticIndex::parse(&idx_raw)
                .map_err(|e| format!("{}: {e}", clean_idx.display()))?;
            let verified = verify_static_index(&idx, &root, min_seq).map_err(|e| e.to_string())?;
            Ok((verified, resolved_dist, None))
        }
        (Some(_), Some(_)) => Err("cannot combine --from-index/--index with --registry".into()),
        (None, None) => Err("provide either --from-index or --registry".into()),
    }
}

pub fn apply_resolution_plan(
    store_dir: &Path,
    plan: &ResolutionPlan,
    dist_dir: &Path,
    package_trust_root: Option<&Path>,
    registry_update: Option<(RegistryState, String, u64)>,
    dry_run: bool,
) -> Result<String, String> {
    let store_dir = clean_non_empty_path(store_dir)?;
    let dist_dir = clean_non_empty_path(dist_dir)?;
    ensure_existing_non_symlink_dir(&dist_dir)?;

    let pkg_trust = match package_trust_root {
        Some(p) => {
            let raw = read_bounded_regular_file(p)?;
            Some(TrustRoot::parse(&raw).map_err(|e| format!("{}: {e}", p.display()))?)
        }
        None => None,
    };

    ensure_non_symlink_dir(&store_dir)?;
    let store_exists = path_exists_no_symlink(&store_dir)?;
    let existing_pairs = if store_exists {
        ensure_store_dirs(&store_dir)?;
        load_verified_packages_with_raw(&store_dir)?
    } else {
        Vec::new()
    };
    let current_lock = if store_exists {
        load_lockfile(&store_dir)?
    } else {
        Lockfile::default()
    };
    let existing_history = if store_exists {
        load_verified_history_if_present(&store_dir, &current_lock)?
    } else {
        None
    };

    let existing_by_id: BTreeMap<String, (VerifiedPackage, String)> = existing_pairs
        .iter()
        .map(|(p, raw)| (p.id.clone(), (p.clone(), raw.clone())))
        .collect();

    let mut resulting: Vec<(VerifiedPackage, String, PlanAction)> =
        Vec::with_capacity(plan.packages.len());
    for planned in &plan.packages {
        match planned.action {
            PlanAction::Keep => {
                let (pkg, raw) = existing_by_id
                    .get(&planned.id)
                    .ok_or_else(|| {
                        format!(
                            "resolution plan expected installed package {}@{} in cellar",
                            planned.id, planned.version
                        )
                    })?
                    .clone();
                if pkg.version != planned.version {
                    return Err(format!(
                        "cellar version mismatch for {}: expected {}, found {}",
                        planned.id, planned.version, pkg.version
                    ));
                }
                resulting.push((pkg, raw, PlanAction::Keep));
            }
            PlanAction::Install | PlanAction::Upgrade | PlanAction::Downgrade => {
                let entry = planned.index_entry.as_ref().ok_or_else(|| {
                    format!(
                        "missing index entry for planned package {}@{}",
                        planned.id, planned.version
                    )
                })?;
                if entry.id != planned.id || entry.version != planned.version {
                    return Err(format!(
                        "index entry mismatch: plan has {}@{}, entry has {}@{}",
                        planned.id, planned.version, entry.id, entry.version
                    ));
                }
                if !is_valid_package_id(&entry.id) {
                    return Err(format!("invalid package id: {}", entry.id));
                }
                Version::parse(&entry.version)
                    .map_err(|e| format!("invalid package version {}: {e}", entry.version))?;

                let archive_path =
                    dist_dir.join(format!("{}-{}.agentkit.tar", entry.id, entry.version));
                let stamp_path =
                    dist_dir.join(format!("{}-{}.stamp.toml", entry.id, entry.version));
                let archive_bytes = read_bounded_bytes(&archive_path, MAX_ARCHIVE_BYTES)?;
                let stamp_raw = read_bounded_regular_file(&stamp_path)?;
                let stamp = Stamp::parse(&stamp_raw)
                    .map_err(|e| format!("{}: {e}", stamp_path.display()))?;
                let verified =
                    verify_archive_stamp(&archive_bytes, &stamp, Some(&entry.signer_public_key))
                        .map_err(|e| {
                            format!(
                                "bundle {}@{} verification failed: {e}",
                                entry.id, entry.version
                            )
                        })?;

                if verified.package.id != entry.id
                    || verified.package.version != entry.version
                    || verified.package.license != entry.license
                {
                    return Err(format!(
                        "bundle metadata mismatch against index for {}@{}",
                        entry.id, entry.version
                    ));
                }
                if stamp.manifest_sha256 != entry.manifest_sha256
                    || verified.package.sha256 != entry.manifest_sha256
                {
                    return Err(format!(
                        "manifest_sha256 mismatch against index for {}@{}",
                        entry.id, entry.version
                    ));
                }
                if verified.archive_sha256 != entry.archive_sha256 {
                    return Err(format!(
                        "archive_sha256 mismatch against index for {}@{}",
                        entry.id, entry.version
                    ));
                }
                if stamp.scan_report_sha256 != entry.scan_report_sha256 {
                    return Err(format!(
                        "scan_report_sha256 mismatch against index for {}@{}",
                        entry.id, entry.version
                    ));
                }
                if stamp.ruleset_version != RULESET_VERSION
                    || entry.ruleset_version != RULESET_VERSION
                {
                    return Err(format!(
                        "ruleset_version mismatch against {RULESET_VERSION} for {}@{}",
                        entry.id, entry.version
                    ));
                }
                if verified.package.capabilities.len() != entry.capability_count {
                    return Err(format!(
                        "capability_count mismatch against index for {}@{}",
                        entry.id, entry.version
                    ));
                }
                if verified.package.dependencies != entry.dependencies {
                    return Err(format!(
                        "dependency mismatch between archive and index for {}@{}",
                        entry.id, entry.version
                    ));
                }

                if let Some(tr) = &pkg_trust {
                    match tr
                        .keys
                        .iter()
                        .find(|k| k.public_key == entry.signer_public_key)
                    {
                        Some(k) if !k.revoked => {}
                        Some(k) => {
                            return Err(format!(
                                "package {}@{} signer {} ({}) is revoked in package trust root",
                                entry.id, entry.version, k.id, k.public_key
                            ));
                        }
                        None => {
                            return Err(format!(
                                "package {}@{} signer {} is not trusted by package trust root",
                                entry.id, entry.version, entry.signer_public_key
                            ));
                        }
                    }
                }

                let extracted = extract_archive(&archive_bytes).map_err(|e| {
                    format!("archive error for {}@{}: {e}", entry.id, entry.version)
                })?;
                resulting.push((verified.package, extracted.manifest_toml, planned.action));
            }
        }
    }

    for id in existing_by_id.keys() {
        if !resulting.iter().any(|(p, _, _)| &p.id == id) {
            return Err(format!(
                "resolution plan omitted installed package {id}; aborting"
            ));
        }
    }

    let resulting_pkgs: Vec<VerifiedPackage> =
        resulting.iter().map(|(p, _, _)| p.clone()).collect();
    validate_package_set(&resulting_pkgs)
        .map_err(|e| format!("package dependency validation failed: {e}"))?;
    let mut candidate_nodes = builtin();
    for p in &resulting_pkgs {
        candidate_nodes.extend(p.capabilities.clone());
    }
    Registry::new(candidate_nodes, &[])
        .map_err(|e| format!("dependency or catalog admission failed: {e}"))?;

    if dry_run {
        return Ok(format!("{}dry_run: true\n", plan.render_tsv()));
    }

    if plan.is_noop() {
        if let Some((mut reg_state, reg_name, verified_seq)) = registry_update
            && reg_state
                .advance_seq(&reg_name, verified_seq)
                .map_err(|e| e.to_string())?
        {
            let reg_toml = reg_state.to_toml().map_err(|e| e.to_string())?;
            ensure_non_symlink_dir(&store_dir)?;
            atomic_write(&store_dir.join(REGISTRIES_FILENAME), &reg_toml)?;
        }
        return Ok(format!("{}changes: 0\n", plan.render_tsv()));
    }

    let cellar_root = store_dir.join("cellar");
    ensure_non_symlink_dir(&store_dir)?;
    ensure_non_symlink_dir(&cellar_root)?;

    let mut mutated_ids = Vec::new();
    let mut all_installs = true;
    let mut old_vers_to_prune: Vec<(String, String)> = Vec::new();
    for (pkg, _, action) in &resulting {
        if *action != PlanAction::Keep {
            mutated_ids.push(pkg.id.clone());
            if *action != PlanAction::Install {
                all_installs = false;
            }
            let pkg_dir = cellar_root.join(&pkg.id);
            ensure_non_symlink_dir(&pkg_dir)?;
            ensure_non_symlink_dir(&pkg_dir.join(&pkg.version))?;
            if let Some((old_pkg, _)) = existing_by_id.get(&pkg.id)
                && old_pkg.version != pkg.version
            {
                ensure_non_symlink_dir(&pkg_dir.join(&old_pkg.version))?;
                old_vers_to_prune.push((pkg.id.clone(), old_pkg.version.clone()));
            }
        }
    }

    let mut candidate_lock = Lockfile::default();
    for (pkg, _, _) in &resulting {
        candidate_lock.upsert(pkg.to_lock_entry());
    }

    let PreparedHistory {
        mut history,
        backfill_blobs,
        ..
    } = prepare_history_with_backfill(existing_history, &current_lock, &existing_pairs)?;

    let action = if all_installs {
        HistoryAction::Install
    } else {
        HistoryAction::Upgrade
    };
    let target_package = if mutated_ids.len() == 1 {
        mutated_ids[0].clone()
    } else {
        "*".to_string()
    };
    let recorded_rev = history
        .record(action, target_package, candidate_lock.clone())
        .map_err(|e| e.to_string())?;
    let lock_toml = candidate_lock.to_toml().map_err(|e| e.to_string())?;
    let hist_toml = history.to_toml().map_err(|e| e.to_string())?;
    let reg_toml_opt = if let Some((mut reg_state, reg_name, verified_seq)) = registry_update {
        if reg_state
            .advance_seq(&reg_name, verified_seq)
            .map_err(|e| e.to_string())?
        {
            Some(reg_state.to_toml().map_err(|e| e.to_string())?)
        } else {
            None
        }
    } else {
        None
    };

    for (sha, blob_raw) in backfill_blobs {
        atomic_write(&blob_manifest_path(&store_dir, sha), blob_raw)?;
    }
    for (pkg, raw, action) in &resulting {
        if *action != PlanAction::Keep {
            atomic_write(&blob_manifest_path(&store_dir, &pkg.sha256), raw)?;
            atomic_write(
                &cellar_manifest_path(&store_dir, &pkg.id, &pkg.version),
                raw,
            )?;
        }
    }
    atomic_write(&store_dir.join(LOCK_FILENAME), &lock_toml)?;
    atomic_write(&history_toml_path(&store_dir), &hist_toml)?;

    for (pkg_id, old_ver) in old_vers_to_prune {
        let pkg_dir = cellar_root.join(&pkg_id);
        ensure_non_symlink_dir(&pkg_dir)?;
        remove_dir_safe(&pkg_dir.join(&old_ver))?;
    }
    if let Some(reg_toml) = reg_toml_opt {
        atomic_write(&store_dir.join(REGISTRIES_FILENAME), &reg_toml)?;
    }

    Ok(format!(
        "{}recorded_revision: {recorded_rev}\n",
        plan.render_tsv()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrd_core::index::IndexEntry;
    use nfrd_core::solver::PlannedPackage;
    use nfrd_core::stamp::stamp_package;

    #[test]
    fn apply_resolution_plan_rejects_index_dependency_spoofing() {
        let tmp = std::env::temp_dir().join(format!("nfrd-store-dep-spoof-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let dist = tmp.join("dist");
        let store_dir = tmp.join("store");
        fs::create_dir_all(&dist).unwrap();

        let manifest = r#"
[package]
id = "alpha"
version = "1.0.0"
summary = "Package with hidden dependency."
license = "Apache-2.0"
permissions = []

[dependencies]
evil = "^1.0.0"

[[capabilities]]
id = "alpha.guide"
kind = "knowledge"
title = "Alpha"
summary = "Declarative summary for alpha."
"#;
        let bundle = stamp_package(manifest, &[42u8; 32]).unwrap();
        fs::write(dist.join("alpha-1.0.0.agentkit.tar"), &bundle.archive).unwrap();
        fs::write(
            dist.join("alpha-1.0.0.stamp.toml"),
            bundle.stamp.to_toml().unwrap(),
        )
        .unwrap();

        let spoofed_entry = IndexEntry {
            id: "alpha".into(),
            version: "1.0.0".into(),
            license: bundle.stamp.license.clone(),
            manifest_sha256: bundle.stamp.manifest_sha256.clone(),
            archive_sha256: bundle.stamp.archive_sha256.clone(),
            scan_report_sha256: bundle.stamp.scan_report_sha256.clone(),
            ruleset_version: bundle.stamp.ruleset_version.clone(),
            capability_count: bundle.stamp.capability_count,
            signer_public_key: bundle.stamp.public_key.clone(),
            dependencies: BTreeMap::new(), // stripped relative to archive AgentKit.toml
        };
        let plan = ResolutionPlan {
            packages: vec![PlannedPackage {
                id: "alpha".into(),
                version: "1.0.0".into(),
                action: PlanAction::Install,
                previous_version: None,
                index_entry: Some(spoofed_entry),
            }],
        };

        let err = apply_resolution_plan(&store_dir, &plan, &dist, None, None, false).unwrap_err();
        assert!(
            err.contains("dependency mismatch between archive and index"),
            "unexpected error: {err}"
        );
        assert!(!store_dir.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
