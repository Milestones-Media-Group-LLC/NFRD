//! User-controlled CLI local package cellar, history, rollback, and lockfile adapter (`F2`).
//! Never exposed as MCP tools. Rejects symlinks, verifies SHA-256 against
//! `AgentKit.lock` and `history.toml`, and re-runs security + dependency admission at load time.
use agentkit_core::history::{CellarHistory, HistoryAction, MAX_HISTORY_BYTES};
use agentkit_core::package::{
    Lockfile, PackageError, VerifiedPackage, is_valid_package_id, validate_package,
    validate_package_set,
};
use agentkit_core::security::{MAX_SCAN_BYTES, RULESET_VERSION, audit_catalog};
use agentkit_core::{Capability, Registry, builtin};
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
        .unwrap_or("agentkit");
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

fn path_exists_no_symlink(path: &Path) -> Result<bool, String> {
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
    entry: &agentkit_core::package::LockEntry,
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
    use agentkit_core::stamp::{MAX_ARCHIVE_BYTES, Stamp, extract_archive, verify_archive_stamp};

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
    let builtins = builtin();
    audit_catalog(&builtins)?;
    let mut pkg_count = 0usize;
    let mut history_revisions = 0usize;
    let nodes = if let Some(dir) = store_dir {
        let dir = clean_non_empty_path(dir)?;
        ensure_store_dirs(&dir)?;
        let pkgs = load_verified_packages(&dir)?;
        pkg_count = pkgs.len();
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
        "status: healthy\nruleset: {RULESET_VERSION}\nfeatures_available: {}\ncellar_packages_verified: {pkg_count}\nhistory_revisions: {history_revisions}\n",
        registry
            .available_features()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ")
    ))
}
