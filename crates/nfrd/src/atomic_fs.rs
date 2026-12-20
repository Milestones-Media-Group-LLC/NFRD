//! Exclusive, symlink-safe atomic file writer and directory validation helpers.
//! Shared between `store` (`package` feature) and `workspace_cli` (`ast` feature).
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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

#[cfg(all(test, feature = "ast", unix))]
pub(crate) fn current_write_seq() -> u64 {
    WRITE_SEQ.load(Ordering::Relaxed)
}
