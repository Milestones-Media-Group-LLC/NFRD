//! User-controlled CLI workspace AST indexing and snapshot queries (`G1`).
//! Never exposed on MCP; enforces `symlink_metadata` without following symlinks,
//! skips ignored/secret paths, and bounds file count and byte size.
use agentkit_core::graph::workspace::{
    MAX_WORKSPACE_BYTES, MAX_WORKSPACE_FILES, RawWorkspaceFile, WorkspaceRelation,
    WorkspaceSnapshot, build_snapshot,
};
use agentkit_core::security::MAX_SCAN_BYTES;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

const MAX_SNAPSHOT_FILE_BYTES: u64 = 8 * 1024 * 1024;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
];

fn is_sensitive_filename(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower == "id_rsa"
        || lower == "id_ed25519"
        || lower == "credentials.json"
        || lower == ".npmrc"
        || lower == ".pypirc"
}

pub fn index_workspace(root: &Path, out_path: &Path) -> Result<String, String> {
    let root_meta = fs::symlink_metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink workspace root rejected: {}",
            root.display()
        ));
    }
    if !root_meta.is_dir() {
        return Err(format!(
            "workspace root must be a directory: {}",
            root.display()
        ));
    }

    let mut raw_files = Vec::new();
    let mut skipped = Vec::new();
    let mut unsupported = Vec::new();
    let mut total_bytes = 0usize;

    walk_dir(
        root,
        "",
        0,
        &mut raw_files,
        &mut skipped,
        &mut unsupported,
        &mut total_bytes,
    )?;

    let snapshot = build_snapshot(raw_files, skipped, unsupported).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
    atomic_write_snapshot(out_path, &json)?;

    Ok(format!(
        "snapshot_sha256: {}\nfiles_indexed: {}\nnodes: {}\nedges: {}\nskipped: {}\nunsupported: {}\n",
        snapshot.snapshot_sha256,
        snapshot.files.len(),
        snapshot.nodes.len(),
        snapshot.edges.len(),
        snapshot.skipped_files.len(),
        snapshot.unsupported_files.len()
    ))
}

fn walk_dir(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    raw_files: &mut Vec<RawWorkspaceFile>,
    skipped: &mut Vec<String>,
    unsupported: &mut Vec<String>,
    total_bytes: &mut usize,
) -> Result<(), String> {
    if depth > 16 {
        skipped.push(format!("{rel_prefix}:max_depth"));
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            skipped.push(format!("{rel}:symlink"));
            continue;
        }
        if ft.is_dir() {
            if IGNORED_DIRS.contains(&name) || name.starts_with('.') {
                continue;
            }
            walk_dir(
                &path,
                &rel,
                depth + 1,
                raw_files,
                skipped,
                unsupported,
                total_bytes,
            )?;
            continue;
        }
        if !ft.is_file() {
            skipped.push(format!("{rel}:special_file"));
            continue;
        }
        if is_sensitive_filename(name) {
            skipped.push(format!("{rel}:sensitive_excluded"));
            continue;
        }
        let supported_ext = name.ends_with(".rs")
            || name.ends_with(".py")
            || name.ends_with(".ts")
            || name.ends_with(".tsx")
            || name.ends_with(".js");
        if !supported_ext {
            unsupported.push(rel);
            continue;
        }
        if raw_files.len() >= MAX_WORKSPACE_FILES {
            return Err("workspace file limit exceeded".into());
        }
        if meta.len() > MAX_SCAN_BYTES as u64 {
            skipped.push(format!("{rel}:size_limit"));
            continue;
        }
        let f = fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut buf = Vec::with_capacity(meta.len() as usize + 1);
        f.take((MAX_SCAN_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if buf.len() > MAX_SCAN_BYTES {
            skipped.push(format!("{rel}:size_limit"));
            continue;
        }
        let Ok(content) = String::from_utf8(buf) else {
            skipped.push(format!("{rel}:non_utf8"));
            continue;
        };
        *total_bytes = total_bytes.saturating_add(content.len());
        if *total_bytes > MAX_WORKSPACE_BYTES {
            return Err("workspace aggregate byte limit exceeded".into());
        }
        raw_files.push(RawWorkspaceFile {
            rel_path: rel,
            content,
        });
    }
    Ok(())
}

fn atomic_write_snapshot(out_path: &Path, json: &str) -> Result<(), String> {
    if out_path.exists() {
        let meta =
            fs::symlink_metadata(out_path).map_err(|e| format!("{}: {e}", out_path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink output rejected: {}", out_path.display()));
        }
    }
    let parent = out_path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        out_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot"),
        std::process::id()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(json.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("{}: {e}", tmp.display())
        })?;
    drop(f);
    fs::rename(&tmp, out_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", out_path.display())
    })
}

pub fn load_snapshot(path: &Path) -> Result<WorkspaceSnapshot, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "snapshot must be a regular non-symlink file: {}",
            path.display()
        ));
    }
    if meta.len() > MAX_SNAPSHOT_FILE_BYTES {
        return Err("snapshot exceeds size limit".into());
    }
    let f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    f.take(MAX_SNAPSHOT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_SNAPSHOT_FILE_BYTES {
        return Err("snapshot exceeds size limit".into());
    }
    let snap: WorkspaceSnapshot =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid snapshot json: {e}"))?;
    snap.verify_integrity().map_err(|e| e.to_string())?;
    Ok(snap)
}

pub fn parse_ws_relation(s: &str) -> Result<WorkspaceRelation, String> {
    match s {
        "contains" => Ok(WorkspaceRelation::Contains),
        "imports" => Ok(WorkspaceRelation::Imports),
        "calls" => Ok(WorkspaceRelation::Calls),
        "inherits" => Ok(WorkspaceRelation::Inherits),
        "implements" => Ok(WorkspaceRelation::Implements),
        "references" => Ok(WorkspaceRelation::References),
        "has-effect" | "has_effect" => Ok(WorkspaceRelation::HasEffect),
        _ => Err(format!("unknown workspace relation: {s}")),
    }
}
