//! User-controlled CLI workspace AST indexing and snapshot queries (`G1`).
//! Never exposed on MCP; enforces `symlink_metadata` without following symlinks,
//! skips ignored/secret paths, and bounds file count and byte size.
use nfrd_core::graph::workspace::{
    MAX_WORKSPACE_BYTES, MAX_WORKSPACE_FILES, RawWorkspaceFile, WorkspaceRelation,
    WorkspaceSnapshot, build_snapshot,
};
use nfrd_core::ignore::{
    IgnoreRules, MAX_IGNORE_BYTES, is_hardcoded_ignored_dir, is_sensitive_filename,
};
use nfrd_core::security::MAX_SCAN_BYTES;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

const MAX_SNAPSHOT_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn load_ignore_rules(root: &Path) -> Result<IgnoreRules, String> {
    let ignore_path = root.join(".nfrd.ignore");
    let meta = match fs::symlink_metadata(&ignore_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(IgnoreRules::default()),
        Err(e) => return Err(format!("{}: {e}", ignore_path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "ignore file must be a regular non-symlink file: {}",
            ignore_path.display()
        ));
    }
    if meta.len() > MAX_IGNORE_BYTES as u64 {
        return Err(format!(
            "ignore file exceeds {MAX_IGNORE_BYTES} byte limit: {}",
            ignore_path.display()
        ));
    }
    let f = fs::File::open(&ignore_path).map_err(|e| format!("{}: {e}", ignore_path.display()))?;
    let opened = f
        .metadata()
        .map_err(|e| format!("{}: {e}", ignore_path.display()))?;
    if !opened.is_file() || opened.len() > MAX_IGNORE_BYTES as u64 {
        return Err(format!(
            "ignore file exceeds {MAX_IGNORE_BYTES} byte limit: {}",
            ignore_path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize + 1);
    f.take((MAX_IGNORE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", ignore_path.display()))?;
    if bytes.len() > MAX_IGNORE_BYTES {
        return Err(format!(
            "ignore file exceeds {MAX_IGNORE_BYTES} byte limit: {}",
            ignore_path.display()
        ));
    }
    let raw = String::from_utf8(bytes)
        .map_err(|e| format!("{}: invalid utf-8: {e}", ignore_path.display()))?;
    IgnoreRules::parse(&raw).map_err(|e| format!("{}: {e}", ignore_path.display()))
}

struct WalkAcc<'a> {
    ignore: &'a IgnoreRules,
    raw_files: Vec<RawWorkspaceFile>,
    skipped: Vec<String>,
    unsupported: Vec<String>,
    total_bytes: usize,
}

impl<'a> WalkAcc<'a> {
    fn new(ignore: &'a IgnoreRules) -> Self {
        Self {
            ignore,
            raw_files: Vec::new(),
            skipped: Vec::new(),
            unsupported: Vec::new(),
            total_bytes: 0,
        }
    }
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

    let ignore = load_ignore_rules(root)?;
    let mut acc = WalkAcc::new(&ignore);
    walk_dir(root, "", 0, &mut acc)?;

    let snapshot =
        build_snapshot(acc.raw_files, acc.skipped, acc.unsupported).map_err(|e| e.to_string())?;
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

fn is_supported_ext(name: &str) -> bool {
    name.ends_with(".rs")
        || name.ends_with(".dart")
        || name.ends_with(".go")
        || name.ends_with(".py")
        || name.ends_with(".ts")
        || name.ends_with(".tsx")
        || name.ends_with(".js")
}

fn ingest_source_file(
    path: &Path,
    rel: String,
    meta_len: u64,
    acc: &mut WalkAcc<'_>,
) -> Result<(), String> {
    if acc.raw_files.len() >= MAX_WORKSPACE_FILES {
        return Err("workspace file limit exceeded".into());
    }
    if meta_len > MAX_SCAN_BYTES as u64 {
        acc.skipped.push(format!("{rel}:size_limit"));
        return Ok(());
    }
    let f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::with_capacity(meta_len as usize + 1);
    f.take((MAX_SCAN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if buf.len() > MAX_SCAN_BYTES {
        acc.skipped.push(format!("{rel}:size_limit"));
        return Ok(());
    }
    let Ok(content) = String::from_utf8(buf) else {
        acc.skipped.push(format!("{rel}:non_utf8"));
        return Ok(());
    };
    acc.total_bytes = acc.total_bytes.saturating_add(content.len());
    if acc.total_bytes > MAX_WORKSPACE_BYTES {
        return Err("workspace aggregate byte limit exceeded".into());
    }
    acc.raw_files.push(RawWorkspaceFile {
        rel_path: rel,
        content,
    });
    Ok(())
}

fn visit_regular_file(
    path: &Path,
    name: &str,
    rel: String,
    meta_len: u64,
    acc: &mut WalkAcc<'_>,
) -> Result<(), String> {
    if is_sensitive_filename(name) {
        acc.skipped.push(format!("{rel}:sensitive_excluded"));
        return Ok(());
    }
    if acc.ignore.is_ignored(&rel, false) {
        acc.skipped.push(format!("{rel}:ignored"));
        return Ok(());
    }
    if !is_supported_ext(name) {
        acc.unsupported.push(rel);
        return Ok(());
    }
    ingest_source_file(path, rel, meta_len, acc)
}

fn visit_entry(
    entry: &fs::DirEntry,
    rel_prefix: &str,
    depth: usize,
    acc: &mut WalkAcc<'_>,
) -> Result<(), String> {
    let file_name = entry.file_name();
    let Some(name) = file_name.to_str() else {
        return Ok(());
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
        acc.skipped.push(format!("{rel}:symlink"));
        return Ok(());
    }
    if ft.is_dir() {
        if name.starts_with('.') || is_hardcoded_ignored_dir(name) {
            return Ok(());
        }
        if acc.ignore.is_ignored(&rel, true) {
            acc.skipped.push(format!("{rel}:ignored"));
            return Ok(());
        }
        return walk_dir(&path, &rel, depth + 1, acc);
    }
    if !ft.is_file() {
        acc.skipped.push(format!("{rel}:special_file"));
        return Ok(());
    }
    visit_regular_file(&path, name, rel, meta.len(), acc)
}

fn walk_dir(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    acc: &mut WalkAcc<'_>,
) -> Result<(), String> {
    if depth > 16 {
        acc.skipped.push(format!("{rel_prefix}:max_depth"));
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in &entries {
        visit_entry(entry, rel_prefix, depth, acc)?;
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
