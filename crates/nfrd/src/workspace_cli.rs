//! User-controlled CLI workspace AST indexing and snapshot queries (`G1`).
//! Never exposed on MCP; enforces `symlink_metadata` without following symlinks,
//! skips ignored/secret paths, and bounds file count and byte size.
use nfrd_core::graph::workspace::{
    MAX_WORKSPACE_BYTES, MAX_WORKSPACE_FILES, RawWorkspaceFile, WorkspaceError, WorkspaceRelation,
    WorkspaceSnapshot, build_snapshot,
};
use nfrd_core::ignore::{
    IgnoreRules, MAX_IGNORE_BYTES, is_hardcoded_ignored_dir, is_sensitive_filename,
};
use nfrd_core::security::MAX_SCAN_BYTES;
#[cfg(feature = "package")]
use nfrd_core::workspace_config::{
    MAX_WORKSPACE_CONFIG_BYTES, WorkspaceConfig, WorkspaceScope, render_scopes_toml,
    suggest_scopes_from_manifests,
};
#[cfg(feature = "package")]
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

const MAX_SNAPSHOT_FILE_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(feature = "package")]
const MANIFEST_MARKERS: &[&str] = &[
    "Cargo.toml",
    "pubspec.yaml",
    "go.mod",
    "package.json",
    "pyproject.toml",
];
#[cfg(feature = "package")]
const MAX_DISCOVER_DEPTH: usize = 6;
#[cfg(feature = "package")]
const MAX_DISCOVER_MANIFESTS: usize = 512;
#[cfg(feature = "package")]
const MAX_HINT_SCOPES: usize = 12;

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

fn ensure_workspace_root_dir(root: &Path) -> Result<(), String> {
    if root.as_os_str().is_empty() {
        return Err("empty workspace root rejected".into());
    }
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
    Ok(())
}

fn join_rel(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

#[cfg(feature = "package")]
fn visit_manifest_entry(
    entry: &fs::DirEntry,
    rel_prefix: &str,
    depth: usize,
    ignore: &IgnoreRules,
    manifests: &mut Vec<String>,
) -> Result<(), String> {
    let file_name = entry.file_name();
    let Some(name) = file_name.to_str() else {
        return Ok(());
    };
    let rel = join_rel(rel_prefix, name);
    let path = entry.path();
    let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let ft = meta.file_type();
    if ft.is_dir() {
        let skipped = name.starts_with('.')
            || is_hardcoded_ignored_dir(name)
            || ignore.is_ignored(&rel, true);
        if !skipped {
            walk_manifest_dir(&path, &rel, depth + 1, ignore, manifests)?;
        }
    } else if ft.is_file() && MANIFEST_MARKERS.contains(&name) && !ignore.is_ignored(&rel, false) {
        manifests.push(rel);
    }
    Ok(())
}

#[cfg(feature = "package")]
fn walk_manifest_dir(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    ignore: &IgnoreRules,
    manifests: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_DISCOVER_DEPTH || manifests.len() >= MAX_DISCOVER_MANIFESTS {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in &entries {
        if manifests.len() >= MAX_DISCOVER_MANIFESTS {
            break;
        }
        visit_manifest_entry(entry, rel_prefix, depth, ignore, manifests)?;
    }
    Ok(())
}

#[cfg(feature = "package")]
pub fn discover_workspace_scopes(root: &Path) -> Result<Vec<WorkspaceScope>, String> {
    ensure_workspace_root_dir(root)?;
    let ignore = load_ignore_rules(root)?;
    let mut manifests = Vec::new();
    walk_manifest_dir(root, "", 0, &ignore, &mut manifests)?;
    Ok(suggest_scopes_from_manifests(&manifests))
}

#[cfg(feature = "package")]
fn format_limit_with_scope_hint(root: &Path, err_msg: String) -> String {
    let Ok(scopes) = discover_workspace_scopes(root) else {
        return err_msg;
    };
    if scopes.is_empty() {
        return err_msg;
    }
    let shown = &scopes[..scopes.len().min(MAX_HINT_SCOPES)];
    let mut out = format!(
        "{err_msg}\nsuggested [[scopes]] (run 'nfrd init --discover' or 'nfrd workspace scopes {} --write'):\n{}",
        root.display(),
        render_scopes_toml(shown)
    );
    if scopes.len() > MAX_HINT_SCOPES {
        let _ = writeln!(
            out,
            "# ... {} more scopes omitted",
            scopes.len() - MAX_HINT_SCOPES
        );
    }
    out
}

#[cfg(not(feature = "package"))]
fn format_limit_with_scope_hint(_root: &Path, err_msg: String) -> String {
    err_msg
}

#[cfg(feature = "package")]
fn load_config_for_scope_write(
    cfg_path: &Path,
) -> Result<(std::path::PathBuf, WorkspaceConfig), String> {
    let clean_cfg = crate::store::clean_non_empty_path(cfg_path)?;
    let cfg_base = clean_cfg
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if cfg_base != Path::new(".") {
        if clean_cfg.is_relative()
            && !cfg_base
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            crate::store::ensure_relative_components_no_symlink(Path::new("."), cfg_base, true)?;
        } else {
            crate::store::ensure_non_symlink_dir(cfg_base)?;
        }
    }
    let cfg = if crate::store::path_exists_no_symlink(&clean_cfg)? {
        let raw = crate::store::read_bounded_utf8(&clean_cfg, MAX_WORKSPACE_CONFIG_BYTES)?;
        WorkspaceConfig::parse(&raw).map_err(|e| format!("{}: {e}", clean_cfg.display()))?
    } else {
        WorkspaceConfig::default()
    };
    Ok((clean_cfg, cfg))
}

#[cfg(feature = "package")]
pub fn scopes_command(root: &Path, write_cfg: Option<&Path>) -> Result<String, String> {
    let scopes = discover_workspace_scopes(root)?;
    let count = scopes.len();
    let rendered = if scopes.is_empty() {
        "# no sub-package manifests discovered\n".to_string()
    } else {
        render_scopes_toml(&scopes)
    };
    let Some(cfg_path) = write_cfg else {
        return Ok(rendered);
    };
    let (clean_cfg, mut cfg) = load_config_for_scope_write(cfg_path)?;
    cfg.scopes = scopes;
    let toml = cfg.to_toml().map_err(|e| e.to_string())?;
    crate::store::atomic_write(&clean_cfg, &toml)?;
    Ok(format!(
        "updated {} (scopes={count})\n{rendered}",
        clean_cfg.display()
    ))
}

pub fn index_workspace(root: &Path, out_path: &Path) -> Result<String, String> {
    ensure_workspace_root_dir(root)?;

    let ignore = load_ignore_rules(root)?;
    let mut acc = WalkAcc::new(&ignore);
    if let Err(err) = walk_dir(root, "", 0, &mut acc) {
        if err == "workspace file limit exceeded"
            || err == "workspace aggregate byte limit exceeded"
        {
            return Err(format_limit_with_scope_hint(root, err));
        }
        return Err(err);
    }

    let snapshot =
        build_snapshot(acc.raw_files, acc.skipped, acc.unsupported).map_err(|e| match e {
            WorkspaceError::Limit(_) => format_limit_with_scope_hint(root, e.to_string()),
            other => other.to_string(),
        })?;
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
    let rel = join_rel(rel_prefix, name);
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
    crate::atomic_fs::atomic_write(out_path, json)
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

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn atomic_write_snapshot_ignores_precreated_temp_symlinks() {
        let pid = std::process::id();
        let tmp = std::env::temp_dir().join(format!("nfrd-snap-tmp-sym-{pid}"));
        let _ = fs::remove_dir_all(&tmp);
        let out_dir = tmp.join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let canary = tmp.join("canary.txt");
        fs::write(&canary, "ORIGINAL_CANARY\n").unwrap();

        // Pre-create both the legacy `.snap.json.tmp.<pid>` symlink and upcoming sequenced slots.
        std::os::unix::fs::symlink(&canary, out_dir.join(format!(".snap.json.tmp.{pid}"))).unwrap();
        let seq = crate::atomic_fs::current_write_seq();
        for offset in 0..4 {
            std::os::unix::fs::symlink(
                &canary,
                out_dir.join(format!(".snap.json.tmp.{pid}.{}", seq + offset)),
            )
            .unwrap();
        }

        let snap_path = out_dir.join("snap.json");
        atomic_write_snapshot(&snap_path, "{\"ok\":true}\n").unwrap();

        assert_eq!(fs::read_to_string(&canary).unwrap(), "ORIGINAL_CANARY\n");
        assert_eq!(fs::read_to_string(&snap_path).unwrap(), "{\"ok\":true}\n");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_snapshot_rejects_dangling_target_symlink() {
        let pid = std::process::id();
        let tmp = std::env::temp_dir().join(format!("nfrd-snap-dangling-{pid}"));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let missing_target = tmp.join("nonexistent.json");
        let dangling_link = tmp.join("snap.json");
        std::os::unix::fs::symlink(&missing_target, &dangling_link).unwrap();

        let err = atomic_write_snapshot(&dangling_link, "{\"ok\":true}\n").unwrap_err();
        assert!(
            err.contains("refusing to overwrite symlink"),
            "unexpected error: {err}"
        );
        assert!(!missing_target.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_snapshot_rejects_symlink_parent_directory() {
        let pid = std::process::id();
        let tmp = std::env::temp_dir().join(format!("nfrd-snap-parent-sym-{pid}"));
        let _ = fs::remove_dir_all(&tmp);
        let real_dir = tmp.join("real");
        fs::create_dir_all(&real_dir).unwrap();

        let sym_parent = tmp.join("sym_parent");
        std::os::unix::fs::symlink(&real_dir, &sym_parent).unwrap();

        let err = atomic_write_snapshot(&sym_parent.join("nested/snap.json"), "{\"ok\":true}\n")
            .unwrap_err();
        assert!(
            err.contains("symlink directory rejected"),
            "unexpected error: {err}"
        );
        assert!(!real_dir.join("nested").exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
