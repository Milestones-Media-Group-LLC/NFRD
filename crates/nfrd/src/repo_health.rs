use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_WORKFLOW_BYTES: u64 = 256 * 1024;
const GITOPS_REPOS: &[&str] = &["gitops-public/", "gitops/"];

struct DriftFinding {
    location: String,
    kind: &'static str,
    detail: String,
}

fn extract_gitops_pin(trimmed: &str) -> Option<(&'static str, &str)> {
    for repo_key in GITOPS_REPOS {
        let Some(pos) = trimmed.find(repo_key) else {
            continue;
        };
        let rest = &trimmed[pos + repo_key.len()..];
        let (_, raw_ref) = rest.split_once('@')?;
        let pin = raw_ref
            .split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '#')
            .next()
            .unwrap_or("")
            .trim();
        if !pin.is_empty() {
            return Some((repo_key.trim_end_matches('/'), pin));
        }
    }
    None
}

fn scan_workflow_file(
    path: &Path,
    pins: &mut BTreeMap<String, BTreeSet<String>>,
    findings: &mut Vec<DriftFinding>,
) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_WORKFLOW_BYTES {
        return false;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some((repo_key, pin)) = extract_gitops_pin(trimmed) else {
            continue;
        };
        pins.entry(repo_key.to_string())
            .or_default()
            .insert(pin.to_string());
        if matches!(pin, "integration" | "main" | "master") {
            findings.push(DriftFinding {
                location: format!(".github/workflows/{fname}:{}", idx + 1),
                kind: "floating_gitops_ref",
                detail: format!("{repo_key} pinned to floating ref '@{pin}'"),
            });
        }
    }
    true
}

fn workflow_paths(wf_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(wf_dir)
        .map_err(|e| format!("{}: {e}", wf_dir.display()))?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e, "yml" | "yaml"))
        })
        .collect();
    entries.sort();
    Ok(entries)
}

pub(crate) fn check_repo_health(root: &Path) -> Result<String, String> {
    let wf_dir = root.join(".github").join("workflows");
    let mut out = format!("root: {}\n", root.display());
    if !wf_dir.is_dir() {
        out.push_str("workflows_scanned: 0\nstatus: ok\ndrift_findings: 0\n");
        return Ok(out);
    }

    let mut findings = Vec::new();
    let mut pins: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut scanned = 0usize;
    for path in workflow_paths(&wf_dir)? {
        if scan_workflow_file(&path, &mut pins, &mut findings) {
            scanned += 1;
        }
    }

    for (repo_key, refs) in &pins {
        if refs.len() > 1 {
            let joined = refs.iter().cloned().collect::<Vec<_>>().join(", ");
            findings.push(DriftFinding {
                location: ".github/workflows".to_string(),
                kind: "mixed_brick_pins",
                detail: format!("{repo_key} uses mixed pins across workflows: [{joined}]"),
            });
        }
    }

    let status = if findings.is_empty() { "ok" } else { "drift" };
    let _ = writeln!(out, "workflows_scanned: {scanned}");
    let _ = writeln!(out, "status: {status}");
    let _ = writeln!(out, "drift_findings: {}", findings.len());
    if !findings.is_empty() {
        out.push_str("location\tkind\tdetail\n");
        for f in findings {
            let _ = writeln!(out, "{}\t{}\t{}", f.location, f.kind, f.detail);
        }
    }
    Ok(out)
}
