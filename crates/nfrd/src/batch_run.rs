use crate::cli_io::{
    SkillRunRequest, apply_cli_lang, apply_cli_tone, infer_skill_lang, read_bounded_cli_bytes,
    skill_max_input_bytes,
};
use crate::cli_types::RunEncoding;
use nfrd_core::Registry;
use nfrd_core::ignore::{IgnoreRules, is_hardcoded_ignored_dir};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_BATCH_FILES: usize = 2048;
const MAX_WALK_DEPTH: usize = 16;

struct BatchFileResult {
    path: String,
    verdict: String,
    findings: usize,
    rules: Vec<String>,
}

struct BatchCounts {
    verdict: &'static str,
    trim: usize,
    review: usize,
    bloated: usize,
    total_findings: usize,
}

struct DirWalker<'a> {
    skill_id: &'a str,
    ignore: IgnoreRules,
    out: &'a mut BTreeSet<PathBuf>,
}

impl<'a> DirWalker<'a> {
    fn walk(&mut self, dir: &Path, rel_prefix: &str, depth: usize) -> Result<(), String> {
        if depth > MAX_WALK_DEPTH || self.out.len() >= MAX_BATCH_FILES {
            return Ok(());
        }
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if self.out.len() >= MAX_BATCH_FILES {
                break;
            }
            self.visit_entry(&entry, rel_prefix, depth)?;
        }
        Ok(())
    }

    fn visit_entry(
        &mut self,
        entry: &fs::DirEntry,
        rel_prefix: &str,
        depth: usize,
    ) -> Result<(), String> {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            return Ok(());
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return Ok(());
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Ok(());
        }
        let rel = join_rel(rel_prefix, name);
        if ft.is_dir() {
            let skip = name.starts_with('.')
                || is_hardcoded_ignored_dir(name)
                || self.ignore.is_ignored(&rel, true);
            if !skip {
                self.walk(&path, &rel, depth + 1)?;
            }
            return Ok(());
        }
        if ft.is_file()
            && !self.ignore.is_ignored(&rel, false)
            && infer_skill_lang(self.skill_id, &path).is_some()
        {
            self.out.insert(path);
        }
        Ok(())
    }
}

fn join_rel(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

fn validate_git_ref(git_ref: &str) -> Result<&str, String> {
    let trimmed = git_ref.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.starts_with('-') {
        return Err(format!("invalid --changed-since ref: '{git_ref}'"));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!("invalid --changed-since ref: '{git_ref}'"));
    }
    Ok(trimmed)
}

fn load_optional_ignore(root: &Path) -> IgnoreRules {
    let ignore_path = root.join(".nfrd.ignore");
    let Ok(meta) = fs::symlink_metadata(&ignore_path) else {
        return IgnoreRules::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return IgnoreRules::default();
    }
    fs::read_to_string(&ignore_path)
        .ok()
        .and_then(|raw| IgnoreRules::parse(&raw).ok())
        .unwrap_or_default()
}

fn collect_changed_since(
    skill_id: &str,
    git_ref: &str,
    base_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let safe_ref = validate_git_ref(git_ref)?;
    let mut cmd = Command::new("git");
    if let Some(dir) = base_dir {
        cmd.arg("-C").arg(dir);
    }
    let out = cmd
        .args(["diff", "--name-only", "--diff-filter=ACMR", safe_ref])
        .output()
        .map_err(|e| format!("failed to run git diff for --changed-since: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git diff --name-only --diff-filter=ACMR {safe_ref} failed: {}",
            stderr.trim()
        ));
    }
    let stdout =
        String::from_utf8(out.stdout).map_err(|e| format!("invalid utf-8 from git diff: {e}"))?;
    let mut files = Vec::new();
    for rel in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let path = base_dir.map_or_else(|| PathBuf::from(rel), |d| d.join(rel));
        if is_supported_regular_file(skill_id, &path) {
            files.push(path);
        }
    }
    Ok(files)
}

fn is_supported_regular_file(skill_id: &str, path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.is_file() && infer_skill_lang(skill_id, path).is_some()
}

fn parse_skill_output_summary(path: &Path, output: &str) -> BatchFileResult {
    let mut verdict = String::from("Unknown");
    let mut findings = 0usize;
    let mut rules = Vec::new();
    let mut in_table = false;
    for line in output.lines() {
        if let Some(v) = line.strip_prefix("verdict: ") {
            verdict = v.trim().to_string();
        } else if let Some(n) = line.strip_prefix("findings: ") {
            findings = n.trim().parse().unwrap_or(0);
        } else if line.starts_with("rule\t") {
            in_table = true;
        } else if in_table
            && let Some((rule, _)) = line.split_once('\t')
            && !rule.is_empty()
        {
            rules.push(rule.to_string());
        }
    }
    BatchFileResult {
        path: path.display().to_string(),
        verdict,
        findings,
        rules,
    }
}

fn summarize_counts(results: &[BatchFileResult]) -> BatchCounts {
    let trim = results
        .iter()
        .filter(|r| matches!(r.verdict.as_str(), "Trim" | "Clean"))
        .count();
    let review = results.iter().filter(|r| r.verdict == "Review").count();
    let bloated = results
        .iter()
        .filter(|r| matches!(r.verdict.as_str(), "Bloated" | "Slop" | "Error"))
        .count();
    let verdict = if bloated > 0 {
        "Bloated"
    } else if review > 0 {
        "Review"
    } else {
        "Trim"
    };
    let total_findings = results.iter().map(|r| r.findings).sum();
    BatchCounts {
        verdict,
        trim,
        review,
        bloated,
        total_findings,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_batch_text(skill_id: &str, results: &[BatchFileResult], c: &BatchCounts) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "skill: {skill_id}");
    let _ = writeln!(out, "mode: batch");
    let _ = writeln!(out, "verdict: {}", c.verdict);
    let _ = writeln!(out, "files_audited: {}", results.len());
    let _ = writeln!(out, "trim: {}", c.trim);
    let _ = writeln!(out, "review: {}", c.review);
    let _ = writeln!(out, "bloated: {}", c.bloated);
    let _ = writeln!(out, "total_findings: {}", c.total_findings);
    let _ = writeln!(out, "file\tverdict\tfindings\trules");
    for r in results {
        let rules = if r.rules.is_empty() {
            "-".to_string()
        } else {
            r.rules.join(",")
        };
        let _ = writeln!(out, "{}\t{}\t{}\t{}", r.path, r.verdict, r.findings, rules);
    }
    out
}

fn render_batch_json(skill_id: &str, results: &[BatchFileResult], c: &BatchCounts) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"skill\":{},\"mode\":\"batch\",\"verdict\":{},\"files_audited\":{},\"trim\":{},\"review\":{},\"bloated\":{},\"total_findings\":{},\"files\":[",
        json_escape(skill_id),
        json_escape(c.verdict),
        results.len(),
        c.trim,
        c.review,
        c.bloated,
        c.total_findings
    );
    for (idx, r) in results.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let rules_json = r
            .rules
            .iter()
            .map(|rule| json_escape(rule))
            .collect::<Vec<_>>()
            .join(",");
        let _ = write!(
            out,
            "{{\"file\":{},\"verdict\":{},\"findings\":{},\"rules\":[{}]}}",
            json_escape(&r.path),
            json_escape(&r.verdict),
            r.findings,
            rules_json
        );
    }
    out.push_str("]}\n");
    out
}

pub(crate) fn run_batch_skill(
    registry: &Registry,
    req: &SkillRunRequest<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut targets: BTreeSet<PathBuf> = req.files.iter().cloned().collect();
    for dir in req.dirs {
        let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("expected non-symlink directory: {}", dir.display()).into());
        }
        let mut walker = DirWalker {
            skill_id: req.id,
            ignore: load_optional_ignore(dir),
            out: &mut targets,
        };
        walker.walk(dir, "", 0)?;
    }
    if let Some(git_ref) = req.changed_since {
        let base_dir = req.dirs.first().map(PathBuf::as_path);
        targets.extend(collect_changed_since(req.id, git_ref, base_dir)?);
    }

    let max_bytes = skill_max_input_bytes(req.id);
    let mut results = Vec::with_capacity(targets.len());
    for path in &targets {
        let bytes = read_bounded_cli_bytes(Some(path), max_bytes)?;
        if bytes.len() > max_bytes {
            return Err(nfrd_core::Error::InputLimit.into());
        }
        let raw = String::from_utf8(bytes)?;
        let with_lang = apply_cli_lang(req.id, raw, req.lang, Some(path), max_bytes)?;
        let prepared = apply_cli_tone(with_lang, req.tone, max_bytes)?;
        let output = registry.run(req.id, &prepared)?;
        results.push(parse_skill_output_summary(path, &output));
    }

    let counts = summarize_counts(&results);
    Ok(match req.format {
        RunEncoding::Text => render_batch_text(req.id, &results, &counts),
        RunEncoding::Json => render_batch_json(req.id, &results, &counts),
    })
}
