#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

const COLLECTOR_REL: &str = "tools/ux-collector/collect_ux_scene.py";
const PW_PROBE: &str = "import importlib.metadata,importlib.util,json,os,pathlib\ns=importlib.util.find_spec('playwright.sync_api')\ndef hc(r):\n try: return r.is_dir() and any(d.is_dir() and d.name.startswith(('chromium-','chromium_headless_shell-')) for d in r.iterdir())\n except OSError: return False\nif s is None: print(json.dumps({'playwright':None,'chromium':False,'cache':None}))\nelse:\n v=importlib.metadata.version('playwright')\n h=pathlib.Path.home()\n rs=[pathlib.Path(os.environ['PLAYWRIGHT_BROWSERS_PATH'])] if os.environ.get('PLAYWRIGHT_BROWSERS_PATH') not in (None,'','0') else []\n rs+=[h/'.cache/ms-playwright',h/'Library/Caches/ms-playwright']\n if os.environ.get('LOCALAPPDATA'): rs.append(pathlib.Path(os.environ['LOCALAPPDATA'])/'ms-playwright')\n if s.origin: rs.append(pathlib.Path(s.origin).resolve().parent.parent/'driver/package/.local-browsers')\n f=next((str(r) for r in rs if hc(r)),None)\n print(json.dumps({'playwright':v,'chromium':f is not None,'cache':f}))";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum CheckState {
    Ok,
    Warn,
}

#[derive(Debug, Serialize)]
struct DoctorCheck {
    id: &'static str,
    title: &'static str,
    state: CheckState,
    optional: bool,
    summary: String,
    details: Vec<String>,
    fixes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    status: String,
    version: &'static str,
    ruleset: String,
    features_available: Vec<String>,
    cellar_packages_verified: usize,
    history_revisions: usize,
    registries_verified: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_config: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_entries_verified: Option<usize>,
    issues_found: usize,
    checks: Vec<DoctorCheck>,
}

pub(crate) struct DoctorOpts<'a> {
    pub(crate) verbose: bool,
    pub(crate) json: bool,
    pub(crate) collector: Option<&'a Path>,
    pub(crate) python: Option<&'a Path>,
}

#[derive(Deserialize)]
struct PwProbe {
    playwright: Option<String>,
    chromium: bool,
    cache: Option<String>,
}

fn kv<'a>(legacy: &'a str, key: &str) -> Option<&'a str> {
    legacy
        .lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(": ")))
        .map(str::trim)
}

fn kv_usize(legacy: &str, key: &str) -> usize {
    kv(legacy, key).and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn is_file_no_sym(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn find_collector(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return is_file_no_sym(p).then(|| p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("NFRD_UX_COLLECTOR")
        && !env_p.is_empty()
    {
        return is_file_no_sym(Path::new(&env_p)).then(|| PathBuf::from(env_p));
    }
    let mut cands = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        cands.push(dir.join(COLLECTOR_REL));
        if let Some(grand) = dir.parent().and_then(Path::parent) {
            cands.push(grand.join(COLLECTOR_REL));
        }
    }
    cands.push(PathBuf::from(COLLECTOR_REL));
    cands.into_iter().find(|p| is_file_no_sym(p))
}

fn cmd_version(bin: &Path) -> Option<String> {
    let out = ProcessCommand::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let raw = if out.stdout.is_empty() {
        out.stderr
    } else {
        out.stdout
    };
    out.status.success().then_some(())?;
    String::from_utf8(raw)
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
}

fn find_python(explicit: Option<&Path>) -> Option<(PathBuf, String)> {
    if let Some(p) = explicit {
        return cmd_version(p).map(|v| (p.to_path_buf(), v));
    }
    #[cfg(windows)]
    let names = ["python", "python3"];
    #[cfg(not(windows))]
    let names = ["python3", "python"];
    names
        .iter()
        .find_map(|n| cmd_version(Path::new(n)).map(|v| (PathBuf::from(n), v)))
}

fn check(
    id: &'static str,
    title: &'static str,
    optional: bool,
    summary: String,
    details: Vec<String>,
) -> DoctorCheck {
    DoctorCheck {
        id,
        title,
        state: CheckState::Ok,
        optional,
        summary,
        details,
        fixes: Vec::new(),
    }
}

fn warn_check(
    id: &'static str,
    title: &'static str,
    summary: &str,
    details: Vec<String>,
    fixes: Vec<String>,
) -> DoctorCheck {
    DoctorCheck {
        id,
        title,
        state: CheckState::Warn,
        optional: true,
        summary: summary.into(),
        details,
        fixes,
    }
}

fn check_runtime(ruleset: &str, feats: &[String]) -> DoctorCheck {
    let exe =
        std::env::current_exe().map_or_else(|_| "unknown".into(), |p| p.display().to_string());
    let mcp = if cfg!(feature = "mcp") {
        "enabled (serve --stdio)"
    } else {
        "disabled"
    };
    let (ver, os, arch) = (
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    check(
        "runtime",
        "NFRD runtime",
        false,
        format!("nfrd {ver}, {os}/{arch}"),
        vec![
            format!("Version: {ver} ({os}/{arch})"),
            format!("Ruleset: {ruleset}"),
            format!("Compiled features ({}): {}", feats.len(), feats.join(", ")),
            format!("Executable: {exe}"),
            format!("MCP server: {mcp}"),
        ],
    )
}

fn check_catalog(r: &DoctorReport) -> DoctorCheck {
    let mut details = vec![
        format!("Cellar packages verified: {}", r.cellar_packages_verified),
        format!("History revisions verified: {}", r.history_revisions),
        format!("Registries verified: {}", r.registries_verified),
    ];
    if let Some(ws) = &r.workspace_config {
        details.push(format!("Workspace config: {ws}"));
    }
    if let Some(mem) = r.memory_entries_verified {
        details.push(format!("Memory entries verified: {mem}"));
    }
    let summary = format!(
        "{} pkg, {} rev, {} reg",
        r.cellar_packages_verified, r.history_revisions, r.registries_verified
    );
    check(
        "catalog_cellar",
        "Catalog & cellar integrity",
        false,
        summary,
        details,
    )
}

fn check_design_vision() -> DoctorCheck {
    #[cfg(feature = "design-vision")]
    return check(
        "design_vision",
        "Design & UX vision engine",
        true,
        "6 presets, ux-visual & ux-collect ready".into(),
        vec![
            "Presets: editorial-craft, strict-wcag, material-3, apple-hig, wcag-2.2-aa, wcag-2.2-aaa".into(),
            "Subcommands: ux-visual, ux-collect".into(),
        ],
    );
    #[cfg(not(feature = "design-vision"))]
    warn_check(
        "design_vision",
        "Design & UX vision engine",
        "feature disabled",
        vec!["Compiled without design-vision feature".into()],
        vec!["cargo build --release -p nfrd --features design-vision".into()],
    )
}

fn check_git() -> DoctorCheck {
    match cmd_version(Path::new("git")) {
        Some(ver) => check(
            "git",
            "Git CLI",
            true,
            ver,
            vec!["Available for nfrd run --changed-since".into()],
        ),
        None => warn_check(
            "git",
            "Git CLI",
            "not found on PATH",
            vec!["Optional: required only for nfrd run --changed-since".into()],
            vec!["Install Git from https://git-scm.com/downloads".into()],
        ),
    }
}

fn probe_pw_into(
    bin: &Path,
    ver: &str,
    details: &mut Vec<String>,
    issues: &mut Vec<String>,
    fixes: &mut Vec<String>,
) -> Option<String> {
    let out = ProcessCommand::new(bin)
        .args(["-c", PW_PROBE])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let probe: PwProbe = out
        .status
        .success()
        .then(|| serde_json::from_slice(&out.stdout).ok())
        .flatten()?;
    let Some(pw_ver) = probe.playwright else {
        issues.push("Playwright is not installed for this Python interpreter".into());
        fixes.push("pip install playwright && playwright install chromium".into());
        return None;
    };
    details.push(format!("Playwright: {pw_ver}"));
    if !probe.chromium {
        issues.push("Playwright Chromium browser cache not found".into());
        fixes.push("playwright install chromium".into());
        return None;
    }
    if let Some(c) = probe.cache {
        details.push(format!("Chromium cache: {c}"));
    }
    Some(format!("{ver}, Playwright {pw_ver}, Chromium ready"))
}

fn check_ux_collector(collector_opt: Option<&Path>, python_opt: Option<&Path>) -> DoctorCheck {
    let (mut issues, mut fixes, mut details) = (Vec::new(), Vec::new(), Vec::new());
    match find_collector(collector_opt) {
        Some(p) => details.push(format!("Collector script: {}", p.display())),
        None => {
            issues.push("collect_ux_scene.py not found".into());
            fixes.push("Pass --collector <path> or set NFRD_UX_COLLECTOR".into());
        }
    }
    let summary = match find_python(python_opt) {
        Some((bin, ver)) => {
            details.push(format!("Python: {ver} ({})", bin.display()));
            probe_pw_into(&bin, &ver, &mut details, &mut issues, &mut fixes)
        }
        None => {
            issues.push("Python 3.10+ interpreter not found".into());
            fixes.push("Install Python 3.10+ or pass --python <path>".into());
            None
        }
    };
    if issues.is_empty() {
        return check(
            "ux_collector",
            "UX collector toolchain",
            true,
            summary.unwrap_or_else(|| "ready".into()),
            details,
        );
    }
    details.extend(issues);
    warn_check(
        "ux_collector",
        "UX collector toolchain",
        "incomplete setup",
        details,
        fixes,
    )
}

fn render_check(out: &mut String, c: &DoctorCheck, verbose: bool) {
    let (mark, bullet) = match c.state {
        CheckState::Ok => ("✓", "•"),
        CheckState::Warn => ("!", "!"),
    };
    let _ = writeln!(out, "[{mark}] {} ({})", c.title, c.summary);
    if !verbose && c.state == CheckState::Ok {
        return;
    }
    for d in &c.details {
        let _ = writeln!(out, "    {bullet} {d}");
    }
    for f in &c.fixes {
        let _ = writeln!(out, "    • Fix: {f}");
    }
}

fn render_text(legacy: &str, report: &DoctorReport, verbose: bool) -> String {
    let mut out = String::from(legacy);
    out.push_str(if verbose {
        "\nDoctor summary (verbose):\n"
    } else {
        "\nDoctor summary (to see all details, run nfrd doctor -v):\n"
    });
    for c in &report.checks {
        render_check(&mut out, c, verbose);
    }
    match report.issues_found {
        0 => out.push_str("\n• No issues found!\n"),
        1 => out.push_str("\n• Doctor found issues in 1 optional category.\n"),
        n => {
            let _ = writeln!(out, "\n• Doctor found issues in {n} optional categories.");
        }
    }
    out
}

pub(crate) fn build_doctor_report(
    legacy: &str,
    opts: DoctorOpts<'_>,
) -> Result<(String, usize), Box<dyn std::error::Error>> {
    let ruleset = kv(legacy, "ruleset").unwrap_or("unknown").to_string();
    let feats: Vec<String> = kv(legacy, "features_available")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mut report = DoctorReport {
        status: kv(legacy, "status").unwrap_or("healthy").into(),
        version: env!("CARGO_PKG_VERSION"),
        ruleset: ruleset.clone(),
        features_available: feats.clone(),
        cellar_packages_verified: kv_usize(legacy, "cellar_packages_verified"),
        history_revisions: kv_usize(legacy, "history_revisions"),
        registries_verified: kv_usize(legacy, "registries_verified"),
        workspace_config: kv(legacy, "workspace_config").map(str::to_string),
        memory_entries_verified: kv(legacy, "memory_entries_verified").and_then(|v| v.parse().ok()),
        issues_found: 0,
        checks: Vec::new(),
    };
    let catalog = check_catalog(&report);
    report.checks = vec![
        check_runtime(&ruleset, &feats),
        catalog,
        check_design_vision(),
        check_git(),
        check_ux_collector(opts.collector, opts.python),
    ];
    report.issues_found = report
        .checks
        .iter()
        .filter(|c| c.state != CheckState::Ok)
        .count();
    let issues = report.issues_found;
    let text = if opts.json {
        format!("{}\n", serde_json::to_string_pretty(&report)?)
    } else {
        render_text(legacy, &report, opts.verbose)
    };
    Ok((text, issues))
}
