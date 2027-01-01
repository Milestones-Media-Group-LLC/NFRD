#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

const COLLECTOR_REL: &str = "tools/ux-collector/collect_ux_scene.py";
const PW_PROBE: &str = "import importlib.metadata,importlib.util,json,os,pathlib,shutil,sys\ns=importlib.util.find_spec('playwright.sync_api')\nex=sys.argv[1] if len(sys.argv)>1 else ''\ndef hc(r):\n try: return r.is_dir() and any(d.is_dir() and d.name.startswith(('chromium-','chromium_headless_shell-')) for d in r.iterdir())\n except OSError: return False\ndef fs():\n for k in ('NFRD_CHROMIUM_PATH','PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH'):\n  v=os.environ.get(k)\n  if v and os.path.isfile(v): return v\n for n in ('chromium','chromium-browser','google-chrome','google-chrome-stable','msedge'):\n  w=shutil.which(n)\n  if w and os.path.isfile(w): return w\n c=['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome','/Applications/Chromium.app/Contents/MacOS/Chromium','/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge']\n for k in ('PROGRAMFILES','PROGRAMFILES(X86)','LOCALAPPDATA'):\n  b=os.environ.get(k)\n  if b: c.append(os.path.join(b,'Google','Chrome','Application','chrome.exe'))\n return next((p for p in c if os.path.isfile(p)),None)\nif s is None: print(json.dumps({'playwright':None,'chromium':False,'source':None,'path':None}))\nelse:\n v=importlib.metadata.version('playwright'); src=None; bp=None\n if ex:\n  if os.path.isfile(ex): src='explicit'; bp=ex\n else:\n  h=pathlib.Path.home()\n  rs=[pathlib.Path(os.environ['PLAYWRIGHT_BROWSERS_PATH'])] if os.environ.get('PLAYWRIGHT_BROWSERS_PATH') not in (None,'','0') else []\n  rs+=[h/'.cache/ms-playwright',h/'Library/Caches/ms-playwright']\n  if os.environ.get('LOCALAPPDATA'): rs.append(pathlib.Path(os.environ['LOCALAPPDATA'])/'ms-playwright')\n  if s.origin: rs.append(pathlib.Path(s.origin).resolve().parent.parent/'driver/package/.local-browsers')\n  f=next((str(r) for r in rs if hc(r)),None)\n  if f: src='playwright'; bp=f\n  else:\n   sb=fs()\n   if sb: src='system'; bp=sb\n print(json.dumps({'playwright':v,'chromium':bp is not None,'source':src,'path':bp}))";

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
    pub(crate) browser_executable: Option<&'a Path>,
}

#[derive(Deserialize)]
struct PwProbe {
    playwright: Option<String>,
    chromium: bool,
    source: Option<String>,
    path: Option<String>,
}

fn kv<'a>(legacy: &'a str, key: &str) -> Option<&'a str> {
    legacy
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(": ").map(str::trim))
}

fn kv_num(s: &str, key: &str) -> usize {
    kv(s, key).and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn is_file_no_sym(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn find_collector(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return is_file_no_sym(p).then(|| p.to_path_buf());
    }
    if let Some(ep) = std::env::var_os("NFRD_UX_COLLECTOR").filter(|s| !s.is_empty()) {
        return is_file_no_sym(Path::new(&ep)).then(|| PathBuf::from(ep));
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let rels = exe_dir.into_iter().flat_map(|d| {
        let grand = d
            .parent()
            .and_then(Path::parent)
            .map(|g| g.join(COLLECTOR_REL));
        [Some(d.join(COLLECTOR_REL)), grand].into_iter().flatten()
    });
    rels.chain([PathBuf::from(COLLECTOR_REL)])
        .find(|p| is_file_no_sym(p))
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
    out.status
        .success()
        .then_some(raw)
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.lines().next().map(|l| l.trim().into()))
}

fn find_python(explicit: Option<&Path>) -> Option<(PathBuf, String)> {
    if let Some(p) = explicit {
        return cmd_version(p).map(|v| (p.to_path_buf(), v));
    }
    let names = if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    };
    names
        .iter()
        .find_map(|n| cmd_version(Path::new(n)).map(|v| (PathBuf::from(n), v)))
}

fn mk(meta: (&'static str, &'static str), sum: String, details: Vec<String>) -> DoctorCheck {
    DoctorCheck {
        id: meta.0,
        title: meta.1,
        state: CheckState::Ok,
        optional: true,
        summary: sum,
        details,
        fixes: vec![],
    }
}

fn mk_w(meta: (&'static str, &'static str), sum: &str, det: &str, fix: &str) -> DoctorCheck {
    DoctorCheck {
        id: meta.0,
        title: meta.1,
        state: CheckState::Warn,
        optional: true,
        summary: sum.into(),
        details: vec![det.into()],
        fixes: vec![fix.into()],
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
    let (v, os, ar) = (
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    let det = vec![
        format!("Version: {v} ({os}/{ar})"),
        format!("Ruleset: {ruleset}"),
        format!("Compiled features ({}): {}", feats.len(), feats.join(", ")),
        format!("Executable: {exe}"),
        format!("MCP server: {mcp}"),
    ];
    let mut c = mk(
        ("runtime", "NFRD runtime"),
        format!("nfrd {v}, {os}/{ar}"),
        det,
    );
    c.optional = false;
    c
}

fn check_catalog(r: &DoctorReport) -> DoctorCheck {
    let (p, h, g) = (
        r.cellar_packages_verified,
        r.history_revisions,
        r.registries_verified,
    );
    let mut det = vec![
        format!("Cellar packages verified: {p}"),
        format!("History revisions verified: {h}"),
        format!("Registries verified: {g}"),
    ];
    det.extend(
        r.workspace_config
            .iter()
            .map(|w| format!("Workspace config: {w}")),
    );
    det.extend(
        r.memory_entries_verified
            .iter()
            .map(|m| format!("Memory entries verified: {m}")),
    );
    let mut c = mk(
        ("catalog_cellar", "Catalog & cellar integrity"),
        format!("{p} pkg, {h} rev, {g} reg"),
        det,
    );
    c.optional = false;
    c
}

fn check_design_vision() -> DoctorCheck {
    let m = ("design_vision", "Design & UX vision engine");
    #[cfg(feature = "design-vision")]
    return mk(m, "6 presets, ux-visual & ux-collect ready".into(), vec!["Presets: editorial-craft, strict-wcag, material-3, apple-hig, wcag-2.2-aa, wcag-2.2-aaa".into(), "Subcommands: ux-visual, ux-collect".into()]);
    #[cfg(not(feature = "design-vision"))]
    mk_w(
        m,
        "feature disabled",
        "Compiled without design-vision feature",
        "cargo build --release -p nfrd --features design-vision",
    )
}

fn check_git() -> DoctorCheck {
    let m = ("git", "Git CLI");
    match cmd_version(Path::new("git")) {
        Some(v) => mk(m, v, vec!["Available for nfrd run --changed-since".into()]),
        None => mk_w(
            m,
            "not found on PATH",
            "Optional: required only for nfrd run --changed-since",
            "Install Git from https://git-scm.com/downloads",
        ),
    }
}

fn probe_pw_into(
    bin: &Path,
    ver: &str,
    browser: Option<&Path>,
    out_bufs: (&mut Vec<String>, &mut Vec<String>, &mut Vec<String>),
) -> Option<String> {
    let (details, issues, fixes) = out_bufs;
    let out = ProcessCommand::new(bin)
        .args(["-c", PW_PROBE])
        .arg(browser.map_or(OsStr::new(""), Path::as_os_str))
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
        issues.push("No Playwright Chromium cache or system Chrome/Chromium found".into());
        fixes.push(
            "playwright install chromium (or install Chromium/Chrome and set NFRD_CHROMIUM_PATH)"
                .into(),
        );
        return None;
    }
    let src = probe.source.as_deref().unwrap_or("system");
    let path = probe.path.as_deref().unwrap_or("unknown");
    if src == "playwright" {
        details.push(format!("Chromium cache: {path}"));
        Some(format!("{ver}, Playwright {pw_ver}, Chromium ready"))
    } else {
        details.push(format!("Chromium ({src}): {path}"));
        Some(format!(
            "{ver}, Playwright {pw_ver}, Chromium ready ({src})"
        ))
    }
}

fn check_ux_collector(
    collector_opt: Option<&Path>,
    python_opt: Option<&Path>,
    browser_opt: Option<&Path>,
) -> DoctorCheck {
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
            probe_pw_into(
                &bin,
                &ver,
                browser_opt,
                (&mut details, &mut issues, &mut fixes),
            )
        }
        None => {
            issues.push("Python 3.10+ interpreter not found".into());
            fixes.push("Install Python 3.10+ or pass --python <path>".into());
            None
        }
    };
    let (state, sum) = if issues.is_empty() {
        (CheckState::Ok, summary.unwrap_or_else(|| "ready".into()))
    } else {
        details.extend(issues);
        (CheckState::Warn, "incomplete setup".into())
    };
    DoctorCheck {
        id: "ux_collector",
        title: "UX collector toolchain",
        state,
        optional: true,
        summary: sum,
        details,
        fixes,
    }
}

fn render_check(out: &mut String, c: &DoctorCheck, verbose: bool) {
    let (mark, bullet) = match c.state {
        CheckState::Ok => ("✓", "•"),
        CheckState::Warn => ("!", "!"),
    };
    let _ = writeln!(out, "[{mark}] {} ({})", c.title, c.summary);
    if verbose || c.state != CheckState::Ok {
        for d in &c.details {
            let _ = writeln!(out, "    {bullet} {d}");
        }
        for f in &c.fixes {
            let _ = writeln!(out, "    • Fix: {f}");
        }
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
    let n = report.issues_found;
    if n == 0 {
        out.push_str("\n• No issues found!\n");
    } else {
        let unit = if n == 1 { "category" } else { "categories" };
        let _ = writeln!(out, "\n• Doctor found issues in {n} optional {unit}.");
    }
    out
}

pub(crate) fn build_doctor_report(
    legacy: &str,
    opts: DoctorOpts<'_>,
) -> Result<(String, usize), Box<dyn std::error::Error>> {
    let ruleset = kv(legacy, "ruleset").unwrap_or("unknown").to_string();
    let feats: Vec<String> = kv(legacy, "features_available").map_or_else(Vec::new, |s| {
        s.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    });
    let mut report = DoctorReport {
        status: kv(legacy, "status").unwrap_or("healthy").into(),
        version: env!("CARGO_PKG_VERSION"),
        ruleset: ruleset.clone(),
        features_available: feats.clone(),
        cellar_packages_verified: kv_num(legacy, "cellar_packages_verified"),
        history_revisions: kv_num(legacy, "history_revisions"),
        registries_verified: kv_num(legacy, "registries_verified"),
        workspace_config: kv(legacy, "workspace_config").map(str::to_string),
        memory_entries_verified: kv(legacy, "memory_entries_verified").and_then(|v| v.parse().ok()),
        issues_found: 0,
        checks: Vec::new(),
    };
    let catalog = check_catalog(&report);
    let ux = check_ux_collector(opts.collector, opts.python, opts.browser_executable);
    report.checks = vec![
        check_runtime(&ruleset, &feats),
        catalog,
        check_design_vision(),
        check_git(),
        ux,
    ];
    let issues = report
        .checks
        .iter()
        .filter(|c| c.state != CheckState::Ok)
        .count();
    report.issues_found = issues;
    if opts.json {
        return Ok((
            format!("{}\n", serde_json::to_string_pretty(&report)?),
            issues,
        ));
    }
    Ok((render_text(legacy, &report, opts.verbose), issues))
}
