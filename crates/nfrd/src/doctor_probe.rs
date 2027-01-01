#![forbid(unsafe_code)]

use serde::Deserialize;
use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant};

const LAUNCH_TIMEOUT: Duration = Duration::from_secs(15);
const LAUNCH_HINT: &str =
    "playwright install --with-deps chromium (or verify executable bit / --browser-executable)";

const PW_PROBE: &str = "\
import importlib.metadata, importlib.util, json, os, pathlib, shutil, sys
s = importlib.util.find_spec('playwright.sync_api')
ex = sys.argv[1] if len(sys.argv) > 1 else ''
def hc(r):
    try:
        return r.is_dir() and any(
            d.is_dir() and d.name.startswith(('chromium-', 'chromium_headless_shell-'))
            for d in r.iterdir()
        )
    except OSError:
        return False
def is_exec(p):
    return os.path.isfile(p) and (os.name == 'nt' or os.access(p, os.X_OK))
def fs():
    for k in ('NFRD_CHROMIUM_PATH', 'PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH'):
        v = os.environ.get(k)
        if v and os.path.isfile(v):
            return v
    for n in ('chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable', 'msedge'):
        w = shutil.which(n)
        if w and os.path.isfile(w):
            return w
    c = [
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/Applications/Chromium.app/Contents/MacOS/Chromium',
        '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    ]
    for k in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA'):
        b = os.environ.get(k)
        if b:
            c.append(os.path.join(b, 'Google', 'Chrome', 'Application', 'chrome.exe'))
    return next((p for p in c if os.path.isfile(p)), None)
if s is None:
    print(json.dumps({'playwright': None, 'chromium': False, 'runnable': False, 'source': None, 'path': None}))
else:
    v = importlib.metadata.version('playwright')
    src = None
    bp = None
    runnable = False
    if ex:
        if os.path.isfile(ex):
            src = 'explicit'
            bp = ex
            runnable = is_exec(ex)
    else:
        h = pathlib.Path.home()
        rs = [pathlib.Path(os.environ['PLAYWRIGHT_BROWSERS_PATH'])] if os.environ.get('PLAYWRIGHT_BROWSERS_PATH') not in (None, '', '0') else []
        rs += [h / '.cache/ms-playwright', h / 'Library/Caches/ms-playwright']
        if os.environ.get('LOCALAPPDATA'):
            rs.append(pathlib.Path(os.environ['LOCALAPPDATA']) / 'ms-playwright')
        if s.origin:
            rs.append(pathlib.Path(s.origin).resolve().parent.parent / 'driver/package/.local-browsers')
        f = next((str(r) for r in rs if hc(r)), None)
        if f:
            src = 'playwright'
            bp = f
            runnable = True
        else:
            sb = fs()
            if sb:
                src = 'system'
                bp = sb
                runnable = is_exec(sb)
    print(json.dumps({'playwright': v, 'chromium': bp is not None, 'runnable': runnable, 'source': src, 'path': bp}))";

const PW_LAUNCH: &str = "\
import os, sys
from playwright.sync_api import sync_playwright
ex = sys.argv[1] if len(sys.argv) > 1 else ''
kw = {'headless': True}
if ex:
    kw['executable_path'] = ex
with sync_playwright() as p:
    b = p.chromium.launch(**kw)
    b.close()";

#[derive(Deserialize)]
struct PwProbe {
    playwright: Option<String>,
    chromium: bool,
    #[serde(default)]
    runnable: bool,
    source: Option<String>,
    path: Option<String>,
}

fn sanitize_lines(raw: &[u8], max_lines: usize) -> Vec<String> {
    let mut lines: Vec<String> = String::from_utf8_lossy(raw)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.chars().filter(|c| !c.is_control()).take(220).collect())
        .collect();
    let actionable: Vec<String> = lines
        .iter()
        .filter(|l| !l.starts_with("File \"") && !l.starts_with("Traceback (most recent"))
        .cloned()
        .collect();
    if !actionable.is_empty() {
        lines = actionable;
    }
    let start = lines.len().saturating_sub(max_lines);
    lines.split_off(start)
}

fn run_launch_probe(bin: &Path, launch_exe: Option<&Path>) -> Result<(), Vec<String>> {
    let mut cmd = ProcessCommand::new(bin);
    cmd.args(["-c", PW_LAUNCH])
        .arg(launch_exe.map_or(OsStr::new(""), Path::as_os_str))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Err(vec![format!("spawn failed: {e}")]),
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let out = child.wait_with_output().ok();
                let lines = out
                    .as_ref()
                    .map(|o| sanitize_lines(&o.stderr, 4))
                    .unwrap_or_default();
                return Err(if lines.is_empty() {
                    vec![format!("Chromium launch exited with {status}")]
                } else {
                    lines
                });
            }
            Ok(None) if start.elapsed() >= LAUNCH_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(vec!["Chromium launch probe timed out after 15s".into()]);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(vec![format!("launch wait failed: {e}")]);
            }
        }
    }
}

fn resolve_launch_target<'a>(browser: Option<&'a Path>, probe: &'a PwProbe) -> Option<&'a Path> {
    if browser.is_some() {
        return browser;
    }
    if probe.source.as_deref() == Some("system") {
        return probe.path.as_deref().map(Path::new);
    }
    None
}

fn verify_strict_launch(
    bin: &Path,
    browser: Option<&Path>,
    probe: &PwProbe,
    out_bufs: (&mut Vec<String>, &mut Vec<String>, &mut Vec<String>),
) -> bool {
    let (details, issues, fixes) = out_bufs;
    let target = resolve_launch_target(browser, probe);
    if let Err(err_lines) = run_launch_probe(bin, target) {
        issues.extend(err_lines);
        fixes.push(LAUNCH_HINT.into());
        return false;
    }
    details.push("Chromium launch probe: passed".into());
    true
}

pub(crate) fn probe_pw_into(
    bin: &Path,
    ver: &str,
    browser: Option<&Path>,
    strict: bool,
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
    let Some(pw_ver) = probe.playwright.clone() else {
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
    let label = if src == "playwright" {
        "cache".to_string()
    } else {
        format!("({src})")
    };
    details.push(format!("Chromium {label}: {path}"));
    if !probe.runnable {
        issues.push(format!("Chromium binary is not executable: {path}"));
        fixes.push("chmod +x <chromium> or pass --browser-executable <path>".into());
        return Some("Chromium not executable".into());
    }
    if strict && !verify_strict_launch(bin, browser, &probe, (details, issues, fixes)) {
        return Some("Chromium launch failed".into());
    }
    let suffix = if src == "playwright" {
        String::new()
    } else {
        format!(" ({src})")
    };
    Some(format!(
        "{ver}, Playwright {pw_ver}, Chromium ready{suffix}"
    ))
}
