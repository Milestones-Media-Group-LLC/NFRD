#![forbid(unsafe_code)]

use crate::baseline_cli::BaselineHooks;
use crate::cli_args::Command;
use crate::cli_io::read_bounded_cli_bytes;
use crate::cli_types::{FailOnArg, ScopeArg, ToneArg};
use crate::vision_cli::{UxVisualFormat, run_visual_with_baselines};
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::skills::design::vision::{MAX_PNG_BYTES, VisualAuditOptions};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_VIEWPORTS: usize = 4;
const VALID_TIERS: &[&str] = &["phone", "tablet", "desktop", "ultrawide"];
const COLLECTOR_REL: &str = "tools/ux-collector/collect_ux_scene.py";
const PW_HINT: &str = "Playwright is not installed for this Python interpreter. Install with: pip install playwright && playwright install chromium";
const CR_HINT: &str = "Playwright Chromium browser is missing. Run: playwright install chromium (or install Chromium/Chrome and set NFRD_CHROMIUM_PATH or pass --browser-executable <path>)";
const PY_HINT: &str = "Python 3.10+ not found on PATH. Install Python 3 and Playwright (pip install playwright && playwright install chromium), or pass --python <path>.";

struct CollectArgs<'a> {
    url: &'a str,
    viewports: &'a str,
    scope: ScopeArg,
    preset: Option<&'a str>,
    profile: Option<&'a str>,
    matrix_spec: Option<&'a Path>,
    tone: Option<ToneArg>,
    format: UxVisualFormat,
    fail_on: Option<FailOnArg>,
    require_complete: bool,
    ignore_https_errors: bool,
    save_dir: Option<&'a Path>,
    collector: Option<&'a Path>,
    python: Option<&'a Path>,
    browser_executable: Option<&'a Path>,
    write_baseline: Option<&'a Path>,
    baseline: Option<&'a Path>,
    baseline_tolerance: f64,
    curve: Option<&'a str>,
    curve_file: Option<&'a Path>,
}

pub(crate) struct TempDirGuard(Option<PathBuf>);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

pub(crate) fn default_profile_for_preset(preset: Option<&str>) -> &'static str {
    match preset {
        Some("editorial-craft") => "editorial-longform",
        Some("material-3" | "apple-hig") => "mobile-first-utility",
        _ => "universal-accessible",
    }
}

pub(crate) fn validate_url(raw: &str) -> Result<(), Box<dyn std::error::Error>> {
    if raw.is_empty() || raw.starts_with('-') || raw.chars().any(char::is_control) {
        return Err("invalid --url value".into());
    }
    let ok_scheme = ["http://", "https://", "file://", "data:text/html,"]
        .iter()
        .any(|p| raw.starts_with(p));
    if ok_scheme || is_regular_non_symlink(Path::new(raw)) {
        return Ok(());
    }
    Err("unsupported --url; use http://, https://, file://, data:text/html, or HTML file".into())
}

pub(crate) fn parse_viewports_csv(
    raw: &str,
) -> Result<Vec<&'static str>, Box<dyn std::error::Error>> {
    let mut tiers = Vec::new();
    for part in raw.split(',') {
        let name = part.trim().to_ascii_lowercase();
        let Some(&canon) = VALID_TIERS.iter().find(|&&t| t == name) else {
            return Err(
                "invalid --viewports tier (expected phone,tablet,desktop,ultrawide)".into(),
            );
        };
        if tiers.contains(&canon) {
            return Err("duplicate tier in --viewports".into());
        }
        tiers.push(canon);
    }
    if tiers.is_empty() || tiers.len() > MAX_VIEWPORTS {
        return Err("--viewports must list 1..=4 unique tiers".into());
    }
    Ok(tiers)
}

fn require_file(path: PathBuf, msg: &'static str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    is_regular_non_symlink(&path)
        .then_some(path)
        .ok_or_else(|| msg.into())
}

pub(crate) fn resolve_collector(
    explicit: Option<&Path>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(path) = explicit {
        return require_file(
            path.to_path_buf(),
            "explicit --collector must be an existing regular non-symlink file",
        );
    }
    if let Ok(env_path) = std::env::var("NFRD_UX_COLLECTOR")
        && !env_path.is_empty()
    {
        return require_file(
            PathBuf::from(env_path),
            "NFRD_UX_COLLECTOR must point to an existing regular non-symlink file",
        );
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(COLLECTOR_REL));
        if let Some(grand) = dir.parent().and_then(Path::parent) {
            candidates.push(grand.join(COLLECTOR_REL));
        }
    }
    candidates.push(PathBuf::from(COLLECTOR_REL));
    candidates
        .into_iter()
        .find(|p| is_regular_non_symlink(p))
        .ok_or_else(|| {
            "collect_ux_scene.py not found; pass --collector or NFRD_UX_COLLECTOR".into()
        })
}

fn probe_python(candidate: &Path) -> bool {
    ProcessCommand::new(candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub(crate) fn resolve_python(
    explicit: Option<&Path>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(path) = explicit {
        return probe_python(path)
            .then(|| path.to_path_buf())
            .ok_or_else(|| "explicit --python interpreter failed --version".into());
    }
    #[cfg(windows)]
    let names = ["python", "python3"];
    #[cfg(not(windows))]
    let names = ["python3", "python"];
    names
        .iter()
        .map(PathBuf::from)
        .find(|p| probe_python(p))
        .ok_or_else(|| PY_HINT.into())
}

pub(crate) fn prepare_work_dir(
    save_dir: Option<&Path>,
) -> Result<(PathBuf, TempDirGuard), Box<dyn std::error::Error>> {
    if let Some(dir) = save_dir {
        std::fs::create_dir_all(dir)?;
        return Ok((dir.to_path_buf(), TempDirGuard(None)));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    for attempt in 0..8u32 {
        let dir = std::env::temp_dir().join(format!("nfrd-ux-collect-{pid}-{nanos}-{attempt}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok((dir.clone(), TempDirGuard(Some(dir)))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err("failed to create unique temporary directory for ux-collect".into())
}

pub(crate) fn map_collector_stderr(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    if text.contains("No module named 'playwright'") || text.contains("playwright is not installed")
    {
        return PW_HINT.into();
    }
    let missing_exe = text.contains("Executable doesn't exist")
        || text.contains("Please run the following command")
        || text.contains("browser executable not found");
    if missing_exe {
        return CR_HINT.into();
    }
    if text.contains("BrowserType.launch") {
        let joined: String = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" | ")
            .chars()
            .filter(|c| !c.is_control())
            .take(360)
            .collect();
        return format!(
            "{joined} (hint: run nfrd doctor --strict -v or playwright install --with-deps chromium)"
        );
    }
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("collector exited non-zero")
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect()
}

fn run_collector(
    python: &Path,
    collector: &Path,
    work_dir: &Path,
    eff_profile: &str,
    args: &CollectArgs<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cmd = ProcessCommand::new(python);
    cmd.arg(collector)
        .args(["--url", args.url, "--prefix", "capture"])
        .args(["--profile", eff_profile, "--scope", args.scope.as_str()])
        .args(["--viewports", args.viewports])
        .arg("--out-scene")
        .arg(work_dir.join("scene.json"))
        .arg("--screenshot-dir")
        .arg(work_dir)
        .stdin(Stdio::null());
    if let Some(browser) = args.browser_executable {
        cmd.arg("--browser-executable").arg(browser);
    }
    if args.ignore_https_errors {
        cmd.arg("--ignore-https-errors");
    }
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(map_collector_stderr(&output.stderr).into());
    }
    Ok(())
}

pub(crate) fn read_utf8_bounded(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(Some(path), MAX_SCAN_BYTES)?;
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(String::from_utf8(bytes)?)
}

type LoadedTier = (&'static str, Vec<u8>);

fn load_tier_pngs(
    work_dir: &Path,
    tiers: &[&'static str],
) -> Result<Vec<LoadedTier>, Box<dyn std::error::Error>> {
    let mut loaded = Vec::with_capacity(tiers.len());
    for &tier in tiers {
        let path = work_dir.join(format!("capture_{tier}.png"));
        let bytes = read_bounded_cli_bytes(Some(&path), MAX_PNG_BYTES)?;
        if bytes.len() > MAX_PNG_BYTES {
            return Err("PNG input exceeds 16 MiB limit".into());
        }
        loaded.push((tier, bytes));
    }
    Ok(loaded)
}

fn execute_ux_collect(args: CollectArgs<'_>) -> Result<(), Box<dyn std::error::Error>> {
    validate_url(args.url)?;
    if args.browser_executable.is_some_and(|p| !p.is_file()) {
        return Err("explicit --browser-executable must point to an existing file".into());
    }
    let tiers = parse_viewports_csv(args.viewports)?;
    let (collector, python) = (
        resolve_collector(args.collector)?,
        resolve_python(args.python)?,
    );
    let spec_json = args.matrix_spec.map(read_utf8_bounded).transpose()?;
    let curve_json = crate::calibrate_cli::load_curve_json(args.curve_file)?;
    let (eff_preset, eff_profile) =
        if args.preset.is_none() && args.matrix_spec.is_none() && args.profile.is_none() {
            (Some("editorial-craft"), "editorial-longform")
        } else {
            (
                args.preset,
                args.profile
                    .unwrap_or_else(|| default_profile_for_preset(args.preset)),
            )
        };
    let (work_dir, guard) = prepare_work_dir(args.save_dir)?;
    let tiers_csv = tiers.join(",");
    let scoped = CollectArgs {
        viewports: &tiers_csv,
        ..args
    };
    run_collector(&python, &collector, &work_dir, eff_profile, &scoped)?;
    let scene_json = read_utf8_bounded(&work_dir.join("scene.json"))?;
    let loaded = load_tier_pngs(&work_dir, &tiers)?;
    let shots: Vec<(&str, &[u8])> = loaded.iter().map(|(t, b)| (*t, b.as_slice())).collect();
    let json_output = args.format == UxVisualFormat::Json;
    let opts = VisualAuditOptions {
        profile: Some(eff_profile),
        hybrid_scene_json: Some(&scene_json),
        matrix_spec_json: spec_json.as_deref(),
        matrix_preset: eff_preset,
        scope: Some(args.scope.as_str()),
        curve_id: args.curve,
        curve_json: curve_json.as_deref(),
        barbaric: matches!(args.tone, Some(ToneArg::Barbaric)),
        json_output,
    };
    let hooks = BaselineHooks {
        write_baseline: args.write_baseline,
        baseline: args.baseline,
        tolerance: args.baseline_tolerance,
        json_output,
    };
    let (out, should_fail) =
        run_visual_with_baselines(&shots, opts, hooks, args.fail_on, args.require_complete)?;
    print!("{out}");
    drop(guard);
    if should_fail {
        std::process::exit(2);
    }
    Ok(())
}

type ResolvedCollectDefaults = (Option<String>, ScopeArg, Option<String>, Option<PathBuf>);

fn resolve_collect_ux_defaults<'a>(
    cli: &crate::cli_args::Cli,
    flags: crate::ux_defaults_cli::UxOverrideFlags<'a>,
) -> Result<ResolvedCollectDefaults, Box<dyn std::error::Error>> {
    let defs = crate::ux_defaults_cli::load_ux_defaults(cli)?;
    let (p, s, c, cf) = crate::ux_defaults_cli::ResolvedUxDefaults::merge_ux(defs.as_ref(), flags);
    Ok((
        p.map(str::to_string),
        s.unwrap_or(ScopeArg::Viewport),
        c.map(str::to_string),
        cf.map(Path::to_path_buf),
    ))
}

pub(crate) fn dispatch_ux_collect(
    cli: &crate::cli_args::Cli,
) -> Result<Option<()>, Box<dyn std::error::Error>> {
    let Command::UxCollect {
        url,
        viewports,
        scope,
        preset,
        profile,
        matrix_spec,
        tone,
        format,
        fail_on,
        require_complete,
        ignore_https_errors,
        save_dir,
        collector,
        python,
        browser_executable,
        write_baseline,
        baseline,
        baseline_tolerance,
        curve,
        curve_file,
    } = &cli.command
    else {
        return Ok(None);
    };
    let flags = crate::ux_defaults_cli::UxOverrideFlags {
        preset: preset.as_deref(),
        suppress_preset: matrix_spec.is_some() || profile.is_some(),
        scope: *scope,
        curve: curve.as_deref(),
        curve_file: curve_file.as_deref(),
    };
    let (p, eff_scope, c, cf) = resolve_collect_ux_defaults(cli, flags)?;
    execute_ux_collect(CollectArgs {
        url,
        viewports,
        scope: eff_scope,
        preset: p.as_deref(),
        profile: profile.as_deref(),
        matrix_spec: matrix_spec.as_deref(),
        tone: *tone,
        format: *format,
        fail_on: *fail_on,
        require_complete: *require_complete,
        ignore_https_errors: *ignore_https_errors,
        save_dir: save_dir.as_deref(),
        collector: collector.as_deref(),
        python: python.as_deref(),
        browser_executable: browser_executable.as_deref(),
        write_baseline: write_baseline.as_deref(),
        baseline: baseline.as_deref(),
        baseline_tolerance: *baseline_tolerance,
        curve: c.as_deref(),
        curve_file: cf.as_deref(),
    })?;
    Ok(Some(()))
}
