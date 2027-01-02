#![forbid(unsafe_code)]

use crate::cli_args::Cli;
use crate::cli_types::ScopeArg;
use clap::{Args, Subcommand, ValueEnum};
use nfrd_core::skills::design::{DEFAULT_BASELINE_TOLERANCE, GoldenSplit};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum GoldenSplitArg {
    #[default]
    Reference,
    Heldout,
    Controlled,
}

impl GoldenSplitArg {
    pub(crate) const fn to_core(self) -> GoldenSplit {
        match self {
            Self::Reference => GoldenSplit::Reference,
            Self::Heldout => GoldenSplit::Heldout,
            Self::Controlled => GoldenSplit::Controlled,
        }
    }
}

#[derive(Args)]
pub(crate) struct GoldenRecordArgs {
    /// Target goldens directory (defaults to `[ux].goldens_dir` when `--config`/`--workspace` is passed).
    #[arg(long)]
    pub(crate) dir: Option<PathBuf>,
    /// Stable golden slug (`^[a-z0-9][a-z0-9_-]{1,63}$`).
    #[arg(long)]
    pub(crate) slug: String,
    /// Source URL (`https://...`, `http://...`, `file://...`) or `controlled:<slug>`.
    #[arg(long)]
    pub(crate) url: String,
    /// Surface archetype (`website`, `web-app`, `media`, `news`, `social`, `docs`, `civic`, `ecommerce`, `dashboard`, `controlled`).
    #[arg(long, default_value = "website")]
    pub(crate) surface: String,
    /// Dataset split (`reference`, `heldout`, or `controlled`; only `reference` is used by `ux-calibrate`).
    #[arg(long, value_enum, default_value = "reference")]
    pub(crate) split: GoldenSplitArg,
    /// Design-theory or archetype tag (repeatable; falls back to `[ux].default_tags` for recording only).
    #[arg(long = "tag")]
    pub(crate) tags: Vec<String>,
    /// UX matrix preset (defaults to `[ux].default_preset` or `wcag-2.2-aa`).
    #[arg(long)]
    pub(crate) preset: Option<String>,
    /// Analysis scope (`viewport` default, or `full-document`; falls back to `[ux].default_scope`).
    #[arg(long, value_enum)]
    pub(crate) scope: Option<ScopeArg>,
    /// Optional built-in curve manifold ID (e.g. `golden-30`; falls back to `[ux].default_curve`).
    #[arg(long, conflicts_with = "curve_file")]
    pub(crate) curve: Option<String>,
    /// Optional custom curve manifold JSON file (falls back to `[ux].default_curve`).
    #[arg(long, conflicts_with = "curve")]
    pub(crate) curve_file: Option<PathBuf>,
    /// Comma-separated viewports for live capture (`phone,tablet,desktop,ultrawide`).
    #[arg(long, default_value = "phone,desktop")]
    pub(crate) viewports: String,
    /// Existing UxSceneBundle JSON file (skips Playwright capture when provided).
    #[arg(long)]
    pub(crate) scene: Option<PathBuf>,
    /// Optional ISO date/timestamp override (defaults to current UTC date `YYYY-MM-DD`).
    #[arg(long)]
    pub(crate) captured_at: Option<String>,
    /// Explicit path to `collect_ux_scene.py`.
    #[arg(long)]
    pub(crate) collector: Option<PathBuf>,
    /// Explicit Python 3.10+ interpreter path.
    #[arg(long)]
    pub(crate) python: Option<PathBuf>,
    /// Explicit Chromium/Chrome executable path.
    #[arg(long)]
    pub(crate) browser_executable: Option<PathBuf>,
    /// Forward `--ignore-https-errors` to Playwright.
    #[arg(long)]
    pub(crate) ignore_https_errors: bool,
}

#[derive(Subcommand)]
pub(crate) enum UxGoldenCmd {
    /// Record a complete-evidence golden scene + baseline pair and update `MANIFEST.tsv` with SHA-256 digests.
    Record(Box<GoldenRecordArgs>),
    /// Replay every matching golden scene against its committed baseline, evidence contract, and SHA-256 (baseline reproducibility only; ignores `[ux].default_tags` unless `--tag` is passed).
    Verify {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long, value_enum)]
        split: Option<GoldenSplitArg>,
        #[arg(long, default_value_t = DEFAULT_BASELINE_TOLERANCE)]
        tolerance: f64,
    },
    /// Evaluate all controlled scenes 1-to-1 against independent ground_truth.json labels with complete-evidence and positive-coverage checks.
    EvalAccuracy {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Path to independent ground_truth.json (defaults to `<dir>/controlled/ground_truth.json`).
        #[arg(long)]
        ground_truth: Option<PathBuf>,
    },
    /// List committed golden baselines in a folder, optionally filtered by explicit `--tag` / `--split`.
    List {
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long = "tag")]
        tags: Vec<String>,
        #[arg(long, value_enum)]
        split: Option<GoldenSplitArg>,
    },
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ResolvedUxDefaults {
    pub(crate) goldens_dir: Option<PathBuf>,
    pub(crate) default_preset: Option<String>,
    pub(crate) default_curve_id: Option<String>,
    pub(crate) default_curve_file: Option<PathBuf>,
    pub(crate) default_scope: Option<ScopeArg>,
    pub(crate) default_tags: Vec<String>,
}

pub(crate) struct UxOverrideFlags<'a> {
    pub(crate) preset: Option<&'a str>,
    pub(crate) suppress_preset: bool,
    pub(crate) scope: Option<ScopeArg>,
    pub(crate) curve: Option<&'a str>,
    pub(crate) curve_file: Option<&'a Path>,
}

type MergedUxOpts<'a> = (
    Option<&'a str>,
    Option<ScopeArg>,
    Option<&'a str>,
    Option<&'a Path>,
);

impl ResolvedUxDefaults {
    pub(crate) fn merge_ux<'a>(
        defs: Option<&'a Self>,
        flags: UxOverrideFlags<'a>,
    ) -> MergedUxOpts<'a> {
        let eff_preset = flags.preset.or_else(|| {
            (!flags.suppress_preset)
                .then(|| defs.and_then(|d| d.default_preset.as_deref()))
                .flatten()
        });
        let eff_scope = flags.scope.or_else(|| defs.and_then(|d| d.default_scope));
        let eff_curve = flags.curve.or_else(|| {
            flags
                .curve_file
                .is_none()
                .then(|| defs.and_then(|d| d.default_curve_id.as_deref()))
                .flatten()
        });
        let eff_curve_file = flags.curve_file.or_else(|| {
            eff_curve
                .is_none()
                .then(|| defs.and_then(|d| d.default_curve_file.as_deref()))
                .flatten()
        });
        (eff_preset, eff_scope, eff_curve, eff_curve_file)
    }
}

fn has_ux_header(text: &str, prefixes: &[&str]) -> bool {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .take(8)
        .any(|l| {
            let low = l.trim_start().to_ascii_lowercase();
            prefixes.iter().any(|p| low.starts_with(p))
        })
}

pub(crate) fn apply_ux_defaults_to_input(
    skill_id: &str,
    mut text: String,
    defs: Option<&ResolvedUxDefaults>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let Some(defs) = defs else {
        return Ok(text);
    };
    if !matches!(
        skill_id,
        "design.ux-matrix" | "ux-matrix" | "layout-audit" | "ux-fit"
    ) {
        return Ok(text);
    }
    if let Some(preset) = defs.default_preset.as_deref()
        && !has_ux_header(&text, &["matrix:", "matrix-json:"])
    {
        text = format!("matrix:{}\n{text}", preset.trim());
    }
    if let Some(scope) = defs.default_scope
        && !has_ux_header(&text, &["scope:"])
    {
        text = format!("scope:{}\n{text}", scope.as_str());
    }
    if !has_ux_header(&text, &["curve:", "curve-json:"]) {
        if let Some(id) = defs.default_curve_id.as_deref() {
            text = format!("curve:{}\n{text}", id.trim());
        } else if let Some(compact) =
            crate::calibrate_cli::load_curve_json(defs.default_curve_file.as_deref())?
        {
            text = format!("curve-json:{compact}\n{text}");
        }
    }
    if text.len() > max_bytes {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(text)
}

#[cfg(feature = "package")]
fn resolve_config_path(cli: &Cli) -> Option<PathBuf> {
    if let Some(p) = &cli.config {
        return Some(p.clone());
    }
    let ws = cli.workspace.as_ref()?;
    let direct = ws.join("nfrd.toml");
    if direct.is_file() {
        return Some(direct);
    }
    let nested = ws.join(".nfrd").join("nfrd.toml");
    nested.is_file().then_some(nested)
}

#[cfg(feature = "package")]
fn parse_scope_default(raw: Option<&str>) -> Option<ScopeArg> {
    match raw {
        Some("viewport") => Some(ScopeArg::Viewport),
        Some("full_document" | "full-document") => Some(ScopeArg::FullDocument),
        _ => None,
    }
}

pub(crate) fn load_ux_defaults(
    cli: &Cli,
) -> Result<Option<ResolvedUxDefaults>, Box<dyn std::error::Error>> {
    #[cfg(feature = "package")]
    {
        let Some(cfg_path) = resolve_config_path(cli) else {
            return Ok(None);
        };
        let loaded = crate::session::load_workspace_config(&cfg_path, cli.store.as_ref())?;
        let Some(ux) = loaded.config.ux else {
            return Ok(None);
        };
        let base = loaded.repo_root;
        let (default_curve_id, default_curve_file) = match ux.default_curve {
            Some(c) if c.contains('/') || c.ends_with(".json") => (None, Some(base.join(c))),
            Some(c) => (Some(c), None),
            None => (None, None),
        };
        Ok(Some(ResolvedUxDefaults {
            goldens_dir: ux.goldens_dir.map(|p| base.join(p)),
            default_preset: ux.default_preset,
            default_curve_id,
            default_curve_file,
            default_scope: parse_scope_default(ux.default_scope.as_deref()),
            default_tags: ux.default_tags,
        }))
    }
    #[cfg(not(feature = "package"))]
    {
        let _ = cli;
        Ok(None)
    }
}

#[cfg(feature = "design-vision")]
pub(crate) fn capture_dom_scene_for_golden(
    args: &GoldenRecordArgs,
    preset: Option<&str>,
    scope: ScopeArg,
) -> Result<String, Box<dyn std::error::Error>> {
    use std::process::{Command as ProcessCommand, Stdio};
    crate::collect_cli::validate_url(&args.url)?;
    if args
        .browser_executable
        .as_deref()
        .is_some_and(|p| !p.is_file())
    {
        return Err("explicit --browser-executable must point to an existing file".into());
    }
    let tiers = crate::collect_cli::parse_viewports_csv(&args.viewports)?;
    let collector = crate::collect_cli::resolve_collector(args.collector.as_deref())?;
    let python = crate::collect_cli::resolve_python(args.python.as_deref())?;
    let (work_dir, guard) = crate::collect_cli::prepare_work_dir(None)?;
    let mut cmd = ProcessCommand::new(&python);
    cmd.arg(&collector)
        .args(["--url", &args.url, "--prefix", "capture"])
        .args([
            "--profile",
            crate::collect_cli::default_profile_for_preset(preset),
        ])
        .args(["--scope", scope.as_str(), "--viewports", &tiers.join(",")])
        .arg("--out-scene")
        .arg(work_dir.join("scene.json"))
        .stdin(Stdio::null());
    if let Some(browser) = args.browser_executable.as_deref() {
        cmd.arg("--browser-executable").arg(browser);
    }
    if args.ignore_https_errors {
        cmd.arg("--ignore-https-errors");
    }
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(crate::collect_cli::map_collector_stderr(&output.stderr).into());
    }
    let raw = crate::collect_cli::read_utf8_bounded(&work_dir.join("scene.json"))?;
    drop(guard);
    Ok(raw)
}

pub(crate) fn run_eval_accuracy(
    dir: &Path,
    gt_override: Option<&Path>,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    use nfrd_core::hash::sha256_hex;
    use nfrd_core::skills::design::{
        audit_ux_matrix, evaluate_ground_truth_accuracy, filter_golden_entries,
        parse_golden_manifest, parse_ground_truth_suite, render_ground_truth_accuracy_tsv,
        validate_complete_ux_scene_json,
    };
    let manifest =
        parse_golden_manifest(&crate::golden_cli::read_bounded(&dir.join("MANIFEST.tsv"))?)?;
    let controlled = filter_golden_entries(&manifest, &[], Some(GoldenSplit::Controlled), false);
    if controlled.is_empty() {
        return Err("no controlled entries found in MANIFEST.tsv".into());
    }
    let gt_path = gt_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("controlled/ground_truth.json"));
    let suite = parse_ground_truth_suite(&crate::golden_cli::read_bounded(&gt_path)?)?;
    let mut reports = std::collections::BTreeMap::new();
    for entry in controlled {
        let scene_raw = crate::golden_cli::read_bounded(&dir.join(&entry.scene_file))?;
        if sha256_hex(scene_raw.as_bytes()) != entry.scene_sha256 {
            return Err(format!("controlled scene sha256 mismatch for {}", entry.slug).into());
        }
        validate_complete_ux_scene_json(&scene_raw).map_err(|reason| {
            format!(
                "controlled scene '{}' failed evidence contract: {reason}",
                entry.slug
            )
        })?;
        let input = format!(
            "format:json\nscope:viewport\nmatrix:{}\n{scene_raw}",
            entry.preset
        );
        reports.insert(entry.slug.clone(), audit_ux_matrix(&input)?);
    }
    let rep = evaluate_ground_truth_accuracy(&suite, &reports)?;
    let label = gt_override.map_or_else(
        || "controlled/ground_truth.json".to_string(),
        |p| p.display().to_string(),
    );
    Ok((
        render_ground_truth_accuracy_tsv(&rep, &label),
        !rep.all_matched(),
    ))
}
