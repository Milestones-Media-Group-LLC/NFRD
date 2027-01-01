#![forbid(unsafe_code)]

use crate::cli_args::Command;
use crate::cli_io::read_bounded_cli_bytes;
use clap::{Subcommand, ValueEnum};
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::skills::design::{
    DEFAULT_BASELINE_TOLERANCE, baseline_from_report_json, compare_ux_baseline, parse_ux_baseline,
    render_baseline_diff_json, render_baseline_diff_tsv, render_ux_baseline_json,
};
use serde_json::Value;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum BaselineFormat {
    #[default]
    Tsv,
    Json,
}

#[derive(Subcommand)]
pub(crate) enum UxBaselineCmd {
    /// Record a UX regression baseline JSON from a design.ux-matrix JSON report.
    Record {
        #[arg(long)]
        report: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Compare a current baseline or design.ux-matrix JSON report against a baseline.
    Diff {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        current: PathBuf,
        #[arg(long, default_value_t = DEFAULT_BASELINE_TOLERANCE)]
        tolerance: f64,
        #[arg(long, value_enum, default_value = "tsv")]
        format: BaselineFormat,
    },
}

pub(crate) struct BaselineHooks<'a> {
    pub(crate) write_baseline: Option<&'a Path>,
    pub(crate) baseline: Option<&'a Path>,
    pub(crate) tolerance: f64,
    pub(crate) json_output: bool,
}

fn read_bounded_utf8(path: Option<&Path>) -> Result<String, Box<dyn std::error::Error>> {
    let target = path.filter(|p| *p != Path::new("-"));
    let bytes = read_bounded_cli_bytes(target, MAX_SCAN_BYTES)?;
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(String::from_utf8(bytes)?)
}

fn write_baseline_file(path: &Path, json: &str) -> Result<(), Box<dyn std::error::Error>> {
    if path.as_os_str().is_empty() {
        return Err("empty baseline output path rejected".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("symlink baseline output path rejected".into());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, json)?;
    Ok(())
}

pub(crate) fn apply_baseline_hooks(
    out: &str,
    report_json: &str,
    hooks: BaselineHooks<'_>,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    if let Some(path) = hooks.write_baseline {
        let base = baseline_from_report_json(report_json)?;
        write_baseline_file(path, &render_ux_baseline_json(&base)?)?;
        let _ = writeln!(std::io::stderr(), "baseline written: {}", path.display());
    }
    let Some(base_path) = hooks.baseline else {
        return Ok((out.to_string(), false));
    };
    let base = parse_ux_baseline(&read_bounded_utf8(Some(base_path))?)?;
    let curr = baseline_from_report_json(report_json)?;
    let diff = compare_ux_baseline(&base, &curr, hooks.tolerance)?;
    let merged = if hooks.json_output {
        let mut doc: Value = serde_json::from_str(out)?;
        let obj = doc
            .as_object_mut()
            .ok_or("expected JSON object from UX audit")?;
        obj.insert("baseline_diff".into(), serde_json::to_value(&diff)?);
        format!("{}\n", serde_json::to_string_pretty(&doc)?)
    } else {
        format!("{out}\n{}", render_baseline_diff_tsv(&diff))
    };
    Ok((merged, diff.regressed))
}

const UX_DIRS: &[&str] = &[
    "tone:",
    "format:",
    "scope:",
    "matrix:",
    "matrix-json:",
    "baseline-json:",
    "baseline-tol:",
    "curve:",
    "curve-json:",
];

fn force_json_directive(prepared: &str) -> String {
    let mut kept = Vec::new();
    let mut replaced = false;
    let mut body_started = false;
    for (i, line) in prepared.lines().enumerate() {
        let trimmed = line.trim_start().to_ascii_lowercase();
        let is_dir = !body_started && i < 7 && UX_DIRS.iter().any(|p| trimmed.starts_with(p));
        if !is_dir {
            body_started = true;
        }
        if is_dir && trimmed.starts_with("format:") {
            kept.push("format:json");
            replaced = true;
        } else {
            kept.push(line);
        }
    }
    if replaced {
        kept.join("\n")
    } else {
        format!("format:json\n{prepared}")
    }
}

pub(crate) fn apply_run_baselines(
    registry: &nfrd_core::Registry,
    skill_id: &str,
    prepared: &str,
    out: &str,
    hooks: BaselineHooks<'_>,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    if hooks.write_baseline.is_none() && hooks.baseline.is_none() {
        return Ok((out.to_string(), false));
    }
    let is_ux = matches!(
        skill_id,
        "design.ux-matrix" | "ux-matrix" | "layout-audit" | "ux-fit"
    );
    if !is_ux {
        return Err(
            "--baseline and --write-baseline are only supported for design.ux-matrix".into(),
        );
    }
    let is_json = out.trim_start().starts_with('{');
    let json_rep = if is_json {
        out.to_string()
    } else {
        registry.run(skill_id, &force_json_directive(prepared))?
    };
    apply_baseline_hooks(
        out,
        &json_rep,
        BaselineHooks {
            json_output: is_json,
            ..hooks
        },
    )
}

fn run_record(report: Option<&Path>, out: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let raw = read_bounded_utf8(report)?;
    let base = baseline_from_report_json(&raw)?;
    write_baseline_file(out, &render_ux_baseline_json(&base)?)?;
    Ok(format!(
        "baseline_written: {}\nverdict: {}\n",
        out.display(),
        base.verdict
    ))
}

fn run_diff(
    baseline: &Path,
    current: &Path,
    tolerance: f64,
    format: BaselineFormat,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let base = parse_ux_baseline(&read_bounded_utf8(Some(baseline))?)?;
    let curr_raw = read_bounded_utf8(Some(current))?;
    let curr = parse_ux_baseline(&curr_raw).or_else(|_| baseline_from_report_json(&curr_raw))?;
    let diff = compare_ux_baseline(&base, &curr, tolerance)?;
    let rendered = match format {
        BaselineFormat::Tsv => render_baseline_diff_tsv(&diff),
        BaselineFormat::Json => render_baseline_diff_json(&diff)?,
    };
    Ok((rendered, diff.regressed))
}

pub(crate) fn dispatch_ux_baseline(
    command: &Command,
) -> Result<Option<()>, Box<dyn std::error::Error>> {
    let Command::UxBaseline { action } = command else {
        return Ok(None);
    };
    match action {
        UxBaselineCmd::Record { report, out } => {
            print!("{}", run_record(report.as_deref(), out)?);
        }
        UxBaselineCmd::Diff {
            baseline,
            current,
            tolerance,
            format,
        } => {
            let (out, regressed) = run_diff(baseline, current, *tolerance, *format)?;
            print!("{out}");
            if regressed {
                std::process::exit(2);
            }
        }
    }
    Ok(Some(()))
}
