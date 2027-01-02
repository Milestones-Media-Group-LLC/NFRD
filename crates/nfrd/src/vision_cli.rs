#![forbid(unsafe_code)]

use crate::baseline_cli::{BaselineHooks, apply_baseline_hooks};
use crate::cli_args::Command;
use crate::cli_io::read_bounded_cli_bytes;
use crate::cli_types::{FailOnArg, ScopeArg, ToneArg, check_output_gates};
use clap::ValueEnum;
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::skills::design::vision::{MAX_PNG_BYTES, VisualAuditOptions, audit_ux_visual};
use std::path::Path;

const MAX_VIEWPORTS: usize = 4;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum UxVisualFormat {
    #[default]
    Tsv,
    Json,
}

fn parse_viewport_arg(raw: &str) -> Result<(&str, &Path), Box<dyn std::error::Error>> {
    let Some((tier, path_str)) = raw.split_once('=') else {
        return Err("expected --viewport <tier>=<path.png>".into());
    };
    if tier.is_empty() {
        return Err("empty viewport tier rejected".into());
    }
    if path_str.is_empty() {
        return Err("empty viewport path rejected".into());
    }
    Ok((tier, Path::new(path_str)))
}

type LoadedViewport<'a> = (&'a str, Vec<u8>);

fn load_viewports(
    raw_args: &[String],
) -> Result<Vec<LoadedViewport<'_>>, Box<dyn std::error::Error>> {
    if raw_args.is_empty() {
        return Err("at least one --viewport <tier>=<path.png> is required".into());
    }
    if raw_args.len() > MAX_VIEWPORTS {
        return Err("too many --viewport entries (max 4)".into());
    }
    let mut loaded = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let (tier, path) = parse_viewport_arg(raw)?;
        let bytes = read_bounded_cli_bytes(Some(path), MAX_PNG_BYTES)?;
        if bytes.len() > MAX_PNG_BYTES {
            return Err("PNG input exceeds 16 MiB limit".into());
        }
        loaded.push((tier, bytes));
    }
    Ok(loaded)
}

fn load_scene_json(path: Option<&Path>) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = read_bounded_cli_bytes(Some(path), MAX_SCAN_BYTES)?;
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(Some(String::from_utf8(bytes)?))
}

pub(crate) fn run_visual_with_baselines(
    shots: &[(&str, &[u8])],
    opts: VisualAuditOptions<'_>,
    hooks: BaselineHooks<'_>,
    fail_on: Option<FailOnArg>,
    require_complete: bool,
) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let out = audit_ux_visual(shots, opts)?;
    let breached = check_output_gates(&out, fail_on, require_complete);
    if hooks.write_baseline.is_none() && hooks.baseline.is_none() {
        return Ok((out, breached));
    }
    let json_rep = if opts.json_output {
        out.clone()
    } else {
        audit_ux_visual(
            shots,
            VisualAuditOptions {
                json_output: true,
                ..opts
            },
        )?
    };
    let (merged, regressed) = apply_baseline_hooks(&out, &json_rep, hooks)?;
    Ok((merged, breached || regressed))
}

struct VisualExecArgs<'a> {
    viewports: &'a [String],
    scene: Option<&'a Path>,
    profile: Option<&'a str>,
    tone: Option<ToneArg>,
    format: UxVisualFormat,
    matrix_spec: Option<&'a Path>,
    preset: Option<&'a str>,
    fail_on: Option<FailOnArg>,
    require_complete: bool,
    scope: Option<ScopeArg>,
    write_baseline: Option<&'a Path>,
    baseline: Option<&'a Path>,
    baseline_tolerance: f64,
    curve: Option<&'a str>,
    curve_file: Option<&'a Path>,
}

fn execute_ux_visual(args: VisualExecArgs<'_>) -> Result<String, Box<dyn std::error::Error>> {
    let loaded = load_viewports(args.viewports)?;
    let scene = load_scene_json(args.scene)?;
    let spec_str = load_scene_json(args.matrix_spec)?;
    let curve_json = crate::calibrate_cli::load_curve_json(args.curve_file)?;
    let shots: Vec<(&str, &[u8])> = loaded.iter().map(|(t, b)| (*t, b.as_slice())).collect();
    let json_output = args.format == UxVisualFormat::Json;
    let opts = VisualAuditOptions {
        profile: args.profile,
        hybrid_scene_json: scene.as_deref(),
        matrix_spec_json: spec_str.as_deref(),
        matrix_preset: args.preset,
        scope: args.scope.map(ScopeArg::as_str),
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
    if should_fail {
        print!("{out}");
        std::process::exit(2);
    }
    Ok(out)
}

pub(crate) fn dispatch_ux_visual(
    cli: &crate::cli_args::Cli,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Command::UxVisual {
        viewports,
        scene,
        profile,
        tone,
        format,
        matrix_spec,
        preset,
        fail_on,
        require_complete,
        scope,
        write_baseline,
        baseline,
        baseline_tolerance,
        curve,
        curve_file,
    } = &cli.command
    else {
        return Ok(None);
    };
    let defs = crate::ux_defaults_cli::load_ux_defaults(cli)?;
    let flags = crate::ux_defaults_cli::UxOverrideFlags {
        preset: preset.as_deref(),
        suppress_preset: matrix_spec.is_some() || profile.is_some(),
        scope: *scope,
        curve: curve.as_deref(),
        curve_file: curve_file.as_deref(),
    };
    let (p, s, c, cf) = crate::ux_defaults_cli::ResolvedUxDefaults::merge_ux(defs.as_ref(), flags);
    let out = execute_ux_visual(VisualExecArgs {
        viewports,
        scene: scene.as_deref(),
        profile: profile.as_deref(),
        tone: *tone,
        format: *format,
        matrix_spec: matrix_spec.as_deref(),
        preset: p,
        fail_on: *fail_on,
        require_complete: *require_complete,
        scope: s,
        write_baseline: write_baseline.as_deref(),
        baseline: baseline.as_deref(),
        baseline_tolerance: *baseline_tolerance,
        curve: c,
        curve_file: cf,
    })?;
    Ok(Some(out))
}
