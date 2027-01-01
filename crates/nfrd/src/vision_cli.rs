#![forbid(unsafe_code)]

use crate::cli_args::Command;
use crate::cli_io::read_bounded_cli_bytes;
use crate::cli_types::{ScopeArg, ToneArg, check_output_gates};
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

pub(crate) fn dispatch_ux_visual(
    command: &Command,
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
    } = command
    else {
        return Ok(None);
    };
    let loaded = load_viewports(viewports)?;
    let scene = load_scene_json(scene.as_deref())?;
    let spec_str = load_scene_json(matrix_spec.as_deref())?;
    let shots: Vec<(&str, &[u8])> = loaded
        .iter()
        .map(|(tier, bytes)| (*tier, bytes.as_slice()))
        .collect();
    let opts = VisualAuditOptions {
        profile: profile.as_deref(),
        hybrid_scene_json: scene.as_deref(),
        matrix_spec_json: spec_str.as_deref(),
        matrix_preset: preset.as_deref(),
        scope: scope.map(ScopeArg::as_str),
        barbaric: matches!(tone, Some(ToneArg::Barbaric)),
        json_output: *format == UxVisualFormat::Json,
    };
    let out = audit_ux_visual(&shots, opts)?;
    if check_output_gates(&out, *fail_on, *require_complete) {
        print!("{out}");
        std::process::exit(2);
    }
    Ok(Some(out))
}
