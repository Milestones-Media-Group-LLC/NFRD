#![forbid(unsafe_code)]

use crate::cli_args::Command;
use crate::cli_io::read_bounded_cli_bytes;
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::skills::design::{calibrate_matrix_spec, distill_ux_manifold, parse_ux_manifold};
use std::path::{Path, PathBuf};

const MAX_CALIBRATE_BUNDLES: usize = 32;

fn load_scene_bundle(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = read_bounded_cli_bytes(Some(path), MAX_SCAN_BYTES)?;
    if bytes.len() > MAX_SCAN_BYTES {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(String::from_utf8(bytes)?)
}

fn load_scene_bundles(paths: &[PathBuf]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if paths.is_empty() {
        return Err("at least one --scene <path.json> is required".into());
    }
    if paths.len() > MAX_CALIBRATE_BUNDLES {
        return Err("too many --scene entries (max 32)".into());
    }
    let mut loaded = Vec::with_capacity(paths.len());
    for path in paths {
        loaded.push(load_scene_bundle(path)?);
    }
    Ok(loaded)
}

pub(crate) fn load_curve_json(
    curve_file: Option<&Path>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Some(path) = curve_file else {
        return Ok(None);
    };
    let raw = load_scene_bundle(path)?;
    let parsed = parse_ux_manifold(&raw).map_err(|_| "invalid UX manifold JSON")?;
    Ok(Some(serde_json::to_string(&parsed)?))
}

pub(crate) fn apply_cli_curve(
    skill_id: &str,
    text: String,
    curve: Option<&str>,
    curve_file: Option<&Path>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    if curve.is_none() && curve_file.is_none() {
        return Ok(text);
    }
    let is_ux = matches!(
        skill_id,
        "design.ux-matrix" | "ux-matrix" | "layout-audit" | "ux-fit"
    );
    if !is_ux {
        return Err("--curve and --curve-file are only supported for design.ux-matrix".into());
    }
    let has_curve = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(7)
        .any(|l| {
            let low = l.trim_start().to_ascii_lowercase();
            low.starts_with("curve:") || low.starts_with("curve-json:")
        });
    if has_curve {
        return Err("input already starts with a `curve:` or `curve-json:` header".into());
    }
    let out = if let Some(id) = curve {
        format!("curve:{}\n{text}", id.trim())
    } else if let Some(compact) = load_curve_json(curve_file)? {
        format!("curve-json:{compact}\n{text}")
    } else {
        text
    };
    if out.len() > max_bytes {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(out)
}

fn resolve_golden_scenes(
    dir: &Path,
    tags: &[String],
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let raw = load_scene_bundle(&dir.join("MANIFEST.tsv"))?;
    let manifest = nfrd_core::skills::design::parse_golden_manifest(&raw)?;
    let selected = nfrd_core::skills::design::filter_golden_entries(&manifest, tags, None, false);
    if selected.is_empty() {
        return Err("no non-heldout golden entries matched --goldens-dir / --tag filter".into());
    }
    Ok(selected
        .into_iter()
        .map(|e| dir.join(&e.scene_file))
        .collect())
}

pub(crate) fn dispatch_ux_calibrate(
    cli: &crate::cli_args::Cli,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Command::UxCalibrate {
        id,
        scenes,
        goldens_dir,
        tags,
        manifold,
    } = &cli.command
    else {
        return Ok(None);
    };
    let paths = if !scenes.is_empty() {
        scenes.clone()
    } else {
        let defs = crate::ux_defaults_cli::load_ux_defaults(cli)?;
        let dir = goldens_dir
            .clone()
            .or_else(|| defs.as_ref().and_then(|d| d.goldens_dir.clone()))
            .ok_or("pass --scene <path.json>, --goldens-dir <dir>, or set [ux].goldens_dir")?;
        let eff_tags = if !tags.is_empty() {
            tags.clone()
        } else {
            defs.map_or_else(Vec::new, |d| d.default_tags)
        };
        resolve_golden_scenes(&dir, &eff_tags)?
    };
    let loaded = load_scene_bundles(&paths)?;
    let refs: Vec<&str> = loaded.iter().map(String::as_str).collect();
    let mut out = if *manifold {
        let m = distill_ux_manifold(id, &refs)?;
        serde_json::to_string_pretty(&m)?
    } else {
        let spec = calibrate_matrix_spec(id, &refs)?;
        serde_json::to_string_pretty(&spec)?
    };
    out.push('\n');
    Ok(Some(out))
}
