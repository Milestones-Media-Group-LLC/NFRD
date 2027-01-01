#![forbid(unsafe_code)]

use crate::cli_args::Command;
use crate::cli_io::read_bounded_cli_bytes;
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::skills::design::calibrate_matrix_spec;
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

pub(crate) fn dispatch_ux_calibrate(
    command: &Command,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Command::UxCalibrate { id, scenes } = command else {
        return Ok(None);
    };
    let loaded = load_scene_bundles(scenes)?;
    let refs: Vec<&str> = loaded.iter().map(String::as_str).collect();
    let spec = calibrate_matrix_spec(id, &refs)?;
    let mut out = serde_json::to_string_pretty(&spec)?;
    out.push('\n');
    Ok(Some(out))
}
