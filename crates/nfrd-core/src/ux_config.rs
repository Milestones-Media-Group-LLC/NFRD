//! Org/workspace UX governance defaults (`[ux]` table in `nfrd.toml`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, or network access.
#![forbid(unsafe_code)]

use crate::registries::is_valid_local_path_str;
use crate::workspace_config::WorkspaceConfigError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_UX_DEFAULT_TAGS: usize = 16;

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceUxConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goldens_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_curve: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_tags: Vec<String>,
}

fn valid_slug(raw: &str, max_len: usize) -> bool {
    let b = raw.as_bytes();
    (2..=max_len).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')
        })
}

fn valid_rel_path(raw: &str) -> bool {
    is_valid_local_path_str(raw) && !raw.starts_with('/') && !raw.contains(':')
}

fn validate_curve_ref(raw: &str) -> Result<(), WorkspaceConfigError> {
    if raw.contains('/') || raw.ends_with(".json") {
        if !valid_rel_path(raw) {
            return Err(WorkspaceConfigError::InvalidPath(raw.to_string()));
        }
        return Ok(());
    }
    if !valid_slug(raw, 64) {
        return Err(WorkspaceConfigError::InvalidIdentifier(raw.to_string()));
    }
    Ok(())
}

pub fn validate_ux_config(ux: &WorkspaceUxConfig) -> Result<(), WorkspaceConfigError> {
    if let Some(dir) = &ux.goldens_dir
        && !valid_rel_path(dir)
    {
        return Err(WorkspaceConfigError::InvalidPath(dir.clone()));
    }
    if let Some(preset) = &ux.default_preset
        && !valid_slug(preset, 64)
    {
        return Err(WorkspaceConfigError::InvalidIdentifier(preset.clone()));
    }
    if let Some(curve) = &ux.default_curve {
        validate_curve_ref(curve)?;
    }
    if let Some(scope) = &ux.default_scope
        && !matches!(
            scope.as_str(),
            "viewport" | "full_document" | "full-document"
        )
    {
        return Err(WorkspaceConfigError::Malformed(format!(
            "invalid ux.default_scope: {scope}"
        )));
    }
    if ux.default_tags.len() > MAX_UX_DEFAULT_TAGS {
        return Err(WorkspaceConfigError::InputLimit);
    }
    let mut seen = BTreeSet::new();
    for tag in &ux.default_tags {
        if !valid_slug(tag, 48) || tag.contains('.') {
            return Err(WorkspaceConfigError::InvalidIdentifier(tag.clone()));
        }
        if !seen.insert(tag.as_str()) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "duplicate ux.default_tags entry: {tag}"
            )));
        }
    }
    Ok(())
}
