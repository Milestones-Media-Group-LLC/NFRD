//! Local package registry state, cross-platform local path validation, and rollback-safe sequence tracking (`F2.5`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, or network access.
#![forbid(unsafe_code)]

use crate::hash::sha256_hex;
use crate::index::is_valid_key_id;
use crate::stamp::hex_decode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

pub const REGISTRIES_VERSION: u32 = 1;
pub const MAX_REGISTRIES: usize = 32;
pub const MAX_REGISTRIES_BYTES: usize = 64 * 1024;
pub const MAX_PATH_STR_LEN: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistryStateError {
    InputLimit,
    Malformed(String),
    DuplicateRegistry(String),
    NotFound(String),
    SeqRollback {
        name: String,
        recorded: u64,
        found: u64,
    },
    TrustRootDigestMismatch {
        name: String,
        expected: String,
        actual: String,
    },
}

impl fmt::Display for RegistryStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputLimit => f.write_str("registry state input limit exceeded"),
            Self::Malformed(msg) => write!(f, "malformed registry state: {msg}"),
            Self::DuplicateRegistry(name) => write!(f, "duplicate registry name: {name}"),
            Self::NotFound(name) => write!(f, "registry not found: {name}"),
            Self::SeqRollback {
                name,
                recorded,
                found,
            } => write!(
                f,
                "registry {name} sequence rollback detected: recorded {recorded}, found {found}"
            ),
            Self::TrustRootDigestMismatch {
                name,
                expected,
                actual,
            } => write!(
                f,
                "registry {name} trust root sha256 mismatch: expected {expected}, actual {actual}"
            ),
        }
    }
}

impl std::error::Error for RegistryStateError {}

/// Cross-platform validation for local filesystem path strings (Linux/macOS/Windows)
/// without accepting URL schemes, UNC paths, control/BiDi characters, or `..` traversal.
pub fn is_valid_local_path_str(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_PATH_STR_LEN || path.trim() != path {
        return false;
    }
    if path.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{feff}'
            )
    }) {
        return false;
    }
    if path.contains("://")
        || path.contains("\\\\")
        || path.contains("//")
        || path.starts_with('\\')
    {
        return false;
    }

    let bytes = path.as_bytes();
    let has_win_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\');

    if has_win_drive {
        if path[2..].contains(':') {
            return false;
        }
    } else if path.contains(':') {
        return false;
    }

    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return false;
    }

    let body = if has_win_drive {
        let rest = &path[3..];
        if rest.is_empty() {
            return true;
        }
        if rest.starts_with('/') || rest.starts_with('\\') {
            return false;
        }
        rest.strip_suffix('/')
            .or_else(|| rest.strip_suffix('\\'))
            .unwrap_or(rest)
    } else if let Some(rest) = path.strip_prefix('/') {
        if rest.is_empty() {
            return true;
        }
        if rest.starts_with('/') || rest.starts_with('\\') {
            return false;
        }
        rest.strip_suffix('/')
            .or_else(|| rest.strip_suffix('\\'))
            .unwrap_or(rest)
    } else {
        path.strip_suffix('/')
            .or_else(|| path.strip_suffix('\\'))
            .unwrap_or(path)
    };

    !body.is_empty() && !body.split(['/', '\\']).any(str::is_empty)
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RegistryRecord {
    pub name: String,
    pub index_path: String,
    pub dist_dir: String,
    pub trust_root_path: String,
    pub trust_root_sha256: String,
    pub last_verified_seq: u64,
}

impl RegistryRecord {
    pub fn validate(&self) -> Result<(), RegistryStateError> {
        if !is_valid_key_id(&self.name) {
            return Err(RegistryStateError::Malformed(format!(
                "invalid registry name: {}",
                self.name
            )));
        }
        if !is_valid_local_path_str(&self.index_path) {
            return Err(RegistryStateError::Malformed(format!(
                "invalid index_path for registry {}",
                self.name
            )));
        }
        if !is_valid_local_path_str(&self.dist_dir) {
            return Err(RegistryStateError::Malformed(format!(
                "invalid dist_dir for registry {}",
                self.name
            )));
        }
        if !is_valid_local_path_str(&self.trust_root_path) {
            return Err(RegistryStateError::Malformed(format!(
                "invalid trust_root_path for registry {}",
                self.name
            )));
        }
        if hex_decode::<32>(&self.trust_root_sha256).is_none() {
            return Err(RegistryStateError::Malformed(format!(
                "invalid trust_root_sha256 for registry {}",
                self.name
            )));
        }
        if self.last_verified_seq == 0 {
            return Err(RegistryStateError::Malformed(format!(
                "last_verified_seq must be >= 1 for registry {}",
                self.name
            )));
        }
        Ok(())
    }

    pub fn verify_trust_root_digest(&self, actual_sha256: &str) -> Result<(), RegistryStateError> {
        if self.trust_root_sha256 != actual_sha256 {
            return Err(RegistryStateError::TrustRootDigestMismatch {
                name: self.name.clone(),
                expected: self.trust_root_sha256.clone(),
                actual: actual_sha256.to_string(),
            });
        }
        Ok(())
    }

    pub fn verify_trust_root_bytes(&self, bytes: &[u8]) -> Result<(), RegistryStateError> {
        let actual = sha256_hex(bytes);
        self.verify_trust_root_digest(&actual)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RegistryState {
    pub registries_version: u32,
    #[serde(default)]
    pub registries: Vec<RegistryRecord>,
}

impl Default for RegistryState {
    fn default() -> Self {
        Self {
            registries_version: REGISTRIES_VERSION,
            registries: Vec::new(),
        }
    }
}

fn sanitize_tsv_cell(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

impl RegistryState {
    pub fn validate(&self) -> Result<(), RegistryStateError> {
        if self.registries_version != REGISTRIES_VERSION {
            return Err(RegistryStateError::Malformed(format!(
                "unsupported registries_version: {}",
                self.registries_version
            )));
        }
        if self.registries.len() > MAX_REGISTRIES {
            return Err(RegistryStateError::InputLimit);
        }
        let mut seen = BTreeSet::new();
        for rec in &self.registries {
            rec.validate()?;
            if !seen.insert(rec.name.as_str()) {
                return Err(RegistryStateError::DuplicateRegistry(rec.name.clone()));
            }
        }
        Ok(())
    }

    pub fn parse(raw: &str) -> Result<Self, RegistryStateError> {
        if raw.len() > MAX_REGISTRIES_BYTES {
            return Err(RegistryStateError::InputLimit);
        }
        let state: Self =
            toml::from_str(raw).map_err(|e| RegistryStateError::Malformed(e.to_string()))?;
        state.validate()?;
        Ok(state)
    }

    pub fn to_toml(&self) -> Result<String, RegistryStateError> {
        self.validate()?;
        let mut canonical = self.clone();
        canonical.registries.sort_by(|a, b| a.name.cmp(&b.name));
        let rendered = toml::to_string_pretty(&canonical)
            .map_err(|e| RegistryStateError::Malformed(e.to_string()))?;
        if rendered.len() > MAX_REGISTRIES_BYTES {
            return Err(RegistryStateError::InputLimit);
        }
        Ok(rendered)
    }

    pub fn get(&self, name: &str) -> Option<&RegistryRecord> {
        self.registries.iter().find(|r| r.name == name)
    }

    pub fn upsert(&mut self, record: RegistryRecord) -> Result<(), RegistryStateError> {
        if self.registries_version != REGISTRIES_VERSION {
            return Err(RegistryStateError::Malformed(format!(
                "unsupported registries_version: {}",
                self.registries_version
            )));
        }
        record.validate()?;
        if let Some(existing) = self.registries.iter_mut().find(|r| r.name == record.name) {
            if record.last_verified_seq < existing.last_verified_seq {
                return Err(RegistryStateError::SeqRollback {
                    name: record.name,
                    recorded: existing.last_verified_seq,
                    found: record.last_verified_seq,
                });
            }
            *existing = record;
        } else {
            if self.registries.len() >= MAX_REGISTRIES {
                return Err(RegistryStateError::InputLimit);
            }
            self.registries.push(record);
        }
        self.registries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.registries.len();
        self.registries.retain(|r| r.name != name);
        self.registries.len() != before
    }

    pub fn advance_seq(
        &mut self,
        name: &str,
        verified_seq: u64,
    ) -> Result<bool, RegistryStateError> {
        let Some(existing) = self.registries.iter_mut().find(|r| r.name == name) else {
            return Err(RegistryStateError::NotFound(name.to_string()));
        };
        if verified_seq == 0 || verified_seq < existing.last_verified_seq {
            return Err(RegistryStateError::SeqRollback {
                name: existing.name.clone(),
                recorded: existing.last_verified_seq,
                found: verified_seq,
            });
        }
        if verified_seq > existing.last_verified_seq {
            existing.last_verified_seq = verified_seq;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn render_tsv(&self) -> String {
        let mut out = String::from(
            "name\tlast_verified_seq\ttrust_root_sha256\tindex_path\tdist_dir\ttrust_root_path\n",
        );
        for r in &self.registries {
            let short_sha = r
                .trust_root_sha256
                .get(..16)
                .unwrap_or(&r.trust_root_sha256);
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                sanitize_tsv_cell(&r.name),
                r.last_verified_seq,
                sanitize_tsv_cell(short_sha),
                sanitize_tsv_cell(&r.index_path),
                sanitize_tsv_cell(&r.dist_dir),
                sanitize_tsv_cell(&r.trust_root_path),
            );
        }
        out
    }
}
