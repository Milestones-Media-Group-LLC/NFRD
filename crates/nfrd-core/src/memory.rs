//! Pure domain model, security validation, lifecycle transitions, and Lattice snapshot
//! staleness checks for persistent learning memory (`.nfrd/memory.toml` and `.nfrd/proposed.toml`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, or network access.
#![forbid(unsafe_code)]

use crate::economy::{WorkspaceFact, validate_workspace_fact};
use crate::graph::workspace::WorkspaceSnapshot;
use crate::ignore::IgnoreRules;
use crate::package::is_valid_ruleset_version;
use crate::registries::is_valid_local_path_str;
use crate::security::{RULESET_VERSION, scan_text};
use crate::stamp::hex_decode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MEMORY_VERSION: u32 = 1;
pub const MAX_MEMORY_BYTES: usize = 64 * 1024;
pub const MAX_MEMORY_ENTRIES: usize = 128;
pub const MAX_SYMBOL_ID_LEN: usize = 256;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    Fact,
    Gotcha,
    Invariant,
    Workflow,
}

impl MemoryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::Gotcha => "gotcha",
            Self::Invariant => "invariant",
            Self::Workflow => "workflow",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum MemoryStatus {
    Proposed,
    Verified,
    Stale,
}

impl MemoryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Verified => "verified",
            Self::Stale => "stale",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MemoryAnchor {
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MemoryEntry {
    pub id: String,
    pub kind: MemoryKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<MemoryAnchor>,
    pub status: MemoryStatus,
    pub ruleset_version: String,
}

impl MemoryEntry {
    pub fn to_workspace_fact(&self) -> WorkspaceFact {
        WorkspaceFact {
            id: self.id.clone(),
            summary: self.summary.clone(),
            command_hint: self.command_hint.clone(),
            source_path: self.anchor.as_ref().map(|a| a.source_path.clone()),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MemoryStore {
    pub memory_version: u32,
    #[serde(default)]
    pub entries: Vec<MemoryEntry>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            memory_version: MEMORY_VERSION,
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StalenessItem {
    pub id: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StalenessReport {
    pub checked: usize,
    pub fresh: usize,
    pub stale: Vec<StalenessItem>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MemoryError {
    InputLimit,
    Malformed(String),
    InvalidIdentifier(String),
    DuplicateId(String),
    NotFound(String),
    IgnoredPath(String),
    SecurityRejected(String),
    InvalidStatus { id: String, found: MemoryStatus },
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputLimit => f.write_str("memory store input limit exceeded"),
            Self::Malformed(msg) => write!(f, "malformed memory entry: {msg}"),
            Self::InvalidIdentifier(id) => write!(f, "invalid memory identifier: {id}"),
            Self::DuplicateId(id) => write!(f, "duplicate memory id: {id}"),
            Self::NotFound(id) => write!(f, "memory entry not found: {id}"),
            Self::IgnoredPath(path) => write!(f, "memory anchor path ignored by policy: {path}"),
            Self::SecurityRejected(msg) => write!(f, "memory security check failed: {msg}"),
            Self::InvalidStatus { id, found } => {
                write!(
                    f,
                    "invalid status '{}' for memory entry '{id}'",
                    found.as_str()
                )
            }
        }
    }
}

impl std::error::Error for MemoryError {}

fn map_fact_error(entry_id: &str, msg: String) -> MemoryError {
    if msg.contains("security scanner") {
        MemoryError::SecurityRejected(msg)
    } else if msg.starts_with("invalid fact id ") {
        MemoryError::InvalidIdentifier(entry_id.to_string())
    } else {
        MemoryError::Malformed(msg)
    }
}

fn check_version(version: u32) -> Result<(), MemoryError> {
    if version != MEMORY_VERSION {
        return Err(MemoryError::Malformed(format!(
            "unsupported memory_version: {version}"
        )));
    }
    Ok(())
}

fn scan_field(entry_id: &str, field: &str, value: &str) -> Result<(), MemoryError> {
    let scan = scan_text(value);
    if !scan.passes_seed_gate() {
        return Err(MemoryError::SecurityRejected(format!(
            "memory '{entry_id}' {field} rejected by security scanner: {}",
            scan.to_tsv()
        )));
    }
    Ok(())
}

fn validate_symbol_id(entry_id: &str, sym: &str) -> Result<(), MemoryError> {
    let malformed = |detail: &str| {
        MemoryError::Malformed(format!("anchor symbol_id for '{entry_id}' {detail}"))
    };
    if !sym
        .strip_prefix("sym:")
        .or_else(|| sym.strip_prefix("file:"))
        .is_some_and(|rest| !rest.is_empty())
    {
        return Err(malformed("must start with 'sym:' or 'file:'"));
    }
    if sym.len() > MAX_SYMBOL_ID_LEN {
        return Err(malformed(&format!("exceeds {MAX_SYMBOL_ID_LEN} bytes")));
    }
    if !sym.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(malformed("must be printable ASCII without whitespace"));
    }
    scan_field(entry_id, "symbol_id", sym)
}

fn validate_anchor(
    entry_id: &str,
    anchor: &MemoryAnchor,
    ignore: &IgnoreRules,
) -> Result<(), MemoryError> {
    if !is_valid_local_path_str(&anchor.source_path) {
        return Err(MemoryError::Malformed(format!(
            "invalid anchor source_path for '{entry_id}'"
        )));
    }
    if ignore.is_ignored(&anchor.source_path, false) {
        return Err(MemoryError::IgnoredPath(anchor.source_path.clone()));
    }
    if let Some(sym) = &anchor.symbol_id {
        validate_symbol_id(entry_id, sym)?;
    }
    if let Some(hex) = &anchor.file_sha256
        && hex_decode::<32>(hex).is_none()
    {
        return Err(MemoryError::Malformed(format!(
            "invalid anchor file_sha256 for '{entry_id}'"
        )));
    }
    Ok(())
}

pub fn validate_entry(
    entry: &MemoryEntry,
    ignore: &IgnoreRules,
    allowed_statuses: &[MemoryStatus],
) -> Result<(), MemoryError> {
    if !allowed_statuses.contains(&entry.status) {
        return Err(MemoryError::InvalidStatus {
            id: entry.id.clone(),
            found: entry.status,
        });
    }
    if !is_valid_ruleset_version(&entry.ruleset_version) {
        return Err(MemoryError::Malformed(format!(
            "invalid ruleset_version for '{}'",
            entry.id
        )));
    }
    scan_field(&entry.id, "ruleset_version", &entry.ruleset_version)?;
    validate_workspace_fact(&entry.to_workspace_fact())
        .map_err(|msg| map_fact_error(&entry.id, msg))?;
    if let Some(anchor) = &entry.anchor {
        validate_anchor(&entry.id, anchor, ignore)?;
    }
    Ok(())
}

fn anchor_staleness_reason(
    anchor: &MemoryAnchor,
    files_map: &BTreeMap<&str, &str>,
    node_ids: &BTreeSet<&str>,
) -> Option<&'static str> {
    let Some(&actual_sha) = files_map.get(anchor.source_path.as_str()) else {
        return Some("missing_file");
    };
    if let Some(expected) = anchor.file_sha256.as_deref()
        && actual_sha != expected
    {
        return Some("file_changed");
    }
    if let Some(sym) = anchor.symbol_id.as_deref()
        && !node_ids.contains(sym)
    {
        return Some("missing_symbol");
    }
    None
}

impl MemoryStore {
    pub fn parse(
        raw: &str,
        ignore: &IgnoreRules,
        allowed_statuses: &[MemoryStatus],
    ) -> Result<Self, MemoryError> {
        if raw.len() > MAX_MEMORY_BYTES {
            return Err(MemoryError::InputLimit);
        }
        let store: Self = toml::from_str(raw).map_err(|e| MemoryError::Malformed(e.to_string()))?;
        store.validate(ignore, allowed_statuses)?;
        Ok(store)
    }

    pub fn validate(
        &self,
        ignore: &IgnoreRules,
        allowed_statuses: &[MemoryStatus],
    ) -> Result<(), MemoryError> {
        check_version(self.memory_version)?;
        if self.entries.len() > MAX_MEMORY_ENTRIES {
            return Err(MemoryError::InputLimit);
        }
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            if !seen.insert(entry.id.as_str()) {
                return Err(MemoryError::DuplicateId(entry.id.clone()));
            }
            validate_entry(entry, ignore, allowed_statuses)?;
        }
        Ok(())
    }

    pub fn to_toml(
        &self,
        ignore: &IgnoreRules,
        allowed_statuses: &[MemoryStatus],
    ) -> Result<String, MemoryError> {
        self.validate(ignore, allowed_statuses)?;
        let mut canonical = self.clone();
        canonical.entries.sort_by(|a, b| a.id.cmp(&b.id));
        let rendered = toml::to_string_pretty(&canonical)
            .map_err(|e| MemoryError::Malformed(e.to_string()))?;
        if rendered.len() > MAX_MEMORY_BYTES {
            return Err(MemoryError::InputLimit);
        }
        Ok(rendered)
    }

    fn check_insert_capacity(&self, id: &str) -> Result<(), MemoryError> {
        if self.entries.iter().any(|e| e.id == id) {
            return Err(MemoryError::DuplicateId(id.to_string()));
        }
        if self.entries.len() >= MAX_MEMORY_ENTRIES {
            return Err(MemoryError::InputLimit);
        }
        Ok(())
    }

    pub fn propose(&mut self, entry: MemoryEntry, ignore: &IgnoreRules) -> Result<(), MemoryError> {
        check_version(self.memory_version)?;
        if entry.status != MemoryStatus::Proposed {
            return Err(MemoryError::InvalidStatus {
                id: entry.id.clone(),
                found: entry.status,
            });
        }
        self.check_insert_capacity(&entry.id)?;
        validate_entry(&entry, ignore, &[MemoryStatus::Proposed])?;
        self.entries.push(entry);
        self.entries.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(())
    }

    pub fn promote(
        proposed: &mut Self,
        verified: &mut Self,
        id: &str,
        ignore: &IgnoreRules,
    ) -> Result<MemoryEntry, MemoryError> {
        check_version(proposed.memory_version)?;
        check_version(verified.memory_version)?;
        let idx = proposed
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| MemoryError::NotFound(id.to_string()))?;
        verified.check_insert_capacity(id)?;
        let mut promoted = proposed.entries[idx].clone();
        promoted.status = MemoryStatus::Verified;
        promoted.ruleset_version = RULESET_VERSION.to_string();
        validate_entry(&promoted, ignore, &[MemoryStatus::Verified])?;
        proposed.entries.remove(idx);
        verified.entries.push(promoted.clone());
        verified.entries.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(promoted)
    }

    pub fn reject(&mut self, id: &str) -> Result<MemoryEntry, MemoryError> {
        self.entries
            .iter()
            .position(|e| e.id == id)
            .map(|idx| self.entries.remove(idx))
            .ok_or_else(|| MemoryError::NotFound(id.to_string()))
    }

    pub fn prune_stale(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.status != MemoryStatus::Stale);
        before - self.entries.len()
    }

    pub fn check_staleness(
        &mut self,
        snapshot: &WorkspaceSnapshot,
        mark_stale: bool,
    ) -> StalenessReport {
        let files_map: BTreeMap<&str, &str> = snapshot
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.sha256.as_str()))
            .collect();
        let node_ids: BTreeSet<&str> = snapshot.nodes.iter().map(|n| n.id.as_str()).collect();
        let mut report = StalenessReport::default();

        for entry in &mut self.entries {
            let Some(anchor) = &entry.anchor else {
                continue;
            };
            report.checked += 1;
            if let Some(reason) = anchor_staleness_reason(anchor, &files_map, &node_ids) {
                report.stale.push(StalenessItem {
                    id: entry.id.clone(),
                    reason,
                });
                if mark_stale {
                    entry.status = MemoryStatus::Stale;
                }
            } else {
                report.fresh += 1;
            }
        }
        report
    }

    pub fn verified_facts(&self) -> Vec<WorkspaceFact> {
        let mut facts: Vec<WorkspaceFact> = self
            .entries
            .iter()
            .filter(|e| e.status == MemoryStatus::Verified)
            .map(MemoryEntry::to_workspace_fact)
            .collect();
        facts.sort_by(|a, b| a.id.cmp(&b.id));
        facts
    }
}
