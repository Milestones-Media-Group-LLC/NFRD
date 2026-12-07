//! Transactional cellar revision history and deterministic rollback resolution (`F2`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, or randomness.
#![forbid(unsafe_code)]

use crate::hash::sha256_hex;
use crate::package::{Lockfile, PackageError, is_valid_package_id};
use crate::stamp::hex_decode;
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};

pub const HISTORY_VERSION: u32 = 1;
pub const MAX_HISTORY_ENTRIES: usize = 64;
pub const MAX_HISTORY_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HistoryError {
    InputLimit,
    Malformed(String),
    DigestMismatch {
        revision: u64,
        expected: String,
        actual: String,
    },
    NoPreviousRevision,
    NoPreviousVersion(String),
    RevisionNotFound(u64),
    InvalidTarget(String),
    Package(PackageError),
}

impl fmt::Display for HistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HistoryError {}

impl From<PackageError> for HistoryError {
    fn from(e: PackageError) -> Self {
        Self::Package(e)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum HistoryAction {
    Install,
    Upgrade,
    Uninstall,
    Rollback,
}

impl HistoryAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Upgrade => "upgrade",
            Self::Uninstall => "uninstall",
            Self::Rollback => "rollback",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HistoryRevision {
    pub revision: u64,
    pub action: HistoryAction,
    pub target_package: String,
    pub lockfile_sha256: String,
    pub lockfile: Lockfile,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CellarHistory {
    pub history_version: u32,
    pub current_revision: u64,
    #[serde(default)]
    pub revisions: Vec<HistoryRevision>,
}

impl Default for CellarHistory {
    fn default() -> Self {
        Self {
            history_version: HISTORY_VERSION,
            current_revision: 0,
            revisions: Vec::new(),
        }
    }
}

fn is_valid_target(target: &str) -> bool {
    target == "*" || is_valid_package_id(target)
}

impl CellarHistory {
    pub fn parse(raw: &str) -> Result<Self, HistoryError> {
        if raw.len() > MAX_HISTORY_BYTES {
            return Err(HistoryError::InputLimit);
        }
        let mut history: Self =
            toml::from_str(raw).map_err(|e| HistoryError::Malformed(e.to_string()))?;
        if history.history_version != HISTORY_VERSION {
            return Err(HistoryError::Malformed(format!(
                "unsupported history_version: {}",
                history.history_version
            )));
        }
        if history.revisions.len() > MAX_HISTORY_ENTRIES {
            return Err(HistoryError::InputLimit);
        }

        let expected_current = history.revisions.last().map(|r| r.revision).unwrap_or(0);
        if history.current_revision != expected_current {
            return Err(HistoryError::Malformed(format!(
                "current_revision {} does not match latest revision {expected_current}",
                history.current_revision
            )));
        }

        let mut prev_rev = 0u64;
        for rev in &mut history.revisions {
            if rev.revision <= prev_rev {
                return Err(HistoryError::Malformed(
                    "history revisions must be strictly increasing starting at >= 1".into(),
                ));
            }
            prev_rev = rev.revision;
            if !is_valid_target(&rev.target_package) {
                return Err(HistoryError::InvalidTarget(rev.target_package.clone()));
            }
            let canonical_lock = Lockfile::parse(&rev.lockfile.to_toml()?)?;
            if hex_decode::<32>(&rev.lockfile_sha256).is_none() {
                return Err(HistoryError::Malformed(format!(
                    "invalid lockfile_sha256 at revision {}",
                    rev.revision
                )));
            }
            let actual_sha = sha256_hex(canonical_lock.to_toml()?.as_bytes());
            if rev.lockfile_sha256 != actual_sha {
                return Err(HistoryError::DigestMismatch {
                    revision: rev.revision,
                    expected: rev.lockfile_sha256.clone(),
                    actual: actual_sha,
                });
            }
            rev.lockfile = canonical_lock;
        }

        Ok(history)
    }

    pub fn to_toml(&self) -> Result<String, HistoryError> {
        let rendered =
            toml::to_string_pretty(self).map_err(|e| HistoryError::Malformed(e.to_string()))?;
        if rendered.len() > MAX_HISTORY_BYTES {
            return Err(HistoryError::InputLimit);
        }
        Ok(rendered)
    }

    pub fn verify_matches_lockfile(&self, lock: &Lockfile) -> Result<(), HistoryError> {
        let canonical = Lockfile::parse(&lock.to_toml()?)?;
        let actual_sha = sha256_hex(canonical.to_toml()?.as_bytes());
        if let Some(last) = self.revisions.last()
            && last.lockfile_sha256 != actual_sha
        {
            return Err(HistoryError::DigestMismatch {
                revision: last.revision,
                expected: last.lockfile_sha256.clone(),
                actual: actual_sha,
            });
        }
        Ok(())
    }

    pub fn record(
        &mut self,
        action: HistoryAction,
        target_package: String,
        lockfile: Lockfile,
    ) -> Result<u64, HistoryError> {
        if self.history_version != HISTORY_VERSION {
            return Err(HistoryError::Malformed(format!(
                "unsupported history_version: {}",
                self.history_version
            )));
        }
        if !is_valid_target(&target_package) {
            return Err(HistoryError::InvalidTarget(target_package));
        }

        let canonical_lock = Lockfile::parse(&lockfile.to_toml()?)?;
        let lockfile_sha256 = sha256_hex(canonical_lock.to_toml()?.as_bytes());
        let next_rev = self
            .current_revision
            .checked_add(1)
            .ok_or(HistoryError::InputLimit)?;

        let prev_revisions = self.revisions.clone();
        let prev_current = self.current_revision;

        self.revisions.push(HistoryRevision {
            revision: next_rev,
            action,
            target_package,
            lockfile_sha256,
            lockfile: canonical_lock,
        });
        self.current_revision = next_rev;

        while self.revisions.len() > MAX_HISTORY_ENTRIES {
            self.revisions.remove(0);
        }

        loop {
            match self.to_toml() {
                Ok(_) => break,
                Err(HistoryError::InputLimit) if self.revisions.len() > 1 => {
                    self.revisions.remove(0);
                }
                Err(e) => {
                    self.revisions = prev_revisions;
                    self.current_revision = prev_current;
                    return Err(e);
                }
            }
        }

        Ok(next_rev)
    }

    pub fn resolve_store_rollback(
        &self,
        target_revision: Option<u64>,
    ) -> Result<&HistoryRevision, HistoryError> {
        match target_revision {
            None => {
                if self.revisions.len() < 2 {
                    return Err(HistoryError::NoPreviousRevision);
                }
                Ok(&self.revisions[self.revisions.len() - 2])
            }
            Some(r) => {
                if r == self.current_revision {
                    return Err(HistoryError::InvalidTarget(
                        "cannot rollback to current revision".into(),
                    ));
                }
                self.revisions
                    .iter()
                    .find(|rev| rev.revision == r)
                    .ok_or(HistoryError::RevisionNotFound(r))
            }
        }
    }

    pub fn resolve_package_rollback(
        &self,
        pkg_id: &str,
        target_revision: Option<u64>,
    ) -> Result<(u64, Lockfile), HistoryError> {
        if !is_valid_package_id(pkg_id) {
            return Err(HistoryError::InvalidTarget(pkg_id.to_string()));
        }
        let current_rev = self
            .revisions
            .last()
            .ok_or(HistoryError::NoPreviousRevision)?;
        let current_lock = &current_rev.lockfile;
        let cur_entry = current_lock.packages.iter().find(|e| e.id == pkg_id);

        match target_revision {
            Some(r) => {
                if r == self.current_revision {
                    return Err(HistoryError::InvalidTarget(
                        "cannot rollback to current revision".into(),
                    ));
                }
                let rev = self
                    .revisions
                    .iter()
                    .find(|rev| rev.revision == r)
                    .ok_or(HistoryError::RevisionNotFound(r))?;
                let Some(prev) = rev.lockfile.packages.iter().find(|e| e.id == pkg_id) else {
                    return Err(HistoryError::NoPreviousVersion(pkg_id.to_string()));
                };
                if let Some(cur) = cur_entry
                    && (prev.version.as_str(), prev.sha256.as_str())
                        == (cur.version.as_str(), cur.sha256.as_str())
                {
                    return Err(HistoryError::NoPreviousVersion(pkg_id.to_string()));
                }
                let mut candidate = current_lock.clone();
                candidate.upsert(prev.clone());
                Ok((r, candidate))
            }
            None => {
                for rev in self.revisions.iter().rev().skip(1) {
                    if let Some(prev) = rev.lockfile.packages.iter().find(|e| e.id == pkg_id) {
                        let differs = match cur_entry {
                            None => true,
                            Some(cur) => {
                                (prev.version.as_str(), prev.sha256.as_str())
                                    != (cur.version.as_str(), cur.sha256.as_str())
                            }
                        };
                        if differs {
                            let mut candidate = current_lock.clone();
                            candidate.upsert(prev.clone());
                            return Ok((rev.revision, candidate));
                        }
                    }
                }
                Err(HistoryError::NoPreviousVersion(pkg_id.to_string()))
            }
        }
    }

    pub fn render_tsv(&self) -> String {
        let mut out = String::from("revision\taction\ttarget\tpackages\tlockfile_sha256\n");
        for rev in &self.revisions {
            let pkgs = if rev.lockfile.packages.is_empty() {
                String::from("-")
            } else {
                rev.lockfile
                    .packages
                    .iter()
                    .map(|p| format!("{}@{}", p.id, p.version))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let short_sha = rev
                .lockfile_sha256
                .get(..16)
                .unwrap_or(&rev.lockfile_sha256);
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}",
                rev.revision,
                rev.action.as_str(),
                rev.target_package,
                pkgs,
                short_sha
            );
        }
        out
    }
}
