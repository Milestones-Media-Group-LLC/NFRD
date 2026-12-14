//! Workspace session config (`nfrd.toml`) parsing, validation, and installed package verification (`F2.5`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, or network access.
#![forbid(unsafe_code)]

use crate::economy::{MAX_WORKSPACE_FACTS, PruningPolicy, WorkspaceFact, validate_workspace_fact};
use crate::index::{MAX_INDEX_ENTRIES, is_valid_key_id};
use crate::package::{VerifiedPackage, is_valid_package_id};
use crate::registries::is_valid_local_path_str;
use crate::semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const WORKSPACE_CONFIG_VERSION: u32 = 1;
pub const MAX_WORKSPACE_CONFIG_BYTES: usize = 32 * 1024;
pub const MAX_WORKSPACE_ENABLE: usize = 64;
pub const MAX_WORKSPACE_PACKAGES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkspaceConfigError {
    InputLimit,
    Malformed(String),
    InvalidPath(String),
    InvalidIdentifier(String),
    InvalidSelector(String),
    SecurityRejected(String),
    InvalidVersionReq {
        package: String,
        requirement: String,
    },
    PackageMismatch {
        package: String,
        requirement: String,
        found: Option<String>,
    },
}

impl fmt::Display for WorkspaceConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputLimit => f.write_str("workspace config input limit exceeded"),
            Self::Malformed(msg) => write!(f, "malformed workspace config: {msg}"),
            Self::InvalidPath(path) => write!(f, "invalid local store path: {path}"),
            Self::InvalidIdentifier(id) => write!(f, "invalid identifier: {id}"),
            Self::InvalidSelector(msg) => write!(f, "invalid pruning selector: {msg}"),
            Self::SecurityRejected(msg) => {
                write!(f, "workspace config security check failed: {msg}")
            }
            Self::InvalidVersionReq {
                package,
                requirement,
            } => write!(
                f,
                "invalid version requirement {requirement} for package {package}"
            ),
            Self::PackageMismatch {
                package,
                requirement,
                found,
            } => match found {
                Some(ver) => write!(
                    f,
                    "installed package {package}@{ver} does not satisfy workspace requirement {requirement}"
                ),
                None => write!(
                    f,
                    "required workspace package {package} ({requirement}) is not installed"
                ),
            },
        }
    }
}

impl std::error::Error for WorkspaceConfigError {}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConfigFact {
    pub id: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

impl ConfigFact {
    pub fn to_core_fact(&self) -> WorkspaceFact {
        WorkspaceFact {
            id: self.id.clone(),
            summary: self.summary.clone(),
            command_hint: self.command_hint.clone(),
            source_path: self.source_path.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    pub config_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    #[serde(default)]
    pub enable: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub packages: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_registry: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<ConfigFact>,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            config_version: WORKSPACE_CONFIG_VERSION,
            store: None,
            enable: Vec::new(),
            packages: BTreeMap::new(),
            default_registry: None,
            focus: Vec::new(),
            exclude: Vec::new(),
            facts: Vec::new(),
        }
    }
}

fn validate_packages_map(packages: &BTreeMap<String, String>) -> Result<(), WorkspaceConfigError> {
    if packages.len() > MAX_WORKSPACE_PACKAGES {
        return Err(WorkspaceConfigError::InputLimit);
    }
    for (pkg_id, req_str) in packages {
        if !is_valid_package_id(pkg_id) {
            return Err(WorkspaceConfigError::InvalidIdentifier(pkg_id.clone()));
        }
        if VersionReq::parse(req_str).is_err() {
            return Err(WorkspaceConfigError::InvalidVersionReq {
                package: pkg_id.clone(),
                requirement: req_str.clone(),
            });
        }
    }
    Ok(())
}

impl WorkspaceConfig {
    pub fn validate(&self) -> Result<(), WorkspaceConfigError> {
        if self.config_version != WORKSPACE_CONFIG_VERSION {
            return Err(WorkspaceConfigError::Malformed(format!(
                "unsupported config_version: {}",
                self.config_version
            )));
        }
        if let Some(store) = &self.store
            && !is_valid_local_path_str(store)
        {
            return Err(WorkspaceConfigError::InvalidPath(store.clone()));
        }
        if self.enable.len() > MAX_WORKSPACE_ENABLE {
            return Err(WorkspaceConfigError::InputLimit);
        }
        let mut seen_enable = BTreeSet::new();
        for item in &self.enable {
            if item != "core" && item != "engineering" && !is_valid_package_id(item) {
                return Err(WorkspaceConfigError::InvalidIdentifier(item.clone()));
            }
            if !seen_enable.insert(item.as_str()) {
                return Err(WorkspaceConfigError::Malformed(format!(
                    "duplicate enable entry: {item}"
                )));
            }
        }
        validate_packages_map(&self.packages)?;
        if let Some(reg) = &self.default_registry
            && !is_valid_key_id(reg)
        {
            return Err(WorkspaceConfigError::InvalidIdentifier(reg.clone()));
        }
        PruningPolicy::parse(&self.focus, &self.exclude)
            .map_err(WorkspaceConfigError::InvalidSelector)?;
        if self.facts.len() > MAX_WORKSPACE_FACTS {
            return Err(WorkspaceConfigError::InputLimit);
        }
        let mut seen_facts = BTreeSet::new();
        for fact in &self.facts {
            if !seen_facts.insert(fact.id.as_str()) {
                return Err(WorkspaceConfigError::Malformed(format!(
                    "duplicate fact id: {}",
                    fact.id
                )));
            }
            if let Some(path) = &fact.source_path
                && !is_valid_local_path_str(path)
            {
                return Err(WorkspaceConfigError::InvalidPath(path.clone()));
            }
            validate_workspace_fact(&fact.to_core_fact()).map_err(|msg| {
                if msg.contains("security scanner") {
                    WorkspaceConfigError::SecurityRejected(msg)
                } else {
                    WorkspaceConfigError::Malformed(msg)
                }
            })?;
        }
        Ok(())
    }

    pub fn pruning_policy(&self) -> Result<PruningPolicy, WorkspaceConfigError> {
        PruningPolicy::parse(&self.focus, &self.exclude)
            .map_err(WorkspaceConfigError::InvalidSelector)
    }

    pub fn core_facts(&self) -> Vec<WorkspaceFact> {
        self.facts.iter().map(ConfigFact::to_core_fact).collect()
    }

    pub fn parse(raw: &str) -> Result<Self, WorkspaceConfigError> {
        if raw.len() > MAX_WORKSPACE_CONFIG_BYTES {
            return Err(WorkspaceConfigError::InputLimit);
        }
        let cfg: Self =
            toml::from_str(raw).map_err(|e| WorkspaceConfigError::Malformed(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_toml(&self) -> Result<String, WorkspaceConfigError> {
        self.validate()?;
        let rendered = toml::to_string_pretty(self)
            .map_err(|e| WorkspaceConfigError::Malformed(e.to_string()))?;
        if rendered.len() > MAX_WORKSPACE_CONFIG_BYTES {
            return Err(WorkspaceConfigError::InputLimit);
        }
        Ok(rendered)
    }

    pub fn verify_installed_packages(
        &self,
        installed: &[VerifiedPackage],
    ) -> Result<(), WorkspaceConfigError> {
        validate_packages_map(&self.packages)?;
        if installed.len() > MAX_INDEX_ENTRIES {
            return Err(WorkspaceConfigError::InputLimit);
        }

        let mut installed_map: BTreeMap<&str, (&VerifiedPackage, Version)> = BTreeMap::new();
        for pkg in installed {
            if !is_valid_package_id(&pkg.id) {
                return Err(WorkspaceConfigError::InvalidIdentifier(pkg.id.clone()));
            }
            let ver = Version::parse(&pkg.version).map_err(|_| {
                WorkspaceConfigError::Malformed(format!(
                    "invalid installed package version for {}: {}",
                    pkg.id, pkg.version
                ))
            })?;
            if installed_map.insert(pkg.id.as_str(), (pkg, ver)).is_some() {
                return Err(WorkspaceConfigError::Malformed(format!(
                    "duplicate installed package id: {}",
                    pkg.id
                )));
            }
        }

        for (pkg_id, req_str) in &self.packages {
            let req = VersionReq::parse(req_str).map_err(|_| {
                WorkspaceConfigError::InvalidVersionReq {
                    package: pkg_id.clone(),
                    requirement: req_str.clone(),
                }
            })?;
            match installed_map.get(pkg_id.as_str()) {
                None => {
                    return Err(WorkspaceConfigError::PackageMismatch {
                        package: pkg_id.clone(),
                        requirement: req_str.clone(),
                        found: None,
                    });
                }
                Some((pkg, ver)) => {
                    if !req.matches(*ver) {
                        return Err(WorkspaceConfigError::PackageMismatch {
                            package: pkg_id.clone(),
                            requirement: req_str.clone(),
                            found: Some(pkg.version.clone()),
                        });
                    }
                }
            }
        }

        Ok(())
    }
}
