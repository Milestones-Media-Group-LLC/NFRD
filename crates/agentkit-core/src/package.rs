//! Pure, non-executing package manifest and lockfile contracts (`F2`).
//! Only zero-privilege declarative capabilities (`persona`, `policy`, `knowledge`)
//! are admissible in v0; any permission grant or scanner finding fails closed.
use crate::catalog::{Capability, Content, Feature, Link, Provenance, Relation, Section};
use crate::graph::{
    Graph, GraphError,
    strategy::{DependencyOrder, Strategy},
};
use crate::hash::sha256_hex;
use crate::security::{
    MAX_SCAN_BYTES, RULESET_VERSION, ScanTarget, audit_catalog, is_valid_capability_id, scan_target,
};
use crate::semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub const LOCKFILE_VERSION: u32 = 1;
pub const MAX_PACKAGE_CAPABILITIES: usize = 32;
pub const MAX_PACKAGE_DEPENDENCIES: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackageError {
    InputLimit,
    Parse(String),
    InvalidIdentifier(String),
    InvalidVersion(String),
    NamespaceViolation(String),
    UnsupportedPermission(String),
    SecurityRejected(String),
    DigestMismatch {
        expected: String,
        actual: String,
    },
    LockfileInvalid(String),
    InvalidVersionReq {
        package: String,
        requirement: String,
    },
    MissingDependency {
        package: String,
        dependency: String,
        requirement: String,
    },
    VersionConflict {
        package: String,
        dependency: String,
        requirement: String,
        found: String,
    },
    DependencyCycle(String),
    DependencyViolation(String),
}

impl std::fmt::Display for PackageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PackageError {}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DeclarativeKind {
    Persona,
    Policy,
    Knowledge,
}

impl From<DeclarativeKind> for Content {
    fn from(kind: DeclarativeKind) -> Self {
        match kind {
            DeclarativeKind::Persona => Self::Persona,
            DeclarativeKind::Policy => Self::Policy,
            DeclarativeKind::Knowledge => Self::Knowledge,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackageHeader {
    pub id: String,
    pub version: String,
    pub summary: String,
    pub license: String,
    #[serde(default)]
    pub source_revision: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManifestSection {
    pub id: String,
    pub text: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ManifestCapability {
    pub id: String,
    pub kind: DeclarativeKind,
    pub title: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub recommends: Vec<String>,
    #[serde(default)]
    pub sections: Vec<ManifestSection>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    pub package: PackageHeader,
    pub capabilities: Vec<ManifestCapability>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPackage {
    pub id: String,
    pub version: String,
    pub summary: String,
    pub license: String,
    pub sha256: String,
    pub capabilities: Vec<Capability>,
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LockEntry {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub ruleset_version: String,
    pub capability_count: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Lockfile {
    pub lock_version: u32,
    #[serde(default)]
    pub packages: Vec<LockEntry>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self {
            lock_version: LOCKFILE_VERSION,
            packages: Vec::new(),
        }
    }
}

pub fn is_valid_package_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() >= 2
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        && !matches!(id, "core" | "engineering")
}

pub fn is_valid_semver(version: &str) -> bool {
    Version::parse(version).is_ok()
}

pub fn is_valid_license(license: &str) -> bool {
    let trimmed = license.trim();
    !trimmed.is_empty()
        && trimmed.len() == license.len()
        && trimmed.len() <= 128
        && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

pub(crate) fn is_valid_ruleset_version(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() == s.len()
        && trimmed.len() <= 64
        && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Non-executing fail-closed admission check over raw `AgentKit.toml` content.
pub fn validate_package(raw_toml: &str) -> Result<VerifiedPackage, PackageError> {
    if raw_toml.len() > MAX_SCAN_BYTES {
        return Err(PackageError::InputLimit);
    }
    let scan = scan_target(ScanTarget::PackageManifest, raw_toml);
    if !scan.passes_seed_gate() {
        return Err(PackageError::SecurityRejected(scan.to_tsv()));
    }
    let manifest: PackageManifest =
        toml::from_str(raw_toml).map_err(|e| PackageError::Parse(e.to_string()))?;

    let pkg_id = &manifest.package.id;
    if !is_valid_package_id(pkg_id) {
        return Err(PackageError::InvalidIdentifier(pkg_id.clone()));
    }
    if !is_valid_semver(&manifest.package.version) {
        return Err(PackageError::InvalidVersion(
            manifest.package.version.clone(),
        ));
    }
    if manifest.package.summary.trim().is_empty() {
        return Err(PackageError::Parse(
            "package summary must be non-empty".into(),
        ));
    }
    if !is_valid_license(&manifest.package.license) {
        return Err(PackageError::Parse(
            "package license must be 1..=128 printable ASCII chars without leading/trailing whitespace"
                .into(),
        ));
    }
    if let Some(perm) = manifest.package.permissions.first() {
        return Err(PackageError::UnsupportedPermission(perm.clone()));
    }
    if manifest.dependencies.len() > MAX_PACKAGE_DEPENDENCIES {
        return Err(PackageError::InputLimit);
    }
    for (dep_id, req) in &manifest.dependencies {
        if !is_valid_package_id(dep_id) {
            return Err(PackageError::InvalidIdentifier(dep_id.clone()));
        }
        if dep_id == pkg_id {
            return Err(PackageError::DependencyViolation(format!(
                "package {pkg_id} cannot depend on itself"
            )));
        }
        if VersionReq::parse(req).is_err() {
            return Err(PackageError::InvalidVersionReq {
                package: pkg_id.clone(),
                requirement: req.clone(),
            });
        }
    }
    if manifest.capabilities.is_empty() || manifest.capabilities.len() > MAX_PACKAGE_CAPABILITIES {
        return Err(PackageError::Parse(
            "package must declare 1..=32 capabilities".into(),
        ));
    }

    let sha256 = sha256_hex(raw_toml.as_bytes());
    let prefix = format!("{pkg_id}.");
    let mut seen_ids = BTreeSet::new();
    let mut capabilities = Vec::with_capacity(manifest.capabilities.len());

    for cap in manifest.capabilities {
        if !cap.id.starts_with(&prefix) || cap.id.len() <= prefix.len() {
            return Err(PackageError::NamespaceViolation(cap.id));
        }
        if !is_valid_capability_id(&cap.id) || !seen_ids.insert(cap.id.clone()) {
            return Err(PackageError::InvalidIdentifier(cap.id));
        }
        let mut links = Vec::with_capacity(cap.requires.len() + cap.recommends.len());
        for req in cap.requires {
            links.push(Link {
                target: Cow::Owned(req),
                relation: Relation::Requires,
            });
        }
        for rec in cap.recommends {
            links.push(Link {
                target: Cow::Owned(rec),
                relation: Relation::Recommends,
            });
        }
        let sections = cap
            .sections
            .into_iter()
            .map(|s| Section {
                id: Cow::Owned(s.id),
                text: Cow::Owned(s.text),
            })
            .collect::<Vec<_>>();
        let aliases = cap.aliases.into_iter().map(Cow::Owned).collect::<Vec<_>>();

        capabilities.push(Capability {
            id: Cow::Owned(cap.id),
            feature: Feature::Package(Cow::Owned(pkg_id.clone())),
            version: Cow::Owned(manifest.package.version.clone()),
            title: Cow::Owned(cap.title),
            aliases: Cow::Owned(aliases),
            summary: Cow::Owned(cap.summary),
            sections: Cow::Owned(sections),
            links: Cow::Owned(links),
            content: cap.kind.into(),
            provenance: Provenance::Package {
                id: Cow::Owned(pkg_id.clone()),
                sha256: Cow::Owned(sha256.clone()),
            },
        });
    }

    audit_catalog(&capabilities).map_err(PackageError::SecurityRejected)?;

    Ok(VerifiedPackage {
        id: manifest.package.id,
        version: manifest.package.version,
        summary: manifest.package.summary,
        license: manifest.package.license,
        sha256,
        capabilities,
        dependencies: manifest.dependencies,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PackageDepRelation {
    DependsOn,
}

/// Validate cross-package dependency existence, SemVer satisfaction, and acyclicity
/// using the shared bounded graph kernel. Returns dependency-first topological order.
pub fn validate_package_set(packages: &[VerifiedPackage]) -> Result<Vec<String>, PackageError> {
    let mut by_id: BTreeMap<&str, (&VerifiedPackage, Version)> = BTreeMap::new();
    for pkg in packages {
        if !is_valid_package_id(&pkg.id) {
            return Err(PackageError::InvalidIdentifier(pkg.id.clone()));
        }
        let version = Version::parse(&pkg.version)
            .map_err(|_| PackageError::InvalidVersion(pkg.version.clone()))?;
        if pkg.dependencies.len() > MAX_PACKAGE_DEPENDENCIES {
            return Err(PackageError::InputLimit);
        }
        if pkg.dependencies.contains_key(&pkg.id) {
            return Err(PackageError::DependencyViolation(format!(
                "package {} cannot depend on itself",
                pkg.id
            )));
        }
        if by_id.insert(pkg.id.as_str(), (pkg, version)).is_some() {
            return Err(PackageError::DependencyViolation(format!(
                "duplicate package id: {}",
                pkg.id
            )));
        }
    }

    let sorted_ids: Vec<String> = by_id.keys().map(|&id| id.to_string()).collect();
    let mut graph = Graph::new(sorted_ids.iter().cloned()).map_err(map_dep_graph_error)?;

    for &(pkg, _) in by_id.values() {
        for (dep_id, req_str) in &pkg.dependencies {
            if !is_valid_package_id(dep_id) {
                return Err(PackageError::InvalidIdentifier(dep_id.clone()));
            }
            if dep_id == &pkg.id {
                return Err(PackageError::DependencyViolation(format!(
                    "package {} cannot depend on itself",
                    pkg.id
                )));
            }
            let Some(&(dep_pkg, dep_ver)) = by_id.get(dep_id.as_str()) else {
                return Err(PackageError::MissingDependency {
                    package: pkg.id.clone(),
                    dependency: dep_id.clone(),
                    requirement: req_str.clone(),
                });
            };
            let req = VersionReq::parse(req_str).map_err(|_| PackageError::InvalidVersionReq {
                package: pkg.id.clone(),
                requirement: req_str.clone(),
            })?;
            if !req.matches(dep_ver) {
                return Err(PackageError::VersionConflict {
                    package: pkg.id.clone(),
                    dependency: dep_id.clone(),
                    requirement: req_str.clone(),
                    found: dep_pkg.version.clone(),
                });
            }
            graph
                .add_edge(
                    pkg.id.clone(),
                    PackageDepRelation::DependsOn,
                    dep_id.clone(),
                )
                .map_err(map_dep_graph_error)?;
        }
    }

    DependencyOrder {
        roots: sorted_ids,
        relation: PackageDepRelation::DependsOn,
    }
    .execute(&graph)
    .map_err(map_dep_graph_error)
}

fn map_dep_graph_error(error: GraphError<String>) -> PackageError {
    match error {
        GraphError::Cycle(id) => PackageError::DependencyCycle(id),
        other => PackageError::DependencyViolation(other.to_string()),
    }
}

impl VerifiedPackage {
    pub fn to_lock_entry(&self) -> LockEntry {
        LockEntry {
            id: self.id.clone(),
            version: self.version.clone(),
            sha256: self.sha256.clone(),
            ruleset_version: RULESET_VERSION.into(),
            capability_count: self.capabilities.len(),
        }
    }

    pub fn summary_json(&self) -> Result<String, PackageError> {
        serde_json::to_string(&self.to_lock_entry()).map_err(|e| PackageError::Parse(e.to_string()))
    }
}

impl Lockfile {
    pub fn parse(raw: &str) -> Result<Self, PackageError> {
        if raw.len() > MAX_SCAN_BYTES {
            return Err(PackageError::InputLimit);
        }
        let lock: Self =
            toml::from_str(raw).map_err(|e| PackageError::LockfileInvalid(e.to_string()))?;
        if lock.lock_version != LOCKFILE_VERSION {
            return Err(PackageError::LockfileInvalid(format!(
                "unsupported lock_version: {}",
                lock.lock_version
            )));
        }
        let mut seen = BTreeSet::new();
        for entry in &lock.packages {
            if !is_valid_package_id(&entry.id)
                || !is_valid_semver(&entry.version)
                || crate::stamp::hex_decode::<32>(&entry.sha256).is_none()
                || !is_valid_ruleset_version(&entry.ruleset_version)
                || !(1..=MAX_PACKAGE_CAPABILITIES).contains(&entry.capability_count)
                || !seen.insert(entry.id.clone())
            {
                return Err(PackageError::LockfileInvalid(format!(
                    "invalid lock entry: {}",
                    entry.id
                )));
            }
        }
        Ok(lock)
    }

    pub fn to_toml(&self) -> Result<String, PackageError> {
        let mut sorted = self.clone();
        sorted.packages.sort_by(|a, b| a.id.cmp(&b.id));
        let rendered = toml::to_string_pretty(&sorted)
            .map_err(|e| PackageError::LockfileInvalid(e.to_string()))?;
        if rendered.len() > MAX_SCAN_BYTES {
            return Err(PackageError::InputLimit);
        }
        Ok(rendered)
    }

    pub fn upsert(&mut self, entry: LockEntry) {
        if let Some(existing) = self.packages.iter_mut().find(|e| e.id == entry.id) {
            *existing = entry;
        } else {
            self.packages.push(entry);
        }
        self.packages.sort_by(|a, b| a.id.cmp(&b.id));
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.packages.len();
        self.packages.retain(|e| e.id != id);
        self.packages.len() != before
    }
}
