//! Workspace session config (`nfrd.toml`) parsing, validation, and installed package verification (`F2.5`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, or network access.
#![forbid(unsafe_code)]

use crate::economy::{MAX_WORKSPACE_FACTS, PruningPolicy, WorkspaceFact, validate_workspace_fact};
use crate::graph::workspace::{WorkspaceError, WorkspaceRelation, WorkspaceSnapshot};
use crate::index::{MAX_INDEX_ENTRIES, is_valid_key_id};
use crate::package::{VerifiedPackage, is_valid_package_id};
use crate::registries::is_valid_local_path_str;
use crate::security::MAX_SCAN_BYTES;
use crate::semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use crate::upstreams::validate_upstreams;
pub use crate::upstreams::{
    MAX_UPSTREAM_ARG_LEN, MAX_UPSTREAM_ARGS, MAX_UPSTREAM_ENV_KEYS, MAX_UPSTREAM_HEADER_NAME_LEN,
    MAX_UPSTREAM_HEADER_VAL_LEN, MAX_UPSTREAM_RESPONSE_BYTES, MAX_UPSTREAM_TIMEOUT_MS,
    MAX_UPSTREAM_URL_LEN, MAX_WORKSPACE_UPSTREAMS, MIN_UPSTREAM_BYTES, MIN_UPSTREAM_TIMEOUT_MS,
    UpstreamTransport, WorkspaceUpstream,
};

pub const WORKSPACE_CONFIG_VERSION: u32 = 1;
pub const MAX_WORKSPACE_CONFIG_BYTES: usize = 32 * 1024;
pub const MAX_WORKSPACE_ENABLE: usize = 64;
pub const MAX_WORKSPACE_PACKAGES: usize = 256;
pub const MAX_WORKSPACE_SCOPES: usize = 64;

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
pub struct WorkspaceScope {
    pub id: String,
    pub root: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_deps: Vec<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<WorkspaceScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<WorkspaceUpstream>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_routes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ux: Option<crate::ux_config::WorkspaceUxConfig>,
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
            scopes: Vec::new(),
            upstreams: Vec::new(),
            llm_routes: None,
            ux: None,
        }
    }
}

pub fn is_valid_scope_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (2..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn is_valid_scope_root(root: &str) -> bool {
    is_valid_local_path_str(root) && !root.starts_with('/') && !root.contains(':')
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

fn validate_enable(enable: &[String]) -> Result<(), WorkspaceConfigError> {
    if enable.len() > MAX_WORKSPACE_ENABLE {
        return Err(WorkspaceConfigError::InputLimit);
    }
    let mut seen_enable = BTreeSet::new();
    for item in enable {
        if item != "core" && item != "engineering" && !is_valid_package_id(item) {
            return Err(WorkspaceConfigError::InvalidIdentifier(item.clone()));
        }
        if !seen_enable.insert(item.as_str()) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "duplicate enable entry: {item}"
            )));
        }
    }
    Ok(())
}

fn validate_facts(facts: &[ConfigFact]) -> Result<(), WorkspaceConfigError> {
    if facts.len() > MAX_WORKSPACE_FACTS {
        return Err(WorkspaceConfigError::InputLimit);
    }
    let mut seen_facts = BTreeSet::new();
    for fact in facts {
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

fn validate_scope_allow_deps(
    scope: &WorkspaceScope,
    scope_ids: &BTreeSet<&str>,
) -> Result<(), WorkspaceConfigError> {
    if scope.allow_deps.len() > MAX_WORKSPACE_SCOPES {
        return Err(WorkspaceConfigError::InputLimit);
    }
    let mut seen_deps = BTreeSet::new();
    for dep in &scope.allow_deps {
        if !is_valid_scope_id(dep) {
            return Err(WorkspaceConfigError::InvalidIdentifier(dep.clone()));
        }
        if !seen_deps.insert(dep.as_str()) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "duplicate allow_deps entry {dep} in scope {}",
                scope.id
            )));
        }
        if dep == &scope.id {
            return Err(WorkspaceConfigError::Malformed(format!(
                "scope {} cannot allow_deps on itself",
                scope.id
            )));
        }
        if !scope_ids.contains(dep.as_str()) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "unknown allow_deps target {dep} in scope {}",
                scope.id
            )));
        }
    }
    Ok(())
}

fn validate_scopes(scopes: &[WorkspaceScope]) -> Result<(), WorkspaceConfigError> {
    if scopes.len() > MAX_WORKSPACE_SCOPES {
        return Err(WorkspaceConfigError::InputLimit);
    }
    let mut scope_ids = BTreeSet::new();
    for scope in scopes {
        if !is_valid_scope_id(&scope.id) {
            return Err(WorkspaceConfigError::InvalidIdentifier(scope.id.clone()));
        }
        if !scope_ids.insert(scope.id.as_str()) {
            return Err(WorkspaceConfigError::Malformed(format!(
                "duplicate scope id: {}",
                scope.id
            )));
        }
        if !is_valid_scope_root(&scope.root) {
            return Err(WorkspaceConfigError::InvalidPath(scope.root.clone()));
        }
    }
    for scope in scopes {
        validate_scope_allow_deps(scope, &scope_ids)?;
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
        validate_enable(&self.enable)?;
        validate_packages_map(&self.packages)?;
        if let Some(reg) = &self.default_registry
            && !is_valid_key_id(reg)
        {
            return Err(WorkspaceConfigError::InvalidIdentifier(reg.clone()));
        }
        PruningPolicy::parse(&self.focus, &self.exclude)
            .map_err(WorkspaceConfigError::InvalidSelector)?;
        validate_facts(&self.facts)?;
        validate_scopes(&self.scopes)?;
        if let Some(routes) = &self.llm_routes
            && !is_valid_local_path_str(routes)
        {
            return Err(WorkspaceConfigError::InvalidPath(routes.clone()));
        }
        if let Some(ux) = &self.ux {
            crate::ux_config::validate_ux_config(ux)?;
        }
        validate_upstreams(&self.upstreams)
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

fn extract_manifest_parent_dir(raw_path: &str) -> Option<String> {
    if raw_path.is_empty() || raw_path.trim() != raw_path || raw_path.chars().any(char::is_control)
    {
        return None;
    }
    let normalized = raw_path.replace('\\', "/");
    if normalized.starts_with('/') || normalized.ends_with('/') || normalized.contains(':') {
        return None;
    }
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segments.is_empty() || segments.contains(&"..") {
        return None;
    }
    let dir = if segments.len() == 1 {
        ".".to_string()
    } else {
        segments[..segments.len() - 1].join("/")
    };
    is_valid_scope_root(&dir).then_some(dir)
}

fn finalize_scope_id_base(mut out: String) -> String {
    if out.is_empty() {
        return "pkg-root".to_string();
    }
    let first = out.as_bytes()[0];
    let starts_alnum = first.is_ascii_lowercase() || first.is_ascii_digit();
    if out.len() < 2 || !starts_alnum {
        out = format!("pkg-{out}");
    }
    if out.len() > 64 {
        out.truncate(64);
        while out.ends_with('-') && out.len() > 2 {
            out.pop();
        }
    }
    out
}

fn derive_scope_id_base(dir: &str) -> String {
    let mut out = String::with_capacity(dir.len().min(64));
    let mut prev_dash = false;
    for ch in dir.chars() {
        let lower = ch.to_ascii_lowercase();
        let mapped = if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' {
            lower
        } else {
            '-'
        };
        if mapped != '-' {
            out.push(mapped);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    finalize_scope_id_base(out)
}

fn unique_scope_id(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for n in 2usize.. {
        let suffix = format!("-{n}");
        let max_prefix = 64 - suffix.len();
        let mut candidate = base[..base.len().min(max_prefix)].to_string();
        while candidate.ends_with('-') && candidate.len() > 1 {
            candidate.pop();
        }
        candidate.push_str(&suffix);
        if is_valid_scope_id(&candidate) && used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!()
}

pub fn suggest_scopes_from_manifests(manifest_rel_paths: &[String]) -> Vec<WorkspaceScope> {
    let mut dirs = BTreeSet::new();
    for path in manifest_rel_paths {
        if let Some(dir) = extract_manifest_parent_dir(path) {
            dirs.insert(dir);
        }
    }
    if dirs.iter().any(|d| d != ".") {
        dirs.remove(".");
    }
    let mut used_ids = BTreeSet::new();
    let mut scopes: Vec<WorkspaceScope> = dirs
        .into_iter()
        .map(|root| {
            let base = derive_scope_id_base(&root);
            let id = unique_scope_id(&base, &mut used_ids);
            WorkspaceScope {
                id,
                root,
                allow_deps: Vec::new(),
            }
        })
        .collect();
    scopes.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.root.cmp(&b.root)));
    scopes.truncate(MAX_WORKSPACE_SCOPES);
    scopes
}

fn push_toml_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn render_scopes_toml(scopes: &[WorkspaceScope]) -> String {
    let mut out = String::new();
    for (idx, scope) in scopes.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str("[[scopes]]\nid = ");
        push_toml_str(&mut out, &scope.id);
        out.push_str("\nroot = ");
        push_toml_str(&mut out, &scope.root);
        out.push_str("\nallow_deps = [");
        for (dep_idx, dep) in scope.allow_deps.iter().enumerate() {
            if dep_idx > 0 {
                out.push_str(", ");
            }
            push_toml_str(&mut out, dep);
        }
        out.push_str("]\n");
    }
    out
}

fn normalize_rel_for_scope(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let mut trimmed = slash.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.len() > 1 {
        trimmed = trimmed.trim_end_matches('/');
    }
    if trimmed.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_string()
    }
}

fn scope_match_len(norm_root: &str, norm_file: &str) -> Option<usize> {
    if norm_root == "." {
        return (!norm_file.is_empty() && !norm_file.starts_with('/')).then_some(0);
    }
    if norm_file == norm_root {
        return Some(norm_root.len());
    }
    if norm_file.starts_with(norm_root) && norm_file.as_bytes().get(norm_root.len()) == Some(&b'/')
    {
        return Some(norm_root.len());
    }
    None
}

fn longest_matching_scope<'a>(
    file: &str,
    scope_roots: &[(&'a WorkspaceScope, String)],
) -> Option<&'a WorkspaceScope> {
    let norm_file = normalize_rel_for_scope(file);
    let mut best: Option<(usize, &'a WorkspaceScope)> = None;
    for (scope, norm_root) in scope_roots {
        let Some(len) = scope_match_len(norm_root, &norm_file) else {
            continue;
        };
        let better = match best {
            None => true,
            Some((best_len, best_scope)) => {
                len > best_len || (len == best_len && scope.id < best_scope.id)
            }
        };
        if better {
            best = Some((len, *scope));
        }
    }
    best.map(|(_, scope)| scope)
}

fn collect_boundary_violations<'a>(
    snapshot: &'a WorkspaceSnapshot,
    scopes: &'a [WorkspaceScope],
) -> BTreeSet<(&'a str, &'a str, &'a str, &'a str)> {
    let scope_roots: Vec<(&WorkspaceScope, String)> = scopes
        .iter()
        .map(|s| (s, normalize_rel_for_scope(&s.root)))
        .collect();
    let node_files: BTreeMap<&str, &str> = snapshot
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.file.as_str()))
        .collect();
    let mut file_scopes: BTreeMap<&str, Option<&WorkspaceScope>> = BTreeMap::new();
    let mut violations = BTreeSet::new();

    for edge in &snapshot.edges {
        if edge.relation != WorkspaceRelation::Imports {
            continue;
        }
        let Some(&from_file) = node_files.get(edge.from.as_str()) else {
            continue;
        };
        let Some(&to_file) = node_files.get(edge.to.as_str()) else {
            continue;
        };
        let from_scope = *file_scopes
            .entry(from_file)
            .or_insert_with(|| longest_matching_scope(from_file, &scope_roots));
        let to_scope = *file_scopes
            .entry(to_file)
            .or_insert_with(|| longest_matching_scope(to_file, &scope_roots));
        if let (Some(from_s), Some(to_s)) = (from_scope, to_scope)
            && from_s.id != to_s.id
            && !from_s.allow_deps.iter().any(|dep| dep == &to_s.id)
        {
            violations.insert((from_s.id.as_str(), to_s.id.as_str(), from_file, to_file));
        }
    }
    violations
}

fn sanitize_tsv(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

pub fn audit_scope_boundaries(
    snapshot: &WorkspaceSnapshot,
    scopes: &[WorkspaceScope],
    budget: usize,
) -> Result<String, WorkspaceError> {
    if scopes.len() > MAX_WORKSPACE_SCOPES {
        return Err(WorkspaceError::Limit(
            "workspace scope count limit exceeded",
        ));
    }
    let violations = collect_boundary_violations(snapshot, scopes);
    let mut out = format!(
        "scopes_checked: {}\nboundary_violations: {}\nfrom_scope\tto_scope\tfrom_file\tto_file\n",
        scopes.len(),
        violations.len()
    );
    for (from_scope, to_scope, from_file, to_file) in violations {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}",
            sanitize_tsv(from_scope),
            sanitize_tsv(to_scope),
            sanitize_tsv(from_file),
            sanitize_tsv(to_file)
        );
    }
    let clamped_budget = budget.min(MAX_SCAN_BYTES);
    if out.len() > clamped_budget {
        return Err(WorkspaceError::BudgetExceeded {
            required: out.len(),
            budget: clamped_budget,
        });
    }
    Ok(out)
}
