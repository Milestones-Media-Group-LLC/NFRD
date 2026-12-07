//! Pure, deterministic, bounded backtracking dependency solver for declarative packages (`F2.5`).
//! Pure and non-executing: zero filesystem IO, clocks, env vars, network, or randomness.
#![forbid(unsafe_code)]

use crate::graph::{
    Graph, GraphError,
    strategy::{DependencyOrder, Strategy},
};
use crate::index::{IndexEntry, IndexError, VerifiedIndex};
use crate::package::{
    MAX_PACKAGE_DEPENDENCIES, PackageDepRelation, PackageError, VerifiedPackage,
    is_valid_package_id,
};
use crate::semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};

pub const MAX_SOLVER_PACKAGES: usize = 256;
pub const MAX_SOLVER_REQUESTS: usize = MAX_SOLVER_PACKAGES;
pub const MAX_SOLVER_STEPS: usize = 4096;
pub const MAX_SPEC_LEN: usize = 200;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SolverError {
    InputLimit,
    InvalidSpec(String),
    PackageNotFound(String),
    NotInstalled(String),
    NotInIndex(String),
    AheadOfIndex {
        package: String,
        installed: String,
        latest: String,
    },
    DigestConflict {
        package: String,
        version: String,
    },
    Unsatisfiable {
        package: String,
        detail: String,
    },
    DependencyCycle(String),
    SearchLimitExceeded {
        steps: usize,
        limit: usize,
    },
    Package(PackageError),
    Index(IndexError),
}

impl fmt::Display for SolverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputLimit => f.write_str("solver input limit exceeded"),
            Self::InvalidSpec(spec) => write!(f, "invalid package spec: {spec}"),
            Self::PackageNotFound(id) => write!(f, "package not found in index: {id}"),
            Self::NotInstalled(id) => write!(f, "package not installed: {id}"),
            Self::NotInIndex(id) => write!(f, "package not present in index: {id}"),
            Self::AheadOfIndex {
                package,
                installed,
                latest,
            } => write!(
                f,
                "installed package {package}@{installed} is ahead of index latest {latest}"
            ),
            Self::DigestConflict { package, version } => write!(
                f,
                "manifest sha256 conflict for installed {package}@{version} against index"
            ),
            Self::Unsatisfiable { package, detail } => {
                write!(f, "unsatisfiable constraints for {package}: {detail}")
            }
            Self::DependencyCycle(id) => write!(f, "dependency cycle detected at {id}"),
            Self::SearchLimitExceeded { steps, limit } => {
                write!(f, "solver search limit exceeded ({steps} > {limit})")
            }
            Self::Package(err) => write!(f, "package error: {err}"),
            Self::Index(err) => write!(f, "index error: {err}"),
        }
    }
}

impl std::error::Error for SolverError {}

impl From<PackageError> for SolverError {
    fn from(e: PackageError) -> Self {
        Self::Package(e)
    }
}

impl From<IndexError> for SolverError {
    fn from(e: IndexError) -> Self {
        Self::Index(e)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSpec {
    pub id: String,
    pub req: Option<VersionReq>,
}

impl PackageSpec {
    pub fn parse(raw: &str) -> Result<Self, SolverError> {
        if raw.len() > MAX_SPEC_LEN {
            return Err(SolverError::InputLimit);
        }
        if !raw.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(SolverError::InvalidSpec(raw.to_string()));
        }
        if let Some((id, req_raw)) = raw.split_once('@') {
            if !is_valid_package_id(id) {
                return Err(SolverError::InvalidSpec(raw.to_string()));
            }
            if req_raw.trim_matches(' ').is_empty() {
                return Err(SolverError::InvalidSpec(raw.to_string()));
            }
            let req = VersionReq::parse(req_raw)
                .map_err(|_| SolverError::InvalidSpec(raw.to_string()))?;
            Ok(Self {
                id: id.to_string(),
                req: Some(req),
            })
        } else {
            if !is_valid_package_id(raw) {
                return Err(SolverError::InvalidSpec(raw.to_string()));
            }
            Ok(Self {
                id: raw.to_string(),
                req: None,
            })
        }
    }
}

impl fmt::Display for PackageSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.req {
            Some(req) => write!(f, "{}@{req}", self.id),
            None => f.write_str(&self.id),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PlanAction {
    Keep,
    Install,
    Upgrade,
    Downgrade,
}

impl PlanAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Install => "install",
            Self::Upgrade => "upgrade",
            Self::Downgrade => "downgrade",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedPackage {
    pub id: String,
    pub version: String,
    pub action: PlanAction,
    pub previous_version: Option<String>,
    pub index_entry: Option<IndexEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolutionPlan {
    pub packages: Vec<PlannedPackage>,
}

impl ResolutionPlan {
    pub fn changes(&self) -> impl Iterator<Item = &PlannedPackage> {
        self.packages
            .iter()
            .filter(|p| p.action != PlanAction::Keep)
    }

    pub fn is_noop(&self) -> bool {
        self.changes().next().is_none()
    }

    pub fn render_tsv(&self) -> String {
        let mut out = String::from("id\taction\tprevious\tversion\tarchive_sha256\n");
        for p in &self.packages {
            let previous = p.previous_version.as_deref().unwrap_or("-");
            let archive_sha = match (&p.action, &p.index_entry) {
                (PlanAction::Keep, _) | (_, None) => "cellar",
                (_, Some(entry)) => entry
                    .archive_sha256
                    .get(..16)
                    .unwrap_or(&entry.archive_sha256),
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}",
                p.id,
                p.action.as_str(),
                previous,
                p.version,
                archive_sha
            );
        }
        out
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SolveMode {
    Install,
    Upgrade,
}

#[derive(Clone, Debug)]
struct InstalledPkg<'a> {
    pkg: &'a VerifiedPackage,
    ver: Version,
    deps: Vec<(String, VersionReq)>,
}

#[derive(Clone, Debug)]
struct RequestRule {
    reqs: Vec<VersionReq>,
    has_explicit_req: bool,
}

#[derive(Clone, Debug)]
struct Candidate<'a> {
    version: Version,
    version_str: String,
    action: PlanAction,
    previous_version: Option<String>,
    index_entry: Option<&'a IndexEntry>,
    deps: Vec<(String, VersionReq)>,
}

type InstalledMap<'a> = BTreeMap<String, InstalledPkg<'a>>;
type IndexMap<'a> = BTreeMap<String, Vec<(Version, &'a IndexEntry)>>;

struct SolverContext<'a> {
    mode: SolveMode,
    priority_roots: BTreeMap<String, RequestRule>,
    installed: InstalledMap<'a>,
    index: IndexMap<'a>,
    candidate_cache: BTreeMap<String, (Vec<Candidate<'a>>, Option<SolverError>)>,
}

struct SearchState<'a> {
    chosen: BTreeMap<String, Candidate<'a>>,
    active_pool: BTreeSet<String>,
    steps: usize,
    best_failure: Option<SolverError>,
}

fn parse_deps_map(
    pkg_id: &str,
    deps: &BTreeMap<String, String>,
) -> Result<Vec<(String, VersionReq)>, SolverError> {
    if deps.len() > MAX_PACKAGE_DEPENDENCIES {
        return Err(SolverError::InputLimit);
    }
    let mut out = Vec::with_capacity(deps.len());
    for (dep_id, req_str) in deps {
        if !is_valid_package_id(dep_id) {
            return Err(SolverError::Package(PackageError::InvalidIdentifier(
                dep_id.clone(),
            )));
        }
        let req = VersionReq::parse(req_str).map_err(|_| {
            SolverError::Package(PackageError::InvalidVersionReq {
                package: pkg_id.to_string(),
                requirement: req_str.clone(),
            })
        })?;
        out.push((dep_id.clone(), req));
    }
    Ok(out)
}

fn validate_installed_and_index<'a>(
    installed: &'a [VerifiedPackage],
    index: &'a VerifiedIndex,
) -> Result<(InstalledMap<'a>, IndexMap<'a>), SolverError> {
    if installed.len() > MAX_SOLVER_PACKAGES {
        return Err(SolverError::InputLimit);
    }
    let mut installed_map: BTreeMap<String, InstalledPkg<'a>> = BTreeMap::new();
    for pkg in installed {
        if !is_valid_package_id(&pkg.id) {
            return Err(SolverError::Package(PackageError::InvalidIdentifier(
                pkg.id.clone(),
            )));
        }
        let ver = Version::parse(&pkg.version)
            .map_err(|_| SolverError::Package(PackageError::InvalidVersion(pkg.version.clone())))?;
        if pkg.dependencies.len() > MAX_PACKAGE_DEPENDENCIES {
            return Err(SolverError::InputLimit);
        }
        if pkg.dependencies.contains_key(&pkg.id) {
            return Err(SolverError::Package(PackageError::DependencyViolation(
                format!("package {} cannot depend on itself", pkg.id),
            )));
        }
        let deps = parse_deps_map(&pkg.id, &pkg.dependencies)?;
        if installed_map
            .insert(pkg.id.clone(), InstalledPkg { pkg, ver, deps })
            .is_some()
        {
            return Err(SolverError::Package(PackageError::DependencyViolation(
                format!("duplicate installed package id: {}", pkg.id),
            )));
        }
    }

    let mut index_map: BTreeMap<String, Vec<(Version, &'a IndexEntry)>> = BTreeMap::new();
    for entry in index.packages() {
        if !is_valid_package_id(&entry.id) {
            return Err(SolverError::Index(IndexError::Malformed(format!(
                "invalid index package id: {}",
                entry.id
            ))));
        }
        let ver = Version::parse(&entry.version).map_err(|_| {
            SolverError::Index(IndexError::Malformed(format!(
                "invalid index version: {}",
                entry.version
            )))
        })?;
        index_map
            .entry(entry.id.clone())
            .or_default()
            .push((ver, entry));
    }
    for entries in index_map.values_mut() {
        // Descending SemVer order so newest compatible candidates are tried first.
        entries.sort_by(|(va, _), (vb, _)| vb.cmp(va));
    }

    Ok((installed_map, index_map))
}

fn failure_priority(err: &SolverError) -> u8 {
    match err {
        SolverError::SearchLimitExceeded { .. } | SolverError::InputLimit => 5,
        SolverError::DigestConflict { .. } => 4,
        SolverError::AheadOfIndex { .. } => 3,
        SolverError::DependencyCycle(_) | SolverError::PackageNotFound(_) => 2,
        SolverError::Unsatisfiable { .. } => 1,
        _ => 0,
    }
}

fn record_failure(best: &mut Option<SolverError>, candidate_err: SolverError) {
    match best {
        None => *best = Some(candidate_err),
        Some(existing) => {
            if failure_priority(&candidate_err) > failure_priority(existing) {
                *best = Some(candidate_err);
            }
        }
    }
}

impl<'a> SolverContext<'a> {
    fn get_candidates(
        &mut self,
        pkg_id: &str,
    ) -> Result<&(Vec<Candidate<'a>>, Option<SolverError>), SolverError> {
        if !self.candidate_cache.contains_key(pkg_id) {
            let built = self.build_candidates(pkg_id)?;
            self.candidate_cache.insert(pkg_id.to_string(), built);
        }
        Ok(&self.candidate_cache[pkg_id])
    }

    fn build_candidates(
        &self,
        pkg_id: &str,
    ) -> Result<(Vec<Candidate<'a>>, Option<SolverError>), SolverError> {
        let inst_opt = self.installed.get(pkg_id);
        let index_entries = self.index.get(pkg_id);
        let root_rule = self.priority_roots.get(pkg_id);

        match self.mode {
            SolveMode::Install => {
                if let Some(rule) = root_rule {
                    let Some(entries) = index_entries else {
                        return Ok((
                            vec![],
                            Some(SolverError::PackageNotFound(pkg_id.to_string())),
                        ));
                    };
                    if let Some(inst) = inst_opt
                        && !rule.has_explicit_req
                        && let Some(&(latest_ver, latest_entry)) = entries.first()
                        && latest_ver < inst.ver
                    {
                        return Ok((
                            vec![],
                            Some(SolverError::AheadOfIndex {
                                package: pkg_id.to_string(),
                                installed: inst.pkg.version.clone(),
                                latest: latest_entry.version.clone(),
                            }),
                        ));
                    }

                    let mut cands = Vec::new();
                    let mut empty_err = None;
                    for &(cand_ver, entry) in entries {
                        if !rule.reqs.iter().all(|r| r.matches(cand_ver)) {
                            continue;
                        }
                        let deps = parse_deps_map(&entry.id, &entry.dependencies)?;
                        if let Some(inst) = inst_opt {
                            if !rule.has_explicit_req && cand_ver < inst.ver {
                                continue;
                            }
                            if cand_ver == inst.ver {
                                if entry.manifest_sha256 != inst.pkg.sha256 {
                                    record_failure(
                                        &mut empty_err,
                                        SolverError::DigestConflict {
                                            package: pkg_id.to_string(),
                                            version: entry.version.clone(),
                                        },
                                    );
                                    continue;
                                }
                                cands.push(Candidate {
                                    version: cand_ver,
                                    version_str: inst.pkg.version.clone(),
                                    action: PlanAction::Keep,
                                    previous_version: Some(inst.pkg.version.clone()),
                                    index_entry: None,
                                    deps: inst.deps.clone(),
                                });
                            } else if cand_ver > inst.ver {
                                cands.push(Candidate {
                                    version: cand_ver,
                                    version_str: entry.version.clone(),
                                    action: PlanAction::Upgrade,
                                    previous_version: Some(inst.pkg.version.clone()),
                                    index_entry: Some(entry),
                                    deps,
                                });
                            } else {
                                cands.push(Candidate {
                                    version: cand_ver,
                                    version_str: entry.version.clone(),
                                    action: PlanAction::Downgrade,
                                    previous_version: Some(inst.pkg.version.clone()),
                                    index_entry: Some(entry),
                                    deps,
                                });
                            }
                        } else {
                            cands.push(Candidate {
                                version: cand_ver,
                                version_str: entry.version.clone(),
                                action: PlanAction::Install,
                                previous_version: None,
                                index_entry: Some(entry),
                                deps,
                            });
                        }
                    }
                    Ok((cands, empty_err))
                } else if let Some(inst) = inst_opt {
                    let mut cands = vec![Candidate {
                        version: inst.ver,
                        version_str: inst.pkg.version.clone(),
                        action: PlanAction::Keep,
                        previous_version: Some(inst.pkg.version.clone()),
                        index_entry: None,
                        deps: inst.deps.clone(),
                    }];
                    if let Some(entries) = index_entries {
                        for &(cand_ver, entry) in entries {
                            if cand_ver > inst.ver {
                                let deps = parse_deps_map(&entry.id, &entry.dependencies)?;
                                cands.push(Candidate {
                                    version: cand_ver,
                                    version_str: entry.version.clone(),
                                    action: PlanAction::Upgrade,
                                    previous_version: Some(inst.pkg.version.clone()),
                                    index_entry: Some(entry),
                                    deps,
                                });
                            }
                        }
                    }
                    Ok((cands, None))
                } else if let Some(entries) = index_entries {
                    let mut cands = Vec::with_capacity(entries.len());
                    for &(cand_ver, entry) in entries {
                        let deps = parse_deps_map(&entry.id, &entry.dependencies)?;
                        cands.push(Candidate {
                            version: cand_ver,
                            version_str: entry.version.clone(),
                            action: PlanAction::Install,
                            previous_version: None,
                            index_entry: Some(entry),
                            deps,
                        });
                    }
                    Ok((cands, None))
                } else {
                    Ok((
                        vec![],
                        Some(SolverError::PackageNotFound(pkg_id.to_string())),
                    ))
                }
            }
            SolveMode::Upgrade => {
                let is_upgrade_target =
                    (self.priority_roots.is_empty() && inst_opt.is_some()) || root_rule.is_some();

                if is_upgrade_target {
                    let inst =
                        inst_opt.ok_or_else(|| SolverError::NotInstalled(pkg_id.to_string()))?;
                    let target_reqs: &[VersionReq] =
                        root_rule.map(|r| r.reqs.as_slice()).unwrap_or(&[]);

                    let mut cands = Vec::new();
                    let mut empty_err = None;

                    if let Some(entries) = index_entries {
                        for &(cand_ver, entry) in entries {
                            if cand_ver > inst.ver
                                && target_reqs.iter().all(|r| r.matches(cand_ver))
                            {
                                let deps = parse_deps_map(&entry.id, &entry.dependencies)?;
                                cands.push(Candidate {
                                    version: cand_ver,
                                    version_str: entry.version.clone(),
                                    action: PlanAction::Upgrade,
                                    previous_version: Some(inst.pkg.version.clone()),
                                    index_entry: Some(entry),
                                    deps,
                                });
                            }
                        }
                    }

                    if target_reqs.iter().all(|r| r.matches(inst.ver)) {
                        match index_entries {
                            None => {
                                if self.priority_roots.is_empty() {
                                    cands.push(Candidate {
                                        version: inst.ver,
                                        version_str: inst.pkg.version.clone(),
                                        action: PlanAction::Keep,
                                        previous_version: Some(inst.pkg.version.clone()),
                                        index_entry: None,
                                        deps: inst.deps.clone(),
                                    });
                                } else {
                                    record_failure(
                                        &mut empty_err,
                                        SolverError::NotInIndex(pkg_id.to_string()),
                                    );
                                }
                            }
                            Some(entries) => {
                                if let Some(&(_, entry)) =
                                    entries.iter().find(|(v, _)| *v == inst.ver)
                                {
                                    if entry.manifest_sha256 == inst.pkg.sha256 {
                                        cands.push(Candidate {
                                            version: inst.ver,
                                            version_str: inst.pkg.version.clone(),
                                            action: PlanAction::Keep,
                                            previous_version: Some(inst.pkg.version.clone()),
                                            index_entry: None,
                                            deps: inst.deps.clone(),
                                        });
                                    } else {
                                        record_failure(
                                            &mut empty_err,
                                            SolverError::DigestConflict {
                                                package: pkg_id.to_string(),
                                                version: entry.version.clone(),
                                            },
                                        );
                                    }
                                } else if self.priority_roots.is_empty()
                                    && let Some(&(latest_ver, latest_entry)) = entries.first()
                                    && latest_ver < inst.ver
                                {
                                    record_failure(
                                        &mut empty_err,
                                        SolverError::AheadOfIndex {
                                            package: pkg_id.to_string(),
                                            installed: inst.pkg.version.clone(),
                                            latest: latest_entry.version.clone(),
                                        },
                                    );
                                }
                            }
                        }
                    }
                    Ok((cands, empty_err))
                } else if let Some(inst) = inst_opt {
                    let mut cands = vec![Candidate {
                        version: inst.ver,
                        version_str: inst.pkg.version.clone(),
                        action: PlanAction::Keep,
                        previous_version: Some(inst.pkg.version.clone()),
                        index_entry: None,
                        deps: inst.deps.clone(),
                    }];
                    if let Some(entries) = index_entries {
                        for &(cand_ver, entry) in entries {
                            if cand_ver > inst.ver {
                                let deps = parse_deps_map(&entry.id, &entry.dependencies)?;
                                cands.push(Candidate {
                                    version: cand_ver,
                                    version_str: entry.version.clone(),
                                    action: PlanAction::Upgrade,
                                    previous_version: Some(inst.pkg.version.clone()),
                                    index_entry: Some(entry),
                                    deps,
                                });
                            }
                        }
                    }
                    Ok((cands, None))
                } else if let Some(entries) = index_entries {
                    let mut cands = Vec::with_capacity(entries.len());
                    for &(cand_ver, entry) in entries {
                        let deps = parse_deps_map(&entry.id, &entry.dependencies)?;
                        cands.push(Candidate {
                            version: cand_ver,
                            version_str: entry.version.clone(),
                            action: PlanAction::Install,
                            previous_version: None,
                            index_entry: Some(entry),
                            deps,
                        });
                    }
                    Ok((cands, None))
                } else {
                    Ok((
                        vec![],
                        Some(SolverError::PackageNotFound(pkg_id.to_string())),
                    ))
                }
            }
        }
    }

    fn next_unassigned(&self, state: &SearchState<'a>) -> Option<String> {
        for root_id in self.priority_roots.keys() {
            if state.active_pool.contains(root_id) && !state.chosen.contains_key(root_id) {
                return Some(root_id.clone());
            }
        }
        for inst_id in self.installed.keys() {
            if state.active_pool.contains(inst_id) && !state.chosen.contains_key(inst_id) {
                return Some(inst_id.clone());
            }
        }
        for id in &state.active_pool {
            if !state.chosen.contains_key(id) {
                return Some(id.clone());
            }
        }
        None
    }
}

fn creates_cycle(
    pkg_id: &str,
    cand_deps: &[(String, VersionReq)],
    chosen: &BTreeMap<String, Candidate<'_>>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for (dep_id, _) in cand_deps {
        if dep_id == pkg_id {
            return true;
        }
        if chosen.contains_key(dep_id) && visited.insert(dep_id.as_str()) {
            queue.push_back(dep_id.as_str());
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(cur_cand) = chosen.get(cur) {
            for (next_id, _) in &cur_cand.deps {
                if next_id == pkg_id {
                    return true;
                }
                if chosen.contains_key(next_id) && visited.insert(next_id.as_str()) {
                    queue.push_back(next_id.as_str());
                }
            }
        }
    }
    false
}

fn map_solver_graph_error(err: GraphError<String>) -> SolverError {
    match err {
        GraphError::Cycle(id) => SolverError::DependencyCycle(id),
        GraphError::Limit => SolverError::InputLimit,
        other => SolverError::Unsatisfiable {
            package: String::from("*"),
            detail: other.to_string(),
        },
    }
}

fn build_resolution_plan(
    chosen: &BTreeMap<String, Candidate<'_>>,
) -> Result<ResolutionPlan, SolverError> {
    let sorted_ids: Vec<String> = chosen.keys().cloned().collect();
    let mut graph = Graph::new(sorted_ids.iter().cloned()).map_err(map_solver_graph_error)?;
    for (pkg_id, cand) in chosen {
        for (dep_id, _) in &cand.deps {
            graph
                .add_edge(
                    pkg_id.clone(),
                    PackageDepRelation::DependsOn,
                    dep_id.clone(),
                )
                .map_err(map_solver_graph_error)?;
        }
    }
    let order = DependencyOrder {
        roots: sorted_ids,
        relation: PackageDepRelation::DependsOn,
    }
    .execute(&graph)
    .map_err(map_solver_graph_error)?;

    let mut packages = Vec::with_capacity(order.len());
    for id in order {
        let cand = &chosen[&id];
        packages.push(PlannedPackage {
            id,
            version: cand.version_str.clone(),
            action: cand.action,
            previous_version: cand.previous_version.clone(),
            index_entry: cand.index_entry.cloned(),
        });
    }
    Ok(ResolutionPlan { packages })
}

struct SearchFrame<'a> {
    pkg_id: String,
    cands: Vec<Candidate<'a>>,
    next_cand_idx: usize,
    added_deps: Vec<String>,
    committed: bool,
}

fn push_next_frame<'a>(
    ctx: &mut SolverContext<'a>,
    state: &mut SearchState<'a>,
    frames: &mut Vec<SearchFrame<'a>>,
) -> Result<Option<ResolutionPlan>, SolverError> {
    let Some(pkg_id) = ctx.next_unassigned(state) else {
        let plan = build_resolution_plan(&state.chosen)?;
        return Ok(Some(plan));
    };

    let (cands, empty_err) = {
        let entry = ctx.get_candidates(&pkg_id)?;
        (entry.0.clone(), entry.1.clone())
    };

    if cands.is_empty() {
        let reason = empty_err.unwrap_or_else(|| SolverError::Unsatisfiable {
            package: pkg_id.clone(),
            detail: format!("no compatible version available for {pkg_id}"),
        });
        record_failure(&mut state.best_failure, reason);
        return Ok(None);
    }

    frames.push(SearchFrame {
        pkg_id,
        cands,
        next_cand_idx: 0,
        added_deps: Vec::new(),
        committed: false,
    });
    Ok(None)
}

fn backtrack<'a>(
    ctx: &mut SolverContext<'a>,
    state: &mut SearchState<'a>,
) -> Result<Option<ResolutionPlan>, SolverError> {
    let mut frames: Vec<SearchFrame<'a>> = Vec::new();
    if let Some(plan) = push_next_frame(ctx, state, &mut frames)? {
        return Ok(Some(plan));
    }

    while let Some(frame) = frames.last_mut() {
        if frame.committed {
            state.chosen.remove(&frame.pkg_id);
            for dep_id in frame.added_deps.drain(..) {
                state.active_pool.remove(&dep_id);
            }
            frame.committed = false;
        }

        let pkg_id = frame.pkg_id.clone();
        while frame.next_cand_idx < frame.cands.len() {
            let cand = frame.cands[frame.next_cand_idx].clone();
            frame.next_cand_idx += 1;

            state.steps += 1;
            if state.steps > MAX_SOLVER_STEPS {
                return Err(SolverError::SearchLimitExceeded {
                    steps: state.steps,
                    limit: MAX_SOLVER_STEPS,
                });
            }

            // 1a. Verify already-chosen dependents of `pkg_id` are satisfied by `cand.version`.
            let mut chosen_rejects_cand = None;
            for (other_id, other_cand) in &state.chosen {
                for (dep_id, req) in &other_cand.deps {
                    if dep_id == &pkg_id && !req.matches(cand.version) {
                        chosen_rejects_cand = Some(SolverError::Unsatisfiable {
                            package: pkg_id.clone(),
                            detail: format!(
                                "{other_id}@{} requires {pkg_id} {req}, candidate {} does not satisfy",
                                other_cand.version_str, cand.version_str
                            ),
                        });
                        break;
                    }
                }
                if chosen_rejects_cand.is_some() {
                    break;
                }
            }
            if let Some(err) = chosen_rejects_cand {
                record_failure(&mut state.best_failure, err);
                continue;
            }

            // 1b. Verify `cand`'s dependencies against already-chosen packages and reject self-deps.
            let mut cand_rejects_chosen = None;
            for (dep_id, req) in &cand.deps {
                if dep_id == &pkg_id {
                    cand_rejects_chosen = Some(SolverError::DependencyCycle(pkg_id.clone()));
                    break;
                }
                if let Some(dep_cand) = state.chosen.get(dep_id)
                    && !req.matches(dep_cand.version)
                {
                    cand_rejects_chosen = Some(SolverError::Unsatisfiable {
                        package: dep_id.clone(),
                        detail: format!(
                            "{pkg_id}@{} requires {dep_id} {req}, selected {} does not satisfy",
                            cand.version_str, dep_cand.version_str
                        ),
                    });
                    break;
                }
            }
            if let Some(err) = cand_rejects_chosen {
                record_failure(&mut state.best_failure, err);
                continue;
            }

            // 2. Immediately reject cycles among already-assigned packages + `pkg_id`.
            if creates_cycle(&pkg_id, &cand.deps, &state.chosen) {
                record_failure(
                    &mut state.best_failure,
                    SolverError::DependencyCycle(pkg_id.clone()),
                );
                continue;
            }

            // Check active universe limit before introducing new transitive dependencies.
            let new_dep_count = cand
                .deps
                .iter()
                .filter(|(dep_id, _)| !state.active_pool.contains(dep_id))
                .count();
            if state.active_pool.len().saturating_add(new_dep_count) > MAX_SOLVER_PACKAGES {
                return Err(SolverError::InputLimit);
            }

            // 3. Forward-check every newly required `dep_id` not yet in `chosen`.
            let mut forward_prune = None;
            for (dep_id, new_req) in &cand.deps {
                if state.chosen.contains_key(dep_id) {
                    continue;
                }
                let (dep_cands, dep_empty_err) = {
                    let entry = ctx.get_candidates(dep_id)?;
                    (&entry.0, entry.1.clone())
                };
                if dep_cands.is_empty() {
                    let err = dep_empty_err.unwrap_or_else(|| SolverError::Unsatisfiable {
                        package: dep_id.clone(),
                        detail: format!(
                            "{pkg_id}@{} requires {dep_id} {new_req}, but no candidate is available",
                            cand.version_str
                        ),
                    });
                    forward_prune = Some(err);
                    break;
                }
                let mut active_reqs: Vec<VersionReq> = vec![new_req.clone()];
                for other_cand in state.chosen.values() {
                    for (other_dep, req) in &other_cand.deps {
                        if other_dep == dep_id {
                            active_reqs.push(req.clone());
                        }
                    }
                }
                let any_compatible = dep_cands.iter().any(|dc| {
                    !dc.deps.iter().any(|(d, _)| d == dep_id)
                        && active_reqs.iter().all(|r| r.matches(dc.version))
                });
                if !any_compatible {
                    let req_list = active_reqs
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" && ");
                    forward_prune = Some(SolverError::Unsatisfiable {
                        package: dep_id.clone(),
                        detail: format!(
                            "{pkg_id}@{} requires {dep_id} {new_req}; no candidate satisfies {req_list}",
                            cand.version_str
                        ),
                    });
                    break;
                }
            }
            if let Some(err) = forward_prune {
                record_failure(&mut state.best_failure, err);
                continue;
            }

            // Commit candidate and newly discovered dependencies, then push next unassigned variable.
            frame.added_deps.clear();
            for (dep_id, _) in &cand.deps {
                if state.active_pool.insert(dep_id.clone()) {
                    frame.added_deps.push(dep_id.clone());
                }
            }
            state.chosen.insert(pkg_id.clone(), cand);
            frame.committed = true;
            break;
        }

        if !frame.committed {
            frames.pop();
            continue;
        }

        if let Some(plan) = push_next_frame(ctx, state, &mut frames)? {
            return Ok(Some(plan));
        }
    }

    Ok(None)
}

fn solve_with_context(mut ctx: SolverContext<'_>) -> Result<ResolutionPlan, SolverError> {
    let mut active_pool: BTreeSet<String> = BTreeSet::new();
    active_pool.extend(ctx.installed.keys().cloned());
    active_pool.extend(ctx.priority_roots.keys().cloned());
    if active_pool.len() > MAX_SOLVER_PACKAGES {
        return Err(SolverError::InputLimit);
    }

    let mut state = SearchState {
        chosen: BTreeMap::new(),
        active_pool,
        steps: 0,
        best_failure: None,
    };

    if let Some(plan) = backtrack(&mut ctx, &mut state)? {
        Ok(plan)
    } else {
        Err(state
            .best_failure
            .unwrap_or_else(|| SolverError::Unsatisfiable {
                package: String::from("*"),
                detail: String::from("no dependency resolution satisfies all constraints"),
            }))
    }
}

pub fn solve_install(
    requests: &[PackageSpec],
    installed: &[VerifiedPackage],
    index: &VerifiedIndex,
) -> Result<ResolutionPlan, SolverError> {
    if requests.is_empty() {
        return Err(SolverError::InvalidSpec(
            "at least one package spec is required".into(),
        ));
    }
    if requests.len() > MAX_SOLVER_REQUESTS {
        return Err(SolverError::InputLimit);
    }

    let (installed_map, index_map) = validate_installed_and_index(installed, index)?;

    let mut merged_requests: BTreeMap<String, RequestRule> = BTreeMap::new();
    for spec in requests {
        if !is_valid_package_id(&spec.id) {
            return Err(SolverError::InvalidSpec(spec.id.clone()));
        }
        let entry = merged_requests
            .entry(spec.id.clone())
            .or_insert_with(|| RequestRule {
                reqs: Vec::new(),
                has_explicit_req: false,
            });
        if let Some(req) = &spec.req {
            entry.has_explicit_req = true;
            entry.reqs.push(req.clone());
        }
    }

    for id in merged_requests.keys() {
        if !index_map.contains_key(id) {
            return Err(SolverError::PackageNotFound(id.clone()));
        }
    }

    let ctx = SolverContext {
        mode: SolveMode::Install,
        priority_roots: merged_requests,
        installed: installed_map,
        index: index_map,
        candidate_cache: BTreeMap::new(),
    };

    solve_with_context(ctx)
}

pub fn solve_upgrade(
    targets: &[PackageSpec],
    installed: &[VerifiedPackage],
    index: &VerifiedIndex,
) -> Result<ResolutionPlan, SolverError> {
    if targets.len() > MAX_SOLVER_REQUESTS {
        return Err(SolverError::InputLimit);
    }

    let (installed_map, index_map) = validate_installed_and_index(installed, index)?;

    if targets.is_empty() && installed_map.is_empty() {
        return Ok(ResolutionPlan {
            packages: Vec::new(),
        });
    }

    let mut merged_targets: BTreeMap<String, RequestRule> = BTreeMap::new();
    for spec in targets {
        if !is_valid_package_id(&spec.id) {
            return Err(SolverError::InvalidSpec(spec.id.clone()));
        }
        let entry = merged_targets
            .entry(spec.id.clone())
            .or_insert_with(|| RequestRule {
                reqs: Vec::new(),
                has_explicit_req: false,
            });
        if let Some(req) = &spec.req {
            entry.has_explicit_req = true;
            entry.reqs.push(req.clone());
        }
    }

    if !merged_targets.is_empty() {
        for id in merged_targets.keys() {
            let Some(inst) = installed_map.get(id) else {
                return Err(SolverError::NotInstalled(id.clone()));
            };
            let Some(entries) = index_map.get(id) else {
                return Err(SolverError::NotInIndex(id.clone()));
            };
            if let Some(&(latest_ver, latest_entry)) = entries.first()
                && latest_ver < inst.ver
            {
                return Err(SolverError::AheadOfIndex {
                    package: id.clone(),
                    installed: inst.pkg.version.clone(),
                    latest: latest_entry.version.clone(),
                });
            }
        }
    }

    let ctx = SolverContext {
        mode: SolveMode::Upgrade,
        priority_roots: merged_targets,
        installed: installed_map,
        index: index_map,
        candidate_cache: BTreeMap::new(),
    };

    solve_with_context(ctx)
}
