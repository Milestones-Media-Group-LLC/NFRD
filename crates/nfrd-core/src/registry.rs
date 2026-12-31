use crate::graph::{
    Graph, GraphError,
    strategy::{DependencyOrder, ImpactSet, Strategy},
};
use crate::{Capability, Content, Feature, Relation, Skill};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidCatalog(String),
    UnknownFeature(String),
    NotFound(String),
    Ambiguous(String),
    Disabled(String),
    BudgetExceeded { required: usize, budget: usize },
    NotExecutable(String),
    InputLimit,
    SecurityRejected(String),
    PruningViolation(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LinkMode {
    #[default]
    Outgoing,
    Incoming,
    Impact,
}

pub struct Query<'a> {
    pub text: &'a str,
    pub limit: usize,
}

pub struct Request<'a> {
    pub ids: &'a [&'a str],
}

#[derive(Debug)]
pub struct Resolved<'a> {
    /// Dependencies precede dependents; each appears exactly once.
    pub nodes: Vec<&'a Capability>,
}

/// Installed catalog and enabled features are independent dimensions.
/// An immutable instance is a session snapshot; no implicit escalation.
#[derive(Clone, Debug)]
pub struct Registry {
    nodes: BTreeMap<Cow<'static, str>, Capability>,
    enabled: BTreeSet<Feature>,
    pruned: BTreeSet<Cow<'static, str>>,
    graph: Graph<Cow<'static, str>, Relation>,
}

impl Registry {
    pub fn new(nodes: Vec<Capability>, features: &[String]) -> Result<Self, Error> {
        crate::security::audit_catalog(&nodes).map_err(Error::SecurityRejected)?;
        let mut index = BTreeMap::new();
        for node in nodes {
            if node.id.is_empty() || index.insert(node.id.clone(), node).is_some() {
                return Err(Error::InvalidCatalog(
                    "duplicate or empty capability ID".into(),
                ));
            }
        }
        for node in index.values() {
            let mut sections = BTreeSet::new();
            for section in node.sections.iter() {
                if section.id.is_empty() || !sections.insert(section.id.as_ref()) {
                    return Err(Error::InvalidCatalog(format!(
                        "invalid section: {}",
                        node.id
                    )));
                }
            }
        }
        let mut enabled = BTreeSet::from([Feature::Core]);
        for name in features {
            let feature = index
                .values()
                .map(|n| &n.feature)
                .find(|f| f.name() == name)
                .cloned()
                .ok_or_else(|| Error::UnknownFeature(name.clone()))?;
            enabled.insert(feature);
        }
        let mut graph = Graph::new(index.keys().cloned()).map_err(graph_error)?;
        for node in index.values() {
            for link in node.links.iter() {
                graph
                    .add_edge(node.id.clone(), link.relation, link.target.clone())
                    .map_err(graph_error)?;
            }
        }
        DependencyOrder {
            roots: index.keys().cloned().collect(),
            relation: Relation::Requires,
        }
        .execute(&graph)
        .map_err(graph_error)?;
        Ok(Self {
            nodes: index,
            enabled,
            pruned: BTreeSet::new(),
            graph,
        })
    }

    pub fn with_pruning(mut self, policy: &crate::economy::PruningPolicy) -> Result<Self, Error> {
        if policy.is_empty() {
            return Ok(self);
        }
        let mut retained_ids = Vec::new();
        let mut pruned_candidates = BTreeSet::new();
        for node in self.nodes.values() {
            if !self.enabled.contains(&node.feature) {
                continue;
            }
            if !self.pruned.contains(&node.id) && policy.retains(node.id.as_ref()) {
                retained_ids.push(node.id.clone());
            } else {
                pruned_candidates.insert(node.id.clone());
            }
        }
        let order = DependencyOrder {
            roots: retained_ids,
            relation: Relation::Requires,
        }
        .execute(&self.graph)
        .map_err(graph_error)?;
        for dep_id in order {
            if pruned_candidates.contains(&dep_id) {
                return Err(Error::PruningViolation(format!(
                    "pruning policy excludes mandatory dependency {dep_id}"
                )));
            }
        }
        self.pruned = pruned_candidates;
        Ok(self)
    }

    pub fn features(&self) -> impl Iterator<Item = &Feature> + '_ {
        self.enabled.iter()
    }

    pub fn available_features(&self) -> BTreeSet<&str> {
        self.nodes.values().map(|n| n.feature.name()).collect()
    }

    pub fn enabled_nodes(&self) -> impl Iterator<Item = &Capability> {
        self.nodes
            .values()
            .filter(|n| self.enabled.contains(&n.feature) && !self.pruned.contains(&n.id))
    }

    pub fn get(&self, id: &str) -> Result<&Capability, Error> {
        if id.len() > 1024 {
            return Err(Error::InputLimit);
        }
        let needle = id.trim();
        if let Some(node) = self.nodes.get(needle) {
            return self.check_enabled(node);
        }
        let mut candidates = self
            .enabled_nodes()
            .filter(|n| n.aliases.iter().any(|a| a.eq_ignore_ascii_case(needle)));
        let result = candidates
            .next()
            .ok_or_else(|| Error::NotFound(needle.into()))?;
        if candidates.next().is_some() {
            return Err(Error::Ambiguous(needle.into()));
        }
        Ok(result)
    }

    fn check_enabled<'a>(&self, node: &'a Capability) -> Result<&'a Capability, Error> {
        if !self.enabled.contains(&node.feature) || self.pruned.contains(&node.id) {
            return Err(Error::Disabled(node.id.to_string()));
        }
        Ok(node)
    }

    pub fn search(&self, query: Query<'_>) -> Result<Vec<&Capability>, Error> {
        if query.text.len() > 4096 {
            return Err(Error::InputLimit);
        }
        let needle = query.text.trim().to_lowercase();
        if needle.is_empty() || query.limit == 0 {
            return Ok(Vec::new());
        }
        let mut hits: Vec<_> = self
            .enabled_nodes()
            .filter_map(|n| {
                let s = score(n, &needle);
                (s > 0).then_some((s, n))
            })
            .collect();
        hits.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.id.cmp(&y.id)));
        Ok(hits
            .into_iter()
            .take(query.limit.min(100))
            .map(|(_, n)| n)
            .collect())
    }

    pub fn resolve(&self, request: Request<'_>) -> Result<Resolved<'_>, Error> {
        if request.ids.len() > 64 {
            return Err(Error::InputLimit);
        }
        let roots = request
            .ids
            .iter()
            .map(|id| self.get(id).map(|n| n.id.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let order = DependencyOrder {
            roots,
            relation: Relation::Requires,
        }
        .execute(&self.graph)
        .map_err(graph_error)?;
        let nodes = order
            .into_iter()
            .map(|id| self.check_enabled(&self.nodes[&id]))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Resolved { nodes })
    }

    /// Only enabled, dependency-resolvable endpoints are discoverable.
    pub fn links(&self, id: &str, budget: usize) -> Result<String, Error> {
        self.links_mode(id, LinkMode::Outgoing, budget)
    }

    pub fn links_mode(&self, id: &str, mode: LinkMode, budget: usize) -> Result<String, Error> {
        use std::fmt::Write as _;
        let node = self.get(id)?;
        self.resolve(Request {
            ids: &[node.id.as_ref()],
        })?;
        let mut output = String::from("source\trelation\ttarget\n");
        match mode {
            LinkMode::Outgoing => {
                for (relation, target) in self.graph.outgoing(&node.id).map_err(graph_error)? {
                    if self
                        .resolve(Request {
                            ids: &[target.as_ref()],
                        })
                        .is_ok()
                    {
                        let _ = writeln!(output, "{}\t{:?}\t{}", node.id, relation, target);
                    }
                }
            }
            LinkMode::Incoming => {
                for (relation, source) in self.graph.incoming(&node.id).map_err(graph_error)? {
                    if self
                        .resolve(Request {
                            ids: &[source.as_ref()],
                        })
                        .is_ok()
                    {
                        let _ = writeln!(output, "{}\t{:?}\t{}", source, relation, node.id);
                    }
                }
            }
            LinkMode::Impact => {
                let impacted = (ImpactSet {
                    roots: vec![node.id.clone()],
                    relation: Relation::Requires,
                    max_nodes: crate::security::MAX_CATALOG_NODES,
                })
                .execute(&self.graph)
                .map_err(graph_error)?;
                for dep in impacted {
                    if dep != node.id
                        && self
                            .resolve(Request {
                                ids: &[dep.as_ref()],
                            })
                            .is_ok()
                    {
                        let _ = writeln!(output, "{}\tImpactedBy\t{}", dep, node.id);
                    }
                }
            }
        }
        let budget = budget.min(crate::security::MAX_SCAN_BYTES);
        if output.len() > budget {
            return Err(Error::BudgetExceeded {
                required: output.len(),
                budget,
            });
        }
        Ok(output)
    }

    /// Return the compiled feature name(s) needed to run `id` (and its mandatory `Requires` deps).
    /// Returns `None` if `id` does not match any capability in `nodes`.
    pub fn required_features_for(nodes: &[Capability], id: &str) -> Option<(String, Vec<String>)> {
        let needle = id.trim();
        if needle.is_empty() || needle.len() > 1024 {
            return None;
        }
        let target = nodes.iter().find(|n| n.id.as_ref() == needle).or_else(|| {
            let mut matches = nodes
                .iter()
                .filter(|n| n.aliases.iter().any(|a| a.eq_ignore_ascii_case(needle)));
            let first = matches.next()?;
            if matches.next().is_some() {
                None
            } else {
                Some(first)
            }
        })?;
        let by_id: BTreeMap<&str, &Capability> = nodes.iter().map(|n| (n.id.as_ref(), n)).collect();
        let mut features = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut stack = vec![target.id.as_ref()];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(cap) = by_id.get(cur) {
                if cap.feature != Feature::Core {
                    features.insert(cap.feature.name().to_string());
                }
                for link in cap.links.iter() {
                    if link.relation == Relation::Requires {
                        stack.push(link.target.as_ref());
                    }
                }
            }
        }
        Some((target.id.to_string(), features.into_iter().collect()))
    }

    /// Return the owning feature name for a known capability ID or alias, even when disabled.
    pub fn feature_hint(&self, id: &str) -> Option<&str> {
        let needle = id.trim();
        let node = self.nodes.get(needle).or_else(|| {
            self.nodes
                .values()
                .find(|n| n.aliases.iter().any(|a| a.eq_ignore_ascii_case(needle)))
        })?;
        Some(node.feature.name())
    }

    /// A deliberately pure, typed example; no shell, network or filesystem.
    pub fn run(&self, id: &str, input: &str) -> Result<String, Error> {
        let node = self.get(id)?;
        let max_bytes = match node.content {
            #[cfg(feature = "barberism")]
            Content::Skill(Skill::BarberismAudit) => {
                crate::skills::barberism::MAX_OVERSIZED_SCAN_BYTES
            }
            _ => crate::security::MAX_SCAN_BYTES,
        };
        if input.len() > max_bytes {
            return Err(Error::InputLimit);
        }
        self.resolve(Request {
            ids: &[node.id.as_ref()],
        })?;
        match node.content {
            Content::Skill(skill) => execute_skill(&node.id, skill, input),
            _ => Err(Error::NotExecutable(node.id.to_string())),
        }
    }
}

fn execute_skill(_id: &str, skill: Skill, input: &str) -> Result<String, Error> {
    match skill {
        Skill::TextMetrics => Ok(format!(
            "bytes: {}\nscalars: {}\nwords: {}\n",
            input.len(),
            input.chars().count(),
            input.split_whitespace().count()
        )),
        Skill::HumanizerAnalyze => {
            #[cfg(feature = "writing")]
            {
                crate::skills::humanizer::analyze(input)
            }
            #[cfg(not(feature = "writing"))]
            {
                Err(Error::Disabled(_id.to_string()))
            }
        }
        Skill::BarberismAudit => {
            #[cfg(feature = "barberism")]
            {
                crate::skills::barberism::audit_source(input)
            }
            #[cfg(not(feature = "barberism"))]
            {
                Err(Error::Disabled(_id.to_string()))
            }
        }
        Skill::BarberismDiffAudit => {
            #[cfg(feature = "barberism")]
            {
                crate::skills::barberism::audit_diff(input)
            }
            #[cfg(not(feature = "barberism"))]
            {
                Err(Error::Disabled(_id.to_string()))
            }
        }
        Skill::UiUxRecommend => {
            #[cfg(feature = "design")]
            {
                crate::skills::design::recommend_ui_ux(input)
            }
            #[cfg(not(feature = "design"))]
            {
                Err(Error::Disabled(_id.to_string()))
            }
        }
        Skill::DesignUiAudit => {
            #[cfg(feature = "design")]
            {
                crate::skills::design::audit_ui(input)
            }
            #[cfg(not(feature = "design"))]
            {
                Err(Error::Disabled(_id.to_string()))
            }
        }
        Skill::DesignUxMatrix => {
            #[cfg(feature = "design")]
            {
                crate::skills::design::audit_ux_matrix(input)
            }
            #[cfg(not(feature = "design"))]
            {
                Err(Error::Disabled(_id.to_string()))
            }
        }
    }
}

fn graph_error(error: GraphError<Cow<'static, str>>) -> Error {
    Error::InvalidCatalog(format!("{error:?}"))
}

fn score(node: &Capability, query: &str) -> usize {
    if node.id == query {
        return usize::MAX;
    }
    if node.aliases.iter().any(|a| a.eq_ignore_ascii_case(query)) {
        return usize::MAX - 1;
    }
    let aliases_joined = node
        .aliases
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(" ");
    let corpus = format!(
        "{} {} {} {}",
        node.id, node.title, aliases_joined, node.summary
    )
    .to_lowercase();
    let terms: Vec<_> = corpus
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|q| {
            if terms.contains(&q) {
                8
            } else if q.len() >= 3 && terms.iter().any(|t| t.starts_with(q)) {
                4
            } else if q.len() >= 4 && terms.iter().any(|t| one_edit(q, t)) {
                2
            } else {
                0
            }
        })
        .sum()
}

fn one_edit(a: &str, b: &str) -> bool {
    let (a, b): (Vec<_>, Vec<_>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let (short, long) = if a.len() <= b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let (mut i, mut j, mut edits) = (0, 0, 0);
    while i < short.len() && j < long.len() {
        if short[i] == long[j] {
            i += 1;
            j += 1;
        } else {
            edits += 1;
            j += 1;
            if short.len() == long.len() {
                i += 1;
            }
        }
        if edits > 1 {
            return false;
        }
    }
    edits + long.len() - j <= 1
}
