use crate::{Capability, Content, Feature, Relation, Skill};
use crate::graph::{Graph, GraphError, strategy::{DependencyOrder, Strategy}};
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
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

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
    nodes: BTreeMap<&'static str, Capability>,
    enabled: BTreeSet<Feature>,
    graph: Graph<&'static str, Relation>,
}

impl Registry {
    pub fn new(nodes: Vec<Capability>, features: &[String]) -> Result<Self, Error> {
        crate::security::audit_catalog(&nodes).map_err(Error::SecurityRejected)?;
        let mut index = BTreeMap::new();
        for node in nodes {
            if node.id.is_empty() || index.insert(node.id, node).is_some() {
                return Err(Error::InvalidCatalog(format!("duplicate or empty ID: {}", node.id)));
            }
            let mut sections = BTreeSet::new();
            for section in node.sections {
                if section.id.is_empty() || !sections.insert(section.id) {
                    return Err(Error::InvalidCatalog(format!("invalid section: {}", node.id)));
                }
            }
        }
        let mut enabled = BTreeSet::from([Feature::Core]);
        for name in features {
            let feature = index.values().map(|n| n.feature).find(|f| f.name() == name)
                .ok_or_else(|| Error::UnknownFeature(name.clone()))?;
            enabled.insert(feature);
        }
        let mut graph = Graph::new(index.keys().copied()).map_err(graph_error)?;
        for node in index.values() {
            for link in node.links {
                graph.add_edge(node.id, link.relation, link.target).map_err(graph_error)?;
            }
        }
        DependencyOrder { roots: index.keys().copied().collect(), relation: Relation::Requires }.execute(&graph).map_err(graph_error)?;
        let registry = Self { nodes: index, enabled, graph };
        Ok(registry)
    }

    pub fn features(&self) -> impl Iterator<Item = Feature> + '_ {
        self.enabled.iter().copied()
    }

    pub fn enabled_nodes(&self) -> impl Iterator<Item = &Capability> {
        self.nodes.values().filter(|n| self.enabled.contains(&n.feature))
    }

    pub fn get(&self, id: &str) -> Result<&Capability, Error> {
        if id.len() > 1024 { return Err(Error::InputLimit); }
        let needle = id.trim();
        if let Some(node) = self.nodes.get(needle) {
            return self.check_enabled(node);
        }
        let mut candidates = self.enabled_nodes().filter(|n| n.aliases.iter().any(|a| a.eq_ignore_ascii_case(needle)));
        let result = candidates.next().ok_or_else(|| Error::NotFound(needle.into()))?;
        if candidates.next().is_some() {
            return Err(Error::Ambiguous(needle.into()));
        }
        Ok(result)
    }

    fn check_enabled<'a>(&self, node: &'a Capability) -> Result<&'a Capability, Error> {
        if !self.enabled.contains(&node.feature) {
            return Err(Error::Disabled(node.id.into()));
        }
        Ok(node)
    }

    pub fn search(&self, query: Query<'_>) -> Result<Vec<&Capability>, Error> {
        if query.text.len() > 4096 { return Err(Error::InputLimit); }
        let needle = query.text.trim().to_lowercase();
        if needle.is_empty() || query.limit == 0 { return Ok(Vec::new()); }
        let mut hits: Vec<_> = self.enabled_nodes().filter_map(|n| {
            let score = score(n, &needle);
            (score > 0).then_some((score, n))
        }).collect();
        hits.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.id.cmp(y.id)));
        Ok(hits.into_iter().take(query.limit.min(100)).map(|(_, n)| n).collect())
    }

    pub fn resolve(&self, request: Request<'_>) -> Result<Resolved<'_>, Error> {
        if request.ids.len() > 64 { return Err(Error::InputLimit); }
        let roots = request.ids.iter().map(|id| self.get(id).map(|n| n.id)).collect::<Result<Vec<_>, _>>()?;
        let order = DependencyOrder { roots, relation: Relation::Requires }.execute(&self.graph).map_err(graph_error)?;
        let nodes = order.into_iter().map(|id| self.check_enabled(&self.nodes[id])).collect::<Result<Vec<_>, _>>()?;
        Ok(Resolved { nodes })
    }

    /// Only enabled, dependency-resolvable endpoints are discoverable.
    pub fn links(&self, id: &str, budget: usize) -> Result<String, Error> {
        let node = self.get(id)?;
        self.resolve(Request { ids: &[node.id] })?;
        let mut output = String::from("source\trelation\ttarget\n");
        for (relation, target) in self.graph.outgoing(&node.id).map_err(graph_error)? {
            if self.resolve(Request { ids: &[*target] }).is_ok() {
                use std::fmt::Write as _;
                let _ = writeln!(output, "{}\t{:?}\t{}", node.id, relation, target);
            }
        }
        let budget = budget.min(crate::security::MAX_SCAN_BYTES);
        if output.len() > budget { return Err(Error::BudgetExceeded { required: output.len(), budget }); }
        Ok(output)
    }

    /// A deliberately pure, typed example; no shell, network or filesystem.
    pub fn run(&self, id: &str, input: &str) -> Result<String, Error> {
        if input.len() > crate::security::MAX_SCAN_BYTES { return Err(Error::InputLimit); }
        let node = self.get(id)?;
        self.resolve(Request { ids: &[node.id] })?;
        match node.content {
            Content::Skill(Skill::TextMetrics) => Ok(format!("bytes: {}\nscalars: {}\nwords: {}\n", input.len(), input.chars().count(), input.split_whitespace().count())),
            _ => Err(Error::NotExecutable(node.id.into())),
        }
    }
}

fn graph_error(error: GraphError<&'static str>) -> Error {
    Error::InvalidCatalog(format!("{error:?}"))
}

fn score(node: &Capability, query: &str) -> usize {
    if node.id == query { return usize::MAX; }
    if node.aliases.iter().any(|a| a.eq_ignore_ascii_case(query)) { return usize::MAX - 1; }
    let corpus = format!("{} {} {} {}", node.id, node.title, node.aliases.join(" "), node.summary).to_lowercase();
    let terms: Vec<_> = corpus.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty()).collect();
    query.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty()).collect::<BTreeSet<_>>().into_iter().map(|q| {
        if terms.contains(&q) { 8 }
        else if q.len() >= 3 && terms.iter().any(|t| t.starts_with(q)) { 4 }
        else if q.len() >= 4 && terms.iter().any(|t| one_edit(q, t)) { 2 }
        else { 0 }
    }).sum()
}

fn one_edit(a: &str, b: &str) -> bool {
    let (a, b): (Vec<_>, Vec<_>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 1 { return false; }
    let (short, long) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    let (mut i, mut j, mut edits) = (0, 0, 0);
    while i < short.len() && j < long.len() {
        if short[i] == long[j] { i += 1; j += 1; }
        else { edits += 1; j += 1; if short.len() == long.len() { i += 1; } }
        if edits > 1 { return false; }
    }
    edits + long.len() - j <= 1
}
