//! Typed, read-only strategies over a graph. No I/O, host access or authority.
use super::{Graph, GraphError, MAX_EDGES, MAX_NODES};
use std::collections::BTreeSet;

pub trait Strategy<K, R> {
    type Output;
    fn execute(self, graph: &Graph<K, R>) -> Result<Self::Output, GraphError<K>>;
}

pub struct DependencyOrder<K, R> {
    pub roots: Vec<K>,
    pub relation: R,
}

impl<K: Ord + Clone, R: Ord + Copy> Strategy<K, R> for DependencyOrder<K, R> {
    type Output = Vec<K>;
    fn execute(self, graph: &Graph<K, R>) -> Result<Self::Output, GraphError<K>> {
        if self.roots.len() > MAX_NODES { return Err(GraphError::Limit); }
        graph.dependency_order(self.roots, self.relation)
    }
}

pub struct ShortestPath<K, R> {
    pub from: K,
    pub to: K,
    pub relation: R,
}

impl<K: Ord + Clone, R: Ord + Copy> Strategy<K, R> for ShortestPath<K, R> {
    type Output = Option<Vec<K>>;
    fn execute(self, graph: &Graph<K, R>) -> Result<Self::Output, GraphError<K>> {
        graph.path(&self.from, &self.to, self.relation)
    }
}

/// Presentation-neutral topology, not an authorization or security verdict.
#[derive(Debug, Eq, PartialEq)]
pub struct GraphView<K, R> {
    pub nodes: Vec<K>,
    pub edges: Vec<(K, R, K)>,
}

/// The caller must supply a pre-authorized node set. This strategy never
/// expands it. Both endpoints must be included and relations allowlisted.
/// Oversized output fails rather than returning a misleading partial view.
pub struct InducedView<K, R> {
    pub nodes: BTreeSet<K>,
    pub relations: BTreeSet<R>,
    pub max_nodes: usize,
    pub max_edges: usize,
}

impl<K: Ord + Clone, R: Ord + Copy> Strategy<K, R> for InducedView<K, R> {
    type Output = GraphView<K, R>;
    fn execute(self, graph: &Graph<K, R>) -> Result<Self::Output, GraphError<K>> {
        if self.nodes.len() > self.max_nodes.min(MAX_NODES) { return Err(GraphError::Limit); }
        let mut edges = Vec::new();
        for from in &self.nodes {
            for (relation, to) in graph.outgoing(from)? {
                if self.nodes.contains(to) && self.relations.contains(relation) {
                    if edges.len() >= self.max_edges.min(MAX_EDGES) { return Err(GraphError::Limit); }
                    edges.push((from.clone(), *relation, to.clone()));
                }
            }
        }
        Ok(GraphView { nodes: self.nodes.into_iter().collect(), edges })
    }
}
