//! Typed, read-only strategies over a graph. No I/O, host access or authority.
use super::{Graph, GraphError, MAX_EDGES, MAX_NODES};
use std::collections::{BTreeSet, VecDeque};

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
        if self.roots.len() > MAX_NODES {
            return Err(GraphError::Limit);
        }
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

/// Reverse-impact strategy: nodes that transitively depend on / reach `roots` via `relation`.
pub struct ImpactSet<K, R> {
    pub roots: Vec<K>,
    pub relation: R,
    pub max_nodes: usize,
}

impl<K: Ord + Clone, R: Ord + Copy> Strategy<K, R> for ImpactSet<K, R> {
    type Output = Vec<K>;
    fn execute(self, graph: &Graph<K, R>) -> Result<Self::Output, GraphError<K>> {
        if self.roots.len() > MAX_NODES {
            return Err(GraphError::Limit);
        }
        let impacted = graph.reverse_impact(self.roots, self.relation)?;
        if impacted.len() > self.max_nodes.min(MAX_NODES) {
            return Err(GraphError::Limit);
        }
        Ok(impacted)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Outgoing,
    Incoming,
    Both,
}

/// Presentation-neutral topology, not an authorization or security verdict.
#[derive(Debug, Eq, PartialEq)]
pub struct GraphView<K, R> {
    pub nodes: Vec<K>,
    pub edges: Vec<(K, R, K)>,
}

/// Bounded k-hop neighborhood exploration over allowlisted relations.
/// Fails closed on unknown roots or node/edge cap overruns.
pub struct Neighbors<K, R> {
    pub root: K,
    pub direction: Direction,
    pub relations: BTreeSet<R>,
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_edges: usize,
}

impl<K: Ord + Clone, R: Ord + Copy> Strategy<K, R> for Neighbors<K, R> {
    type Output = GraphView<K, R>;
    fn execute(self, graph: &Graph<K, R>) -> Result<Self::Output, GraphError<K>> {
        if !graph.contains_node(&self.root) {
            return Err(GraphError::UnknownNode(self.root));
        }
        let node_cap = self.max_nodes.min(MAX_NODES);
        let edge_cap = self.max_edges.min(MAX_EDGES);
        if node_cap == 0 {
            return Err(GraphError::Limit);
        }
        let mut visited = BTreeSet::from([self.root.clone()]);
        let mut queue = VecDeque::from([(self.root, 0usize)]);
        let mut edges = BTreeSet::new();
        while let Some((node, depth)) = queue.pop_front() {
            if depth >= self.max_depth {
                continue;
            }
            if matches!(self.direction, Direction::Outgoing | Direction::Both) {
                for (rel, target) in graph.outgoing(&node)? {
                    if !self.relations.contains(rel) {
                        continue;
                    }
                    if !visited.contains(target) {
                        if visited.len() >= node_cap {
                            return Err(GraphError::Limit);
                        }
                        visited.insert(target.clone());
                        queue.push_back((target.clone(), depth + 1));
                    }
                    if edges.len() >= edge_cap
                        && !edges.contains(&(node.clone(), *rel, target.clone()))
                    {
                        return Err(GraphError::Limit);
                    }
                    edges.insert((node.clone(), *rel, target.clone()));
                }
            }
            if matches!(self.direction, Direction::Incoming | Direction::Both) {
                for (rel, source) in graph.incoming(&node)? {
                    if !self.relations.contains(rel) {
                        continue;
                    }
                    if !visited.contains(source) {
                        if visited.len() >= node_cap {
                            return Err(GraphError::Limit);
                        }
                        visited.insert(source.clone());
                        queue.push_back((source.clone(), depth + 1));
                    }
                    if edges.len() >= edge_cap
                        && !edges.contains(&(source.clone(), *rel, node.clone()))
                    {
                        return Err(GraphError::Limit);
                    }
                    edges.insert((source.clone(), *rel, node.clone()));
                }
            }
        }
        Ok(GraphView {
            nodes: visited.into_iter().collect(),
            edges: edges.into_iter().collect(),
        })
    }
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
        if self.nodes.len() > self.max_nodes.min(MAX_NODES) {
            return Err(GraphError::Limit);
        }
        let mut edges = Vec::new();
        for from in &self.nodes {
            for (relation, to) in graph.outgoing(from)? {
                if self.nodes.contains(to) && self.relations.contains(relation) {
                    if edges.len() >= self.max_edges.min(MAX_EDGES) {
                        return Err(GraphError::Limit);
                    }
                    edges.push((from.clone(), *relation, to.clone()));
                }
            }
        }
        Ok(GraphView {
            nodes: self.nodes.into_iter().collect(),
            edges,
        })
    }
}
