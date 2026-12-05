//! Bounded, deterministic graph algorithms shared by typed graph projections.
//! A graph stores relations, not authority. Callers own provenance and trust.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub mod strategy;
pub mod extract;

pub const MAX_NODES: usize = 4096;
pub const MAX_EDGES: usize = 32768;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GraphError<K> {
    DuplicateNode(K),
    UnknownNode(K),
    Cycle(K),
    Limit,
}

#[derive(Clone, Debug)]
pub struct Graph<K, R> {
    outgoing: BTreeMap<K, BTreeSet<(R, K)>>,
    edges: usize,
}

impl<K: Ord + Clone, R: Ord + Copy> Graph<K, R> {
    pub fn new(nodes: impl IntoIterator<Item = K>) -> Result<Self, GraphError<K>> {
        let mut outgoing = BTreeMap::new();
        for node in nodes {
            if outgoing.contains_key(&node) { return Err(GraphError::DuplicateNode(node)); }
            if outgoing.len() == MAX_NODES { return Err(GraphError::Limit); }
            outgoing.insert(node, BTreeSet::new());
        }
        Ok(Self { outgoing, edges: 0 })
    }

    pub fn add_edge(&mut self, from: K, relation: R, to: K) -> Result<(), GraphError<K>> {
        if !self.outgoing.contains_key(&to) { return Err(GraphError::UnknownNode(to)); }
        let links = self.outgoing.get_mut(&from).ok_or(GraphError::UnknownNode(from))?;
        if links.contains(&(relation, to.clone())) { return Ok(()); }
        if self.edges == MAX_EDGES { return Err(GraphError::Limit); }
        links.insert((relation, to));
        self.edges += 1;
        Ok(())
    }

    pub fn outgoing(&self, from: &K) -> Result<impl Iterator<Item = &(R, K)>, GraphError<K>> {
        Ok(self.outgoing.get(from).ok_or_else(|| GraphError::UnknownNode(from.clone()))?.iter())
    }

    /// Iterative postorder closure: dependencies first; only the requested relation.
    /// Cycles in this relation fail closed; unrelated cycles are legal.
    pub fn dependency_order(&self, roots: impl IntoIterator<Item = K>, relation: R) -> Result<Vec<K>, GraphError<K>> {
        let roots: BTreeSet<_> = roots.into_iter().collect();
        let mut active = BTreeSet::new();
        let mut done = BTreeSet::new();
        let mut result = Vec::new();
        for root in roots {
            let mut stack = vec![(root, false)];
            while let Some((node, exiting)) = stack.pop() {
                if exiting {
                    active.remove(&node);
                    done.insert(node.clone());
                    result.push(node);
                    continue;
                }
                if done.contains(&node) { continue; }
                if !active.insert(node.clone()) { return Err(GraphError::Cycle(node)); }
                let links = self.outgoing.get(&node).ok_or_else(|| GraphError::UnknownNode(node.clone()))?;
                stack.push((node, true));
                for (_, target) in links.iter().rev().filter(|(r, _)| *r == relation) {
                    stack.push((target.clone(), false));
                }
            }
        }
        Ok(result)
    }

    /// Shortest relation-specific path, stable tie-breaking, bounded by graph size.
    /// A missing path is not evidence that an extractor captured every edge.
    pub fn path(&self, from: &K, to: &K, relation: R) -> Result<Option<Vec<K>>, GraphError<K>> {
        for key in [from, to] {
            if !self.outgoing.contains_key(key) { return Err(GraphError::UnknownNode(key.clone())); }
        }
        let mut queue = VecDeque::from([from.clone()]);
        let mut parents = BTreeMap::from([(from.clone(), None)]);
        while let Some(node) = queue.pop_front() {
            if &node == to {
                let mut path = vec![node.clone()];
                let mut current = node;
                while let Some(Some(parent)) = parents.get(&current) {
                    current = parent.clone();
                    path.push(current.clone());
                }
                path.reverse();
                return Ok(Some(path));
            }
            for (_, target) in self.outgoing[&node].iter().filter(|(r, _)| *r == relation) {
                if !parents.contains_key(target) {
                    parents.insert(target.clone(), Some(node.clone()));
                    queue.push_back(target.clone());
                }
            }
        }
        Ok(None)
    }
}
