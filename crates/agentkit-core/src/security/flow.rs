//! Graph-based security analysis of modeled data flow, not a certification of safety.
//! Only trusted analyzer adapters may supply facts to an admission decision.
use crate::graph::{
    Graph, GraphError,
    strategy::{ShortestPath, Strategy},
};

const MAX_ENDPOINTS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FlowRelation {
    DataFlow,
    Calls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    Partial,
    CompleteForModeledScope,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FlowReport {
    pub coverage: Coverage,
    /// Each path is a potential source-to-sink flow in the modeled graph.
    pub paths: Vec<Vec<u32>>,
}

/// Calls are not data flow. Do not infer taint merely from a call relationship.
/// No finding does not certify safety, even for a complete model.
pub fn secret_to_network(
    graph: &Graph<u32, FlowRelation>,
    sources: &[u32],
    sinks: &[u32],
    coverage: Coverage,
) -> Result<FlowReport, GraphError<u32>> {
    if sources.len() > MAX_ENDPOINTS || sinks.len() > MAX_ENDPOINTS {
        return Err(GraphError::Limit);
    }
    let sources: std::collections::BTreeSet<_> = sources.iter().copied().collect();
    let sinks: std::collections::BTreeSet<_> = sinks.iter().copied().collect();
    for id in sources.iter().chain(sinks.iter()) {
        let _ = graph.outgoing(id)?;
    }
    let mut paths = Vec::new();
    let mut path_nodes = 0usize;
    for source in &sources {
        for sink in &sinks {
            if let Some(path) = (ShortestPath {
                from: *source,
                to: *sink,
                relation: FlowRelation::DataFlow,
            })
            .execute(graph)?
            {
                path_nodes += path.len();
                if path_nodes > crate::graph::MAX_EDGES {
                    return Err(GraphError::Limit);
                }
                paths.push(path);
            }
        }
    }
    Ok(FlowReport { coverage, paths })
}
