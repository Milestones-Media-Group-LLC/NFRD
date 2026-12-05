//! Shared bounded, deterministic graph kernel re-exported from `lattice-graph`,
//! plus AgentKit's trust-scoped extraction and workspace adapters.
//! A graph stores relations, not authority. Callers own provenance and trust.
pub use lattice_graph::kernel::{Graph, GraphError, Limits, MAX_EDGES, MAX_NODES, strategy};

pub mod extract;
pub mod workspace;
