//! Pure, transport-independent context and capability resolution.
#![forbid(unsafe_code)]

mod catalog;
pub mod economy;
pub mod graph;
pub mod hash;
#[cfg(feature = "package")]
pub mod history;
pub mod ignore;
#[cfg(feature = "package")]
pub mod index;
#[cfg(feature = "package")]
pub mod junie;
#[cfg(feature = "package")]
pub mod memory;
#[cfg(feature = "package")]
pub mod package;
#[cfg(feature = "package")]
pub mod registries;
mod registry;
mod render;
#[cfg(feature = "package")]
pub mod schema;
pub mod security;
#[cfg(feature = "package")]
pub mod semver;
pub mod skills;
#[cfg(feature = "package")]
pub mod solver;
#[cfg(feature = "package")]
pub mod stamp;
#[cfg(feature = "package")]
pub mod trace;
#[cfg(feature = "package")]
pub mod upstream_catalog;
pub mod upstreams;
#[cfg(feature = "package")]
pub mod ux_config;
#[cfg(feature = "package")]
pub mod workspace_config;

pub use catalog::{
    Capability, Content, Feature, Link, Provenance, Relation, Section, Skill, builtin,
};
pub use economy::{
    FailureLoopTracker, HydrationHit, HydrationLedger, LedgerStats, LoopWarning,
    MAX_FAILURE_BUCKETS, ProjectedOutput, ProjectionReport, ProjectionTier, PruningPolicy,
    TokenBudget, WorkspaceFact, append_projection_meter, append_search_meter, estimate_tokens,
};
pub use ignore::{IgnoreError, IgnoreRules};
pub use registry::{Error, LinkMode, Query, Registry, Request, Resolved};
pub use render::{
    Format, bounded_index, bounded_index_with_stats, get, get_projected, get_projected_with_stats,
    index, prime, prime_projected, prime_projected_with_stats, render, render_nodes_at_tier,
    render_projected, render_projected_with_stats,
};
