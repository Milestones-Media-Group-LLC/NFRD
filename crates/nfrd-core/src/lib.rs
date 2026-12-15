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
mod upstreams;
#[cfg(feature = "package")]
pub mod workspace_config;

pub use catalog::{
    Capability, Content, Feature, Link, Provenance, Relation, Section, Skill, builtin,
};
pub use economy::{
    HydrationHit, HydrationLedger, LedgerStats, ProjectedOutput, ProjectionReport, ProjectionTier,
    PruningPolicy, TokenBudget, WorkspaceFact, estimate_tokens,
};
pub use ignore::{IgnoreError, IgnoreRules};
pub use registry::{Error, LinkMode, Query, Registry, Request, Resolved};
pub use render::{
    Format, bounded_index, get, get_projected, index, prime, prime_projected, render,
    render_projected,
};
