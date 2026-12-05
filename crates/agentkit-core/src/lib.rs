//! Pure, transport-independent context and capability resolution.
#![forbid(unsafe_code)]

mod catalog;
pub mod graph;
mod registry;
mod render;
pub mod security;

pub use catalog::{Capability, Content, Feature, Link, Relation, Section, Skill, builtin};
pub use registry::{Error, Query, Registry, Request, Resolved};
pub use render::{Format, get, index, prime, render};
