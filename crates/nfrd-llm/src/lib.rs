//! Unified secret-free LLM routing directory, ROI circuit breaker, and thin
//! opt-in CLI/API drivers backed by `mmg-public-proto`.
#![forbid(unsafe_code)]

#[cfg(feature = "driver-api")]
pub mod api_driver;
#[cfg(feature = "driver-cli")]
pub mod cli_driver;
pub mod config;
pub mod policy;
pub mod router;

pub use config::{
    CircuitBreakerPolicy, DataClass, FallbackMode, LlmRoutesConfig, Locality, LocalityPolicy,
    ModelTier, ProviderSpec, RouteConfigError, RouteRule, TransportKind, VendorKind, MAX_PROVIDERS,
    MAX_ROUTES, MAX_ROUTE_CONFIG_BYTES,
};
pub use policy::{
    AssistCircuitBreaker, AssistOutcome, AssistRequest, CircuitDenyReason, ResolvedRoute,
    RouteDenyReason, RouteDirectory,
};
pub use router::{DriverBackend, DriverResult, LlmRouter, RouterError};
