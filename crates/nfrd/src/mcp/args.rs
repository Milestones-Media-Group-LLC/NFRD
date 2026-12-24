use crate::cli_types::{
    Encoding, GraphKind, LinkDirection, ProjectionLevel, ScanEncoding, ScanKind,
};
use rmcp::schemars;
use serde::Deserialize;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct PrimeArgs {
    pub(super) budget: Option<usize>,
    pub(super) max_tokens: Option<usize>,
    pub(super) tier: Option<ProjectionLevel>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct SearchArgs {
    pub(super) query: String,
    pub(super) limit: Option<usize>,
    pub(super) budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct LinksArgs {
    pub(super) id: String,
    pub(super) mode: Option<LinkDirection>,
    pub(super) budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct GetArgs {
    pub(super) id: String,
    pub(super) section: Option<String>,
    pub(super) format: Option<Encoding>,
    pub(super) budget: Option<usize>,
    pub(super) max_tokens: Option<usize>,
    pub(super) tier: Option<ProjectionLevel>,
    pub(super) force: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ResolveArgs {
    pub(super) ids: Vec<String>,
    pub(super) format: Option<Encoding>,
    pub(super) budget: Option<usize>,
    pub(super) max_tokens: Option<usize>,
    pub(super) tier: Option<ProjectionLevel>,
    pub(super) force: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct RunArgs {
    pub(super) id: String,
    pub(super) input: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ScanArgs {
    pub(super) text: String,
    pub(super) target: Option<ScanKind>,
    pub(super) format: Option<ScanEncoding>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ExtractArgs {
    pub(super) kind: GraphKind,
    pub(super) text: String,
    pub(super) budget: Option<usize>,
}
