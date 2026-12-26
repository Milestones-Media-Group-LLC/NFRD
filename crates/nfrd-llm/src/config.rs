//! Secret-free unified LLM routing directory types and TOML loader.

mod validate;

use mmg_public_proto::llm::v1 as proto;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_ROUTE_CONFIG_BYTES: usize = 32 * 1024;
pub const MAX_PROVIDERS: usize = 32;
pub const MAX_ROUTES: usize = 64;
pub const MAX_PROVIDER_ARGS: usize = 32;
pub const MAX_PROVIDER_ENV_KEYS: usize = 32;
pub const MAX_FIELD_LEN: usize = 256;
pub const MAX_MODEL_LEN: usize = 128;
pub const MAX_ALLOWED_PROVIDERS: usize = 16;
pub const MAX_URL_LEN: usize = 1024;
pub const MIN_TIMEOUT_MS: u32 = 100;
pub const MAX_TIMEOUT_MS: u32 = 120_000;
pub const MIN_TOKENS_PER_CALL: u32 = 16;
pub const HARD_MAX_OUTPUT_TOKENS: u32 = 4096;
pub const HARD_MAX_CALLS_PER_TURN: u32 = 8;
pub const MAX_FRICTION_THRESHOLD: u32 = 100;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteConfigError {
    InputLimit,
    Malformed(String),
    InvalidIdentifier(String),
    SecurityRejected(String),
    InvalidUrl(String),
    UnknownProvider { route: String, provider: String },
}

impl fmt::Display for RouteConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputLimit => f.write_str("llm routes config limit exceeded"),
            Self::Malformed(msg) => write!(f, "malformed llm routes config: {msg}"),
            Self::InvalidIdentifier(id) => write!(f, "invalid identifier: {id}"),
            Self::SecurityRejected(msg) => write!(f, "llm routes security check failed: {msg}"),
            Self::InvalidUrl(url) => write!(f, "invalid provider url: {url}"),
            Self::UnknownProvider { route, provider } => {
                write!(f, "route {route} references unknown provider {provider}")
            }
        }
    }
}

impl std::error::Error for RouteConfigError {}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum VendorKind {
    #[default]
    Antigravity,
    Grok,
    #[serde(rename = "openai", alias = "open-ai")]
    OpenAi,
    Junie,
    LocalOpenaiCompat,
    McpHost,
}

impl VendorKind {
    pub const fn to_proto(self) -> proto::VendorKind {
        match self {
            Self::Antigravity => proto::VendorKind::Antigravity,
            Self::Grok => proto::VendorKind::Grok,
            Self::OpenAi => proto::VendorKind::OpenAi,
            Self::Junie => proto::VendorKind::Junie,
            Self::LocalOpenaiCompat => proto::VendorKind::LocalOpenaiCompat,
            Self::McpHost => proto::VendorKind::McpHost,
        }
    }

    pub const fn default_command(self) -> Option<&'static str> {
        match self {
            Self::Antigravity => Some("agy"),
            Self::Junie => Some("junie"),
            Self::Grok => Some("grok"),
            Self::OpenAi => Some("codex"),
            Self::LocalOpenaiCompat | Self::McpHost => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum Locality {
    #[default]
    Local,
    Cloud,
}

impl Locality {
    pub const fn to_proto(self) -> proto::Locality {
        match self {
            Self::Local => proto::Locality::Local,
            Self::Cloud => proto::Locality::Cloud,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum TransportKind {
    #[default]
    Cli,
    Api,
    McpSampling,
}

impl TransportKind {
    pub const fn to_proto(self) -> proto::TransportKind {
        match self {
            Self::Cli => proto::TransportKind::Cli,
            Self::Api => proto::TransportKind::Api,
            Self::McpSampling => proto::TransportKind::McpSampling,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum ModelTier {
    Nano,
    #[default]
    Fast,
    Reasoning,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum DataClass {
    Public,
    #[default]
    Internal,
    Restricted,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum LocalityPolicy {
    LocalOnly,
    #[default]
    LocalFirst,
    CloudAllowed,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum FallbackMode {
    Off,
    #[default]
    DossierOnly,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProviderSpec {
    pub id: String,
    pub vendor: VendorKind,
    pub locality: Locality,
    pub transport: TransportKind,
    #[serde(default)]
    pub tier: ModelTier,
    #[serde(default)]
    pub max_classification: DataClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerPolicy {
    #[serde(default = "default_tokens_per_call")]
    pub max_tokens_per_call: u32,
    #[serde(default = "default_calls_per_turn")]
    pub max_calls_per_turn: u32,
    #[serde(default = "default_spend_ratio_bps")]
    pub max_spend_ratio_bps: u32,
    #[serde(default = "default_friction_threshold")]
    pub friction_session_threshold: u32,
}

const fn default_tokens_per_call() -> u32 {
    1024
}
const fn default_calls_per_turn() -> u32 {
    1
}
const fn default_spend_ratio_bps() -> u32 {
    500
}
const fn default_friction_threshold() -> u32 {
    3
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self {
            max_tokens_per_call: default_tokens_per_call(),
            max_calls_per_turn: default_calls_per_turn(),
            max_spend_ratio_bps: default_spend_ratio_bps(),
            friction_session_threshold: default_friction_threshold(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RouteRule {
    pub service: String,
    pub capability: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub locality_policy: LocalityPolicy,
    #[serde(default)]
    pub fallback_mode: FallbackMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_providers: Vec<String>,
    #[serde(default)]
    pub budget: CircuitBreakerPolicy,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LlmRoutesConfig {
    pub routes_version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<ProviderSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteRule>,
}

impl LlmRoutesConfig {
    pub fn parse_toml(raw: &str) -> Result<Self, RouteConfigError> {
        if raw.len() > MAX_ROUTE_CONFIG_BYTES {
            return Err(RouteConfigError::InputLimit);
        }
        let cfg: Self =
            toml::from_str(raw).map_err(|e| RouteConfigError::Malformed(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }
}
