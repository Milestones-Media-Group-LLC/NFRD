//! Fail-closed validation and proto conversion for `LlmRoutesConfig`.

use super::{
    DataClass, FallbackMode, LlmRoutesConfig, Locality, LocalityPolicy, ModelTier, ProviderSpec,
    RouteConfigError, RouteRule, TransportKind, HARD_MAX_CALLS_PER_TURN, HARD_MAX_OUTPUT_TOKENS,
    MAX_ALLOWED_PROVIDERS, MAX_FIELD_LEN, MAX_FRICTION_THRESHOLD, MAX_MODEL_LEN, MAX_PROVIDERS,
    MAX_PROVIDER_ARGS, MAX_PROVIDER_ENV_KEYS, MAX_ROUTES, MAX_TIMEOUT_MS, MAX_URL_LEN,
    MIN_TIMEOUT_MS, MIN_TOKENS_PER_CALL,
};
use mmg_public_proto::llm::v1 as proto;
use mmg_public_proto::LLM_ROUTES_VERSION;
use std::collections::BTreeSet;

pub(crate) fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

pub(crate) fn looks_like_inline_secret(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.contains("sk-")
        || lower.contains("xai-")
        || lower.contains("aiza")
        || lower.contains("ghp_")
        || lower.contains("github_pat_")
}

fn is_valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (2..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn is_valid_capability(cap: &str) -> bool {
    let bytes = cap.as_bytes();
    (2..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
}

pub(crate) fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn matches_loopback(authority: &str) -> bool {
    if let Some(after) = authority.strip_prefix("[::1]") {
        return after.is_empty() || after.starts_with(':');
    }
    ["localhost", "127.0.0.1"].iter().any(|h| {
        authority
            .strip_prefix(h)
            .is_some_and(|after| after.is_empty() || after.starts_with(':'))
    })
}

fn url_has_bad_shape(url: &str) -> bool {
    url.is_empty()
        || url.len() > MAX_URL_LEN
        || has_control_or_bidi(url)
        || url.chars().any(char::is_whitespace)
        || looks_like_inline_secret(url)
}

fn validate_url(url: &str, locality: Locality) -> Result<(), RouteConfigError> {
    if url_has_bad_shape(url) {
        return Err(RouteConfigError::InvalidUrl(url.to_string()));
    }
    let (rest, is_tls) = if let Some(r) = url.strip_prefix("https://") {
        (r, true)
    } else if let Some(r) = url.strip_prefix("http://") {
        (r, false)
    } else {
        return Err(RouteConfigError::InvalidUrl(url.to_string()));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let bad_auth = authority.is_empty() || authority.contains('@') || authority.starts_with(':');
    let bad_plain = !is_tls && (locality == Locality::Cloud || !matches_loopback(authority));
    if bad_auth || bad_plain {
        return Err(RouteConfigError::InvalidUrl(url.to_string()));
    }
    Ok(())
}

fn check_clean_text(field: &str) -> Result<(), RouteConfigError> {
    if field.len() > MAX_FIELD_LEN || has_control_or_bidi(field) {
        return Err(RouteConfigError::Malformed(
            "invalid control or oversized field".into(),
        ));
    }
    if looks_like_inline_secret(field) {
        return Err(RouteConfigError::SecurityRejected(
            "inline secret token rejected; use api_key_env or pass_env".into(),
        ));
    }
    Ok(())
}

fn is_valid_cli_command(cmd: &str) -> bool {
    !cmd.is_empty()
        && cmd.len() <= MAX_FIELD_LEN
        && !has_control_or_bidi(cmd)
        && !cmd.chars().any(char::is_whitespace)
        && !cmd.contains("..")
        && !cmd.contains([';', '|', '&', '$', '`', '>', '<'])
}

fn has_non_empty(opt: &Option<String>) -> bool {
    opt.as_deref().is_some_and(|s| !s.is_empty())
}

fn validate_cli_provider(p: &ProviderSpec) -> Result<(), RouteConfigError> {
    if has_non_empty(&p.base_url)
        || has_non_empty(&p.api_key_env)
        || has_non_empty(&p.reasoning_effort)
    {
        return Err(RouteConfigError::Malformed(format!(
            "cli provider {} must not set base_url, api_key_env, or reasoning_effort",
            p.id
        )));
    }
    let cmd = p
        .command
        .as_deref()
        .or_else(|| p.vendor.default_command())
        .ok_or_else(|| {
            RouteConfigError::Malformed(format!("cli provider {} requires command", p.id))
        })?;
    if !is_valid_cli_command(cmd) {
        return Err(RouteConfigError::InvalidIdentifier(cmd.to_string()));
    }
    if p.args.len() > MAX_PROVIDER_ARGS || p.pass_env.len() > MAX_PROVIDER_ENV_KEYS {
        return Err(RouteConfigError::InputLimit);
    }
    for arg in &p.args {
        check_clean_text(arg)?;
    }
    for env in &p.pass_env {
        if !is_valid_env_name(env) {
            return Err(RouteConfigError::InvalidIdentifier(env.clone()));
        }
    }
    Ok(())
}

fn is_valid_reasoning_effort(effort: &str) -> bool {
    matches!(
        effort,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh"
    )
}

fn validate_api_provider(p: &ProviderSpec) -> Result<(), RouteConfigError> {
    if has_non_empty(&p.command) || !p.args.is_empty() || !p.pass_env.is_empty() {
        return Err(RouteConfigError::Malformed(format!(
            "api provider {} must not set command, args, or pass_env",
            p.id
        )));
    }
    let url = p.base_url.as_deref().ok_or_else(|| {
        RouteConfigError::Malformed(format!("api provider {} requires base_url", p.id))
    })?;
    validate_url(url, p.locality)?;
    if let Some(key_env) = &p.api_key_env {
        if looks_like_inline_secret(key_env) {
            return Err(RouteConfigError::SecurityRejected(
                "api_key_env must hold an environment variable name, not a secret".into(),
            ));
        }
        if !key_env.is_empty() && !is_valid_env_name(key_env) {
            return Err(RouteConfigError::InvalidIdentifier(key_env.clone()));
        }
    }
    if let Some(effort) = p.reasoning_effort.as_deref() {
        if !is_valid_reasoning_effort(effort) {
            return Err(RouteConfigError::InvalidIdentifier(effort.to_string()));
        }
    }
    Ok(())
}

fn check_provider_secrets(p: &ProviderSpec) -> Result<(), RouteConfigError> {
    for opt in [&p.base_url, &p.api_key_env, &p.command, &p.model] {
        if let Some(val) = opt.as_deref() {
            if looks_like_inline_secret(val) {
                return Err(RouteConfigError::SecurityRejected(
                    "inline secret token rejected; use api_key_env or pass_env".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_mcp_provider(p: &ProviderSpec) -> Result<(), RouteConfigError> {
    let has_other_fields = has_non_empty(&p.command)
        || !p.args.is_empty()
        || !p.pass_env.is_empty()
        || has_non_empty(&p.base_url)
        || has_non_empty(&p.api_key_env)
        || has_non_empty(&p.reasoning_effort);
    if has_other_fields {
        return Err(RouteConfigError::Malformed(format!(
            "mcp-sampling provider {} must not set cli or api transport fields",
            p.id
        )));
    }
    Ok(())
}

fn validate_provider(
    p: &ProviderSpec,
    seen: &mut BTreeSet<String>,
) -> Result<(), RouteConfigError> {
    if !is_valid_id(&p.id) {
        return Err(RouteConfigError::InvalidIdentifier(p.id.clone()));
    }
    if !seen.insert(p.id.clone()) {
        return Err(RouteConfigError::Malformed(format!(
            "duplicate provider {}",
            p.id
        )));
    }
    check_provider_secrets(p)?;
    if p.timeout_ms
        .is_some_and(|t| !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&t))
        || p.max_output_tokens
            .is_some_and(|m| !(MIN_TOKENS_PER_CALL..=HARD_MAX_OUTPUT_TOKENS).contains(&m))
    {
        return Err(RouteConfigError::InputLimit);
    }
    if let Some(model) = &p.model {
        check_clean_text(model)?;
        if model.len() > MAX_MODEL_LEN {
            return Err(RouteConfigError::InputLimit);
        }
    }
    match p.transport {
        TransportKind::Cli => validate_cli_provider(p),
        TransportKind::Api => validate_api_provider(p),
        TransportKind::McpSampling => validate_mcp_provider(p),
    }
}

fn is_valid_budget(b: &super::CircuitBreakerPolicy) -> bool {
    (MIN_TOKENS_PER_CALL..=HARD_MAX_OUTPUT_TOKENS).contains(&b.max_tokens_per_call)
        && (1..=HARD_MAX_CALLS_PER_TURN).contains(&b.max_calls_per_turn)
        && b.max_spend_ratio_bps <= 10_000
        && (1..=MAX_FRICTION_THRESHOLD).contains(&b.friction_session_threshold)
}

fn validate_route(
    r: &RouteRule,
    provider_ids: &BTreeSet<String>,
    seen: &mut BTreeSet<(String, String)>,
) -> Result<(), RouteConfigError> {
    if !is_valid_id(&r.service) {
        return Err(RouteConfigError::InvalidIdentifier(r.service.clone()));
    }
    if !is_valid_capability(&r.capability) {
        return Err(RouteConfigError::InvalidIdentifier(r.capability.clone()));
    }
    if !seen.insert((r.service.clone(), r.capability.clone())) {
        return Err(RouteConfigError::Malformed(format!(
            "duplicate route {}:{}",
            r.service, r.capability
        )));
    }
    if !is_valid_budget(&r.budget) || r.allowed_providers.len() > MAX_ALLOWED_PROVIDERS {
        return Err(RouteConfigError::InputLimit);
    }
    for pid in &r.allowed_providers {
        if !provider_ids.contains(pid) {
            return Err(RouteConfigError::UnknownProvider {
                route: format!("{}:{}", r.service, r.capability),
                provider: pid.clone(),
            });
        }
    }
    Ok(())
}

impl LlmRoutesConfig {
    pub fn validate(&self) -> Result<(), RouteConfigError> {
        if self.routes_version != LLM_ROUTES_VERSION {
            return Err(RouteConfigError::Malformed(format!(
                "unsupported routes_version {}; expected {LLM_ROUTES_VERSION}",
                self.routes_version
            )));
        }
        if self.providers.len() > MAX_PROVIDERS || self.routes.len() > MAX_ROUTES {
            return Err(RouteConfigError::InputLimit);
        }
        let mut provider_ids = BTreeSet::new();
        for p in &self.providers {
            validate_provider(p, &mut provider_ids)?;
        }
        let mut route_keys = BTreeSet::new();
        for r in &self.routes {
            validate_route(r, &provider_ids, &mut route_keys)?;
        }
        Ok(())
    }

    pub fn to_proto(&self) -> proto::LlmRoutesConfig {
        proto::LlmRoutesConfig {
            routes_version: self.routes_version,
            providers: self.providers.iter().map(provider_to_proto).collect(),
            routes: self.routes.iter().map(route_to_proto).collect(),
        }
    }
}

fn provider_to_proto(p: &ProviderSpec) -> proto::ProviderSpec {
    proto::ProviderSpec {
        id: p.id.clone(),
        vendor: p.vendor.to_proto() as i32,
        locality: p.locality.to_proto() as i32,
        transport: p.transport.to_proto() as i32,
        tier: match p.tier {
            ModelTier::Nano => proto::ModelTier::Nano,
            ModelTier::Fast => proto::ModelTier::Fast,
            ModelTier::Reasoning => proto::ModelTier::Reasoning,
        } as i32,
        max_classification: match p.max_classification {
            DataClass::Public => proto::DataClass::Public,
            DataClass::Internal => proto::DataClass::Internal,
            DataClass::Restricted => proto::DataClass::Restricted,
        } as i32,
        command: p.command.clone().unwrap_or_default(),
        args: p.args.clone(),
        pass_env: p.pass_env.clone(),
        base_url: p.base_url.clone().unwrap_or_default(),
        api_key_env: p.api_key_env.clone().unwrap_or_default(),
        model: p.model.clone().unwrap_or_default(),
        timeout_ms: p.timeout_ms.unwrap_or(0),
        max_output_tokens: p.max_output_tokens.unwrap_or(0),
    }
}

fn route_to_proto(r: &RouteRule) -> proto::RouteRule {
    proto::RouteRule {
        service: r.service.clone(),
        capability: r.capability.clone(),
        enabled: r.enabled,
        locality_policy: match r.locality_policy {
            LocalityPolicy::LocalOnly => proto::LocalityPolicy::LocalOnly,
            LocalityPolicy::LocalFirst => proto::LocalityPolicy::LocalFirst,
            LocalityPolicy::CloudAllowed => proto::LocalityPolicy::CloudAllowed,
        } as i32,
        fallback_mode: match r.fallback_mode {
            FallbackMode::Off => proto::FallbackMode::Off,
            FallbackMode::DossierOnly => proto::FallbackMode::DossierOnly,
        } as i32,
        allowed_providers: r.allowed_providers.clone(),
        budget: Some(proto::CircuitBreakerPolicy {
            max_tokens_per_call: r.budget.max_tokens_per_call,
            max_calls_per_turn: r.budget.max_calls_per_turn,
            max_spend_ratio_bps: r.budget.max_spend_ratio_bps,
            friction_session_threshold: r.budget.friction_session_threshold,
        }),
    }
}
