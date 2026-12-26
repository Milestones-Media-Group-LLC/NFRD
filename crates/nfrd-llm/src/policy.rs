//! Pure route resolution and ROI spend circuit breaker (`zero IO`).

use crate::config::{
    CircuitBreakerPolicy, DataClass, FallbackMode, LlmRoutesConfig, Locality, LocalityPolicy,
    ProviderSpec, RouteRule,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct AssistRequest<'a> {
    pub service: &'a str,
    pub capability: &'a str,
    pub classification: DataClass,
    pub dossier_json: &'a str,
    pub output_schema_id: &'a str,
    pub max_output_tokens: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CircuitDenyReason {
    TokenCapExceeded,
    TurnCallCapExceeded,
    SpendRatioExceeded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteDenyReason {
    UnlistedCapability,
    NoEligibleProvider,
    Budget(CircuitDenyReason),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssistOutcome {
    Disabled,
    Denied(RouteDenyReason),
    DossierOnly(String),
    Assisted {
        provider_id: String,
        raw_json: String,
        input_tokens: u64,
        output_tokens: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedRoute {
    pub fallback_mode: FallbackMode,
    pub budget: CircuitBreakerPolicy,
    pub candidates: Vec<ProviderSpec>,
}

#[derive(Clone, Debug)]
pub struct RouteDirectory {
    providers: BTreeMap<String, ProviderSpec>,
    routes: BTreeMap<(String, String), RouteRule>,
}

impl RouteDirectory {
    pub fn from_config(cfg: &LlmRoutesConfig) -> Result<Self, crate::config::RouteConfigError> {
        cfg.validate()?;
        let providers = cfg
            .providers
            .iter()
            .map(|p| (p.id.clone(), p.clone()))
            .collect();
        let routes = cfg
            .routes
            .iter()
            .map(|r| ((r.service.clone(), r.capability.clone()), r.clone()))
            .collect();
        Ok(Self { providers, routes })
    }

    pub fn route_budget(&self, service: &str, capability: &str) -> Option<CircuitBreakerPolicy> {
        self.routes
            .get(&(service.to_string(), capability.to_string()))
            .map(|r| r.budget)
    }

    pub fn route_fallback_mode(&self, service: &str, capability: &str) -> Option<FallbackMode> {
        self.routes
            .get(&(service.to_string(), capability.to_string()))
            .map(|r| r.fallback_mode)
    }

    pub fn resolve_candidates(
        &self,
        service: &str,
        capability: &str,
        classification: DataClass,
    ) -> Result<Option<ResolvedRoute>, RouteDenyReason> {
        let key = (service.to_string(), capability.to_string());
        let Some(rule) = self.routes.get(&key) else {
            return Err(RouteDenyReason::UnlistedCapability);
        };
        if !rule.enabled {
            return Ok(None);
        }
        let mut eligible: Vec<ProviderSpec> = rule
            .allowed_providers
            .iter()
            .filter_map(|id| self.providers.get(id))
            .filter(|p| classification <= p.max_classification)
            .filter(|p| match rule.locality_policy {
                LocalityPolicy::LocalOnly => p.locality == Locality::Local,
                LocalityPolicy::LocalFirst | LocalityPolicy::CloudAllowed => true,
            })
            .cloned()
            .collect();
        if rule.locality_policy == LocalityPolicy::LocalFirst {
            eligible.sort_by_key(|p| match p.locality {
                Locality::Local => 0u8,
                Locality::Cloud => 1u8,
            });
        }
        if eligible.is_empty() {
            return Err(RouteDenyReason::NoEligibleProvider);
        }
        Ok(Some(ResolvedRoute {
            fallback_mode: rule.fallback_mode,
            budget: rule.budget,
            candidates: eligible,
        }))
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AssistCircuitBreaker {
    pub assist_tokens_spent: u64,
    pub calls_this_turn: u32,
    pub session_tokens_observed: u64,
}

impl AssistCircuitBreaker {
    pub fn reset_turn(&mut self) {
        self.calls_this_turn = 0;
    }

    pub fn check(
        &self,
        policy: &CircuitBreakerPolicy,
        estimated_input_tokens: usize,
        requested_output_tokens: usize,
    ) -> Result<(), CircuitDenyReason> {
        if requested_output_tokens == 0
            || requested_output_tokens > policy.max_tokens_per_call as usize
        {
            return Err(CircuitDenyReason::TokenCapExceeded);
        }
        if self.calls_this_turn >= policy.max_calls_per_turn {
            return Err(CircuitDenyReason::TurnCallCapExceeded);
        }
        if policy.max_spend_ratio_bps == 0 {
            return Err(CircuitDenyReason::SpendRatioExceeded);
        }
        if self.session_tokens_observed > 0 {
            let call_est =
                (estimated_input_tokens as u64).saturating_add(requested_output_tokens as u64);
            let projected = self.assist_tokens_spent.saturating_add(call_est);
            let lhs = u128::from(projected) * 10_000;
            let rhs =
                u128::from(self.session_tokens_observed) * u128::from(policy.max_spend_ratio_bps);
            if lhs > rhs {
                return Err(CircuitDenyReason::SpendRatioExceeded);
            }
        }
        Ok(())
    }

    pub fn record(&mut self, input_tokens: u64, output_tokens: u64) {
        self.calls_this_turn = self.calls_this_turn.saturating_add(1);
        self.assist_tokens_spent = self
            .assist_tokens_spent
            .saturating_add(input_tokens)
            .saturating_add(output_tokens);
    }
}

/// Conservative offline token upper bound (`>= ceil(bytes / 4)`) matching `nfrd-core::estimate_tokens`.
pub(crate) fn estimate_tokens_upper(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut tokens = 0usize;
    let mut in_word = false;
    for c in text.chars() {
        if c.is_alphanumeric() || c == '_' {
            if !in_word {
                tokens += 1;
                in_word = true;
            }
        } else {
            in_word = false;
            if !c.is_whitespace() {
                tokens += 1;
            }
        }
    }
    tokens.max(text.len().div_ceil(4))
}

/// Compact, schema-aware system instruction shared by API/CLI drivers and router spend accounting.
pub(crate) fn system_prompt_for_schema(schema_id: &str) -> String {
    if schema_id == "urn:nfrd:schema:v1:memory" {
        return "Distill recurring failed commands and observed recovery_pairs from the user JSON into concise durable workspace memory proposals. Respond strictly with a single JSON object matching {\"entries\":[{\"id\":\"lowercase-slug\",\"kind\":\"fact|gotcha|invariant|workflow\",\"summary\":\"short factual note\",\"command_hint\":\"optional exact command from dossier\"}]}. Prefer observed recovered_command values for command_hint; never invent commands absent from the dossier (omit command_hint if no recovery command was observed). Do not include other top-level keys or echo the dossier. Return {\"entries\":[]} only if there are no recurring failures.".to_string();
    }
    format!("Respond strictly with JSON matching schema {schema_id}.")
}
