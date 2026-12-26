//! Concrete `LlmRouter` dispatching across discriminated `DriverBackend` variants
//! (zero single-method traits).

use crate::config::{FallbackMode, ProviderSpec, TransportKind};
use crate::policy::{
    AssistCircuitBreaker, AssistOutcome, AssistRequest, RouteDenyReason, RouteDirectory,
};
use std::fmt;
use std::sync::Mutex;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverResult {
    pub raw_json: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouterError {
    Timeout,
    ResponseLimit,
    DriverFailed(String),
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("llm driver timed out"),
            Self::ResponseLimit => f.write_str("llm driver response exceeded byte limit"),
            Self::DriverFailed(msg) => write!(f, "llm driver failed: {msg}"),
        }
    }
}

impl std::error::Error for RouterError {}

/// Concrete transport dispatch enum (no trait object overhead).
pub enum DriverBackend {
    Disabled,
    Live,
    #[allow(clippy::type_complexity)]
    Custom(
        Box<
            dyn Fn(&ProviderSpec, &AssistRequest<'_>) -> Result<DriverResult, RouterError>
                + Send
                + Sync,
        >,
    ),
}

pub struct LlmRouter {
    directory: RouteDirectory,
    breaker: Mutex<AssistCircuitBreaker>,
    backend: DriverBackend,
}

impl LlmRouter {
    pub fn new(directory: RouteDirectory, backend: DriverBackend) -> Self {
        Self {
            directory,
            breaker: Mutex::new(AssistCircuitBreaker::default()),
            backend,
        }
    }

    pub fn set_session_tokens(&self, tokens: u64) {
        let mut guard = self.breaker.lock().unwrap_or_else(|p| p.into_inner());
        guard.session_tokens_observed = tokens;
    }

    pub fn reset_turn(&self) {
        let mut guard = self.breaker.lock().unwrap_or_else(|p| p.into_inner());
        guard.reset_turn();
    }

    pub fn invoke(&self, req: &AssistRequest<'_>) -> Result<AssistOutcome, RouterError> {
        let resolved =
            match self
                .directory
                .resolve_candidates(req.service, req.capability, req.classification)
            {
                Ok(Some(r)) => r,
                Ok(None) => return Ok(AssistOutcome::Disabled),
                Err(reason) => return Ok(AssistOutcome::Denied(reason)),
            };

        let prompt = crate::policy::system_prompt_for_schema(req.output_schema_id);
        let est_input = crate::policy::estimate_tokens_upper(&prompt)
            .saturating_add(crate::policy::estimate_tokens_upper(req.dossier_json));
        let check = self
            .breaker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .check(&resolved.budget, est_input, req.max_output_tokens);
        if let Err(budget_reason) = check {
            return Ok(fallback_outcome(
                resolved.fallback_mode,
                req.dossier_json,
                AssistOutcome::Denied(RouteDenyReason::Budget(budget_reason)),
            ));
        }

        if matches!(self.backend, DriverBackend::Disabled) {
            return Ok(fallback_outcome(
                resolved.fallback_mode,
                req.dossier_json,
                AssistOutcome::Disabled,
            ));
        }

        self.dispatch_candidates(&resolved.candidates, resolved.fallback_mode, req)
    }

    fn dispatch_candidates(
        &self,
        candidates: &[ProviderSpec],
        fallback_mode: FallbackMode,
        req: &AssistRequest<'_>,
    ) -> Result<AssistOutcome, RouterError> {
        let mut last_err = None;
        for provider in candidates {
            match self.call_provider(provider, req) {
                Ok(res) => {
                    self.breaker
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .record(res.input_tokens, res.output_tokens);
                    return Ok(AssistOutcome::Assisted {
                        provider_id: provider.id.clone(),
                        raw_json: res.raw_json,
                        input_tokens: res.input_tokens,
                        output_tokens: res.output_tokens,
                    });
                }
                Err(err) => last_err = Some(err),
            }
        }
        match fallback_mode {
            FallbackMode::DossierOnly => {
                Ok(AssistOutcome::DossierOnly(req.dossier_json.to_string()))
            }
            FallbackMode::Off => Err(last_err
                .unwrap_or_else(|| RouterError::DriverFailed("no_provider_succeeded".into()))),
        }
    }

    fn call_provider(
        &self,
        provider: &ProviderSpec,
        req: &AssistRequest<'_>,
    ) -> Result<DriverResult, RouterError> {
        match &self.backend {
            DriverBackend::Disabled => Err(RouterError::DriverFailed("disabled".into())),
            DriverBackend::Custom(func) => func(provider, req),
            DriverBackend::Live => match provider.transport {
                #[cfg(feature = "driver-cli")]
                TransportKind::Cli => crate::cli_driver::invoke_cli(provider, req),
                #[cfg(feature = "driver-api")]
                TransportKind::Api => crate::api_driver::invoke_api(provider, req),
                TransportKind::McpSampling => Err(RouterError::DriverFailed(
                    "mcp_sampling_host_required".into(),
                )),
                #[allow(unreachable_patterns)]
                _ => Err(RouterError::DriverFailed("driver_feature_disabled".into())),
            },
        }
    }
}

fn fallback_outcome(
    mode: FallbackMode,
    dossier_json: &str,
    default_outcome: AssistOutcome,
) -> AssistOutcome {
    match mode {
        FallbackMode::DossierOnly => AssistOutcome::DossierOnly(dossier_json.to_string()),
        FallbackMode::Off => default_outcome,
    }
}
