use nfrd_llm::config::{
    CircuitBreakerPolicy, DataClass, FallbackMode, LlmRoutesConfig, Locality, LocalityPolicy,
    ModelTier, ProviderSpec, RouteConfigError, RouteRule, TransportKind, VendorKind,
};
use nfrd_llm::policy::{
    AssistOutcome, AssistRequest, CircuitDenyReason, RouteDenyReason, RouteDirectory,
};
use nfrd_llm::router::{DriverBackend, DriverResult, LlmRouter};

fn sample_toml() -> &'static str {
    r#"
routes_version = 1

[[providers]]
id = "local-ollama"
vendor = "local-openai-compat"
locality = "local"
transport = "api"
tier = "nano"
max_classification = "restricted"
base_url = "http://127.0.0.1:11434/v1"
model = "qwen3:8b"

[[providers]]
id = "antigravity-cli"
vendor = "antigravity"
locality = "cloud"
transport = "cli"
tier = "fast"
max_classification = "internal"
command = "agy"

[[providers]]
id = "junie-cli"
vendor = "junie"
locality = "cloud"
transport = "cli"
tier = "fast"
max_classification = "internal"
command = "junie"

[[providers]]
id = "grok-fast-api"
vendor = "grok"
locality = "cloud"
transport = "api"
tier = "fast"
max_classification = "internal"
base_url = "https://api.x.ai/v1"
api_key_env = "XAI_API_KEY"
model = "grok-4-fast"

[[providers]]
id = "openai-mini-api"
vendor = "openai"
locality = "cloud"
transport = "api"
tier = "fast"
max_classification = "internal"
base_url = "https://api.openai.com/v1"
api_key_env = "OPENAI_API_KEY"
model = "gpt-5-mini"

[[routes]]
service = "nfrd"
capability = "nfrd.fact_distill"
enabled = true
locality_policy = "local-first"
fallback_mode = "dossier-only"
allowed_providers = ["grok-fast-api", "local-ollama", "antigravity-cli", "junie-cli", "openai-mini-api"]

[routes.budget]
max_tokens_per_call = 512
max_calls_per_turn = 1
max_spend_ratio_bps = 500
friction_session_threshold = 2

[[routes]]
service = "nfrd"
capability = "nfrd.loop_redirect"
enabled = false
locality_policy = "local-only"
fallback_mode = "off"
allowed_providers = ["local-ollama"]
"#
}

#[test]
fn parses_and_orders_local_first_and_enforces_classification() {
    let cfg = LlmRoutesConfig::parse_toml(sample_toml()).unwrap();
    let proto = cfg.to_proto();
    assert_eq!(proto.routes_version, 1);
    assert_eq!(proto.providers.len(), 5);
    let dir = RouteDirectory::from_config(&cfg).unwrap();

    let resolved = dir
        .resolve_candidates("nfrd", "nfrd.fact_distill", DataClass::Internal)
        .unwrap()
        .unwrap();
    assert_eq!(resolved.candidates[0].id, "local-ollama");

    let restricted = dir
        .resolve_candidates("nfrd", "nfrd.fact_distill", DataClass::Restricted)
        .unwrap()
        .unwrap();
    assert_eq!(restricted.candidates.len(), 1);
    assert_eq!(restricted.candidates[0].id, "local-ollama");

    assert_eq!(
        dir.resolve_candidates("nfrd", "nfrd.loop_redirect", DataClass::Internal),
        Ok(None)
    );
    assert_eq!(
        dir.resolve_candidates("nfrd", "unlisted.cap", DataClass::Public),
        Err(RouteDenyReason::UnlistedCapability)
    );
}

#[test]
fn rejects_inline_secrets_and_unsafe_urls() {
    let secret = r#"
routes_version = 1
[[providers]]
id = "bad-key"
vendor = "openai"
locality = "cloud"
transport = "api"
base_url = "https://api.openai.com/v1"
api_key_env = "sk-1234567890"
"#;
    assert!(matches!(
        LlmRoutesConfig::parse_toml(secret),
        Err(RouteConfigError::SecurityRejected(_))
    ));

    let plaintext_cloud = r#"
routes_version = 1
[[providers]]
id = "bad-url"
vendor = "grok"
locality = "cloud"
transport = "api"
base_url = "http://api.x.ai/v1"
"#;
    assert!(matches!(
        LlmRoutesConfig::parse_toml(plaintext_cloud),
        Err(RouteConfigError::InvalidUrl(_))
    ));
}

#[test]
fn router_enforces_roi_circuit_breaker_and_dossier_fallback() {
    let cfg = LlmRoutesConfig {
        routes_version: 1,
        providers: vec![ProviderSpec {
            id: "local-test".into(),
            vendor: VendorKind::LocalOpenaiCompat,
            locality: Locality::Local,
            transport: TransportKind::Api,
            tier: ModelTier::Nano,
            max_classification: DataClass::Restricted,
            command: None,
            args: vec![],
            pass_env: vec![],
            base_url: Some("http://127.0.0.1:11434/v1".into()),
            api_key_env: None,
            model: Some("test".into()),
            reasoning_effort: None,
            timeout_ms: Some(1000),
            max_output_tokens: Some(512),
        }],
        routes: vec![RouteRule {
            service: "nfrd".into(),
            capability: "nfrd.fact_distill".into(),
            enabled: true,
            locality_policy: LocalityPolicy::LocalOnly,
            fallback_mode: FallbackMode::DossierOnly,
            allowed_providers: vec!["local-test".into()],
            budget: CircuitBreakerPolicy {
                max_tokens_per_call: 512,
                max_calls_per_turn: 1,
                max_spend_ratio_bps: 500,
                friction_session_threshold: 1,
            },
        }],
    };
    let dir = RouteDirectory::from_config(&cfg).unwrap();
    let router = LlmRouter::new(
        dir,
        DriverBackend::Custom(Box::new(|p, _| {
            Ok(DriverResult {
                raw_json: format!("{{\"provider\":\"{}\"}}", p.id),
                input_tokens: 100,
                output_tokens: 50,
            })
        })),
    );
    router.set_session_tokens(20_000);
    let req = AssistRequest {
        service: "nfrd",
        capability: "nfrd.fact_distill",
        classification: DataClass::Internal,
        dossier_json: "{\"ok\":true}",
        output_schema_id: "urn:nfrd:schema:v1:memory",
        max_output_tokens: 256,
    };
    let first = router.invoke(&req).unwrap();
    assert!(matches!(first, AssistOutcome::Assisted { .. }));
    let second = router.invoke(&req).unwrap();
    assert_eq!(second, AssistOutcome::DossierOnly("{\"ok\":true}".into()));

    router.reset_turn();
    router.set_session_tokens(1000);
    let over_roi = LlmRouter::new(
        RouteDirectory::from_config(&LlmRoutesConfig {
            routes: vec![RouteRule {
                fallback_mode: FallbackMode::Off,
                ..cfg.routes[0].clone()
            }],
            ..cfg
        })
        .unwrap(),
        DriverBackend::Disabled,
    );
    over_roi.set_session_tokens(1000);
    assert_eq!(
        over_roi.invoke(&req).unwrap(),
        AssistOutcome::Denied(RouteDenyReason::Budget(
            CircuitDenyReason::SpendRatioExceeded
        ))
    );
}

#[test]
fn circuit_breaker_bounds_total_tokens_and_zero_bps_fails_closed() {
    use nfrd_llm::policy::AssistCircuitBreaker;

    let mut breaker = AssistCircuitBreaker::default();
    let zero_bps = CircuitBreakerPolicy {
        max_tokens_per_call: 512,
        max_calls_per_turn: 1,
        max_spend_ratio_bps: 0,
        friction_session_threshold: 1,
    };
    // Theorem 1c: max_spend_ratio_bps == 0 must fail closed even when session_tokens_observed == 0.
    assert_eq!(
        breaker.check(&zero_bps, 50, 64),
        Err(CircuitDenyReason::SpendRatioExceeded)
    );

    // Theorem 1b: input + output estimate is bounded by floor(bps / 10_000 * session_tokens).
    // With T = 10_000 and bps = 500 (5%), budget ceiling is 500 total tokens.
    let policy = CircuitBreakerPolicy {
        max_tokens_per_call: 512,
        max_calls_per_turn: 2,
        max_spend_ratio_bps: 500,
        friction_session_threshold: 1,
    };
    breaker.session_tokens_observed = 10_000;
    // Output 256 alone would pass (256 <= 500), but input 300 + output 256 = 556 > 500 -> Denied.
    assert_eq!(
        breaker.check(&policy, 300, 256),
        Err(CircuitDenyReason::SpendRatioExceeded)
    );
    // Input 200 + output 256 = 456 <= 500 -> Admitted.
    assert_eq!(breaker.check(&policy, 200, 256), Ok(()));
    breaker.record(190, 210);
    // Remaining budget is 500 - 400 = 100: next call (80 + 64 = 144) exceeds ratio.
    assert_eq!(
        breaker.check(&policy, 80, 64),
        Err(CircuitDenyReason::SpendRatioExceeded)
    );

    // Overflow safety with huge u64 session tokens.
    breaker.session_tokens_observed = u64::MAX;
    assert_eq!(breaker.check(&policy, 200, 256), Ok(()));
}

#[test]
fn validation_rejects_cross_transport_fields_and_serializes_openai_vendor() {
    assert_eq!(
        serde_json::to_string(&VendorKind::OpenAi).unwrap(),
        "\"openai\""
    );
    let cli_with_url = r#"
routes_version = 1
[[providers]]
id = "bad-cli"
vendor = "antigravity"
locality = "cloud"
transport = "cli"
base_url = "https://example.com"
"#;
    assert!(matches!(
        LlmRoutesConfig::parse_toml(cli_with_url),
        Err(RouteConfigError::Malformed(_))
    ));

    let api_with_cmd = r#"
routes_version = 1
[[providers]]
id = "bad-api"
vendor = "openai"
locality = "cloud"
transport = "api"
base_url = "https://api.openai.com/v1"
command = "codex"
"#;
    assert!(matches!(
        LlmRoutesConfig::parse_toml(api_with_cmd),
        Err(RouteConfigError::Malformed(_))
    ));

    let mcp_with_secret = r#"
routes_version = 1
[[providers]]
id = "bad-mcp"
vendor = "mcp-host"
locality = "local"
transport = "mcp-sampling"
api_key_env = "sk-live-secret-12345"
"#;
    assert!(matches!(
        LlmRoutesConfig::parse_toml(mcp_with_secret),
        Err(RouteConfigError::SecurityRejected(_))
    ));

    let bad_effort = r#"
routes_version = 1
[[providers]]
id = "bad-effort"
vendor = "openai"
locality = "cloud"
transport = "api"
base_url = "https://api.openai.com/v1"
reasoning_effort = "turbo"
"#;
    assert!(matches!(
        LlmRoutesConfig::parse_toml(bad_effort),
        Err(RouteConfigError::InvalidIdentifier(_))
    ));

    let cli_with_effort = r#"
routes_version = 1
[[providers]]
id = "cli-effort"
vendor = "antigravity"
locality = "cloud"
transport = "cli"
reasoning_effort = "low"
"#;
    assert!(matches!(
        LlmRoutesConfig::parse_toml(cli_with_effort),
        Err(RouteConfigError::Malformed(_))
    ));
}
