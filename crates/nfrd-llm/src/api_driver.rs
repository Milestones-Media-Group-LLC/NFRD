//! Zero-redirect OpenAI-compatible HTTP/JSON driver covering OpenAI, Grok (xAI),
//! and local OpenAI-compatible servers (Ollama, vLLM, llama.cpp).

use crate::config::{Locality, ProviderSpec};
use crate::policy::AssistRequest;
use crate::router::{DriverResult, RouterError};
use serde_json::{json, Value};
use std::io::Read;
use std::time::Duration;

const DEFAULT_TIMEOUT_MS: u32 = 15_000;
const MAX_API_RESPONSE_BYTES: usize = 128 * 1024;

fn build_api_request(
    provider: &ProviderSpec,
    endpoint: &str,
) -> Result<ureq::Request, RouterError> {
    let timeout =
        Duration::from_millis(u64::from(provider.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS)));
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(timeout)
        .build();
    let mut request = agent.post(endpoint).set("Content-Type", "application/json");
    if let Some(env_name) = provider.api_key_env.as_deref().filter(|s| !s.is_empty()) {
        match std::env::var(env_name) {
            Ok(key) if !key.trim().is_empty() => {
                request = request.set("Authorization", &format!("Bearer {}", key.trim()));
            }
            _ if provider.locality == Locality::Cloud => {
                return Err(RouterError::DriverFailed("missing_api_key_env".into()));
            }
            _ => {}
        }
    }
    Ok(request)
}

fn parse_api_response(response: ureq::Response) -> Result<DriverResult, RouterError> {
    if (300..=399).contains(&response.status()) {
        return Err(RouterError::DriverFailed(format!(
            "http_status_{}",
            response.status()
        )));
    }
    let mut reader = response
        .into_reader()
        .take((MAX_API_RESPONSE_BYTES + 1) as u64);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| RouterError::DriverFailed(e.kind().to_string()))?;
    if buf.len() > MAX_API_RESPONSE_BYTES {
        return Err(RouterError::ResponseLimit);
    }
    let root: Value = serde_json::from_slice(&buf)
        .map_err(|_| RouterError::DriverFailed("invalid_api_json".into()))?;
    let raw_json = root
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| RouterError::DriverFailed("missing_completion_content".into()))?
        .to_string();
    Ok(DriverResult {
        raw_json,
        input_tokens: root
            .pointer("/usage/prompt_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        output_tokens: root
            .pointer("/usage/completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    })
}

pub fn invoke_api(
    provider: &ProviderSpec,
    req: &AssistRequest<'_>,
) -> Result<DriverResult, RouterError> {
    let base = provider
        .base_url
        .as_deref()
        .ok_or_else(|| RouterError::DriverFailed("missing_base_url".into()))?;
    let endpoint = format!("{}/chat/completions", base.trim_end_matches('/'));
    let request = build_api_request(provider, &endpoint)?;
    let max_tokens = req
        .max_output_tokens
        .min(provider.max_output_tokens.unwrap_or(1024) as usize);
    let mut body = json!({
        "model": provider.model.as_deref().unwrap_or("default"),
        "temperature": 0.0,
        "max_tokens": max_tokens,
        "response_format": { "type": "json_object" },
        "messages": [
            {
                "role": "system",
                "content": crate::policy::system_prompt_for_schema(req.output_schema_id)
            },
            { "role": "user", "content": req.dossier_json }
        ]
    });
    if let Some(effort) = provider.reasoning_effort.as_deref() {
        body["reasoning_effort"] = json!(effort);
    }
    let response = request.send_json(body).map_err(|e| match e {
        ureq::Error::Status(code, _) => RouterError::DriverFailed(format!("http_status_{code}")),
        ureq::Error::Transport(t) => {
            RouterError::DriverFailed(format!("http_transport_{:?}", t.kind()).to_ascii_lowercase())
        }
    })?;
    parse_api_response(response)
}
