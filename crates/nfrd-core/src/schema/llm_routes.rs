use serde_json::{Value, json};

fn provider_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "vendor", "locality", "transport"],
        "properties": {
            "id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{1,63}$" },
            "vendor": { "enum": ["antigravity", "grok", "openai", "junie", "local-openai-compat", "mcp-host"] },
            "locality": { "enum": ["local", "cloud"] },
            "transport": { "enum": ["cli", "api", "mcp-sampling"] },
            "tier": { "enum": ["nano", "fast", "reasoning"] },
            "max_classification": { "enum": ["public", "internal", "restricted"] },
            "command": { "type": "string", "maxLength": 256 },
            "args": { "type": "array", "maxItems": 32, "items": { "type": "string", "maxLength": 256 } },
            "pass_env": { "type": "array", "maxItems": 32, "items": { "type": "string", "pattern": super::ENV_NAME_PATTERN } },
            "base_url": { "type": "string", "maxLength": 1024 },
            "api_key_env": { "type": "string", "pattern": "^$|^[A-Z_][A-Z0-9_]{0,63}$" },
            "model": { "type": "string", "maxLength": 128 },
            "reasoning_effort": { "enum": ["none", "minimal", "low", "medium", "high", "xhigh"] },
            "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000 },
            "max_output_tokens": { "type": "integer", "minimum": 16, "maximum": 4096 }
        }
    })
}

fn route_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["service", "capability", "enabled"],
        "properties": {
            "service": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{1,63}$" },
            "capability": { "type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{1,63}$" },
            "enabled": { "type": "boolean" },
            "locality_policy": { "enum": ["local-only", "local-first", "cloud-allowed"] },
            "fallback_mode": { "enum": ["off", "dossier-only"] },
            "allowed_providers": { "type": "array", "maxItems": 16, "items": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{1,63}$" } },
            "budget": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "max_tokens_per_call": { "type": "integer", "minimum": 16, "maximum": 4096 },
                    "max_calls_per_turn": { "type": "integer", "minimum": 1, "maximum": 8 },
                    "max_spend_ratio_bps": { "type": "integer", "minimum": 0, "maximum": 10000 },
                    "friction_session_threshold": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }
        }
    })
}

pub(super) fn llm_routes_schema(schema_id: String) -> Value {
    json!({
        "$schema": super::DRAFT_2020_12,
        "$id": schema_id,
        "title": "Unified LLM Routing Directory",
        "type": "object",
        "additionalProperties": false,
        "required": ["routes_version"],
        "properties": {
            "routes_version": { "const": 1 },
            "providers": { "type": "array", "maxItems": 32, "items": provider_schema() },
            "routes": { "type": "array", "maxItems": 64, "items": route_schema() }
        }
    })
}
