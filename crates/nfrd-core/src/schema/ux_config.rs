//! JSON Schema Draft 2020-12 fragment for `nfrd.toml` `[ux]` governance defaults.
#![forbid(unsafe_code)]

use super::{CAP_ID_PATTERN, PACKAGE_ID_PATTERN};
use crate::registries::MAX_PATH_STR_LEN;
use crate::ux_config::MAX_UX_DEFAULT_TAGS;
use serde_json::{Value, json};

pub(super) fn ux_config_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "goldens_dir": {
                "type": ["string", "null"],
                "minLength": 1,
                "maxLength": MAX_PATH_STR_LEN
            },
            "default_preset": {
                "type": ["string", "null"],
                "minLength": 2,
                "maxLength": 64,
                "pattern": CAP_ID_PATTERN
            },
            "default_curve": {
                "type": ["string", "null"],
                "minLength": 2,
                "maxLength": MAX_PATH_STR_LEN
            },
            "default_scope": {
                "type": ["string", "null"],
                "enum": ["viewport", "full_document", "full-document", null]
            },
            "default_tags": {
                "type": "array",
                "maxItems": MAX_UX_DEFAULT_TAGS,
                "uniqueItems": true,
                "items": {
                    "type": "string",
                    "maxLength": 48,
                    "pattern": PACKAGE_ID_PATTERN
                }
            }
        }
    })
}
