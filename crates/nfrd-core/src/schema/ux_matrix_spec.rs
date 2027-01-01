#![forbid(unsafe_code)]

use serde_json::{Value, json};

const SPEC_VERSION: u32 = 1;
const SPEC_ID_PATTERN: &str = "^[a-z0-9][a-z0-9._-]{1,63}$";
const CLAUSE_PREFIX_PATTERN: &str = "^$|^[A-Z0-9._-]{1,24}$";
const WHITESPACE_BAND_LEN: usize = 6;

pub(super) fn ux_matrix_spec_schema(schema_id: String) -> Value {
    json!({
        "$schema": super::DRAFT_2020_12,
        "$id": schema_id,
        "title": "UX Matrix Specification",
        "type": "object",
        "additionalProperties": false,
        "required": [
            "spec_version",
            "id",
            "whitespace",
            "align_pass",
            "align_fail",
            "contrast_floor",
            "touch_floor",
            "balance_pass"
        ],
        "properties": {
            "spec_version": { "type": "integer", "const": SPEC_VERSION },
            "id": { "type": "string", "pattern": SPEC_ID_PATTERN },
            "clause_prefix": { "type": "string", "pattern": CLAUSE_PREFIX_PATTERN },
            "whitespace": {
                "type": "array",
                "minItems": WHITESPACE_BAND_LEN,
                "maxItems": WHITESPACE_BAND_LEN,
                "items": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
            },
            "align_pass": { "type": "number", "exclusiveMinimum": 0.0, "maximum": 1.0 },
            "align_fail": { "type": "number", "exclusiveMinimum": 0.0, "maximum": 1.5 },
            "contrast_floor": { "type": "number", "minimum": 1.0, "maximum": 21.0 },
            "touch_floor": { "type": "number", "minimum": 16.0, "maximum": 96.0 },
            "balance_pass": { "type": "number", "exclusiveMinimum": 0.0, "maximum": 0.5 },
            "anti_halation": { "type": "boolean" },
            "type_scale_max": { "type": "integer", "minimum": 2, "maximum": 16 }
        }
    })
}
