#![forbid(unsafe_code)]

use serde_json::{Value, json};

const SCENE_VERSION: u32 = 1;
const MAX_VIEWPORTS: usize = 4;
const MAX_NODES_PER_VIEWPORT: usize = 256;
const MAX_FLOWS_PER_VIEWPORT: usize = 128;
const MAX_ID_LEN: usize = 64;
const MAX_VIEWPORT_DIM: f64 = 16384.0;

fn nullable_unit_number() -> Value {
    json!({
        "type": ["number", "null"],
        "minimum": 0,
        "maximum": 1
    })
}

fn nullable_id() -> Value {
    json!({
        "type": ["string", "null"],
        "minLength": 1,
        "maxLength": MAX_ID_LEN
    })
}

fn rect_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["x", "y", "w", "h"],
        "properties": {
            "x": { "type": "number" },
            "y": { "type": "number" },
            "w": { "type": "number", "minimum": 0 },
            "h": { "type": "number", "minimum": 0 }
        }
    })
}

fn pixel_stats_schema() -> Value {
    json!({
        "type": ["object", "null"],
        "additionalProperties": false,
        "properties": {
            "clutter_tile_ratio": nullable_unit_number(),
            "centroid_x": nullable_unit_number(),
            "centroid_y": nullable_unit_number(),
            "halo_luma_sigma_max": nullable_unit_number(),
            "harsh_bw_ratio": nullable_unit_number()
        }
    })
}

fn scene_node_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "role", "rect"],
        "properties": {
            "id": { "type": "string", "minLength": 1, "maxLength": MAX_ID_LEN },
            "role": {
                "type": "string",
                "enum": [
                    "container", "heading", "text", "label", "button",
                    "link", "input", "nav", "media", "badge", "surface"
                ]
            },
            "rect": rect_schema(),
            "level": { "type": ["integer", "null"], "minimum": 1, "maximum": 6 },
            "z_index": { "type": "integer" },
            "parent_id": nullable_id(),
            "label_for": nullable_id(),
            "interactive": { "type": "boolean" },
            "primary_cta": { "type": "boolean" },
            "destructive": { "type": "boolean" },
            "decorative_overlap": { "type": "boolean" },
            "scrollable_x": { "type": "boolean" },
            "scrollable_y": { "type": "boolean" },
            "overflow_x": { "type": "boolean" },
            "overflow_y": { "type": "boolean" },
            "font_size_px": { "type": ["number", "null"], "minimum": 0 },
            "line_height_px": { "type": ["number", "null"], "minimum": 0 },
            "fg": { "type": ["string", "null"], "maxLength": MAX_ID_LEN },
            "bg": { "type": ["string", "null"], "maxLength": MAX_ID_LEN },
            "rendered_contrast": { "type": ["number", "null"], "minimum": 0 },
            "halo_luma_sigma": nullable_unit_number(),
            "natural_aspect": { "type": ["number", "null"], "exclusiveMinimum": 0 },
            "clickable_div": { "type": "boolean" },
            "sr_only": { "type": "boolean" },
            "clipped_by_ancestor": { "type": "boolean" },
            "non_text": { "type": "boolean" },
            "responsive_crop": { "type": "boolean" },
            "bg_kind": {
                "type": ["string", "null"],
                "enum": ["solid", "gradient", "media", "translucent", "unknown", null]
            },
            "animated": { "type": "boolean" },
            "pixel_contrast": { "type": ["number", "null"], "exclusiveMinimum": 0 }
        }
    })
}

fn pixel_capture_schema() -> Value {
    json!({
        "type": ["object", "null"],
        "additionalProperties": false,
        "required": ["width", "height"],
        "properties": {
            "width": { "type": "integer", "minimum": 1, "maximum": 16384 },
            "height": { "type": "integer", "minimum": 1, "maximum": 16384 },
            "dpr": { "type": ["number", "null"], "minimum": 0.5, "maximum": 8.0 },
            "full_page": { "type": "boolean" }
        }
    })
}

fn coverage_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["eligible_nodes", "collected_nodes", "truncated"],
        "properties": {
            "eligible_nodes": { "type": "integer", "minimum": 0, "maximum": 65535 },
            "collected_nodes": { "type": "integer", "minimum": 0, "maximum": MAX_NODES_PER_VIEWPORT },
            "truncated": { "type": "boolean" }
        }
    })
}

fn flow_edge_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["from", "to"],
        "properties": {
            "from": { "type": "string", "minLength": 1, "maxLength": MAX_ID_LEN },
            "to": { "type": "string", "minLength": 1, "maxLength": MAX_ID_LEN },
            "kind": { "type": "string", "enum": ["primary", "secondary", "destructive"] }
        }
    })
}

fn viewport_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["tier", "width", "height"],
        "properties": {
            "tier": { "type": "string", "enum": ["phone", "tablet", "desktop", "ultrawide"] },
            "source": { "type": "string", "enum": ["dom", "flutter", "screenshot", "hybrid"] },
            "width": { "type": "number", "exclusiveMinimum": 0, "maximum": MAX_VIEWPORT_DIM },
            "height": { "type": "number", "exclusiveMinimum": 0, "maximum": MAX_VIEWPORT_DIM },
            "nodes": {
                "type": "array",
                "maxItems": MAX_NODES_PER_VIEWPORT,
                "items": scene_node_schema()
            },
            "flows": {
                "type": "array",
                "maxItems": MAX_FLOWS_PER_VIEWPORT,
                "items": flow_edge_schema()
            },
            "pixel_stats": pixel_stats_schema(),
            "coverage": coverage_schema(),
            "pixel_capture": pixel_capture_schema()
        }
    })
}

pub(super) fn ux_scene_schema(schema_id: String) -> Value {
    json!({
        "$schema": super::DRAFT_2020_12,
        "$id": schema_id,
        "title": "UX Matrix Rendered Scene Bundle",
        "type": "object",
        "additionalProperties": false,
        "required": ["scene_version", "viewports"],
        "properties": {
            "scene_version": { "type": "integer", "const": SCENE_VERSION },
            "profile": { "type": ["string", "null"], "maxLength": MAX_ID_LEN },
            "scope": { "type": "string", "enum": ["full_document", "viewport"] },
            "viewports": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_VIEWPORTS,
                "items": viewport_schema()
            }
        }
    })
}
