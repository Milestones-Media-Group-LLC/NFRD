//! JSON Schema Draft 2020-12 definitions for NFRD's pure declarative formats (`F2`).
//! Zero external schema crate dependencies; every object fails closed with `additionalProperties: false`
//! (except dependency maps, which constrain keys and value strings explicitly).
#![forbid(unsafe_code)]

use crate::economy::{
    MAX_FACT_CMD_LEN, MAX_FACT_ID_LEN, MAX_FACT_PATH_LEN, MAX_FACT_SUMMARY_LEN,
    MAX_PRUNE_SELECTORS, MAX_WORKSPACE_FACTS,
};
use crate::index::{MAX_INDEX_ENTRIES, MAX_TRUST_KEYS};
use crate::memory::{MAX_MEMORY_ENTRIES, MAX_SYMBOL_ID_LEN, MEMORY_VERSION};
use crate::package::{MAX_PACKAGE_CAPABILITIES, MAX_PACKAGE_DEPENDENCIES, PackageError};
use crate::registries::{MAX_PATH_STR_LEN, MAX_REGISTRIES, REGISTRIES_VERSION};
use crate::workspace_config::{
    MAX_UPSTREAM_ARG_LEN, MAX_UPSTREAM_ARGS, MAX_UPSTREAM_ENV_KEYS, MAX_UPSTREAM_HEADER_NAME_LEN,
    MAX_UPSTREAM_HEADER_VAL_LEN, MAX_UPSTREAM_RESPONSE_BYTES, MAX_UPSTREAM_TIMEOUT_MS,
    MAX_UPSTREAM_URL_LEN, MAX_WORKSPACE_ENABLE, MAX_WORKSPACE_PACKAGES, MAX_WORKSPACE_SCOPES,
    MAX_WORKSPACE_UPSTREAMS, MIN_UPSTREAM_BYTES, MIN_UPSTREAM_TIMEOUT_MS, WORKSPACE_CONFIG_VERSION,
};
use serde_json::{Map, Value, json};

const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
const PACKAGE_ID_PATTERN: &str = "^[a-z0-9][a-z0-9_-]{1,63}$";
const CAP_ID_PATTERN: &str = "^[a-z0-9._-]+$";
const SELECTOR_PATTERN: &str = "^[a-z0-9._-]+(\\.\\*)?$";
const ENV_NAME_PATTERN: &str = "^[A-Z_][A-Z0-9_]{0,63}$";
const HEADER_NAME_PATTERN: &str = "^[A-Za-z0-9_-]{1,64}$";
const SEMVER_PATTERN: &str = "^(0|[1-9][0-9]{0,7})\\.(0|[1-9][0-9]{0,7})\\.(0|[1-9][0-9]{0,7})$";
const HEX64_PATTERN: &str = "^[0-9a-f]{64}$";
const HEX128_PATTERN: &str = "^[0-9a-f]{128}$";
const HEX16_PATTERN: &str = "^[0-9a-f]{16}$";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchemaKind {
    Manifest,
    Lockfile,
    Stamp,
    Index,
    TrustRoot,
    ScanReport,
    Registries,
    WorkspaceConfig,
    Memory,
}

impl SchemaKind {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Lockfile => "lockfile",
            Self::Stamp => "stamp",
            Self::Index => "index",
            Self::TrustRoot => "trust-root",
            Self::ScanReport => "scan-report",
            Self::Registries => "registries",
            Self::WorkspaceConfig => "workspace-config",
            Self::Memory => "memory",
        }
    }

    pub const fn all() -> &'static [Self] {
        &[
            Self::Manifest,
            Self::Lockfile,
            Self::Stamp,
            Self::Index,
            Self::TrustRoot,
            Self::ScanReport,
            Self::Registries,
            Self::WorkspaceConfig,
            Self::Memory,
        ]
    }
}

fn package_id_schema() -> Value {
    json!({
        "type": "string",
        "pattern": PACKAGE_ID_PATTERN,
        "not": { "enum": ["core", "engineering"] }
    })
}

fn dependencies_schema() -> Value {
    json!({
        "type": "object",
        "maxProperties": MAX_PACKAGE_DEPENDENCIES,
        "propertyNames": package_id_schema(),
        "additionalProperties": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128
        }
    })
}

fn memory_anchor_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["source_path"],
        "properties": {
            "source_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_FACT_PATH_LEN
            },
            "symbol_id": {
                "type": ["string", "null"],
                "minLength": 1,
                "maxLength": MAX_SYMBOL_ID_LEN
            },
            "file_sha256": {
                "type": ["string", "null"],
                "pattern": HEX64_PATTERN
            }
        }
    })
}

fn memory_entry_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "kind", "summary", "status", "ruleset_version"],
        "properties": {
            "id": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_FACT_ID_LEN,
                "pattern": CAP_ID_PATTERN
            },
            "kind": {
                "type": "string",
                "enum": ["fact", "gotcha", "invariant", "workflow"]
            },
            "summary": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_FACT_SUMMARY_LEN
            },
            "command_hint": {
                "type": ["string", "null"],
                "minLength": 1,
                "maxLength": MAX_FACT_CMD_LEN
            },
            "anchor": memory_anchor_schema(),
            "status": {
                "type": "string",
                "enum": ["proposed", "verified", "stale"]
            },
            "ruleset_version": {
                "type": "string",
                "minLength": 1,
                "maxLength": 64
            }
        }
    })
}

fn memory_schema(schema_id: String) -> Value {
    json!({
        "$schema": DRAFT_2020_12,
        "$id": schema_id,
        "title": "NFRD Persistent Learning Memory",
        "type": "object",
        "additionalProperties": false,
        "required": ["memory_version"],
        "properties": {
            "memory_version": { "type": "integer", "const": MEMORY_VERSION },
            "entries": {
                "type": "array",
                "maxItems": MAX_MEMORY_ENTRIES,
                "items": memory_entry_schema()
            }
        }
    })
}

pub fn schema_value(kind: SchemaKind) -> Value {
    let schema_id = format!("urn:agentkit:schema:v1:{}", kind.slug());
    match kind {
        SchemaKind::Manifest => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD Package Manifest",
            "type": "object",
            "additionalProperties": false,
            "required": ["package", "capabilities"],
            "properties": {
                "package": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "version", "summary", "license"],
                    "properties": {
                        "id": package_id_schema(),
                        "version": { "type": "string", "pattern": SEMVER_PATTERN },
                        "summary": { "type": "string", "minLength": 1 },
                        "license": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "source_revision": { "type": ["string", "null"] },
                        "permissions": {
                            "type": "array",
                            "maxItems": 0,
                            "items": { "type": "string" }
                        }
                    }
                },
                "capabilities": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_PACKAGE_CAPABILITIES,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "kind", "title", "summary"],
                        "properties": {
                            "id": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 128,
                                "pattern": CAP_ID_PATTERN
                            },
                            "kind": {
                                "type": "string",
                                "enum": ["persona", "policy", "knowledge"]
                            },
                            "title": { "type": "string" },
                            "aliases": {
                                "type": "array",
                                "maxItems": 32,
                                "items": { "type": "string" }
                            },
                            "summary": { "type": "string" },
                            "requires": {
                                "type": "array",
                                "maxItems": 32,
                                "items": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": 128,
                                    "pattern": CAP_ID_PATTERN
                                }
                            },
                            "recommends": {
                                "type": "array",
                                "maxItems": 32,
                                "items": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": 128,
                                    "pattern": CAP_ID_PATTERN
                                }
                            },
                            "sections": {
                                "type": "array",
                                "maxItems": 32,
                                "items": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["id", "text"],
                                    "properties": {
                                        "id": {
                                            "type": "string",
                                            "minLength": 1,
                                            "maxLength": 128,
                                            "pattern": CAP_ID_PATTERN
                                        },
                                        "text": { "type": "string" }
                                    }
                                }
                            }
                        }
                    }
                },
                "dependencies": dependencies_schema()
            }
        }),
        SchemaKind::Lockfile => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD Cellar Lockfile",
            "type": "object",
            "additionalProperties": false,
            "required": ["lock_version"],
            "properties": {
                "lock_version": { "type": "integer", "const": 1 },
                "packages": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": [
                            "id",
                            "version",
                            "sha256",
                            "ruleset_version",
                            "capability_count"
                        ],
                        "properties": {
                            "id": package_id_schema(),
                            "version": { "type": "string", "pattern": SEMVER_PATTERN },
                            "sha256": { "type": "string", "pattern": HEX64_PATTERN },
                            "ruleset_version": { "type": "string", "minLength": 1, "maxLength": 64 },
                            "capability_count": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": MAX_PACKAGE_CAPABILITIES
                            }
                        }
                    }
                }
            }
        }),
        SchemaKind::Stamp => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD Release Stamp",
            "type": "object",
            "additionalProperties": false,
            "required": [
                "stamp_version",
                "id",
                "version",
                "license",
                "manifest_sha256",
                "archive_sha256",
                "ruleset_version",
                "capability_count",
                "scan_report_sha256",
                "public_key",
                "signature"
            ],
            "properties": {
                "stamp_version": { "type": "integer", "const": 1 },
                "id": package_id_schema(),
                "version": { "type": "string", "pattern": SEMVER_PATTERN },
                "license": { "type": "string", "minLength": 1, "maxLength": 128 },
                "manifest_sha256": { "type": "string", "pattern": HEX64_PATTERN },
                "archive_sha256": { "type": "string", "pattern": HEX64_PATTERN },
                "ruleset_version": { "type": "string", "minLength": 1, "maxLength": 64 },
                "capability_count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_PACKAGE_CAPABILITIES
                },
                "scan_report_sha256": { "type": "string", "pattern": HEX64_PATTERN },
                "public_key": { "type": "string", "pattern": HEX64_PATTERN },
                "signature": { "type": "string", "pattern": HEX128_PATTERN }
            }
        }),
        SchemaKind::Index => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD Signed Static Package Index",
            "type": "object",
            "additionalProperties": false,
            "required": ["index_version", "index_seq", "ruleset_version"],
            "properties": {
                "index_version": { "type": "integer", "const": 1 },
                "index_seq": { "type": "integer", "minimum": 1 },
                "ruleset_version": { "type": "string", "minLength": 1, "maxLength": 64 },
                "packages": {
                    "type": "array",
                    "maxItems": MAX_INDEX_ENTRIES,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": [
                            "id",
                            "version",
                            "license",
                            "manifest_sha256",
                            "archive_sha256",
                            "scan_report_sha256",
                            "ruleset_version",
                            "capability_count",
                            "signer_public_key"
                        ],
                        "properties": {
                            "id": package_id_schema(),
                            "version": { "type": "string", "pattern": SEMVER_PATTERN },
                            "license": { "type": "string", "minLength": 1, "maxLength": 128 },
                            "manifest_sha256": { "type": "string", "pattern": HEX64_PATTERN },
                            "archive_sha256": { "type": "string", "pattern": HEX64_PATTERN },
                            "scan_report_sha256": { "type": "string", "pattern": HEX64_PATTERN },
                            "ruleset_version": { "type": "string", "minLength": 1, "maxLength": 64 },
                            "capability_count": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": MAX_PACKAGE_CAPABILITIES
                            },
                            "signer_public_key": { "type": "string", "pattern": HEX64_PATTERN },
                            "dependencies": dependencies_schema()
                        }
                    }
                },
                "signatures": {
                    "type": "array",
                    "maxItems": MAX_TRUST_KEYS,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["public_key", "signature"],
                        "properties": {
                            "public_key": { "type": "string", "pattern": HEX64_PATTERN },
                            "signature": { "type": "string", "pattern": HEX128_PATTERN }
                        }
                    }
                }
            }
        }),
        SchemaKind::TrustRoot => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD M-of-N Index Trust Root",
            "type": "object",
            "additionalProperties": false,
            "required": ["trust_root_version", "threshold", "keys"],
            "properties": {
                "trust_root_version": { "type": "integer", "const": 1 },
                "threshold": { "type": "integer", "minimum": 1, "maximum": MAX_TRUST_KEYS },
                "keys": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_TRUST_KEYS,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "public_key"],
                        "properties": {
                            "id": { "type": "string", "pattern": PACKAGE_ID_PATTERN },
                            "public_key": { "type": "string", "pattern": HEX64_PATTERN },
                            "revoked": { "type": "boolean", "default": false }
                        }
                    }
                }
            }
        }),
        SchemaKind::ScanReport => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD Security Scan Report",
            "type": "object",
            "additionalProperties": false,
            "required": ["ruleset", "verdict", "coverage", "findings"],
            "properties": {
                "ruleset": { "type": "string", "minLength": 1 },
                "verdict": {
                    "type": "string",
                    "enum": ["NoFindings", "Review", "Block", "Incomplete"]
                },
                "coverage": { "type": "string", "minLength": 1 },
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": [
                            "rule",
                            "severity",
                            "category",
                            "analyzer",
                            "line",
                            "evidence_sha256"
                        ],
                        "properties": {
                            "rule": { "type": "string", "minLength": 1 },
                            "severity": {
                                "type": "string",
                                "enum": ["Review", "High"]
                            },
                            "category": { "type": "string", "minLength": 1 },
                            "analyzer": {
                                "type": "string",
                                "enum": [
                                    "lexical",
                                    "mcp_schema",
                                    "manifest_policy",
                                    "syntactic_ast",
                                    "modeled_flow"
                                ]
                            },
                            "line": { "type": "integer", "minimum": 0 },
                            "evidence_sha256": { "type": "string", "pattern": HEX16_PATTERN }
                        }
                    }
                }
            }
        }),
        SchemaKind::Registries => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD Package Registries State",
            "type": "object",
            "additionalProperties": false,
            "required": ["registries_version"],
            "properties": {
                "registries_version": { "type": "integer", "const": REGISTRIES_VERSION },
                "registries": {
                    "type": "array",
                    "maxItems": MAX_REGISTRIES,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": [
                            "name",
                            "index_path",
                            "dist_dir",
                            "trust_root_path",
                            "trust_root_sha256",
                            "last_verified_seq"
                        ],
                        "properties": {
                            "name": { "type": "string", "pattern": PACKAGE_ID_PATTERN },
                            "index_path": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_PATH_STR_LEN
                            },
                            "dist_dir": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_PATH_STR_LEN
                            },
                            "trust_root_path": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_PATH_STR_LEN
                            },
                            "trust_root_sha256": { "type": "string", "pattern": HEX64_PATTERN },
                            "last_verified_seq": { "type": "integer", "minimum": 1 }
                        }
                    }
                }
            }
        }),
        SchemaKind::WorkspaceConfig => json!({
            "$schema": DRAFT_2020_12,
            "$id": schema_id,
            "title": "NFRD Workspace Session Config",
            "type": "object",
            "additionalProperties": false,
            "required": ["config_version"],
            "properties": {
                "config_version": { "type": "integer", "const": WORKSPACE_CONFIG_VERSION },
                "store": {
                    "type": ["string", "null"],
                    "minLength": 1,
                    "maxLength": MAX_PATH_STR_LEN
                },
                "enable": {
                    "type": "array",
                    "maxItems": MAX_WORKSPACE_ENABLE,
                    "uniqueItems": true,
                    "items": {
                        "type": "string",
                        "pattern": PACKAGE_ID_PATTERN
                    }
                },
                "packages": {
                    "type": "object",
                    "maxProperties": MAX_WORKSPACE_PACKAGES,
                    "propertyNames": package_id_schema(),
                    "additionalProperties": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128
                    }
                },
                "default_registry": {
                    "type": ["string", "null"],
                    "pattern": PACKAGE_ID_PATTERN
                },
                "focus": {
                    "type": "array",
                    "maxItems": MAX_PRUNE_SELECTORS,
                    "uniqueItems": true,
                    "items": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "pattern": SELECTOR_PATTERN
                    }
                },
                "exclude": {
                    "type": "array",
                    "maxItems": MAX_PRUNE_SELECTORS,
                    "uniqueItems": true,
                    "items": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "pattern": SELECTOR_PATTERN
                    }
                },
                "facts": {
                    "type": "array",
                    "maxItems": MAX_WORKSPACE_FACTS,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "summary"],
                        "properties": {
                            "id": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_FACT_ID_LEN,
                                "pattern": CAP_ID_PATTERN
                            },
                            "summary": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_FACT_SUMMARY_LEN
                            },
                            "command_hint": {
                                "type": ["string", "null"],
                                "minLength": 1,
                                "maxLength": MAX_FACT_CMD_LEN
                            },
                            "source_path": {
                                "type": ["string", "null"],
                                "minLength": 1,
                                "maxLength": MAX_FACT_PATH_LEN
                            }
                        }
                    }
                },
                "scopes": {
                    "type": "array",
                    "maxItems": MAX_WORKSPACE_SCOPES,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "root"],
                        "properties": {
                            "id": {
                                "type": "string",
                                "pattern": PACKAGE_ID_PATTERN
                            },
                            "root": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_PATH_STR_LEN
                            },
                            "allow_deps": {
                                "type": "array",
                                "maxItems": MAX_WORKSPACE_SCOPES,
                                "uniqueItems": true,
                                "items": {
                                    "type": "string",
                                    "pattern": PACKAGE_ID_PATTERN
                                }
                            }
                        }
                    }
                },
                "upstreams": {
                    "type": "array",
                    "maxItems": MAX_WORKSPACE_UPSTREAMS,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "transport"],
                        "properties": {
                            "id": {
                                "type": "string",
                                "pattern": PACKAGE_ID_PATTERN
                            },
                            "transport": {
                                "type": "string",
                                "enum": ["stdio", "streamable-http"]
                            },
                            "enabled": { "type": "boolean" },
                            "command": {
                                "type": ["string", "null"],
                                "minLength": 1,
                                "maxLength": MAX_UPSTREAM_ARG_LEN
                            },
                            "args": {
                                "type": "array",
                                "maxItems": MAX_UPSTREAM_ARGS,
                                "items": {
                                    "type": "string",
                                    "maxLength": MAX_UPSTREAM_ARG_LEN
                                }
                            },
                            "url": {
                                "type": ["string", "null"],
                                "minLength": 1,
                                "maxLength": MAX_UPSTREAM_URL_LEN
                            },
                            "pass_env": {
                                "type": "array",
                                "maxItems": MAX_UPSTREAM_ENV_KEYS,
                                "uniqueItems": true,
                                "items": {
                                    "type": "string",
                                    "pattern": ENV_NAME_PATTERN
                                }
                            },
                            "headers": {
                                "type": "object",
                                "maxProperties": MAX_UPSTREAM_ENV_KEYS,
                                "propertyNames": {
                                    "type": "string",
                                    "maxLength": MAX_UPSTREAM_HEADER_NAME_LEN,
                                    "pattern": HEADER_NAME_PATTERN
                                },
                                "additionalProperties": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": MAX_UPSTREAM_HEADER_VAL_LEN
                                }
                            },
                            "max_bytes": {
                                "type": ["integer", "null"],
                                "minimum": MIN_UPSTREAM_BYTES,
                                "maximum": MAX_UPSTREAM_RESPONSE_BYTES
                            },
                            "timeout_ms": {
                                "type": ["integer", "null"],
                                "minimum": MIN_UPSTREAM_TIMEOUT_MS,
                                "maximum": MAX_UPSTREAM_TIMEOUT_MS
                            }
                        }
                    }
                }
            }
        }),
        SchemaKind::Memory => memory_schema(schema_id),
    }
}

pub fn schema_json(kind: SchemaKind) -> Result<String, PackageError> {
    let mut out = serde_json::to_string_pretty(&schema_value(kind))
        .map_err(|e| PackageError::Parse(e.to_string()))?;
    out.push('\n');
    Ok(out)
}

pub fn all_schemas_json() -> Result<String, PackageError> {
    let mut map = Map::new();
    for &kind in SchemaKind::all() {
        map.insert(kind.slug().to_string(), schema_value(kind));
    }
    let mut out = serde_json::to_string_pretty(&Value::Object(map))
        .map_err(|e| PackageError::Parse(e.to_string()))?;
    out.push('\n');
    Ok(out)
}
