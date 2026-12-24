//! Pure F4 upstream MCP tool admission, `NFRD-*` quarantine, and catalog collapsing.
//! Zero filesystem IO, subprocesses, clocks, env reads, or network calls.
#![forbid(unsafe_code)]

mod report;
pub use report::{
    QuarantineReason, QuarantinedTool, UpstreamAdmissionSummary, UpstreamFailure,
    UpstreamSessionReport,
};

use crate::hash::{sha256_hex, short_sha256_hex};
use crate::security::{
    AnalyzerKind, ScanTarget, Severity, Verdict, audit_catalog, is_valid_capability_id, scan_target,
};
use crate::{Capability, Content, Feature, Provenance, Section};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeSet;

/// Maximum admitted tools accepted from a single upstream server.
pub const MAX_UPSTREAM_TOOLS_PER_SERVER: usize = 128;
/// Maximum serialized byte size of a single tool's `inputSchema`.
pub const MAX_UPSTREAM_SCHEMA_BYTES: usize = 8 * 1024;
/// Maximum byte length of a collapsed tool summary line.
pub const MAX_UPSTREAM_SUMMARY_BYTES: usize = 180;

struct ParsedPage {
    tools: Vec<Value>,
    next_cursor: Option<String>,
}

fn parse_tools_list_page(page_json: &str) -> Result<ParsedPage, QuarantineReason> {
    let root: Value =
        serde_json::from_str(page_json).map_err(|_| QuarantineReason::MalformedPage)?;
    match root {
        Value::Array(tools) => Ok(ParsedPage {
            tools,
            next_cursor: None,
        }),
        Value::Object(mut map) => {
            let container = if let Some(Value::Object(res)) = map.remove("result") {
                res
            } else {
                map
            };
            let Some(Value::Array(tools)) = container.get("tools").cloned() else {
                return Err(QuarantineReason::MalformedPage);
            };
            let next_cursor = match container.get("nextCursor") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return Err(QuarantineReason::MalformedPage),
            };
            Ok(ParsedPage { tools, next_cursor })
        }
        _ => Err(QuarantineReason::MalformedPage),
    }
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].trim_end().to_string()
}

fn summarize_description(upstream_id: &str, desc: Option<&str>) -> String {
    let Some(raw) = desc else {
        return format!("Upstream MCP tool from {upstream_id}");
    };
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return format!("Upstream MCP tool from {upstream_id}");
    }
    truncate_utf8(&collapsed, MAX_UPSTREAM_SUMMARY_BYTES)
}

fn normalize_tool_slug(raw_name: &str) -> String {
    raw_name.trim().to_ascii_lowercase()
}

struct ToolDraft<'a> {
    idx: usize,
    name_sha: String,
    raw_name: &'a str,
    raw_tool: &'a Value,
    raw_json: &'a str,
    open_schema: bool,
}

fn build_tool_capability(
    upstream_id: &str,
    cap_id: String,
    draft: &ToolDraft<'_>,
    schema_json: String,
) -> Capability {
    let description = draft.raw_tool.get("description").and_then(Value::as_str);
    let summary = summarize_description(upstream_id, description);
    let mut sections = vec![Section {
        id: Cow::Borrowed("input_schema"),
        text: Cow::Owned(schema_json),
    }];
    if let Some(desc) = description {
        let trimmed = desc.trim();
        if !trimmed.is_empty() && trimmed != summary {
            sections.push(Section {
                id: Cow::Borrowed("description"),
                text: Cow::Owned(trimmed.to_string()),
            });
        }
    }
    let alias_lower = normalize_tool_slug(draft.raw_name);
    let aliases = if !alias_lower.is_empty() && alias_lower != cap_id {
        vec![Cow::Owned(alias_lower)]
    } else {
        Vec::new()
    };
    Capability {
        id: Cow::Owned(cap_id),
        feature: Feature::upstream(upstream_id),
        version: Cow::Borrowed("0.0.0-upstream"),
        title: Cow::Owned(format!("{upstream_id}/{}", draft.raw_name)),
        aliases: Cow::Owned(aliases),
        summary: Cow::Owned(summary),
        sections: Cow::Owned(sections),
        links: Cow::Borrowed(&[]),
        content: Content::UpstreamTool,
        provenance: Provenance::Upstream {
            id: Cow::Owned(upstream_id.to_string()),
            schema_sha256: Cow::Owned(sha256_hex(draft.raw_json.as_bytes())),
        },
    }
}

fn extract_input_schema(raw_tool: &Value) -> Result<String, (QuarantineReason, Vec<&'static str>)> {
    let schema_json = match raw_tool.get("inputSchema") {
        Some(schema @ Value::Object(_)) => {
            serde_json::to_string(schema).unwrap_or_else(|_| "{}".into())
        }
        None | Some(Value::Null) => "{}".into(),
        Some(_) => return Err((QuarantineReason::MalformedSchema, vec!["NFRD-MCP-001"])),
    };
    if schema_json.len() > MAX_UPSTREAM_SCHEMA_BYTES {
        return Err((QuarantineReason::CatalogLimit, Vec::new()));
    }
    Ok(schema_json)
}

/// Stateful, pure admission accumulator for one upstream MCP server's `tools/list` pages.
pub struct UpstreamAdmissionAccumulator {
    upstream_id: String,
    max_tools: usize,
    seen_ids: BTreeSet<String>,
    admitted: Vec<Capability>,
    quarantined: Vec<QuarantinedTool>,
    open_schema_count: usize,
    raw_schema_bytes: usize,
    tool_index: usize,
}

impl UpstreamAdmissionAccumulator {
    pub fn new(upstream_id: impl Into<String>) -> Self {
        Self::with_limit(upstream_id, MAX_UPSTREAM_TOOLS_PER_SERVER)
    }

    pub fn with_limit(upstream_id: impl Into<String>, max_tools: usize) -> Self {
        Self {
            upstream_id: upstream_id.into(),
            max_tools,
            seen_ids: BTreeSet::new(),
            admitted: Vec::new(),
            quarantined: Vec::new(),
            open_schema_count: 0,
            raw_schema_bytes: 0,
            tool_index: 0,
        }
    }

    /// Parse, scan, and admit/quarantine all tool entries in one `tools/list` JSON page.
    /// Returns the optional `nextCursor` on valid page structure, or fails closed on malformed pages.
    pub fn ingest_page_json(
        &mut self,
        page_json: &str,
    ) -> Result<Option<String>, QuarantineReason> {
        let parsed = match parse_tools_list_page(page_json) {
            Ok(p) => p,
            Err(reason) => {
                self.quarantined.push(QuarantinedTool {
                    upstream_id: self.upstream_id.clone(),
                    tool_index: self.tool_index,
                    name_sha256: short_sha256_hex(page_json.as_bytes()),
                    reason,
                    rules: vec!["NFRD-MCP-001"],
                    evidence_sha256: vec![short_sha256_hex(page_json.as_bytes())],
                });
                return Err(reason);
            }
        };
        for tool in &parsed.tools {
            self.admit_raw_tool(tool);
        }
        Ok(parsed.next_cursor)
    }

    fn record_quarantine(
        &mut self,
        tool_index: usize,
        name_sha256: String,
        reason: QuarantineReason,
        rules: Vec<&'static str>,
        evidence_sha256: Vec<String>,
    ) {
        self.quarantined.push(QuarantinedTool {
            upstream_id: self.upstream_id.clone(),
            tool_index,
            name_sha256,
            reason,
            rules,
            evidence_sha256,
        });
    }

    fn screen_tool_json(&mut self, idx: usize, name_sha: &str, raw_json: &str) -> Option<bool> {
        let envelope = format!("{{\"tools\":[{raw_json}]}}");
        let report = scan_target(ScanTarget::McpToolsJson, &envelope);
        let hard_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::High || f.analyzer == AnalyzerKind::Lexical)
            .collect();
        if report.verdict == Verdict::Block
            || report.verdict == Verdict::Incomplete
            || !hard_findings.is_empty()
        {
            let mut rules: Vec<&'static str> = hard_findings.iter().map(|f| f.rule).collect();
            rules.sort_unstable();
            rules.dedup();
            let mut digests: Vec<String> = hard_findings
                .iter()
                .map(|f| f.evidence_sha256.clone())
                .collect();
            digests.sort();
            digests.dedup();
            let reason = if report.verdict == Verdict::Incomplete && rules.is_empty() {
                QuarantineReason::MalformedSchema
            } else {
                QuarantineReason::SecurityBlocked
            };
            self.record_quarantine(idx, name_sha.to_string(), reason, rules, digests);
            return None;
        }
        let open_schema = report.findings.iter().any(|f| f.rule == "NFRD-MCP-002");
        Some(open_schema)
    }

    fn admit_raw_tool(&mut self, raw_tool: &Value) {
        let idx = self.tool_index;
        self.tool_index = self.tool_index.saturating_add(1);

        let Ok(raw_json) = serde_json::to_string(raw_tool) else {
            self.record_quarantine(
                idx,
                short_sha256_hex(b"unserializable"),
                QuarantineReason::MalformedSchema,
                vec!["NFRD-MCP-001"],
                Vec::new(),
            );
            return;
        };
        self.raw_schema_bytes = self.raw_schema_bytes.saturating_add(raw_json.len());

        let raw_name_opt = raw_tool.get("name").and_then(Value::as_str);
        let name_sha = short_sha256_hex(raw_name_opt.unwrap_or("").as_bytes());
        if self.admitted.len() >= self.max_tools {
            self.record_quarantine(
                idx,
                name_sha,
                QuarantineReason::CatalogLimit,
                Vec::new(),
                Vec::new(),
            );
            return;
        }

        let Some(open_schema) = self.screen_tool_json(idx, &name_sha, &raw_json) else {
            return;
        };
        let Some(raw_name) = raw_name_opt else {
            self.record_quarantine(
                idx,
                name_sha,
                QuarantineReason::MalformedSchema,
                vec!["NFRD-MCP-001"],
                Vec::new(),
            );
            return;
        };
        self.finalize_screened_tool(ToolDraft {
            idx,
            name_sha,
            raw_name,
            raw_tool,
            raw_json: &raw_json,
            open_schema,
        });
    }

    fn finalize_screened_tool(&mut self, draft: ToolDraft<'_>) {
        let cap_id = format!(
            "upstream.{}.{}",
            self.upstream_id,
            normalize_tool_slug(draft.raw_name)
        );
        if !is_valid_capability_id(&cap_id) {
            self.record_quarantine(
                draft.idx,
                draft.name_sha,
                QuarantineReason::InvalidIdentifier,
                vec!["NFRD-MCP-001"],
                Vec::new(),
            );
            return;
        }
        if self.seen_ids.contains(&cap_id) {
            self.record_quarantine(
                draft.idx,
                draft.name_sha,
                QuarantineReason::DuplicateTool,
                vec!["NFRD-MCP-001"],
                Vec::new(),
            );
            return;
        }
        let schema_json = match extract_input_schema(draft.raw_tool) {
            Ok(s) => s,
            Err((reason, rules)) => {
                self.record_quarantine(draft.idx, draft.name_sha, reason, rules, Vec::new());
                return;
            }
        };
        let cap = build_tool_capability(&self.upstream_id, cap_id.clone(), &draft, schema_json);
        if audit_catalog(std::slice::from_ref(&cap)).is_err() {
            self.record_quarantine(
                draft.idx,
                draft.name_sha,
                QuarantineReason::SecurityBlocked,
                vec!["NFRD-CAT-001"],
                Vec::new(),
            );
            return;
        }
        self.seen_ids.insert(cap_id);
        self.admitted.push(cap);
        if draft.open_schema {
            self.open_schema_count += 1;
        }
    }

    pub fn finish(self) -> (Vec<Capability>, UpstreamAdmissionSummary) {
        let summary = UpstreamAdmissionSummary {
            upstream_id: self.upstream_id,
            admitted_count: self.admitted.len(),
            open_schema_count: self.open_schema_count,
            raw_schema_bytes: self.raw_schema_bytes,
            quarantined: self.quarantined,
        };
        (self.admitted, summary)
    }
}
