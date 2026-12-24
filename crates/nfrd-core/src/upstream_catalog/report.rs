use std::fmt::{self, Write as _};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineReason {
    MalformedPage,
    MalformedSchema,
    SecurityBlocked,
    DuplicateTool,
    InvalidIdentifier,
    CatalogLimit,
}

impl QuarantineReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MalformedPage => "malformed_page",
            Self::MalformedSchema => "malformed_schema",
            Self::SecurityBlocked => "security_blocked",
            Self::DuplicateTool => "duplicate_tool",
            Self::InvalidIdentifier => "invalid_identifier",
            Self::CatalogLimit => "catalog_limit",
        }
    }
}

impl fmt::Display for QuarantineReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Redacted quarantine record for a rejected upstream tool. Never contains raw payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantinedTool {
    pub upstream_id: String,
    pub tool_index: usize,
    pub name_sha256: String,
    pub reason: QuarantineReason,
    pub rules: Vec<&'static str>,
    pub evidence_sha256: Vec<String>,
}

/// Per-upstream admission and quarantine summary.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpstreamAdmissionSummary {
    pub upstream_id: String,
    pub admitted_count: usize,
    pub open_schema_count: usize,
    pub raw_schema_bytes: usize,
    pub quarantined: Vec<QuarantinedTool>,
}

/// Redacted transport or protocol failure for an enabled upstream server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamFailure {
    pub upstream_id: String,
    pub category: &'static str,
    pub detail_sha256: String,
}

/// Session-wide upstream discovery diagnostics (never reflects raw untrusted payloads).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpstreamSessionReport {
    pub summaries: Vec<UpstreamAdmissionSummary>,
    pub failures: Vec<UpstreamFailure>,
}

impl UpstreamSessionReport {
    pub fn is_empty(&self) -> bool {
        self.summaries.is_empty() && self.failures.is_empty()
    }

    pub fn admitted_tools(&self) -> usize {
        self.summaries.iter().map(|s| s.admitted_count).sum()
    }

    pub fn quarantined_tools(&self) -> usize {
        self.summaries.iter().map(|s| s.quarantined.len()).sum()
    }

    pub fn raw_schema_bytes(&self) -> usize {
        self.summaries.iter().map(|s| s.raw_schema_bytes).sum()
    }

    pub fn render_status(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut out = format!(
            "upstreams_probed: {}\nupstreams_failed: {}\nupstreams_admitted_tools: {}\nupstreams_quarantined_tools: {}\nupstreams_raw_schema_bytes: {}\n",
            self.summaries.len(),
            self.failures.len(),
            self.admitted_tools(),
            self.quarantined_tools(),
            self.raw_schema_bytes(),
        );
        append_quarantine_rows(&mut out, &self.summaries);
        append_failure_rows(&mut out, &self.failures);
        out
    }
}

fn append_quarantine_rows(out: &mut String, summaries: &[UpstreamAdmissionSummary]) {
    if !summaries.iter().any(|s| !s.quarantined.is_empty()) {
        return;
    }
    out.push_str(
        "upstream_quarantine:\nupstream\tindex\tname_sha256\treason\trules\tevidence_sha256\n",
    );
    for summary in summaries {
        for q in &summary.quarantined {
            let rules = if q.rules.is_empty() {
                "-".to_string()
            } else {
                q.rules.join(",")
            };
            let digests = if q.evidence_sha256.is_empty() {
                "-".to_string()
            } else {
                q.evidence_sha256.join(",")
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                q.upstream_id, q.tool_index, q.name_sha256, q.reason, rules, digests
            );
        }
    }
}

fn append_failure_rows(out: &mut String, failures: &[UpstreamFailure]) {
    if failures.is_empty() {
        return;
    }
    out.push_str("upstream_failures:\nupstream\tcategory\tdetail_sha256\n");
    for fail in failures {
        let _ = writeln!(
            out,
            "{}\t{}\t{}",
            fail.upstream_id, fail.category, fail.detail_sha256
        );
    }
}
