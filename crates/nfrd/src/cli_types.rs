use clap::ValueEnum;
use nfrd_core::security::{ScanFormat, ScanTarget};
use nfrd_core::{
    Format, LinkMode, ProjectedOutput, ProjectionTier, Registry, Request, TokenBudget,
    render_projected,
};
#[cfg(feature = "mcp")]
use rmcp::schemars;

pub(crate) const DEFAULT_BUDGET: usize = 8192;

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "lowercase"))]
pub(crate) enum Encoding {
    #[default]
    Markdown,
    Yaml,
    Tsv,
}

impl From<Encoding> for Format {
    fn from(value: Encoding) -> Self {
        match value {
            Encoding::Markdown => Self::Markdown,
            Encoding::Yaml => Self::Yaml,
            Encoding::Tsv => Self::Tsv,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "kebab-case"))]
pub(crate) enum ProjectionLevel {
    Full,
    Compact,
    Index,
    ReferenceOnly,
}

impl From<ProjectionLevel> for ProjectionTier {
    fn from(value: ProjectionLevel) -> Self {
        match value {
            ProjectionLevel::Full => Self::Full,
            ProjectionLevel::Compact => Self::Compact,
            ProjectionLevel::Index => Self::Index,
            ProjectionLevel::ReferenceOnly => Self::ReferenceOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "lowercase"))]
pub(crate) enum LinkDirection {
    #[default]
    Outgoing,
    Incoming,
    Impact,
}

impl From<LinkDirection> for LinkMode {
    fn from(value: LinkDirection) -> Self {
        match value {
            LinkDirection::Outgoing => Self::Outgoing,
            LinkDirection::Incoming => Self::Incoming,
            LinkDirection::Impact => Self::Impact,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "kebab-case"))]
pub(crate) enum ScanKind {
    #[default]
    SkillText,
    McpTools,
    Manifest,
    Rust,
    Python,
    Typescript,
}

impl From<ScanKind> for ScanTarget {
    fn from(kind: ScanKind) -> Self {
        match kind {
            ScanKind::SkillText => Self::SkillText,
            ScanKind::McpTools => Self::McpToolsJson,
            ScanKind::Manifest => Self::PackageManifest,
            ScanKind::Rust => Self::Rust,
            ScanKind::Python => Self::Python,
            ScanKind::Typescript => Self::TypeScript,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum RunEncoding {
    #[default]
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum ToneArg {
    Standard,
    Barbaric,
}

impl ToneArg {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Barbaric => "barbaric",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum FailOnArg {
    Review,
    High,
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum ScopeArg {
    #[value(alias = "full_document")]
    FullDocument,
    Viewport,
}

#[cfg(feature = "design")]
impl ScopeArg {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::FullDocument => "full_document",
            Self::Viewport => "viewport",
        }
    }
}

fn verdict_rank(val: &str) -> Option<u8> {
    match val {
        "Clean" | "Trim" | "NoFindings" => Some(0),
        "Review" => Some(1),
        "High" | "Bloated" | "Block" => Some(2),
        "Incomplete" => Some(3),
        _ => None,
    }
}

fn parse_json_str_after_key(tail: &str) -> Option<&str> {
    let quoted = tail
        .trim_start()
        .strip_prefix(':')?
        .trim_start()
        .strip_prefix('"')?;
    let end = quoted.find('"')?;
    Some(&quoted[..end])
}

fn parse_verdict_after_key(tail: &str) -> Option<u8> {
    verdict_rank(parse_json_str_after_key(tail)?)
}

fn worst_verdict_rank(output: &str) -> Option<u8> {
    let line_max = output
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("verdict:"))
        .filter_map(|val| verdict_rank(val.split_whitespace().next()?))
        .max();
    let json_max = output
        .match_indices("\"verdict\"")
        .filter_map(|(idx, key)| parse_verdict_after_key(&output[idx + key.len()..]))
        .max();
    line_max.into_iter().chain(json_max).max()
}

pub(crate) fn output_breaches_fail_on(output: &str, fail_on: FailOnArg) -> bool {
    let Some(rank) = worst_verdict_rank(output) else {
        return false;
    };
    match fail_on {
        FailOnArg::Incomplete => rank == 3,
        FailOnArg::High => rank >= 2,
        FailOnArg::Review => rank >= 1,
    }
}

pub(crate) fn emit_coverage_warning_stderr(output: &str) {
    let tsv = output
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("coverage_warning:"))
        .map(str::trim);
    let msg = tsv.or_else(|| {
        output
            .match_indices("\"coverage_warning\"")
            .find_map(|(idx, key)| parse_json_str_after_key(&output[idx + key.len()..]))
    });
    if let Some(warning) = msg.filter(|w| !w.is_empty()) {
        eprintln!("WARNING: {warning}");
    }
}

fn field_eq(out: &str, key: &str, val: &str) -> bool {
    let (tsv, jk) = (format!("{key}: {val}"), format!("\"{key}\""));
    out.lines().any(|l| l.trim_start().starts_with(&tsv))
        || out.match_indices(&jk).any(|(i, k)| {
            out[i + k.len()..]
                .trim_start()
                .strip_prefix(':')
                .is_some_and(|v| v.trim_start().starts_with(val))
        })
}

pub(crate) fn output_is_incomplete_coverage(output: &str) -> bool {
    let bad_flag =
        field_eq(output, "truncated", "true") || field_eq(output, "evidence_complete", "false");
    let bad_ms = output.lines().any(|l| {
        l.trim_start()
            .strip_prefix("measurement_status:")
            .is_some_and(|v| v.trim() != "complete")
    }) || output
        .match_indices("\"measurement_status\"")
        .any(|(i, k)| {
            parse_json_str_after_key(&output[i + k.len()..]).is_some_and(|v| v != "complete")
        });
    if bad_flag || bad_ms {
        return true;
    }
    let ok = output
        .lines()
        .any(|l| l.trim_start().starts_with("coverage: complete"))
        || output
            .match_indices("\"coverage_status\"")
            .any(|(i, k)| parse_json_str_after_key(&output[i + k.len()..]) == Some("complete"));
    !ok
}

pub(crate) fn check_output_gates(
    output: &str,
    fail_on: Option<FailOnArg>,
    require_complete: bool,
) -> bool {
    emit_coverage_warning_stderr(output);
    let failed = fail_on.is_some_and(|gate| output_breaches_fail_on(output, gate));
    let incomplete = require_complete && output_is_incomplete_coverage(output);
    if incomplete {
        eprintln!(
            "error: --require-complete failed: evidence is incomplete (coverage or rule measurement is partial, insufficient, or unverified)"
        );
    }
    failed || incomplete
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "lowercase"))]
pub(crate) enum ScanEncoding {
    #[default]
    Tsv,
    Json,
    Sarif,
}

impl From<ScanEncoding> for ScanFormat {
    fn from(enc: ScanEncoding) -> Self {
        match enc {
            ScanEncoding::Tsv => Self::Tsv,
            ScanEncoding::Json => Self::Json,
            ScanEncoding::Sarif => Self::Sarif,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "kebab-case"))]
pub(crate) enum GraphKind {
    Markdown,
    SkillText,
    Rust,
    Python,
    Typescript,
}

impl From<GraphKind> for nfrd_core::graph::extract::ArtifactKind {
    fn from(kind: GraphKind) -> Self {
        match kind {
            GraphKind::Markdown => Self::Markdown,
            GraphKind::SkillText => Self::SkillText,
            GraphKind::Rust => Self::Rust,
            GraphKind::Python => Self::Python,
            GraphKind::Typescript => Self::TypeScript,
        }
    }
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub(crate) enum OutdatedEncoding {
    #[default]
    Tsv,
    Json,
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub(crate) enum SchemaTarget {
    Manifest,
    Lockfile,
    Stamp,
    Index,
    TrustRoot,
    ScanReport,
    Registries,
    WorkspaceConfig,
    Memory,
    LlmRoutes,
    UxScene,
    UxMatrixSpec,
    All,
}

#[cfg(feature = "package")]
impl SchemaTarget {
    pub(crate) fn into_core(self) -> Option<nfrd_core::schema::SchemaKind> {
        use nfrd_core::schema::SchemaKind;
        const MAP: &[(SchemaTarget, SchemaKind)] = &[
            (SchemaTarget::Manifest, SchemaKind::Manifest),
            (SchemaTarget::Lockfile, SchemaKind::Lockfile),
            (SchemaTarget::Stamp, SchemaKind::Stamp),
            (SchemaTarget::Index, SchemaKind::Index),
            (SchemaTarget::TrustRoot, SchemaKind::TrustRoot),
            (SchemaTarget::ScanReport, SchemaKind::ScanReport),
            (SchemaTarget::Registries, SchemaKind::Registries),
            (SchemaTarget::WorkspaceConfig, SchemaKind::WorkspaceConfig),
            (SchemaTarget::Memory, SchemaKind::Memory),
            (SchemaTarget::LlmRoutes, SchemaKind::LlmRoutes),
            (SchemaTarget::UxScene, SchemaKind::UxScene),
            (SchemaTarget::UxMatrixSpec, SchemaKind::UxMatrixSpec),
        ];
        MAP.iter().find(|(t, _)| *t == self).map(|(_, k)| *k)
    }
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum TraceFormatArg {
    #[default]
    Ndjson,
    Antigravity,
    Grok,
    Openai,
    Junie,
}

#[cfg(feature = "package")]
impl From<TraceFormatArg> for nfrd_core::trace::TraceFormat {
    fn from(fmt: TraceFormatArg) -> Self {
        match fmt {
            TraceFormatArg::Ndjson => Self::Ndjson,
            TraceFormatArg::Antigravity => Self::Antigravity,
            TraceFormatArg::Grok => Self::Grok,
            TraceFormatArg::Openai => Self::OpenAi,
            TraceFormatArg::Junie => Self::Junie,
        }
    }
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub(crate) enum MemoryKindArg {
    #[default]
    Fact,
    Gotcha,
    Invariant,
    Workflow,
}

#[cfg(feature = "package")]
impl From<MemoryKindArg> for nfrd_core::memory::MemoryKind {
    fn from(kind: MemoryKindArg) -> Self {
        match kind {
            MemoryKindArg::Fact => Self::Fact,
            MemoryKindArg::Gotcha => Self::Gotcha,
            MemoryKindArg::Invariant => Self::Invariant,
            MemoryKindArg::Workflow => Self::Workflow,
        }
    }
}

pub(crate) fn extract_context(
    kind: GraphKind,
    text: &str,
    budget: usize,
) -> Result<String, nfrd_core::graph::extract::ExtractError> {
    nfrd_core::graph::extract::extract(kind.into(), text)?.render_tsv(budget)
}

pub(crate) fn status(registry: &Registry) -> String {
    let available = registry
        .available_features()
        .into_iter()
        .collect::<Vec<_>>();
    let enabled = registry.features().map(|f| f.name()).collect::<Vec<_>>();
    format!(
        "version: {}\nruleset: {}\ncompiled: {}\nenabled: {}\n",
        env!("CARGO_PKG_VERSION"),
        nfrd_core::security::RULESET_VERSION,
        available.join(", "),
        enabled.join(", ")
    )
}

pub(crate) fn resolve_projected(
    registry: &Registry,
    ids: &[String],
    format: Encoding,
    budget: TokenBudget,
    tier: Option<ProjectionTier>,
) -> Result<ProjectedOutput, nfrd_core::Error> {
    let ids: Vec<_> = ids.iter().map(String::as_str).collect();
    render_projected(
        &registry.resolve(Request { ids: &ids })?,
        format.into(),
        budget,
        tier,
    )
}
