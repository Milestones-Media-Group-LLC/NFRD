#![forbid(unsafe_code)]
use clap::{Parser, Subcommand, ValueEnum};
use nfrd_core::security::{ScanFormat, ScanTarget};
use nfrd_core::{
    Format, LinkMode, ProjectedOutput, ProjectionTier, Query, Registry, Request, TokenBudget,
    bounded_index, get_projected, prime_projected, render_projected,
};
#[cfg(feature = "mcp")]
use rmcp::schemars;
#[cfg(feature = "package")]
use std::path::Path;
use std::path::PathBuf;

#[cfg(any(feature = "package", feature = "ast"))]
mod atomic_fs;
#[cfg(feature = "mcp")]
mod mcp;
#[cfg(feature = "package")]
mod memory_cli;
#[cfg(feature = "package")]
mod pkg_cli;
#[cfg(feature = "package")]
mod store;
#[cfg(feature = "ast")]
mod workspace_cli;

const DEFAULT_BUDGET: usize = 8192;

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "lowercase"))]
enum Encoding {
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
enum ProjectionLevel {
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
enum LinkDirection {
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
enum ScanKind {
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

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[cfg_attr(feature = "mcp", derive(serde::Deserialize, schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", serde(rename_all = "lowercase"))]
enum ScanEncoding {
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
enum GraphKind {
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

fn extract_context(
    kind: GraphKind,
    text: &str,
    budget: usize,
) -> Result<String, nfrd_core::graph::extract::ExtractError> {
    nfrd_core::graph::extract::extract(kind.into(), text)?.render_tsv(budget)
}

#[derive(Parser)]
#[command(version, about = "Native agent context, graph and capability runtime")]
struct Cli {
    /// Enable a compiled feature or installed cellar package for this session.
    #[arg(long, global = true)]
    enable: Vec<String>,
    /// Optional local cellar store directory containing AgentKit.lock.
    #[cfg(feature = "package")]
    #[arg(long, global = true)]
    store: Option<PathBuf>,
    /// Optional workspace session config (`nfrd.toml`); never auto-loaded from CWD.
    #[cfg(feature = "package")]
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Optional .nfrd workspace directory (repo root or .nfrd dir); never auto-loaded from CWD.
    #[cfg(feature = "package")]
    #[arg(long, global = true)]
    workspace: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Bootstrap agent discovery with a compact shortcut index.
    Prime {
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
        #[arg(long)]
        max_tokens: Option<usize>,
        #[arg(long, value_enum)]
        tier: Option<ProjectionLevel>,
    },
    /// Find enabled capabilities by ID, keyword, alias, or fuzzy match.
    Search {
        query: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Inspect enabled capability relationships (outgoing, incoming, or impact) as compact TSV.
    Links {
        id: String,
        #[arg(long, value_enum, default_value = "outgoing")]
        mode: LinkDirection,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Hydrate one node or a named section.
    Get {
        id: String,
        #[arg(long)]
        section: Option<String>,
        #[arg(long, value_enum, default_value = "markdown")]
        format: Encoding,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
        #[arg(long)]
        max_tokens: Option<usize>,
        #[arg(long, value_enum)]
        tier: Option<ProjectionLevel>,
    },
    /// Compile mandatory context with dependencies deduplicated.
    Resolve {
        #[arg(required = true)]
        ids: Vec<String>,
        #[arg(long, value_enum, default_value = "markdown")]
        format: Encoding,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
        #[arg(long)]
        max_tokens: Option<usize>,
        #[arg(long, value_enum)]
        tier: Option<ProjectionLevel>,
    },
    /// Execute an enabled native skill; input is literal text, never a command.
    Run {
        id: String,
        #[arg(long, conflicts_with_all = ["stdin", "file"], required_unless_present_any = ["stdin", "file"])]
        input: Option<String>,
        /// Read literal UTF-8 skill input from stdin (bounded to 64 KiB).
        #[arg(long, conflicts_with_all = ["input", "file"], required_unless_present_any = ["input", "file"])]
        stdin: bool,
        /// Read literal UTF-8 skill input from a regular non-symlink local file (bounded to 64 KiB; CLI-only).
        #[arg(long, conflicts_with_all = ["input", "stdin"], required_unless_present_any = ["input", "stdin"])]
        file: Option<PathBuf>,
        /// Optional language hint (e.g. rust, dart, go, python, ts, html, css, svg, dtcg); prepended as `lang:<LANG>` if absent.
        #[arg(long)]
        lang: Option<String>,
    },
    /// Inspect UTF-8 input from stdin or `--file` without executing it. Exits 2 on findings or incomplete coverage.
    Scan {
        #[arg(long, value_enum, default_value = "skill-text")]
        target: ScanKind,
        #[arg(long, value_enum, default_value = "tsv")]
        format: ScanEncoding,
        /// Read literal UTF-8 input from a regular non-symlink local file (bounded to 64 KiB; CLI-only).
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Extract bounded topology from literal UTF-8 stdin; never execute input.
    Extract {
        #[arg(long, value_enum)]
        kind: GraphKind,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Validate the entire compiled (and optional store) catalog, including disabled features.
    Audit,
    /// Report runtime version, scanner ruleset, and available/enabled features.
    Status,
    /// Install declarative package(s) from a local path, signed static index, or registered registry (CLI-only).
    #[cfg(feature = "package")]
    Install {
        targets: Vec<String>,
        /// Optional release stamp (`.stamp.toml`); requires `--trusted-key` and a `.agentkit.tar` target.
        #[arg(
            long,
            requires = "trusted_key",
            conflicts_with_all = ["from_index", "dist", "trust_root", "registry", "min_seq", "package_trust_root"]
        )]
        stamp: Option<PathBuf>,
        /// Pinned 64-char lowercase hex Ed25519 signer public key; used with `--stamp` or `--from-index`.
        #[arg(long, conflicts_with_all = ["trust_root", "registry"])]
        trusted_key: Option<String>,
        /// Verify and resolve targets against a signed static package index file.
        #[arg(long, conflicts_with_all = ["stamp", "registry"])]
        from_index: Option<PathBuf>,
        /// Distribution directory containing `.agentkit.tar` + `.stamp.toml` files (defaults to `--from-index` parent dir).
        #[arg(long, requires = "from_index", conflicts_with_all = ["stamp", "registry"])]
        dist: Option<PathBuf>,
        /// M-of-N trust root TOML file for verifying `--from-index`.
        #[arg(long, requires = "from_index", conflicts_with_all = ["stamp", "trusted_key", "registry"])]
        trust_root: Option<PathBuf>,
        /// Named registry configured via `pkg registry add` in the store.
        #[arg(long, conflicts_with_all = ["stamp", "from_index", "dist", "trust_root", "trusted_key"])]
        registry: Option<String>,
        /// Minimum allowed index sequence floor (`>= 1`).
        #[arg(long, conflicts_with = "stamp")]
        min_seq: Option<u64>,
        /// Optional M-of-N package-signer trust root TOML file (for index/registry bundle verification).
        #[arg(long, conflicts_with = "stamp")]
        package_trust_root: Option<PathBuf>,
        /// Resolve and verify the plan without writing to the store.
        #[arg(long)]
        dry_run: bool,
    },
    /// Upgrade installed cellar packages against a signed static index or registered registry (CLI-only).
    #[cfg(feature = "package")]
    Upgrade {
        targets: Vec<String>,
        /// Signed static package index file.
        #[arg(long, conflicts_with = "registry")]
        from_index: Option<PathBuf>,
        /// Distribution directory containing `.agentkit.tar` + `.stamp.toml` files (defaults to `--from-index` parent dir).
        #[arg(long, requires = "from_index", conflicts_with = "registry")]
        dist: Option<PathBuf>,
        /// M-of-N trust root TOML file for verifying `--from-index`.
        #[arg(long, requires = "from_index", conflicts_with_all = ["trusted_key", "registry"])]
        trust_root: Option<PathBuf>,
        /// Pinned 64-char lowercase hex Ed25519 signer public key for verifying `--from-index`.
        #[arg(long, requires = "from_index", conflicts_with_all = ["trust_root", "registry"])]
        trusted_key: Option<String>,
        /// Named registry configured via `pkg registry add` in the store.
        #[arg(long, conflicts_with_all = ["from_index", "dist", "trust_root", "trusted_key"])]
        registry: Option<String>,
        /// Minimum allowed index sequence floor (`>= 1`).
        #[arg(long)]
        min_seq: Option<u64>,
        /// Optional M-of-N package-signer trust root TOML file.
        #[arg(long)]
        package_trust_root: Option<PathBuf>,
        /// Resolve and verify the upgrade plan without writing to the store.
        #[arg(long)]
        dry_run: bool,
    },
    /// Uninstall a declarative package from the local cellar if nothing depends on it (CLI-only).
    #[cfg(feature = "package")]
    Uninstall { id: String },
    /// List compiled features and verified local cellar packages (CLI-only).
    #[cfg(feature = "package")]
    List,
    /// Verify builtin catalog, cellar lockfile digests, security ruleset and dependency closure (CLI-only).
    #[cfg(feature = "package")]
    Doctor,
    /// Roll back the local cellar to a previous revision or a package's previous version (CLI-only).
    #[cfg(feature = "package")]
    Rollback {
        #[arg(long, conflicts_with_all = ["package", "list"])]
        revision: Option<u64>,
        #[arg(long, conflicts_with_all = ["revision", "list"])]
        package: Option<String>,
        #[arg(long, conflicts_with_all = ["revision", "package"])]
        list: bool,
    },
    /// Package author CI/CD tooling: init, check, keygen, stamp, verify, score, index, registry, outdated, schema, workflow (offline, CLI-only).
    #[cfg(feature = "package")]
    Pkg {
        #[command(subcommand)]
        action: PkgCmd,
    },
    /// User-authorized workspace AST snapshot indexing and graph queries (CLI-only).
    #[cfg(feature = "ast")]
    Workspace {
        #[command(subcommand)]
        action: WorkspaceCmd,
    },
    /// Initialize a `.nfrd/` workspace, `.nfrd.ignore`, `config.toml`, and `memory.toml` (CLI-only).
    #[cfg(feature = "package")]
    Init {
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Discover package manifests and populate [[scopes]] in .nfrd/config.toml.
        #[arg(long)]
        discover: bool,
    },
    /// Manage quarantined proposals and verified persistent learning memory in `.nfrd/` (CLI-only).
    #[cfg(feature = "package")]
    Memory {
        #[command(subcommand)]
        action: MemoryCmd,
    },
    /// Start a local stdio MCP server with bounded 256 KiB JSON-RPC frame enforcement.
    #[cfg(feature = "mcp")]
    Serve {
        #[arg(long, required = true)]
        stdio: bool,
    },
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum OutdatedEncoding {
    #[default]
    Tsv,
    Json,
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, ValueEnum)]
enum SchemaTarget {
    Manifest,
    Lockfile,
    Stamp,
    Index,
    TrustRoot,
    ScanReport,
    Registries,
    WorkspaceConfig,
    Memory,
    All,
}

#[cfg(feature = "package")]
impl SchemaTarget {
    fn into_core(self) -> Option<nfrd_core::schema::SchemaKind> {
        use nfrd_core::schema::SchemaKind;
        match self {
            Self::Manifest => Some(SchemaKind::Manifest),
            Self::Lockfile => Some(SchemaKind::Lockfile),
            Self::Stamp => Some(SchemaKind::Stamp),
            Self::Index => Some(SchemaKind::Index),
            Self::TrustRoot => Some(SchemaKind::TrustRoot),
            Self::ScanReport => Some(SchemaKind::ScanReport),
            Self::Registries => Some(SchemaKind::Registries),
            Self::WorkspaceConfig => Some(SchemaKind::WorkspaceConfig),
            Self::Memory => Some(SchemaKind::Memory),
            Self::All => None,
        }
    }
}

#[cfg(feature = "package")]
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum MemoryKindArg {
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

#[cfg(feature = "package")]
#[derive(Subcommand)]
enum MemoryCmd {
    /// Propose a new learning memory entry into `.nfrd/proposed.toml` (quarantined until promoted).
    Propose {
        #[arg(long)]
        id: String,
        #[arg(long, value_enum, default_value = "fact")]
        kind: MemoryKindArg,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        command_hint: Option<String>,
        #[arg(long)]
        source_path: Option<String>,
        #[arg(long, requires = "source_path")]
        symbol_id: Option<String>,
        #[arg(long, requires = "source_path")]
        file_sha256: Option<String>,
    },
    /// List verified/stale entries from `memory.toml` (and optionally `proposed.toml`).
    List {
        #[arg(long, conflicts_with = "all")]
        proposed: bool,
        #[arg(long)]
        all: bool,
    },
    /// Promote a quarantined proposal from `proposed.toml` into `memory.toml`.
    Promote { id: String },
    /// Reject and delete an entry from `proposed.toml`.
    Reject { id: String },
    /// Check verified memory entries against an AST workspace snapshot for staleness.
    Check {
        #[arg(long)]
        snapshot: Option<PathBuf>,
        #[arg(long)]
        write: bool,
    },
    /// Prune stale entries from `memory.toml` (or clear `proposed.toml` with `--proposed`).
    Prune {
        #[arg(long)]
        proposed: bool,
    },
    /// Import Junie session traces into quarantined `.nfrd/proposed.toml` (LLM-free, scanner-gated).
    ImportJunie {
        #[arg(long)]
        sessions_dir: Option<PathBuf>,
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long, default_value_t = 50)]
        max_sessions: usize,
        #[arg(long)]
        dry_run: bool,
    },
}

#[cfg(feature = "package")]
#[derive(Subcommand)]
enum IndexCmd {
    /// Create an M-of-N index trust root TOML file (`--key id=hex64`).
    InitTrustRoot {
        out: PathBuf,
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        #[arg(long, default_value_t = 1)]
        threshold: usize,
    },
    /// Build and sign a deterministic StaticIndex from `.agentkit.tar` + `.stamp.toml` pairs in DIR.
    Build {
        dist_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long = "key-file")]
        key_files: Vec<PathBuf>,
        #[arg(long = "key-env")]
        key_envs: Vec<String>,
        #[arg(long, default_value_t = 1)]
        seq: u64,
        #[arg(long)]
        package_trust_root: Option<PathBuf>,
    },
    /// Strictly validate existing signatures on a StaticIndex and add an Ed25519 co-signature.
    Cosign {
        index: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, conflicts_with = "key_env")]
        key_file: Option<PathBuf>,
        #[arg(long)]
        key_env: Option<String>,
    },
    /// Strictly verify a StaticIndex against a trust root or pinned key and rollback sequence floor.
    Verify {
        index: PathBuf,
        #[arg(long, conflicts_with = "trusted_key")]
        trust_root: Option<PathBuf>,
        #[arg(long, conflicts_with = "trust_root")]
        trusted_key: Option<String>,
        #[arg(long, default_value_t = 1)]
        min_seq: u64,
    },
}

#[cfg(feature = "package")]
#[derive(Subcommand)]
enum RegistryCmd {
    /// Register and verify a pinned local static package registry in `<store>/registries.toml`.
    Add {
        name: String,
        #[arg(long)]
        index: PathBuf,
        #[arg(long)]
        dist: PathBuf,
        #[arg(long)]
        trust_root: PathBuf,
    },
    /// List configured local package registries from `<store>/registries.toml`.
    List,
    /// Remove a configured local package registry from `<store>/registries.toml`.
    Remove { name: String },
}

#[cfg(feature = "package")]
#[derive(Subcommand)]
enum PkgCmd {
    /// Scaffold a zero-permission AgentKit.toml in DIR.
    Init {
        dir: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Dry-run publish (`pub publish --dry-run`): admission, security scan, and deterministic digests.
    Check { path: PathBuf },
    /// Generate an Ed25519 signing key file (hex seed, mode 0600 on Unix). Prints the public key.
    Keygen { out: PathBuf },
    /// Build a deterministic `.agentkit.tar` bundle and Ed25519 `.stamp.toml` into `--out`.
    Stamp {
        path: PathBuf,
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        #[arg(long, conflicts_with = "key_env")]
        key_file: Option<PathBuf>,
        #[arg(long)]
        key_env: Option<String>,
    },
    /// Unpack and re-admit a `.agentkit.tar` bundle and verify its `.stamp.toml`; `--trusted-key` pins the signer.
    Verify {
        archive: PathBuf,
        stamp: PathBuf,
        #[arg(long)]
        trusted_key: Option<String>,
    },
    /// Static offline quality score (`pub points` analogue; advisory only).
    Score { path: PathBuf },
    /// Build, cosign, and verify signed static package indexes and M-of-N trust roots.
    Index {
        #[command(subcommand)]
        action: IndexCmd,
    },
    /// Manage pinned local static package registries in the store.
    Registry {
        #[command(subcommand)]
        action: RegistryCmd,
    },
    /// Compare installed cellar packages against a verified StaticIndex or configured registry.
    Outdated {
        #[arg(long, conflicts_with = "registry")]
        index: Option<PathBuf>,
        #[arg(long, requires = "index", conflicts_with_all = ["trusted_key", "registry"])]
        trust_root: Option<PathBuf>,
        #[arg(long, requires = "index", conflicts_with_all = ["trust_root", "registry"])]
        trusted_key: Option<String>,
        #[arg(long, conflicts_with_all = ["index", "trust_root", "trusted_key"])]
        registry: Option<String>,
        #[arg(long, default_value_t = 1)]
        min_seq: u64,
        #[arg(long, value_enum, default_value = "tsv")]
        format: OutdatedEncoding,
    },
    /// Print Draft 2020-12 JSON Schemas for NFRD's declarative formats.
    Schema {
        #[arg(value_enum)]
        kind: SchemaTarget,
    },
    /// Print a GitHub Actions release workflow template.
    Workflow,
}

#[cfg(feature = "ast")]
#[derive(Subcommand)]
enum WorkspaceCmd {
    /// Index bounded regular source files without following symlinks or executing code.
    Index {
        root: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[cfg(feature = "package")]
        #[arg(long)]
        scope: Option<String>,
    },
    /// Discover package manifests and render or write `[[scopes]]` config (CLI-only).
    #[cfg(feature = "package")]
    Scopes {
        #[arg(default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        write: bool,
    },
    /// Search symbols in a verified workspace snapshot.
    Symbols {
        snapshot: PathBuf,
        #[arg(default_value = "")]
        query: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Inspect k-hop neighborhood around a symbol or file node in a verified snapshot.
    Neighbors {
        snapshot: PathBuf,
        id: String,
        #[arg(long, default_value_t = 1)]
        depth: usize,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Compute transitive reverse-call impact set of a symbol in a verified snapshot.
    Impact {
        snapshot: PathBuf,
        id: String,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Find shortest relation-specific path between two nodes in a verified snapshot.
    Path {
        snapshot: PathBuf,
        from: String,
        to: String,
        #[arg(long, default_value = "calls")]
        relation: String,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Audit repository-scale architecture (cycles, fan-out, god nodes, boundary leaks, orphans).
    Audit {
        #[arg(
            value_name = "SNAPSHOT",
            required_unless_present = "snapshot_flag",
            conflicts_with = "snapshot_flag"
        )]
        snapshot: Option<PathBuf>,
        /// Alternate flag form for the verified workspace snapshot JSON path.
        #[arg(
            long = "snapshot",
            value_name = "SNAPSHOT",
            conflicts_with = "snapshot"
        )]
        snapshot_flag: Option<PathBuf>,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Compare two verified workspace snapshots for structural and cycle deltas.
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
}

fn status(registry: &Registry) -> String {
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

fn resolve_projected(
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

#[cfg(feature = "package")]
fn clean_optional_store(explicit: Option<&PathBuf>) -> Result<Option<PathBuf>, String> {
    explicit.map(|p| store::clean_non_empty_path(p)).transpose()
}

#[cfg(feature = "package")]
fn default_store_dir(explicit: Option<&PathBuf>) -> Result<PathBuf, String> {
    match clean_optional_store(explicit)? {
        Some(p) => Ok(p),
        None => Ok(PathBuf::from(".agentkit/store")),
    }
}

#[cfg(feature = "package")]
struct LoadedWorkspaceConfig {
    config: nfrd_core::workspace_config::WorkspaceConfig,
    resolved_store: Option<PathBuf>,
    #[cfg(feature = "ast")]
    repo_root: PathBuf,
}

#[cfg(feature = "package")]
fn load_workspace_config(
    config_path: &Path,
    cli_store: Option<&PathBuf>,
) -> Result<LoadedWorkspaceConfig, String> {
    use nfrd_core::workspace_config::{MAX_WORKSPACE_CONFIG_BYTES, WorkspaceConfig};

    let clean_cfg = store::clean_non_empty_path(config_path)?;
    let cfg_base = clean_cfg
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if cfg_base != Path::new(".") {
        if clean_cfg.is_relative()
            && !cfg_base
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            store::ensure_relative_components_no_symlink(Path::new("."), cfg_base, true)?;
        } else {
            store::ensure_non_symlink_dir(cfg_base)?;
        }
    }

    #[cfg(feature = "ast")]
    let repo_root = if cfg_base.file_name() == Some(std::ffi::OsStr::new(memory_cli::NFRD_DIRNAME))
    {
        cfg_base
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    } else {
        cfg_base.to_path_buf()
    };

    let raw = store::read_bounded_utf8(&clean_cfg, MAX_WORKSPACE_CONFIG_BYTES)?;
    let config =
        WorkspaceConfig::parse(&raw).map_err(|e| format!("{}: {e}", clean_cfg.display()))?;

    if let Some(cfg_store) = &config.store {
        let store_path = Path::new(cfg_store);
        if store_path.has_root() && !store_path.is_absolute() {
            return Err(format!(
                "ambiguous root-relative store path rejected: {cfg_store}"
            ));
        }
        if store_path.is_relative() {
            store::ensure_relative_components_no_symlink(cfg_base, store_path, true)?;
        }
    }

    let resolved_store = if let Some(s) = cli_store {
        Some(store::clean_non_empty_path(s)?)
    } else if let Some(cfg_store) = &config.store {
        let store_path = Path::new(cfg_store);
        let joined = if store_path.is_absolute() {
            store_path.to_path_buf()
        } else if cfg_base == Path::new(".") {
            Path::new(".").join(store_path)
        } else {
            cfg_base.join(store_path)
        };
        Some(store::clean_non_empty_path(&joined)?)
    } else {
        None
    };

    Ok(LoadedWorkspaceConfig {
        config,
        resolved_store,
        #[cfg(feature = "ast")]
        repo_root,
    })
}

#[cfg(feature = "package")]
fn merge_enable(
    cfg: Option<&nfrd_core::workspace_config::WorkspaceConfig>,
    cli_enable: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    for item in cfg
        .into_iter()
        .flat_map(|c| c.enable.iter())
        .chain(cli_enable.iter())
    {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

#[cfg(feature = "package")]
fn looks_like_explicit_local_path(target: &str) -> bool {
    target.is_empty()
        || target == "."
        || target == ".."
        || target.contains('/')
        || target.contains('\\')
        || target.ends_with(".toml")
        || target.ends_with(".tar")
}

#[cfg(feature = "package")]
struct SessionContext {
    loaded_cfg: Option<LoadedWorkspaceConfig>,
    resolved_store: Option<PathBuf>,
    verified_memory_count: Option<usize>,
    facts: Vec<nfrd_core::WorkspaceFact>,
    #[cfg(feature = "ast")]
    ws_paths: Option<memory_cli::WorkspacePaths>,
}

#[cfg(feature = "package")]
fn merge_facts(
    cfg_facts: Vec<nfrd_core::WorkspaceFact>,
    mem_facts: Vec<nfrd_core::WorkspaceFact>,
) -> Result<Vec<nfrd_core::WorkspaceFact>, nfrd_core::Error> {
    let mut merged = Vec::new();
    for fact in cfg_facts.into_iter().chain(mem_facts) {
        if merged
            .iter()
            .any(|existing: &nfrd_core::WorkspaceFact| existing.id == fact.id)
        {
            continue;
        }
        if merged.len() >= nfrd_core::economy::MAX_WORKSPACE_FACTS {
            return Err(nfrd_core::Error::InputLimit);
        }
        merged.push(fact);
    }
    Ok(merged)
}

#[cfg(feature = "package")]
fn handle_init_or_memory(cli: &Cli) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match &cli.command {
        Command::Init { dir, discover } => {
            let target = match cli.workspace.as_deref() {
                Some(ws) if dir == Path::new(".") => ws,
                Some(_) => {
                    return Err(
                        "pass either directory argument or --workspace with init, not both".into(),
                    );
                }
                None => dir.as_path(),
            };
            Ok(Some(memory_cli::init_workspace(target, *discover)?))
        }
        Command::Memory { action } => {
            let ws = cli.workspace.as_deref().unwrap_or_else(|| Path::new("."));
            let clean_ws = store::clean_non_empty_path(ws)?;
            store::ensure_existing_non_symlink_dir(&clean_ws)?;
            let paths = memory_cli::resolve_workspace_paths(&clean_ws)?;
            let out = run_memory_action(&paths, action)?;
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

#[cfg(feature = "package")]
fn run_memory_action(
    paths: &memory_cli::WorkspacePaths,
    action: &MemoryCmd,
) -> Result<String, String> {
    match action {
        MemoryCmd::Propose {
            id,
            kind,
            summary,
            command_hint,
            source_path,
            symbol_id,
            file_sha256,
        } => {
            let anchor = match source_path {
                Some(path) => Some(nfrd_core::memory::MemoryAnchor {
                    source_path: path.clone(),
                    symbol_id: symbol_id.clone(),
                    file_sha256: file_sha256.clone(),
                }),
                None if symbol_id.is_some() || file_sha256.is_some() => {
                    return Err("--symbol-id and --file-sha256 require --source-path".into());
                }
                None => None,
            };
            let entry = nfrd_core::memory::MemoryEntry {
                id: id.clone(),
                kind: (*kind).into(),
                summary: summary.clone(),
                command_hint: command_hint.clone(),
                anchor,
                status: nfrd_core::memory::MemoryStatus::Proposed,
                ruleset_version: nfrd_core::security::RULESET_VERSION.to_string(),
            };
            memory_cli::propose(paths, entry)
        }
        MemoryCmd::List { proposed, all } => memory_cli::list(paths, *all, *proposed),
        MemoryCmd::Promote { id } => memory_cli::promote(paths, id),
        MemoryCmd::Reject { id } => memory_cli::reject(paths, id),
        MemoryCmd::Check { snapshot, write } => {
            memory_cli::check(paths, snapshot.as_deref(), *write)
        }
        MemoryCmd::Prune { proposed } => memory_cli::prune(paths, *proposed),
        MemoryCmd::ImportJunie {
            sessions_dir,
            project,
            max_sessions,
            dry_run,
        } => memory_cli::import_junie(
            paths,
            sessions_dir.as_deref(),
            project.as_deref(),
            *max_sessions,
            *dry_run,
        ),
    }
}

#[cfg(feature = "package")]
fn resolve_session_context(cli: &Cli) -> Result<SessionContext, Box<dyn std::error::Error>> {
    let ws_paths = if let Some(ws) = cli.workspace.as_deref() {
        let clean_ws = store::clean_non_empty_path(ws)?;
        store::ensure_existing_non_symlink_dir(&clean_ws)?;
        let paths = memory_cli::resolve_workspace_paths(&clean_ws)?;
        store::ensure_existing_non_symlink_dir(&paths.repo_root)?;
        Some(paths)
    } else {
        None
    };

    let loaded_cfg = if let Some(cfg_path) = cli.config.as_ref() {
        Some(load_workspace_config(cfg_path, cli.store.as_ref())?)
    } else if let Some(paths) = ws_paths.as_ref()
        && store::path_exists_no_symlink(&paths.config_path)?
    {
        Some(load_workspace_config(
            &paths.config_path,
            cli.store.as_ref(),
        )?)
    } else {
        None
    };

    let resolved_store = match &loaded_cfg {
        Some(loaded) => loaded.resolved_store.clone(),
        None => clean_optional_store(cli.store.as_ref())?,
    }
    .or_else(|| ws_paths.as_ref().map(|p| p.store_dir.clone()));

    let (verified_memory_count, mem_facts) = if let Some(paths) = ws_paths.as_ref() {
        let facts = memory_cli::load_verified_memory_facts(paths)?;
        (Some(facts.len()), facts)
    } else {
        (None, Vec::new())
    };

    let cfg_facts = loaded_cfg
        .as_ref()
        .map(|c| c.config.core_facts())
        .unwrap_or_default();
    let facts = merge_facts(cfg_facts, mem_facts)?;

    Ok(SessionContext {
        loaded_cfg,
        resolved_store,
        verified_memory_count,
        facts,
        #[cfg(feature = "ast")]
        ws_paths,
    })
}

#[cfg(all(feature = "ast", feature = "package"))]
fn resolve_scoped_root(scope_id: &str, session: &SessionContext) -> Result<PathBuf, String> {
    let loaded = session.loaded_cfg.as_ref().ok_or_else(|| {
        "--scope requires --workspace or --config with loaded workspace config".to_string()
    })?;
    let scope = loaded
        .config
        .scopes
        .iter()
        .find(|s| s.id == scope_id)
        .ok_or_else(|| format!("unknown workspace scope: {scope_id}"))?;
    let repo_root = session
        .ws_paths
        .as_ref()
        .map(|p| &p.repo_root)
        .unwrap_or(&loaded.repo_root);
    let rel_scope = Path::new(&scope.root);
    if scope.root != "." {
        store::ensure_relative_components_no_symlink(repo_root, rel_scope, true)?;
    }
    let resolved = if scope.root == "." {
        repo_root.clone()
    } else if repo_root == Path::new(".") {
        rel_scope.to_path_buf()
    } else {
        repo_root.join(rel_scope)
    };
    store::ensure_existing_non_symlink_dir(&resolved)?;
    Ok(resolved)
}

#[cfg(all(feature = "ast", feature = "package"))]
fn run_workspace_index(
    root: Option<&Path>,
    out: Option<&Path>,
    scope: Option<&str>,
    session: &SessionContext,
) -> Result<String, String> {
    let target_root = match (root, scope) {
        (Some(_), Some(_)) => return Err("cannot combine <root> and --scope".into()),
        (None, None) => {
            return Err("provide <root> or --scope <id> with --workspace/--config".into());
        }
        (Some(r), None) => r.to_path_buf(),
        (None, Some(scope_id)) => resolve_scoped_root(scope_id, session)?,
    };
    let out_path = match out {
        Some(p) => p.to_path_buf(),
        None => session
            .ws_paths
            .as_ref()
            .map(|p| p.snapshot_path.clone())
            .ok_or_else(|| "--out is required unless --workspace is set".to_string())?,
    };
    workspace_cli::index_workspace(&target_root, &out_path)
}

#[cfg(all(feature = "ast", not(feature = "package")))]
fn run_workspace_index(
    root: Option<&std::path::Path>,
    out: Option<&std::path::Path>,
) -> Result<String, String> {
    let target_root = root.ok_or("provide <root> or --scope <id> with --workspace/--config")?;
    let out_path = out.ok_or("--out is required")?;
    workspace_cli::index_workspace(target_root, out_path)
}

#[cfg(all(feature = "ast", feature = "package"))]
fn run_workspace_scopes(
    root: &Path,
    write: bool,
    cli_config: Option<&Path>,
    session: &SessionContext,
) -> Result<String, String> {
    let effective_root = match session.ws_paths.as_ref() {
        Some(paths) if root == Path::new(".") => paths.repo_root.as_path(),
        _ => root,
    };
    let write_cfg = if write {
        if let Some(cfg) = cli_config {
            Some(cfg.to_path_buf())
        } else if let Some(paths) = session.ws_paths.as_ref() {
            Some(paths.config_path.clone())
        } else {
            Some(
                effective_root
                    .join(memory_cli::NFRD_DIRNAME)
                    .join(memory_cli::CONFIG_FILENAME),
            )
        }
    } else {
        None
    };
    workspace_cli::scopes_command(effective_root, write_cfg.as_deref())
}

#[cfg(all(feature = "ast", feature = "package"))]
fn append_scope_boundary_audit(
    snap: &nfrd_core::graph::workspace::WorkspaceSnapshot,
    mut out: String,
    budget: usize,
    session: &SessionContext,
) -> Result<String, String> {
    let Some(loaded) = session.loaded_cfg.as_ref() else {
        return Ok(out);
    };
    if loaded.config.scopes.is_empty() {
        return Ok(out);
    }
    const HEADER: &str = "\n# scope_boundaries\n";
    let max_total = budget.min(nfrd_core::security::MAX_SCAN_BYTES);
    let used = out.len().saturating_add(HEADER.len());
    if used > max_total {
        return Err(
            nfrd_core::graph::workspace::WorkspaceError::BudgetExceeded {
                required: used,
                budget: max_total,
            }
            .to_string(),
        );
    }
    let remaining = max_total - used;
    let boundary_out =
        nfrd_core::workspace_config::audit_scope_boundaries(snap, &loaded.config.scopes, remaining)
            .map_err(|e| e.to_string())?;
    out.push_str(HEADER);
    out.push_str(&boundary_out);
    Ok(out)
}

#[cfg(feature = "ast")]
fn run_workspace_command(
    action: &WorkspaceCmd,
    #[cfg(feature = "package")] cli: &Cli,
    #[cfg(feature = "package")] session: &SessionContext,
) -> Result<String, Box<dyn std::error::Error>> {
    let out = match action {
        #[cfg(feature = "package")]
        WorkspaceCmd::Index { root, out, scope } => {
            run_workspace_index(root.as_deref(), out.as_deref(), scope.as_deref(), session)?
        }
        #[cfg(not(feature = "package"))]
        WorkspaceCmd::Index { root, out } => run_workspace_index(root.as_deref(), out.as_deref())?,
        #[cfg(feature = "package")]
        WorkspaceCmd::Scopes { root, write } => {
            run_workspace_scopes(root, *write, cli.config.as_deref(), session)?
        }
        WorkspaceCmd::Symbols {
            snapshot,
            query,
            limit,
            budget,
        } => workspace_cli::load_snapshot(snapshot)?.query_symbols(query, *limit, *budget)?,
        WorkspaceCmd::Neighbors {
            snapshot,
            id,
            depth,
            budget,
        } => workspace_cli::load_snapshot(snapshot)?.query_neighbors(id, *depth, *budget)?,
        WorkspaceCmd::Impact {
            snapshot,
            id,
            budget,
        } => workspace_cli::load_snapshot(snapshot)?.query_impact(id, *budget)?,
        WorkspaceCmd::Path {
            snapshot,
            from,
            to,
            relation,
            budget,
        } => {
            let rel = workspace_cli::parse_ws_relation(relation)?;
            workspace_cli::load_snapshot(snapshot)?.query_path(from, to, rel, *budget)?
        }
        WorkspaceCmd::Audit {
            snapshot,
            snapshot_flag,
            budget,
        } => {
            let snap_path = snapshot
                .as_ref()
                .or(snapshot_flag.as_ref())
                .ok_or("snapshot path required")?;
            let snap = workspace_cli::load_snapshot(snap_path)?;
            let out = snap.audit_architecture(*budget)?;
            #[cfg(feature = "package")]
            let out = append_scope_boundary_audit(&snap, out, *budget, session)?;
            out
        }
        WorkspaceCmd::Diff { old, new, budget } => {
            nfrd_core::graph::workspace::WorkspaceSnapshot::diff_snapshots(
                &workspace_cli::load_snapshot(old)?,
                &workspace_cli::load_snapshot(new)?,
                *budget,
            )?
        }
    };
    Ok(out)
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "windows")]
    {
        match std::thread::Builder::new()
            .name("nfrd-main".to_string())
            .stack_size(8 * 1024 * 1024)
            .spawn(run_main_exit)
        {
            Ok(handle) => match handle.join() {
                Ok(code) => code,
                Err(payload) => std::panic::resume_unwind(payload),
            },
            Err(err) => {
                eprintln!("Error: {err:?}");
                std::process::ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        run_main_exit()
    }
}

fn run_main_exit() -> std::process::ExitCode {
    match run_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Box::new(Cli::parse());

    #[cfg(feature = "package")]
    if let Some(out) = handle_init_or_memory(&cli)? {
        print!("{out}");
        return Ok(());
    }

    #[cfg(feature = "package")]
    let session = Box::new(resolve_session_context(&cli)?);

    #[cfg(feature = "ast")]
    if let Command::Workspace { action } = &cli.command {
        let out = run_workspace_command(
            action,
            #[cfg(feature = "package")]
            &cli,
            #[cfg(feature = "package")]
            &session,
        )?;
        print!("{out}");
        return Ok(());
    }

    #[cfg(feature = "package")]
    let SessionContext {
        loaded_cfg,
        resolved_store,
        verified_memory_count,
        facts: session_facts,
        ..
    } = *session;

    #[cfg(feature = "package")]
    match &cli.command {
        Command::Install {
            targets,
            stamp,
            trusted_key,
            from_index,
            dist,
            trust_root,
            registry,
            min_seq,
            package_trust_root,
            dry_run,
        } => {
            use nfrd_core::solver::{PackageSpec, solve_install};

            let dir = default_store_dir(resolved_store.as_ref())?;
            let cfg_ref = loaded_cfg.as_ref().map(|c| &c.config);

            if stamp.is_some() {
                if *dry_run {
                    return Err("--dry-run cannot be used with local --stamp install".into());
                }
                if targets.len() != 1 {
                    return Err(
                        "local --stamp install requires exactly one .agentkit.tar path".into(),
                    );
                }
                print!(
                    "{}",
                    store::install(
                        Path::new(&targets[0]),
                        &dir,
                        stamp.as_deref(),
                        trusted_key.as_deref()
                    )?
                );
                return Ok(());
            }

            if trusted_key.is_some() && from_index.is_none() {
                return Err("--trusted-key requires --stamp or --from-index".into());
            }

            let cfg_default_reg = cfg_ref.and_then(|c| c.default_registry.as_deref());
            let has_explicit_index_or_reg = from_index.is_some() || registry.is_some();

            let is_solved_install = if has_explicit_index_or_reg {
                true
            } else if targets.is_empty() {
                if let Some(cfg) = cfg_ref {
                    if cfg.packages.is_empty() {
                        return Err(
                            "provide a package path, or configure [packages] in workspace config"
                                .into(),
                        );
                    }
                    if cfg.default_registry.is_none() {
                        return Err(
                            "workspace config specifies packages without default_registry; pass --from-index or --registry".into(),
                        );
                    }
                    true
                } else {
                    return Err(
                        "provide a local package path or targets with --from-index/--registry"
                            .into(),
                    );
                }
            } else if targets.len() > 1 {
                if cfg_default_reg.is_none() {
                    return Err(
                        "installing multiple targets requires --from-index, --registry, or workspace default_registry".into(),
                    );
                }
                true
            } else {
                let t = &targets[0];
                if looks_like_explicit_local_path(t) {
                    false
                } else if cfg_default_reg.is_some() && PackageSpec::parse(t).is_ok() {
                    true
                } else if std::fs::symlink_metadata(Path::new(t)).is_ok() {
                    false
                } else {
                    cfg_default_reg.is_some()
                }
            };

            if !is_solved_install {
                if min_seq.is_some() || package_trust_root.is_some() || *dry_run {
                    return Err(
                        "--min-seq, --package-trust-root, and --dry-run require --from-index, --registry, or workspace default_registry".into(),
                    );
                }
                print!(
                    "{}",
                    store::install(Path::new(&targets[0]), &dir, None, None)?
                );
                return Ok(());
            }

            let effective_registry = if from_index.is_some() {
                None
            } else {
                registry.as_deref().or(cfg_default_reg)
            };
            let specs: Vec<PackageSpec> = if targets.is_empty() {
                let cfg =
                    cfg_ref.ok_or_else(|| "at least one package spec is required".to_string())?;
                cfg.packages
                    .iter()
                    .map(|(id, req)| PackageSpec::parse(&format!("{id}@{req}")))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?
            } else {
                targets
                    .iter()
                    .map(|t| PackageSpec::parse(t))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?
            };

            let (verified_index, dist_dir, reg_meta) = store::load_verified_index_and_dist(
                Some(&dir),
                from_index.as_deref(),
                dist.as_deref(),
                trust_root.as_deref(),
                trusted_key.as_deref(),
                effective_registry,
                min_seq.unwrap_or(1),
            )?;

            store::ensure_non_symlink_dir(&dir)?;
            let installed = if store::path_exists_no_symlink(&dir)? {
                store::load_verified_packages(&dir)?
            } else {
                Vec::new()
            };
            let plan =
                solve_install(&specs, &installed, &verified_index).map_err(|e| e.to_string())?;
            let reg_update =
                reg_meta.map(|(state, name)| (state, name, verified_index.index_seq()));
            print!(
                "{}",
                store::apply_resolution_plan(
                    &dir,
                    &plan,
                    &dist_dir,
                    package_trust_root.as_deref(),
                    reg_update,
                    *dry_run,
                )?
            );
            return Ok(());
        }
        Command::Upgrade {
            targets,
            from_index,
            dist,
            trust_root,
            trusted_key,
            registry,
            min_seq,
            package_trust_root,
            dry_run,
        } => {
            use nfrd_core::solver::{PackageSpec, solve_upgrade};

            let dir = default_store_dir(resolved_store.as_ref())?;
            let cfg_default_reg = loaded_cfg
                .as_ref()
                .and_then(|c| c.config.default_registry.as_deref());
            let effective_registry = if from_index.is_some() {
                None
            } else {
                registry.as_deref().or(cfg_default_reg)
            };
            if from_index.is_none() && effective_registry.is_none() {
                return Err(
                    "upgrade requires --from-index, --registry, or workspace default_registry"
                        .into(),
                );
            }

            let specs: Vec<PackageSpec> = targets
                .iter()
                .map(|t| PackageSpec::parse(t))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;

            let (verified_index, dist_dir, reg_meta) = store::load_verified_index_and_dist(
                Some(&dir),
                from_index.as_deref(),
                dist.as_deref(),
                trust_root.as_deref(),
                trusted_key.as_deref(),
                effective_registry,
                min_seq.unwrap_or(1),
            )?;

            store::ensure_non_symlink_dir(&dir)?;
            let installed = if store::path_exists_no_symlink(&dir)? {
                store::load_verified_packages(&dir)?
            } else {
                Vec::new()
            };
            let plan =
                solve_upgrade(&specs, &installed, &verified_index).map_err(|e| e.to_string())?;
            let reg_update =
                reg_meta.map(|(state, name)| (state, name, verified_index.index_seq()));
            print!(
                "{}",
                store::apply_resolution_plan(
                    &dir,
                    &plan,
                    &dist_dir,
                    package_trust_root.as_deref(),
                    reg_update,
                    *dry_run,
                )?
            );
            return Ok(());
        }
        Command::Uninstall { id } => {
            let dir = default_store_dir(resolved_store.as_ref())?;
            print!("{}", store::uninstall(id, &dir)?);
            return Ok(());
        }
        Command::List => {
            let list_store = if loaded_cfg.is_some() {
                Some(default_store_dir(resolved_store.as_ref())?)
            } else {
                resolved_store.clone()
            };
            print!("{}", store::list(list_store.as_deref())?);
            return Ok(());
        }
        Command::Doctor => {
            let out = if let Some(ref loaded) = loaded_cfg {
                let doctor_store = Some(default_store_dir(resolved_store.as_ref())?);
                let effective_enable = merge_enable(Some(&loaded.config), &cli.enable);
                store::doctor_with_config(
                    doctor_store.as_deref(),
                    Some((&loaded.config, effective_enable.as_slice())),
                    verified_memory_count,
                )?
            } else if verified_memory_count.is_some() {
                store::doctor_with_config(resolved_store.as_deref(), None, verified_memory_count)?
            } else {
                store::doctor(resolved_store.as_deref())?
            };
            print!("{out}");
            return Ok(());
        }
        Command::Rollback {
            revision,
            package,
            list,
        } => {
            let dir = default_store_dir(resolved_store.as_ref())?;
            print!(
                "{}",
                store::rollback(&dir, *revision, package.as_deref(), *list)?
            );
            return Ok(());
        }
        Command::Pkg { action } => {
            let out = match action {
                PkgCmd::Init { dir, id } => pkg_cli::init(dir, id)?,
                PkgCmd::Check { path } => pkg_cli::check(path)?,
                PkgCmd::Keygen { out } => pkg_cli::keygen(out)?,
                PkgCmd::Stamp {
                    path,
                    out,
                    key_file,
                    key_env,
                } => pkg_cli::stamp(path, out, key_file.as_deref(), key_env.as_deref())?,
                PkgCmd::Verify {
                    archive,
                    stamp,
                    trusted_key,
                } => pkg_cli::verify(archive, stamp, trusted_key.as_deref())?,
                PkgCmd::Score { path } => pkg_cli::score(path)?,
                PkgCmd::Index { action } => match action {
                    IndexCmd::InitTrustRoot {
                        out,
                        keys,
                        threshold,
                    } => pkg_cli::index_init_trust_root(out, keys, *threshold)?,
                    IndexCmd::Build {
                        dist_dir,
                        out,
                        key_files,
                        key_envs,
                        seq,
                        package_trust_root,
                    } => pkg_cli::index_build(
                        dist_dir,
                        out,
                        key_files,
                        key_envs,
                        *seq,
                        package_trust_root.as_deref(),
                    )?,
                    IndexCmd::Cosign {
                        index,
                        out,
                        key_file,
                        key_env,
                    } => {
                        pkg_cli::index_cosign(index, out, key_file.as_deref(), key_env.as_deref())?
                    }
                    IndexCmd::Verify {
                        index,
                        trust_root,
                        trusted_key,
                        min_seq,
                    } => pkg_cli::index_verify(
                        index,
                        trust_root.as_deref(),
                        trusted_key.as_deref(),
                        *min_seq,
                    )?,
                },
                PkgCmd::Registry { action } => match action {
                    RegistryCmd::Add {
                        name,
                        index,
                        dist,
                        trust_root,
                    } => {
                        let dir = default_store_dir(resolved_store.as_ref())?;
                        store::registry_add(&dir, name, index, dist, trust_root)?
                    }
                    RegistryCmd::List => {
                        let list_store = if loaded_cfg.is_some() {
                            Some(default_store_dir(resolved_store.as_ref())?)
                        } else {
                            resolved_store.clone()
                        };
                        store::registry_list(list_store.as_deref())?
                    }
                    RegistryCmd::Remove { name } => {
                        let dir = default_store_dir(resolved_store.as_ref())?;
                        store::registry_remove(&dir, name)?
                    }
                },
                PkgCmd::Outdated {
                    index,
                    trust_root,
                    trusted_key,
                    registry,
                    min_seq,
                    format,
                } => {
                    let dir = default_store_dir(resolved_store.as_ref())?;
                    let cfg_default_reg = loaded_cfg
                        .as_ref()
                        .and_then(|c| c.config.default_registry.as_deref());
                    let effective_registry = if index.is_some() {
                        None
                    } else {
                        registry.as_deref().or(cfg_default_reg)
                    };
                    pkg_cli::outdated(
                        &dir,
                        index.as_deref(),
                        trust_root.as_deref(),
                        trusted_key.as_deref(),
                        effective_registry,
                        *min_seq,
                        matches!(format, OutdatedEncoding::Json),
                    )?
                }
                PkgCmd::Schema { kind } => pkg_cli::schema(kind.into_core())?,
                PkgCmd::Workflow => pkg_cli::workflow().to_string(),
            };
            print!("{out}");
            return Ok(());
        }
        _ => {}
    }

    #[cfg(feature = "package")]
    let effective_enable = merge_enable(loaded_cfg.as_ref().map(|c| &c.config), &cli.enable);
    #[cfg(not(feature = "package"))]
    let effective_enable = cli.enable.clone();

    let nodes = {
        #[cfg(feature = "package")]
        {
            if let Some(ref loaded) = loaded_cfg {
                let runtime_store = default_store_dir(resolved_store.as_ref())?;
                let pkgs = store::load_verified_packages(&runtime_store)?;
                loaded
                    .config
                    .verify_installed_packages(&pkgs)
                    .map_err(|e| e.to_string())?;
                let mut all = nfrd_core::builtin();
                for pkg in pkgs {
                    all.extend(pkg.capabilities);
                }
                all
            } else {
                store::load_catalog_with_store(resolved_store.as_deref())?
            }
        }
        #[cfg(not(feature = "package"))]
        {
            nfrd_core::builtin()
        }
    };
    let registry = Registry::new(nodes, &effective_enable)?;
    #[cfg(feature = "package")]
    let (registry, facts) = {
        let registry = if let Some(ref loaded) = loaded_cfg {
            let policy = loaded.config.pruning_policy().map_err(|e| e.to_string())?;
            registry.with_pruning(&policy)?
        } else {
            registry
        };
        (registry, session_facts)
    };
    #[cfg(not(feature = "package"))]
    let facts: Vec<nfrd_core::WorkspaceFact> = Vec::new();

    let output = match cli.command {
        Command::Prime {
            budget,
            max_tokens,
            tier,
        } => {
            prime_projected(
                &registry,
                &facts,
                TokenBudget::new(budget, max_tokens),
                tier.map(Into::into),
            )?
            .text
        }
        Command::Search {
            query,
            limit,
            budget,
        } => bounded_index(
            registry.search(Query {
                text: &query,
                limit,
            })?,
            budget,
        )?,
        Command::Links { id, mode, budget } => registry.links_mode(&id, mode.into(), budget)?,
        Command::Get {
            id,
            section,
            format,
            budget,
            max_tokens,
            tier,
        } => {
            get_projected(
                &registry,
                &id,
                section.as_deref(),
                format.into(),
                TokenBudget::new(budget, max_tokens),
                tier.map(Into::into),
            )?
            .text
        }
        Command::Resolve {
            ids,
            format,
            budget,
            max_tokens,
            tier,
        } => {
            resolve_projected(
                &registry,
                &ids,
                format,
                TokenBudget::new(budget, max_tokens),
                tier.map(Into::into),
            )?
            .text
        }
        Command::Run {
            id,
            input,
            stdin,
            file,
            lang,
        } => {
            use nfrd_core::security::MAX_SCAN_BYTES;
            let raw = if stdin {
                let bytes = read_bounded_cli_bytes(None, MAX_SCAN_BYTES)?;
                if bytes.len() > MAX_SCAN_BYTES {
                    return Err(nfrd_core::Error::InputLimit.into());
                }
                String::from_utf8(bytes)?
            } else if let Some(path) = file.as_deref() {
                let bytes = read_bounded_cli_bytes(Some(path), MAX_SCAN_BYTES)?;
                if bytes.len() > MAX_SCAN_BYTES {
                    return Err(nfrd_core::Error::InputLimit.into());
                }
                String::from_utf8(bytes)?
            } else {
                input.unwrap_or_default()
            };
            let prepared =
                apply_cli_lang(&id, raw, lang.as_deref(), file.as_deref(), MAX_SCAN_BYTES)?;
            registry.run(&id, &prepared)?
        }
        Command::Scan {
            target,
            format,
            file,
        } => {
            use nfrd_core::security::{MAX_SCAN_BYTES, Report, Verdict, scan_target};
            let bytes = read_bounded_cli_bytes(file.as_deref(), MAX_SCAN_BYTES)?;
            let report = if bytes.len() > MAX_SCAN_BYTES {
                Report {
                    verdict: Verdict::Incomplete,
                    coverage: "incomplete: input limit exceeded; no safety guarantee",
                    findings: vec![],
                }
            } else if let Ok(text) = std::str::from_utf8(&bytes) {
                scan_target(target.into(), text)
            } else {
                Report {
                    verdict: Verdict::Incomplete,
                    coverage: "incomplete: invalid utf-8 input; no safety guarantee",
                    findings: vec![],
                }
            };
            print!("{}", report.render(format.into()));
            if !report.passes_seed_gate() {
                std::process::exit(2);
            }
            return Ok(());
        }
        Command::Extract { kind, budget } => {
            use nfrd_core::security::MAX_SCAN_BYTES;
            use std::io::Read;
            let mut bytes = Vec::new();
            std::io::stdin()
                .take((MAX_SCAN_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_SCAN_BYTES {
                return Err(nfrd_core::graph::extract::ExtractError::InputLimit.into());
            }
            extract_context(kind, std::str::from_utf8(&bytes)?, budget)?
        }
        Command::Audit => format!(
            "catalog: passed seed gate\nruleset: {}\ncoverage: lexical and graph checks; no safety guarantee\n",
            nfrd_core::security::RULESET_VERSION
        ),
        Command::Status => status(&registry),
        #[cfg(feature = "mcp")]
        Command::Serve { stdio: _ } => {
            return tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(mcp::serve(registry, facts));
        }
        #[cfg(feature = "package")]
        Command::Install { .. }
        | Command::Upgrade { .. }
        | Command::Uninstall { .. }
        | Command::List
        | Command::Doctor
        | Command::Rollback { .. }
        | Command::Pkg { .. }
        | Command::Init { .. }
        | Command::Memory { .. } => {
            unreachable!()
        }
        #[cfg(feature = "ast")]
        Command::Workspace { .. } => unreachable!(),
    };
    print!("{output}");
    Ok(())
}

fn read_bounded_cli_bytes(
    file: Option<&std::path::Path>,
    max_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    match file {
        Some(path) => {
            if path.as_os_str().is_empty() {
                return Err("empty --file path rejected".into());
            }
            let meta =
                std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("symlink file rejected: {}", path.display()).into());
            }
            if !meta.is_file() {
                return Err(format!("expected regular file: {}", path.display()).into());
            }
            std::fs::File::open(path)?
                .take((max_bytes + 1) as u64)
                .read_to_end(&mut bytes)?;
        }
        None => {
            std::io::stdin()
                .take((max_bytes + 1) as u64)
                .read_to_end(&mut bytes)?;
        }
    }
    Ok(bytes)
}

fn infer_skill_lang(skill_id: &str, path: &std::path::Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match skill_id {
        "barberism.audit" => match ext.as_str() {
            "rs" => Some("rust"),
            "dart" => Some("dart"),
            "go" => Some("go"),
            "py" => Some("python"),
            "ts" | "tsx" | "mts" | "cts" => Some("typescript"),
            "js" | "jsx" | "mjs" | "cjs" => Some("javascript"),
            _ => None,
        },
        "design.ui-audit" => match ext.as_str() {
            "html" | "htm" => Some("html"),
            "css" => Some("css"),
            "svg" => Some("svg"),
            "json" => Some("dtcg"),
            _ => None,
        },
        _ => None,
    }
}

fn apply_cli_lang(
    skill_id: &str,
    text: String,
    explicit_lang: Option<&str>,
    file: Option<&std::path::Path>,
    max_bytes: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let resolved = if let Some(raw) = explicit_lang {
        let trimmed = raw.trim().to_ascii_lowercase();
        let valid = !trimmed.is_empty()
            && trimmed.len() <= 32
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if !valid {
            return Err(format!("invalid --lang value: {raw}").into());
        }
        Some((trimmed, true))
    } else if let Some(path) = file {
        infer_skill_lang(skill_id, path).map(|s| (s.to_string(), false))
    } else {
        None
    };

    let Some((lang, is_explicit)) = resolved else {
        return Ok(text);
    };
    let has_lang_header = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| line.trim_start().to_ascii_lowercase().starts_with("lang:"));
    if has_lang_header {
        if is_explicit {
            return Err("input already starts with a `lang:` header; omit --lang".into());
        }
        return Ok(text);
    }
    let out = format!("lang:{lang}\n{text}");
    if out.len() > max_bytes {
        return Err(nfrd_core::Error::InputLimit.into());
    }
    Ok(out)
}
