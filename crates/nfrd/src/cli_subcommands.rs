#[cfg(feature = "ast")]
use crate::cli_types::DEFAULT_BUDGET;
#[cfg(feature = "package")]
use crate::cli_types::{MemoryKindArg, OutdatedEncoding, SchemaTarget, TraceFormatArg};
use clap::Subcommand;
use std::path::PathBuf;

#[cfg(feature = "package")]
#[derive(Subcommand)]
pub(crate) enum MemoryCmd {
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
    /// Import trace events from `--file` or stdin into quarantined `.nfrd/proposed.toml` (CLI-only).
    ImportTrace {
        /// Optional regular non-symlink trace file (defaults to stdin, bounded to 64 MiB).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Source slug used in proposed entry IDs (2..=24 lowercase ASCII/digit/`-` chars).
        #[arg(long, default_value = "trace")]
        source: String,
        #[arg(long, value_enum, default_value = "ndjson")]
        format: TraceFormatArg,
        #[arg(long)]
        dry_run: bool,
    },
    /// Report cache-aware token/cost metrics and unused-tool exclude hints from a trace (CLI-only).
    TraceReport {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "ndjson")]
        format: TraceFormatArg,
        #[arg(long, default_value_t = 2)]
        min_sessions: usize,
    },
    /// Export a redacted friction dossier JSON from a trace for optional assistance (CLI-only).
    AssistDossier {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "ndjson")]
        format: TraceFormatArg,
        #[arg(long, default_value_t = 2)]
        min_sessions: usize,
    },
    /// Distill recurring trace friction into quarantined `.nfrd/proposed.toml` via unified `llm-routes.toml` (opt-in, CLI-only).
    #[cfg(feature = "assist")]
    Distill {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "ndjson")]
        format: TraceFormatArg,
        #[arg(long)]
        routes: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
}

#[cfg(feature = "package")]
#[derive(Subcommand)]
pub(crate) enum IndexCmd {
    /// Create an M-of-N index trust root TOML file (`--key id=hex64`).
    InitTrustRoot {
        out: PathBuf,
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        #[arg(long, default_value_t = 1)]
        threshold: usize,
    },
    /// Build and sign a deterministic StaticIndex from `.nfrd.tar` + `.stamp.toml` pairs in DIR.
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
pub(crate) enum RegistryCmd {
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
pub(crate) enum PkgCmd {
    /// Scaffold a zero-permission Nfrd.toml in DIR.
    Init {
        dir: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Dry-run publish (`pub publish --dry-run`): admission, security scan, and deterministic digests.
    Check { path: PathBuf },
    /// Generate an Ed25519 signing key file (hex seed, mode 0600 on Unix). Prints the public key.
    Keygen { out: PathBuf },
    /// Build a deterministic `.nfrd.tar` bundle and Ed25519 `.stamp.toml` into `--out`.
    Stamp {
        path: PathBuf,
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        #[arg(long, conflicts_with = "key_env")]
        key_file: Option<PathBuf>,
        #[arg(long)]
        key_env: Option<String>,
    },
    /// Unpack and re-admit a `.nfrd.tar` bundle and verify its `.stamp.toml`; `--trusted-key` pins the signer.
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
pub(crate) enum WorkspaceCmd {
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
    /// Ultra-compact single-shot lookup: symbol + direct callers/callees + relevant invariants.
    Lookup {
        snapshot: PathBuf,
        query: String,
        #[arg(long, default_value_t = 5)]
        limit: usize,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Inspect repository CI/GitOps workflow brick pin health and floating-ref drift.
    Health {
        #[arg(default_value = ".")]
        root: PathBuf,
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
