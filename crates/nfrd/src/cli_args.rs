#[cfg(feature = "design")]
use crate::baseline_cli::UxBaselineCmd;
#[cfg(feature = "ast")]
use crate::cli_subcommands::WorkspaceCmd;
#[cfg(feature = "package")]
use crate::cli_subcommands::{MemoryCmd, PkgCmd};
use crate::cli_types::{
    DEFAULT_BUDGET, Encoding, GraphKind, LinkDirection, ProjectionLevel, RunEncoding, ScanEncoding,
    ScanKind,
};
#[cfg(feature = "design-vision")]
use crate::vision_cli::UxVisualFormat;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Native agent context, graph and capability runtime")]
pub(crate) struct Cli {
    /// Enable a compiled feature or installed cellar package for this session.
    #[arg(long, global = true)]
    pub(crate) enable: Vec<String>,
    /// Optional local cellar store directory containing Nfrd.lock.
    #[cfg(feature = "package")]
    #[arg(long, global = true)]
    pub(crate) store: Option<PathBuf>,
    /// Optional workspace session config (`nfrd.toml`); never auto-loaded from CWD.
    #[cfg(feature = "package")]
    #[arg(long, global = true)]
    pub(crate) config: Option<PathBuf>,
    /// Optional .nfrd workspace directory (repo root or .nfrd dir); never auto-loaded from CWD.
    #[cfg(feature = "package")]
    #[arg(long, global = true)]
    pub(crate) workspace: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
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
    /// Execute a native skill; input is literal text, never a command.
    /// Explicitly targeted compiled skills auto-enable their feature unless excluded by workspace policy.
    Run(Box<RunArgs>),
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
        /// Optional release stamp (`.stamp.toml`); requires `--trusted-key` and a `.nfrd.tar` target.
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
        /// Distribution directory containing `.nfrd.tar` + `.stamp.toml` files (defaults to `--from-index` parent dir).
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
        /// Distribution directory containing `.nfrd.tar` + `.stamp.toml` files (defaults to `--from-index` parent dir).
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
    /// Verify builtin catalog, cellar lockfile digests, security ruleset, and local UX toolchain (CLI-only).
    #[cfg(feature = "package")]
    Doctor {
        #[arg(short = 'v', long)]
        verbose: bool,
        #[arg(long, value_enum, default_value = "text")]
        format: RunEncoding,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        collector: Option<PathBuf>,
        #[arg(long)]
        python: Option<PathBuf>,
        /// Explicit Chromium/Chrome executable path (overrides NFRD_CHROMIUM_PATH).
        #[arg(long)]
        browser_executable: Option<PathBuf>,
    },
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
    /// Analyze PNG screenshots (and optional hybrid UxSceneBundle JSON) into the UX fit matrix (CLI-only).
    #[cfg(feature = "design-vision")]
    UxVisual {
        /// Screenshot input `<tier>=<path.png>` (`phone`, `tablet`, `desktop`, or `ultrawide`; repeatable, up to 4).
        #[arg(long = "viewport", required = true)]
        viewports: Vec<String>,
        /// Optional hybrid UxSceneBundle JSON file (regular non-symlink, <= 64 KiB) enriched with rendered pixels.
        #[arg(long)]
        scene: Option<PathBuf>,
        /// Optional NFRD design profile ID (defaults to `universal-accessible` or the scene's profile).
        #[arg(long)]
        profile: Option<String>,
        /// Optional output tone (`standard` or `barbaric`).
        #[arg(long, value_enum)]
        tone: Option<crate::cli_types::ToneArg>,
        /// Output encoding (`tsv` or `json`).
        #[arg(long, value_enum, default_value = "tsv")]
        format: UxVisualFormat,
        /// Optional declarative MatrixSpec JSON file (regular non-symlink, <= 64 KiB).
        #[arg(long)]
        matrix_spec: Option<PathBuf>,
        /// Optional built-in UX matrix preset (`editorial-craft`, `strict-wcag`, `material-3`, `apple-hig`, `wcag-2.2-aa`, `wcag-2.2-aaa`, `golden-30`; falls back to `[ux].default_preset`).
        #[arg(long, conflicts_with = "matrix_spec")]
        preset: Option<String>,
        /// Exit 2 if any verdict meets or exceeds this severity (`review`, `high`, or `incomplete`).
        #[arg(long, value_enum)]
        fail_on: Option<crate::cli_types::FailOnArg>,
        /// Exit 2 unless coverage is explicitly reported as complete with no truncation.
        #[arg(long)]
        require_complete: bool,
        /// Analysis scope (`full-document` / `full_document` or `viewport`; falls back to `[ux].default_scope`).
        #[arg(long, value_enum)]
        scope: Option<crate::cli_types::ScopeArg>,
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long, default_value_t = 0.05)]
        baseline_tolerance: f64,
        /// Optional built-in UX curve manifold ID (e.g. `golden-30`; falls back to `[ux].default_curve`).
        #[arg(long, conflicts_with = "curve_file")]
        curve: Option<String>,
        /// Optional custom UX manifold JSON file (regular non-symlink, <= 64 KiB; falls back to `[ux].default_curve`).
        #[arg(long, conflicts_with = "curve")]
        curve_file: Option<PathBuf>,
    },
    /// Capture live URL/HTML via bundled Playwright collector and run hybrid UX audit (CLI-only).
    #[cfg(feature = "design-vision")]
    #[command(after_help = crate::cli_help::UX_COLLECT_HELP)]
    UxCollect {
        /// Target URL (`http://`, `https://`, `file://`, `data:text/html,`) or local HTML file.
        #[arg(long)]
        url: String,
        /// Comma-separated viewport tiers (`phone,tablet,desktop,ultrawide`; 1..=4 unique).
        #[arg(long, default_value = "phone,desktop")]
        viewports: String,
        /// Analysis scope (`viewport` default, or `full-document` / `full_document`; falls back to `[ux].default_scope`).
        #[arg(long, value_enum)]
        scope: Option<crate::cli_types::ScopeArg>,
        /// Built-in UX matrix preset (falls back to `[ux].default_preset`, else `editorial-craft` when no preset/spec/profile is given; includes `golden-30`).
        #[arg(long, conflicts_with = "matrix_spec")]
        preset: Option<String>,
        /// Optional NFRD design profile ID (defaults to `editorial-longform` with default preset, else `universal-accessible`).
        #[arg(long)]
        profile: Option<String>,
        /// Optional declarative MatrixSpec JSON file (regular non-symlink, <= 64 KiB).
        #[arg(long, conflicts_with = "preset")]
        matrix_spec: Option<PathBuf>,
        /// Optional output tone (`standard` or `barbaric`).
        #[arg(long, value_enum)]
        tone: Option<crate::cli_types::ToneArg>,
        /// Output encoding (`tsv` or `json`).
        #[arg(long, value_enum, default_value = "tsv")]
        format: UxVisualFormat,
        /// Exit 2 if any verdict meets or exceeds this severity (`review`, `high`, or `incomplete`).
        #[arg(long, value_enum)]
        fail_on: Option<crate::cli_types::FailOnArg>,
        /// Exit 2 unless coverage is explicitly reported as complete with no truncation.
        #[arg(long)]
        require_complete: bool,
        /// Forward `--ignore-https-errors` to Playwright for isolated/proxy TLS environments.
        #[arg(long)]
        ignore_https_errors: bool,
        /// Persist `scene.json` and captured PNGs in this directory instead of a temp dir.
        #[arg(long)]
        save_dir: Option<PathBuf>,
        /// Explicit path to `collect_ux_scene.py` (overrides `NFRD_UX_COLLECTOR`).
        #[arg(long)]
        collector: Option<PathBuf>,
        /// Explicit Python 3.10+ interpreter path.
        #[arg(long)]
        python: Option<PathBuf>,
        /// Explicit Chromium/Chrome executable path (overrides NFRD_CHROMIUM_PATH).
        #[arg(long)]
        browser_executable: Option<PathBuf>,
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long, default_value_t = 0.05)]
        baseline_tolerance: f64,
        /// Optional built-in UX curve manifold ID (e.g. `golden-30`; falls back to `[ux].default_curve`).
        #[arg(long, conflicts_with = "curve_file")]
        curve: Option<String>,
        /// Optional custom UX manifold JSON file (regular non-symlink, <= 64 KiB; falls back to `[ux].default_curve`).
        #[arg(long, conflicts_with = "curve")]
        curve_file: Option<PathBuf>,
    },
    /// Calibrate a declarative MatrixSpec JSON preset (or `--manifold` curve) from 1..=64 complete UxSceneBundle examples (CLI-only).
    #[cfg(feature = "design")]
    UxCalibrate {
        /// Identifier slug for the calibrated MatrixSpec (`^[a-z0-9][a-z0-9._-]{1,63}$`).
        #[arg(long)]
        id: String,
        /// Complete non-truncated UxSceneBundle JSON file (regular non-symlink, <= 64 KiB; repeatable, 1..=64).
        #[arg(long = "scene")]
        scenes: Vec<PathBuf>,
        /// Goldens folder containing `MANIFEST.tsv` (verifies scene+baseline SHA-256, requires complete evidence, selects ONLY `reference` split — excludes `heldout` and `controlled`; falls back to `[ux].goldens_dir`).
        #[arg(long)]
        goldens_dir: Option<PathBuf>,
        /// Explicit design-theory or surface tag filter when calibrating from `--goldens-dir` (repeatable; does NOT inherit `[ux].default_tags`).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Distill a 6D linear-algebra UxManifold JSON curve instead of a MatrixSpec.
        #[arg(long)]
        manifold: bool,
    },
    #[cfg(feature = "design")]
    #[command(after_help = crate::cli_help::UX_BASELINE_HELP)]
    UxBaseline {
        #[command(subcommand)]
        action: UxBaselineCmd,
    },
    /// Record, verify (reproducibility), eval-accuracy (controlled ground truth), and list UX golden baselines.
    #[cfg(feature = "design")]
    UxGolden {
        #[command(subcommand)]
        action: crate::ux_defaults_cli::UxGoldenCmd,
    },
    /// Start a local stdio MCP server with bounded 256 KiB JSON-RPC frame enforcement.
    #[cfg(feature = "mcp")]
    Serve {
        #[arg(long, required = true)]
        stdio: bool,
    },
}

#[derive(clap::Args)]
pub(crate) struct RunArgs {
    pub(crate) id: String,
    #[arg(
        long,
        conflicts_with_all = ["stdin", "files", "dirs", "changed_since"],
        required_unless_present_any = ["stdin", "files", "dirs", "changed_since"]
    )]
    pub(crate) input: Option<String>,
    /// Read literal UTF-8 skill input from stdin.
    #[arg(
        long,
        conflicts_with_all = ["input", "files", "dirs", "changed_since"],
        required_unless_present_any = ["input", "files", "dirs", "changed_since"]
    )]
    pub(crate) stdin: bool,
    /// Read literal UTF-8 skill input from one or more regular non-symlink local files (repeatable; CLI-only).
    #[arg(
        long = "file",
        conflicts_with_all = ["input", "stdin"],
        required_unless_present_any = ["input", "stdin", "dirs", "changed_since"]
    )]
    pub(crate) files: Vec<PathBuf>,
    /// Audit all supported regular non-symlink source files under one or more directories (repeatable; CLI-only).
    #[arg(
        long = "dir",
        conflicts_with_all = ["input", "stdin"],
        required_unless_present_any = ["input", "stdin", "files", "changed_since"]
    )]
    pub(crate) dirs: Vec<PathBuf>,
    /// Audit supported regular non-symlink files changed since a git ref (e.g. origin/integration; CLI-only).
    #[arg(
        long = "changed-since",
        conflicts_with_all = ["input", "stdin"],
        required_unless_present_any = ["input", "stdin", "files", "dirs"]
    )]
    pub(crate) changed_since: Option<String>,
    /// Optional language hint (e.g. rust, dart, go, python, ts, html, css, svg, dtcg); prepended as `lang:<LANG>` if absent.
    #[arg(long)]
    pub(crate) lang: Option<String>,
    /// Optional Barberism output tone (`standard` or `barbaric`); prepended as `tone:<TONE>` if absent.
    #[arg(long, value_enum)]
    pub(crate) tone: Option<crate::cli_types::ToneArg>,
    /// Output format for batch runs (`text` or `json`).
    #[arg(long, value_enum, default_value = "text")]
    pub(crate) format: RunEncoding,
    /// Optional declarative MatrixSpec JSON file (regular non-symlink, <= 64 KiB; CLI-only).
    #[arg(long)]
    pub(crate) matrix_spec: Option<PathBuf>,
    /// Optional built-in UX matrix preset (`editorial-craft`, `strict-wcag`, `material-3`, `apple-hig`, `wcag-2.2-aa`, `wcag-2.2-aaa`, `golden-30`; falls back to `[ux].default_preset` for `design.ux-matrix`).
    #[arg(long, conflicts_with = "matrix_spec")]
    pub(crate) preset: Option<String>,
    /// Exit 2 if any verdict meets or exceeds this severity (`review`, `high`, or `incomplete`).
    #[arg(long, value_enum)]
    pub(crate) fail_on: Option<crate::cli_types::FailOnArg>,
    /// Exit 2 unless coverage is explicitly reported as complete with no truncation.
    #[arg(long)]
    pub(crate) require_complete: bool,
    /// Analysis scope for `design.ux-matrix` (`full-document` / `full_document` or `viewport`; falls back to `[ux].default_scope`).
    #[arg(long, value_enum)]
    pub(crate) scope: Option<crate::cli_types::ScopeArg>,
    /// Write a UX regression baseline JSON for `design.ux-matrix` (CLI-only).
    #[arg(long)]
    pub(crate) write_baseline: Option<PathBuf>,
    /// Compare `design.ux-matrix` output against a baseline JSON; exits 2 on regression or mismatch.
    #[arg(long)]
    pub(crate) baseline: Option<PathBuf>,
    /// Allowed score drift tolerance (`0.0..=1.0`, default `0.05`) for `--baseline`.
    #[arg(long, default_value_t = 0.05)]
    pub(crate) baseline_tolerance: f64,
    /// Optional built-in UX curve manifold ID (e.g. `golden-30`; falls back to `[ux].default_curve`).
    #[arg(long, conflicts_with = "curve_file")]
    pub(crate) curve: Option<String>,
    /// Optional custom UX manifold JSON file (regular non-symlink, <= 64 KiB; falls back to `[ux].default_curve`).
    #[arg(long, conflicts_with = "curve")]
    pub(crate) curve_file: Option<PathBuf>,
}
