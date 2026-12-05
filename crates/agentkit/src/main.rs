#![forbid(unsafe_code)]
use agentkit_core::security::{ScanFormat, ScanTarget};
use agentkit_core::{
    Format, LinkMode, Query, Registry, Request, bounded_index, get, prime, render,
};
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(feature = "mcp")]
use rmcp::schemars;
#[cfg(any(feature = "package", feature = "ast"))]
use std::path::PathBuf;

#[cfg(feature = "mcp")]
mod mcp;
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

impl From<GraphKind> for agentkit_core::graph::extract::ArtifactKind {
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
) -> Result<String, agentkit_core::graph::extract::ExtractError> {
    agentkit_core::graph::extract::extract(kind.into(), text)?.render_tsv(budget)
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
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Bootstrap agent discovery with a compact shortcut index.
    Prime {
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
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
    },
    /// Compile mandatory context with dependencies deduplicated.
    Resolve {
        #[arg(required = true)]
        ids: Vec<String>,
        #[arg(long, value_enum, default_value = "markdown")]
        format: Encoding,
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
    },
    /// Execute an enabled native skill; input is literal text, never a command.
    Run {
        id: String,
        #[arg(long)]
        input: String,
    },
    /// Inspect UTF-8 input from stdin without executing it. Exits 2 on findings or incomplete coverage.
    Scan {
        #[arg(long, value_enum, default_value = "skill-text")]
        target: ScanKind,
        #[arg(long, value_enum, default_value = "tsv")]
        format: ScanEncoding,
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
    /// Install a verified declarative package (`AgentKit.toml`, dir, or `.agentkit.tar`) into the local cellar (CLI-only).
    #[cfg(feature = "package")]
    Install {
        source: PathBuf,
        /// Optional release stamp (`.stamp.toml`); requires `--trusted-key` and a `.agentkit.tar` source.
        #[arg(long, requires = "trusted_key")]
        stamp: Option<PathBuf>,
        /// Pinned 64-char lowercase hex Ed25519 signer public key; requires `--stamp`.
        #[arg(long, requires = "stamp")]
        trusted_key: Option<String>,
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
    /// Package author CI/CD tooling: init, check, keygen, stamp, verify, score, workflow (offline, CLI-only).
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
    /// Start a local stdio MCP server with bounded 256 KiB JSON-RPC frame enforcement.
    #[cfg(feature = "mcp")]
    Serve {
        #[arg(long, required = true)]
        stdio: bool,
    },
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
    /// Print a GitHub Actions release workflow template.
    Workflow,
}

#[cfg(feature = "ast")]
#[derive(Subcommand)]
enum WorkspaceCmd {
    /// Index bounded regular source files without following symlinks or executing code.
    Index {
        root: PathBuf,
        #[arg(long)]
        out: PathBuf,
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
        agentkit_core::security::RULESET_VERSION,
        available.join(", "),
        enabled.join(", ")
    )
}

fn resolve(
    registry: &Registry,
    ids: &[String],
    format: Encoding,
    budget: usize,
) -> Result<String, agentkit_core::Error> {
    let ids: Vec<_> = ids.iter().map(String::as_str).collect();
    render(
        &registry.resolve(Request { ids: &ids })?,
        format.into(),
        budget,
    )
}

#[cfg(feature = "package")]
fn default_store_dir(explicit: Option<&PathBuf>) -> PathBuf {
    explicit
        .cloned()
        .unwrap_or_else(|| PathBuf::from(".agentkit/store"))
}

fn load_nodes(
    #[cfg(feature = "package")] store_dir: Option<&PathBuf>,
) -> Result<Vec<agentkit_core::Capability>, Box<dyn std::error::Error>> {
    #[cfg(feature = "package")]
    {
        store::load_catalog_with_store(store_dir.map(PathBuf::as_path)).map_err(Into::into)
    }
    #[cfg(not(feature = "package"))]
    {
        Ok(agentkit_core::builtin())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    #[cfg(feature = "package")]
    match &cli.command {
        Command::Install {
            source,
            stamp,
            trusted_key,
        } => {
            let dir = default_store_dir(cli.store.as_ref());
            print!(
                "{}",
                store::install(source, &dir, stamp.as_deref(), trusted_key.as_deref())?
            );
            return Ok(());
        }
        Command::Uninstall { id } => {
            let dir = default_store_dir(cli.store.as_ref());
            print!("{}", store::uninstall(id, &dir)?);
            return Ok(());
        }
        Command::List => {
            print!("{}", store::list(cli.store.as_deref())?);
            return Ok(());
        }
        Command::Doctor => {
            print!("{}", store::doctor(cli.store.as_deref())?);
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
                PkgCmd::Workflow => pkg_cli::workflow().to_string(),
            };
            print!("{out}");
            return Ok(());
        }
        _ => {}
    }

    #[cfg(feature = "ast")]
    if let Command::Workspace { action } = &cli.command {
        let out = match action {
            WorkspaceCmd::Index { root, out } => workspace_cli::index_workspace(root, out)?,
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
        };
        print!("{out}");
        return Ok(());
    }

    let nodes = load_nodes(
        #[cfg(feature = "package")]
        cli.store.as_ref(),
    )?;
    let registry = Registry::new(nodes, &cli.enable)?;
    let output = match cli.command {
        Command::Prime { budget } => prime(&registry, budget)?,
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
        } => get(&registry, &id, section.as_deref(), format.into(), budget)?,
        Command::Resolve {
            ids,
            format,
            budget,
        } => resolve(&registry, &ids, format, budget)?,
        Command::Run { id, input } => registry.run(&id, &input)?,
        Command::Scan { target, format } => {
            use agentkit_core::security::{MAX_SCAN_BYTES, Report, Verdict, scan_target};
            use std::io::Read;
            let mut bytes = Vec::new();
            std::io::stdin()
                .take((MAX_SCAN_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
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
            use agentkit_core::security::MAX_SCAN_BYTES;
            use std::io::Read;
            let mut bytes = Vec::new();
            std::io::stdin()
                .take((MAX_SCAN_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_SCAN_BYTES {
                return Err(agentkit_core::graph::extract::ExtractError::InputLimit.into());
            }
            extract_context(kind, std::str::from_utf8(&bytes)?, budget)?
        }
        Command::Audit => format!(
            "catalog: passed seed gate\nruleset: {}\ncoverage: lexical and graph checks; no safety guarantee\n",
            agentkit_core::security::RULESET_VERSION
        ),
        Command::Status => status(&registry),
        #[cfg(feature = "mcp")]
        Command::Serve { stdio: _ } => {
            return tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(mcp::serve(registry));
        }
        #[cfg(feature = "package")]
        Command::Install { .. }
        | Command::Uninstall { .. }
        | Command::List
        | Command::Doctor
        | Command::Pkg { .. } => {
            unreachable!()
        }
        #[cfg(feature = "ast")]
        Command::Workspace { .. } => unreachable!(),
    };
    print!("{output}");
    Ok(())
}
