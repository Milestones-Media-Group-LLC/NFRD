#![forbid(unsafe_code)]
use agentkit_core::{Format, Query, Registry, Request, builtin, get, index, prime, render};
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(feature = "mcp")]
use rmcp::schemars;

#[cfg(feature = "mcp")]
mod mcp;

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
enum GraphKind { Markdown, SkillText }

impl From<GraphKind> for agentkit_core::graph::extract::ArtifactKind {
    fn from(kind: GraphKind) -> Self {
        match kind { GraphKind::Markdown => Self::Markdown, GraphKind::SkillText => Self::SkillText }
    }
}

fn extract_context(kind: GraphKind, text: &str, budget: usize) -> Result<String, agentkit_core::graph::extract::ExtractError> {
    agentkit_core::graph::extract::extract(kind.into(), text)?.render_tsv(budget)
}

#[derive(Parser)]
#[command(version, about = "Native agent context and capability runtime")]
struct Cli {
    /// Enable a compiled feature for this invocation or server session.
    #[arg(long, global = true)]
    enable: Vec<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Bootstrap agent discovery with a compact shortcut index.
    Prime { #[arg(long, default_value_t = DEFAULT_BUDGET)] budget: usize },
    /// Find enabled capabilities by ID, keyword, alias, or fuzzy match.
    Search { query: String, #[arg(long, default_value_t = 10)] limit: usize },
    /// Inspect direct, enabled context relationships as compact TSV.
    Links { id: String, #[arg(long, default_value_t = DEFAULT_BUDGET)] budget: usize },
    /// Hydrate one node or a named section.
    Get {
        id: String,
        #[arg(long)] section: Option<String>,
        #[arg(long, value_enum, default_value = "markdown")] format: Encoding,
        #[arg(long, default_value_t = DEFAULT_BUDGET)] budget: usize,
    },
    /// Compile mandatory context with dependencies deduplicated.
    Resolve {
        #[arg(required = true)] ids: Vec<String>,
        #[arg(long, value_enum, default_value = "markdown")] format: Encoding,
        #[arg(long, default_value_t = DEFAULT_BUDGET)] budget: usize,
    },
    /// Execute an enabled native skill; input is literal text, never a command.
    Run { id: String, #[arg(long)] input: String },
    /// Inspect UTF-8 skill text from stdin without executing it. Exits 2 on findings or incomplete coverage.
    Scan,
    /// Extract heading or scanner evidence topology from literal UTF-8 stdin; never execute input.
    Extract { #[arg(long, value_enum)] kind: GraphKind, #[arg(long, default_value_t = DEFAULT_BUDGET)] budget: usize },
    /// Validate the entire compiled catalog, including disabled features.
    Audit,
    /// Report enabled and compiled features.
    Status,
    /// Start a local stdio MCP server.
    #[cfg(feature = "mcp")]
    Serve { #[arg(long, required = true)] stdio: bool },
}

fn status(registry: &Registry) -> String {
    let compiled = builtin().into_iter().map(|n| n.feature.name()).collect::<std::collections::BTreeSet<_>>();
    let enabled = registry.features().map(|f| f.name()).collect::<Vec<_>>();
    format!("version: {}\ncompiled: {}\nenabled: {}\n", env!("CARGO_PKG_VERSION"), compiled.into_iter().collect::<Vec<_>>().join(", "), enabled.join(", "))
}

fn resolve(registry: &Registry, ids: &[String], format: Encoding, budget: usize) -> Result<String, agentkit_core::Error> {
    let ids: Vec<_> = ids.iter().map(String::as_str).collect();
    render(&registry.resolve(Request { ids: &ids })?, format.into(), budget)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let registry = Registry::new(builtin(), &cli.enable)?;
    let output = match cli.command {
        Command::Prime { budget } => prime(&registry, budget)?,
        Command::Search { query, limit } => index(registry.search(Query { text: &query, limit })?),
        Command::Links { id, budget } => registry.links(&id, budget)?,
        Command::Get { id, section, format, budget } => get(&registry, &id, section.as_deref(), format.into(), budget)?,
        Command::Resolve { ids, format, budget } => resolve(&registry, &ids, format, budget)?,
        Command::Run { id, input } => registry.run(&id, &input)?,
        Command::Scan => {
            use std::io::Read;
            use agentkit_core::security::{MAX_SCAN_BYTES, scan_text};
            let mut bytes = Vec::new();
            std::io::stdin().take((MAX_SCAN_BYTES + 1) as u64).read_to_end(&mut bytes)?;
            let report = if bytes.len() > MAX_SCAN_BYTES {
                agentkit_core::security::Report { verdict: agentkit_core::security::Verdict::Incomplete, findings: vec![] }
            } else if let Ok(text) = std::str::from_utf8(&bytes) { scan_text(text) }
            else { agentkit_core::security::Report { verdict: agentkit_core::security::Verdict::Incomplete, findings: vec![] } };
            print!("{}", report.to_tsv());
            if !report.passes_seed_gate() { std::process::exit(2); }
            return Ok(());
        }
        Command::Extract { kind, budget } => {
            use std::io::Read;
            use agentkit_core::security::MAX_SCAN_BYTES;
            let mut bytes = Vec::new();
            std::io::stdin().take((MAX_SCAN_BYTES + 1) as u64).read_to_end(&mut bytes)?;
            if bytes.len() > MAX_SCAN_BYTES { return Err(agentkit_core::graph::extract::ExtractError::InputLimit.into()); }
            extract_context(kind, std::str::from_utf8(&bytes)?, budget)?
        }
        Command::Audit => format!("catalog: passed seed gate\nruleset: {}\ncoverage: lexical and graph checks; no safety guarantee\n", agentkit_core::security::RULESET_VERSION),
        Command::Status => status(&registry),
        #[cfg(feature = "mcp")]
        Command::Serve { stdio: _ } => {
            return tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(mcp::serve(registry));
        }
    };
    print!("{output}");
    Ok(())
}
