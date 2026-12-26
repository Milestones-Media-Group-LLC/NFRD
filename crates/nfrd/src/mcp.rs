mod args;
mod hydration;
#[cfg(test)]
mod tests;

use crate::cli_types::{DEFAULT_BUDGET, extract_context, status};
use args::{
    ExtractArgs, GetArgs, LinksArgs, PrimeArgs, ResolveArgs, RunArgs, ScanArgs, SearchArgs,
};
use hydration::{get_with_ledger, resolve_with_ledger};
use nfrd_core::{
    FailureLoopTracker, HydrationLedger, Query, Registry, TokenBudget, WorkspaceFact,
    bounded_index_with_stats, prime_projected_with_stats,
};
use rmcp::{
    RoleServer, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    tool, tool_router,
    transport::{async_rw::AsyncRwTransport, io::stdio_pipes},
};
use std::sync::{Arc, Mutex};

/// Hard frame ceiling (256 KiB) enforced on stdio JSON-RPC before buffering/parsing.
pub const MAX_RPC_FRAME_BYTES: usize = 256 * 1024;
const DEFAULT_LOOP_REPEAT_THRESHOLD: usize = 3;

#[derive(Clone)]
struct Server {
    registry: Registry,
    facts: Vec<WorkspaceFact>,
    upstream_status: String,
    ledger: Arc<Mutex<HydrationLedger>>,
    loop_tracker: Arc<Mutex<FailureLoopTracker>>,
}

impl Server {
    fn finish_tool<E: std::fmt::Display>(
        &self,
        tool_id: &str,
        args_sig: &str,
        output: Result<String, E>,
    ) -> CallToolResult {
        match output {
            Ok(text) => {
                self.loop_tracker
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .record_success();
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Err(error) => {
                let mut msg = error.to_string();
                let args_sha = nfrd_core::hash::sha256_hex(args_sig.as_bytes());
                let err_sha = nfrd_core::hash::sha256_hex(msg.as_bytes());
                let warning = self
                    .loop_tracker
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .record_failure(tool_id, &args_sha, &err_sha);
                if let Some(warn) = warning {
                    self.ledger
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .record_assist_event(true, 0);
                    msg.push('\n');
                    msg.push_str(&FailureLoopTracker::format_loop_warning(&warn));
                }
                CallToolResult::error(vec![ContentBlock::text(msg)])
            }
        }
    }
}

#[tool_router(server_handler)]
impl Server {
    #[tool(
        description = "Start here before substantial work: discover enabled personas, policies, packages and native skills, their shortcut IDs, and how to hydrate context. Budget is UTF-8 bytes, not tokens."
    )]
    fn prime(&self, Parameters(args): Parameters<PrimeArgs>) -> CallToolResult {
        let sig = format!("{:?}:{:?}:{:?}", args.budget, args.max_tokens, args.tier);
        let stats = self
            .ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stats();
        self.finish_tool(
            "prime",
            &sig,
            prime_projected_with_stats(
                &self.registry,
                &self.facts,
                TokenBudget::new(args.budget.unwrap_or(DEFAULT_BUDGET), args.max_tokens),
                args.tier.map(Into::into),
                Some(&stats),
            )
            .map(|p| p.text),
        )
    }

    #[tool(
        description = "Search enabled agent context and skills by ID, alias, intent keywords or fuzzy terms. Returns a byte-budgeted compact TSV index."
    )]
    fn search(&self, Parameters(args): Parameters<SearchArgs>) -> CallToolResult {
        let sig = format!("{}:{:?}:{:?}", args.query, args.limit, args.budget);
        let stats = self
            .ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stats();
        self.finish_tool(
            "search",
            &sig,
            self.registry
                .search(Query {
                    text: &args.query,
                    limit: args.limit.unwrap_or(10),
                })
                .and_then(|nodes| {
                    bounded_index_with_stats(
                        nodes,
                        args.budget.unwrap_or(DEFAULT_BUDGET),
                        Some(&stats),
                    )
                }),
        )
    }

    #[tool(
        description = "Inspect enabled capability graph relationships by ID or alias. Mode: outgoing (default), incoming, or impact (transitive reverse dependents). Compact TSV; budget is UTF-8 bytes. No workspace or filesystem access."
    )]
    fn links(&self, Parameters(args): Parameters<LinksArgs>) -> CallToolResult {
        let sig = format!("{}:{:?}:{:?}", args.id, args.mode, args.budget);
        self.finish_tool(
            "links",
            &sig,
            self.registry.links_mode(
                &args.id,
                args.mode.unwrap_or_default().into(),
                args.budget.unwrap_or(DEFAULT_BUDGET),
            ),
        )
    }

    #[tool(
        description = "Hydrate a capability by ID or alias, optionally only a named section. For mandatory dependencies use resolve. Format: markdown, yaml, tsv. Budget is UTF-8 bytes."
    )]
    fn get(&self, Parameters(args): Parameters<GetArgs>) -> CallToolResult {
        let sig = format!(
            "{}:{:?}:{:?}:{:?}",
            args.id, args.section, args.budget, args.tier
        );
        self.finish_tool(
            "get",
            &sig,
            get_with_ledger(&self.registry, &self.ledger, args),
        )
    }

    #[tool(
        description = "Compile selected personas, policies and knowledge with mandatory dependencies, once each, in dependency order. Optional recommendations are not hydrated. Budget is UTF-8 bytes."
    )]
    fn resolve(&self, Parameters(args): Parameters<ResolveArgs>) -> CallToolResult {
        let sig = format!("{:?}:{:?}:{:?}", args.ids, args.budget, args.tier);
        self.finish_tool(
            "resolve",
            &sig,
            resolve_with_ledger(&self.registry, &self.ledger, args),
        )
    }

    #[tool(
        description = "Run an enabled native skill by exact ID or alias. Input is literal text, not an arbitrary shell command. Discover supported skills with prime/search."
    )]
    fn run(&self, Parameters(args): Parameters<RunArgs>) -> CallToolResult {
        let sig = format!("{}:{}", args.id, args.input.len());
        self.finish_tool("run", &sig, self.registry.run(&args.id, &args.input))
    }

    #[tool(
        description = "Inspect untrusted skill text, MCP tool JSON schemas, package manifests or source code without executing them. Targets: skill-text (default), mcp-tools, manifest, rust, python, typescript. Formats: tsv (default), json, sarif. No path, URL, shell, or network access; not a safety certification."
    )]
    fn scan(&self, Parameters(args): Parameters<ScanArgs>) -> String {
        let target = args.target.unwrap_or_default().into();
        let format = args.format.unwrap_or_default().into();
        nfrd_core::security::scan_target(target, &args.text).render(format)
    }

    #[tool(
        description = "Extract a bounded untrusted evidence graph from literal text. Kinds: markdown, skill-text, rust, python, typescript. Emits redacted topology and line evidence only; no source snippets, paths, code execution or network. Not a safety verdict."
    )]
    fn extract(&self, Parameters(args): Parameters<ExtractArgs>) -> CallToolResult {
        let sig = format!("{:?}:{}:{:?}", args.kind, args.text.len(), args.budget);
        self.finish_tool(
            "extract",
            &sig,
            extract_context(args.kind, &args.text, args.budget.unwrap_or(DEFAULT_BUDGET)),
        )
    }

    #[tool(
        description = "Show the runtime version, scanner ruleset, and available/enabled features for this server session."
    )]
    fn status(&self) -> String {
        let stats = self
            .ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stats();
        format!(
            "{}session_hydrated_entries: {}\nsession_dedup_hits: {}\nsession_saved_tokens: {}\nsession_loop_warnings: {}\n{}",
            status(&self.registry),
            stats.hydrated_entries,
            stats.dedup_hits,
            stats.saved_tokens,
            stats.loop_warnings,
            self.upstream_status,
        )
    }
}

pub async fn serve(
    registry: Registry,
    facts: Vec<WorkspaceFact>,
    upstream_status: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reader, writer) = stdio_pipes();
    let transport: AsyncRwTransport<RoleServer, _, _> =
        AsyncRwTransport::new(reader, writer).with_max_line_length(MAX_RPC_FRAME_BYTES);
    let service = Server {
        registry,
        facts,
        upstream_status,
        ledger: Arc::new(Mutex::new(HydrationLedger::default())),
        loop_tracker: Arc::new(Mutex::new(FailureLoopTracker::new(
            DEFAULT_LOOP_REPEAT_THRESHOLD,
        ))),
    }
    .serve(transport)
    .await?;
    service.waiting().await?;
    Ok(())
}
