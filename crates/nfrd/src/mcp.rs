use super::{
    DEFAULT_BUDGET, Encoding, GraphKind, LinkDirection, ProjectionLevel, ScanEncoding, ScanKind,
    extract_context, status,
};
use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::{
    Capability, Error, Format, HydrationHit, HydrationLedger, ProjectionTier, Query, Registry,
    Request, Resolved, TokenBudget, WorkspaceFact, append_projection_meter,
    bounded_index_with_stats, get_projected, get_projected_with_stats, prime_projected_with_stats,
    render_nodes_at_tier, render_projected, render_projected_with_stats,
};
use rmcp::{
    RoleServer, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, tool, tool_router,
    transport::{async_rw::AsyncRwTransport, io::stdio_pipes},
};
use serde::Deserialize;
use std::sync::{Arc, Mutex};

/// Hard frame ceiling (256 KiB) enforced on stdio JSON-RPC before buffering/parsing.
pub const MAX_RPC_FRAME_BYTES: usize = 256 * 1024;

#[derive(Clone)]
struct Server {
    registry: Registry,
    facts: Vec<WorkspaceFact>,
    ledger: Arc<Mutex<HydrationLedger>>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PrimeArgs {
    budget: Option<usize>,
    max_tokens: Option<usize>,
    tier: Option<ProjectionLevel>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    query: String,
    limit: Option<usize>,
    budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct LinksArgs {
    id: String,
    mode: Option<LinkDirection>,
    budget: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct GetArgs {
    id: String,
    section: Option<String>,
    format: Option<Encoding>,
    budget: Option<usize>,
    max_tokens: Option<usize>,
    tier: Option<ProjectionLevel>,
    force: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ResolveArgs {
    ids: Vec<String>,
    format: Option<Encoding>,
    budget: Option<usize>,
    max_tokens: Option<usize>,
    tier: Option<ProjectionLevel>,
    force: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunArgs {
    id: String,
    input: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScanArgs {
    text: String,
    target: Option<ScanKind>,
    format: Option<ScanEncoding>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExtractArgs {
    kind: GraphKind,
    text: String,
    budget: Option<usize>,
}

fn result(output: Result<String, Error>) -> CallToolResult {
    match output {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(error) => CallToolResult::error(vec![ContentBlock::text(error.to_string())]),
    }
}

fn single_node_text(
    node: &Capability,
    format: Format,
    tier: ProjectionTier,
) -> Result<String, Error> {
    let probe = TokenBudget::bytes_only(MAX_SCAN_BYTES);
    render_projected(&Resolved { nodes: vec![node] }, format, probe, Some(tier)).map(|p| p.text)
}

enum TierOutcome {
    Fit {
        text: String,
        next_ledger: HydrationLedger,
    },
    Over {
        err: Error,
        can_step_down: bool,
    },
}

fn partition_tier_nodes<'a>(
    nodes: &[&'a Capability],
    ledger: &HydrationLedger,
    format: Format,
    tier: ProjectionTier,
) -> Result<(HydrationLedger, Vec<HydrationHit>, Vec<&'a Capability>), Error> {
    let mut next_ledger = ledger.clone();
    let mut already_hits = Vec::new();
    let mut fresh_nodes = Vec::new();
    for &node in nodes {
        let single = single_node_text(node, format, tier)?;
        match next_ledger.record_or_dedup(&node.id, None, &single, tier, false) {
            Some(hit) => already_hits.push(hit),
            None => fresh_nodes.push(node),
        }
    }
    Ok((next_ledger, already_hits, fresh_nodes))
}

fn append_already_hits(out: &mut String, hits: &[HydrationHit]) {
    if hits.is_empty() {
        return;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for hit in hits {
        out.push_str(&HydrationLedger::format_already_hydrated(hit));
        out.push('\n');
    }
}

fn try_resolve_tier(
    resolved: &Resolved<'_>,
    ledger: &HydrationLedger,
    format: Format,
    budget: TokenBudget,
    tier: ProjectionTier,
) -> TierOutcome {
    let (next_ledger, already_hits, fresh_nodes) =
        match partition_tier_nodes(&resolved.nodes, ledger, format, tier) {
            Ok(parts) => parts,
            Err(err) => {
                return TierOutcome::Over {
                    err,
                    can_step_down: true,
                };
            }
        };

    let fresh_empty = fresh_nodes.is_empty();
    let (mut combined, omitted_count) = if fresh_empty {
        (String::new(), 0)
    } else {
        let (body, omitted) = render_nodes_at_tier(&Resolved { nodes: fresh_nodes }, format, tier);
        (body, omitted.len())
    };
    append_already_hits(&mut combined, &already_hits);
    let stats = next_ledger.stats();
    let combined = append_projection_meter(&combined, tier, omitted_count, Some(&stats));

    if budget.fits(&combined) {
        TierOutcome::Fit {
            text: combined,
            next_ledger,
        }
    } else {
        TierOutcome::Over {
            err: budget.excess_error(&combined),
            can_step_down: !fresh_empty,
        }
    }
}

impl Server {
    fn get_impl(&self, args: GetArgs) -> Result<String, Error> {
        let node = self.registry.get(&args.id)?;
        let format: Format = args.format.unwrap_or_default().into();
        let budget = TokenBudget::new(args.budget.unwrap_or(DEFAULT_BUDGET), args.max_tokens);
        let requested_tier = args.tier.map(Into::into);
        let force = args.force.unwrap_or(false);

        let base = get_projected(
            &self.registry,
            &node.id,
            args.section.as_deref(),
            format,
            budget,
            requested_tier,
        )?;
        let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
        let current_stats = ledger.stats();
        let mut next_ledger = ledger.clone();
        if let Some(hit) = next_ledger.record_or_dedup(
            &node.id,
            args.section.as_deref(),
            &base.text,
            base.report.tier,
            force,
        ) {
            let stub = HydrationLedger::format_already_hydrated(&hit);
            let next_stats = next_ledger.stats();
            let final_text = append_projection_meter(&stub, base.report.tier, 0, Some(&next_stats));
            if !budget.fits(&final_text) {
                return Err(budget.excess_error(&final_text));
            }
            *ledger = next_ledger;
            return Ok(final_text);
        }

        if current_stats.dedup_hits > 0 {
            let out = get_projected_with_stats(
                &self.registry,
                &node.id,
                args.section.as_deref(),
                format,
                budget,
                requested_tier,
                Some(&current_stats),
            )?;
            if out.report.tier != base.report.tier {
                let mut retry_ledger = ledger.clone();
                let retry_base = get_projected(
                    &self.registry,
                    &node.id,
                    args.section.as_deref(),
                    format,
                    TokenBudget::bytes_only(MAX_SCAN_BYTES),
                    Some(out.report.tier),
                )?;
                retry_ledger.record_or_dedup(
                    &node.id,
                    args.section.as_deref(),
                    &retry_base.text,
                    out.report.tier,
                    force,
                );
                *ledger = retry_ledger;
            } else {
                *ledger = next_ledger;
            }
            Ok(out.text)
        } else {
            *ledger = next_ledger;
            Ok(base.text)
        }
    }

    fn resolve_impl(&self, args: ResolveArgs) -> Result<String, Error> {
        let ids: Vec<&str> = args.ids.iter().map(String::as_str).collect();
        let resolved = self.registry.resolve(Request { ids: &ids })?;
        let format: Format = args.format.unwrap_or_default().into();
        let budget = TokenBudget::new(args.budget.unwrap_or(DEFAULT_BUDGET), args.max_tokens);
        let requested_tier = args.tier.map(Into::into);

        if resolved.nodes.is_empty() {
            let stats = self
                .ledger
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .stats();
            return render_projected_with_stats(
                &resolved,
                format,
                budget,
                requested_tier,
                Some(&stats),
            )
            .map(|p| p.text);
        }

        if args.force.unwrap_or(false) {
            let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
            let stats = ledger.stats();
            let out = render_projected_with_stats(
                &resolved,
                format,
                budget,
                requested_tier,
                Some(&stats),
            )?;
            let mut single_texts = Vec::with_capacity(resolved.nodes.len());
            for node in &resolved.nodes {
                single_texts.push(single_node_text(node, format, out.report.tier)?);
            }
            for (node, text) in resolved.nodes.iter().zip(single_texts.iter()) {
                ledger.record_or_dedup(&node.id, None, text, out.report.tier, true);
            }
            return Ok(out.text);
        }

        let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
        let mut tier_opt = Some(requested_tier.unwrap_or(ProjectionTier::Full));
        let mut last_err = None;
        while let Some(tier) = tier_opt {
            match try_resolve_tier(&resolved, &ledger, format, budget, tier) {
                TierOutcome::Fit { text, next_ledger } => {
                    *ledger = next_ledger;
                    return Ok(text);
                }
                TierOutcome::Over { err, can_step_down } => {
                    last_err = Some(err);
                    if requested_tier.is_some() || !can_step_down {
                        break;
                    }
                    tier_opt = tier.step_down();
                }
            }
        }
        Err(last_err.unwrap_or(Error::BudgetExceeded {
            required: 0,
            budget: budget.clamped_bytes(),
        }))
    }
}

#[tool_router(server_handler)]
impl Server {
    #[tool(
        description = "Start here before substantial work: discover enabled personas, policies, packages and native skills, their shortcut IDs, and how to hydrate context. Budget is UTF-8 bytes, not tokens."
    )]
    fn prime(&self, Parameters(args): Parameters<PrimeArgs>) -> CallToolResult {
        let stats = self
            .ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stats();
        result(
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
        let stats = self
            .ledger
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stats();
        result(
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
        result(self.registry.links_mode(
            &args.id,
            args.mode.unwrap_or_default().into(),
            args.budget.unwrap_or(DEFAULT_BUDGET),
        ))
    }

    #[tool(
        description = "Hydrate a capability by ID or alias, optionally only a named section. For mandatory dependencies use resolve. Format: markdown, yaml, tsv. Budget is UTF-8 bytes."
    )]
    fn get(&self, Parameters(args): Parameters<GetArgs>) -> CallToolResult {
        result(self.get_impl(args))
    }

    #[tool(
        description = "Compile selected personas, policies and knowledge with mandatory dependencies, once each, in dependency order. Optional recommendations are not hydrated. Budget is UTF-8 bytes."
    )]
    fn resolve(&self, Parameters(args): Parameters<ResolveArgs>) -> CallToolResult {
        result(self.resolve_impl(args))
    }

    #[tool(
        description = "Run an enabled native skill by exact ID or alias. Input is literal text, not an arbitrary shell command. Discover supported skills with prime/search."
    )]
    fn run(&self, Parameters(args): Parameters<RunArgs>) -> CallToolResult {
        result(self.registry.run(&args.id, &args.input))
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
        match extract_context(args.kind, &args.text, args.budget.unwrap_or(DEFAULT_BUDGET)) {
            Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(error.to_string())]),
        }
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
            "{}session_hydrated_entries: {}\nsession_dedup_hits: {}\nsession_saved_tokens: {}\n",
            status(&self.registry),
            stats.hydrated_entries,
            stats.dedup_hits,
            stats.saved_tokens,
        )
    }
}

pub async fn serve(
    registry: Registry,
    facts: Vec<WorkspaceFact>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reader, writer) = stdio_pipes();
    let transport: AsyncRwTransport<RoleServer, _, _> =
        AsyncRwTransport::new(reader, writer).with_max_line_length(MAX_RPC_FRAME_BYTES);
    let service = Server {
        registry,
        facts,
        ledger: Arc::new(Mutex::new(HydrationLedger::default())),
    }
    .serve(transport)
    .await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrd_core::builtin;
    use serde_json::{from_str, to_value};

    fn test_server(features: &[&str], facts: Vec<WorkspaceFact>) -> Server {
        let feats: Vec<String> = features.iter().map(|s| (*s).to_string()).collect();
        let registry = Registry::new(builtin(), &feats).unwrap();
        Server {
            registry,
            facts,
            ledger: Arc::new(Mutex::new(HydrationLedger::default())),
        }
    }

    fn call_text(res: CallToolResult) -> Result<String, String> {
        let text = res
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .unwrap_or_default();
        if res.is_error == Some(true) {
            Err(text)
        } else {
            Ok(text)
        }
    }

    #[test]
    fn model_inputs_fail_closed() {
        assert!(from_str::<PrimeArgs>(r#"{}"#).is_ok());
        assert!(from_str::<PrimeArgs>(r#"{"max_tokens":500,"tier":"compact"}"#).is_ok());
        assert!(from_str::<PrimeArgs>(r#"{"tier":"reference-only"}"#).is_ok());
        assert!(from_str::<PrimeArgs>(r#"{"tier":"invalid"}"#).is_err());
        assert!(from_str::<PrimeArgs>(r#"{"enable":["engineering"]}"#).is_err());
        assert!(from_str::<PrimeArgs>(r#"{"budget":-1}"#).is_err());
        assert!(from_str::<SearchArgs>(r#"{"query":"review"}"#).is_ok());
        assert!(from_str::<SearchArgs>(r#"{"query":"review","budget":512}"#).is_ok());
        assert!(from_str::<SearchArgs>(r#"{"query":42}"#).is_err());
        assert!(from_str::<LinksArgs>(r#"{"id":"arch","mode":"impact"}"#).is_ok());
        assert!(from_str::<LinksArgs>(r#"{"id":"arch","mode":"shell"}"#).is_err());
        assert!(from_str::<LinksArgs>(r#"{"id":"arch","path":"secret"}"#).is_err());
        assert!(
            from_str::<GetArgs>(r#"{"id":"arch","format":"yaml","force":true,"tier":"index"}"#)
                .is_ok()
        );
        assert!(from_str::<GetArgs>(r#"{"id":"arch","format":"shell"}"#).is_err());
        assert!(from_str::<ResolveArgs>(r#"{"ids":["arch"],"max_tokens":200}"#).is_ok());
        assert!(from_str::<ResolveArgs>(r#"{"ids":"arch"}"#).is_err());
        assert!(
            from_str::<RunArgs>(r#"{"id":"core.text-metrics","input":"x","shell":true}"#).is_err()
        );
        assert!(from_str::<ScanArgs>(r#"{"text":"review evidence"}"#).is_ok());
        assert!(
            from_str::<ScanArgs>(r#"{"text":"{}","target":"mcp-tools","format":"sarif"}"#).is_ok()
        );
        assert!(from_str::<ScanArgs>(r#"{"text":"x","target":"shell"}"#).is_err());
        assert!(from_str::<ScanArgs>(r#"{"text":"x","path":"secret"}"#).is_err());
        assert!(from_str::<ScanArgs>(r#"{"url":"https://example.invalid"}"#).is_err());
        assert!(from_str::<ExtractArgs>(r#"{"kind":"skill-text","text":"literal"}"#).is_ok());
        assert!(from_str::<ExtractArgs>(r#"{"kind":"rust","text":"fn f() {}"}"#).is_ok());
        assert!(from_str::<ExtractArgs>(r#"{"kind":"shell","text":"literal"}"#).is_err());
        assert!(
            from_str::<ExtractArgs>(r#"{"kind":"markdown","text":"literal","path":"secret"}"#)
                .is_err()
        );
    }

    #[test]
    fn scanner_schema_is_closed_and_literal_only() {
        let schema = to_value(schemars::schema_for!(ScanArgs)).unwrap();
        let properties = schema["properties"].as_object().unwrap();
        assert!(!properties.contains_key("path"));
        assert!(!properties.contains_key("url"));
        assert_eq!(properties["text"]["type"], "string");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["required"], serde_json::json!(["text"]));
    }

    #[test]
    fn all_tool_schemas_have_measured_compact_footprint() {
        let schemas = [
            to_value(schemars::schema_for!(PrimeArgs)).unwrap(),
            to_value(schemars::schema_for!(SearchArgs)).unwrap(),
            to_value(schemars::schema_for!(LinksArgs)).unwrap(),
            to_value(schemars::schema_for!(GetArgs)).unwrap(),
            to_value(schemars::schema_for!(ResolveArgs)).unwrap(),
            to_value(schemars::schema_for!(RunArgs)).unwrap(),
            to_value(schemars::schema_for!(ScanArgs)).unwrap(),
            to_value(schemars::schema_for!(ExtractArgs)).unwrap(),
        ];
        for s in &schemas {
            assert_eq!(s["additionalProperties"], false);
        }
        let total_bytes: usize = schemas
            .iter()
            .map(|s| serde_json::to_string(s).unwrap().len())
            .sum();
        println!("combined_tool_schema_bytes={total_bytes}");
        // Combined JSON schemas for all tools stay well under 4 KiB.
        assert!(
            total_bytes < 4096,
            "schema footprint grew to {total_bytes} bytes"
        );
    }

    fn get_call(
        srv: &Server,
        id: &str,
        budget: Option<usize>,
        force: Option<bool>,
    ) -> Result<String, String> {
        call_text(srv.get(Parameters(GetArgs {
            id: id.into(),
            section: None,
            format: None,
            budget,
            max_tokens: None,
            tier: None,
            force,
        })))
    }

    fn resolve_call(srv: &Server, ids: &[&str], budget: Option<usize>) -> Result<String, String> {
        call_text(srv.resolve(Parameters(ResolveArgs {
            ids: ids.iter().map(|s| (*s).to_string()).collect(),
            format: None,
            budget,
            max_tokens: None,
            tier: None,
            force: None,
        })))
    }

    #[test]
    fn session_prime_and_get_dedup() {
        let facts = vec![WorkspaceFact {
            id: "repo.check".into(),
            summary: "Run workspace test suite".into(),
            command_hint: Some("cargo test".into()),
            source_path: Some("Cargo.toml".into()),
        }];
        let srv = test_server(&["engineering"], facts);

        let prime_full = call_text(srv.prime(Parameters(PrimeArgs {
            budget: None,
            max_tokens: None,
            tier: None,
        })))
        .unwrap();
        assert!(prime_full.contains("repo.check") && prime_full.contains("cargo test"));
        assert!(
            prime_full.contains("# projection: tier=full "),
            "{prime_full}"
        );
        assert!(!prime_full.contains("omitted="), "{prime_full}");
        assert!(!prime_full.contains("dedup_hits="), "{prime_full}");

        let s1 = call_text(srv.search(Parameters(SearchArgs {
            query: "arch".into(),
            limit: None,
            budget: None,
        })))
        .unwrap();
        assert!(s1.contains("# search: matches="), "{s1}");
        assert!(!s1.contains("dedup_hits="), "{s1}");

        let prime_ref = call_text(srv.prime(Parameters(PrimeArgs {
            budget: None,
            max_tokens: Some(65),
            tier: None,
        })))
        .unwrap();
        assert!(prime_ref.contains("tier=reference-only"), "{prime_ref}");

        assert!(get_call(&srv, "engineering.simplicity", Some(12), None).is_err());
        assert!(srv.status().contains("session_hydrated_entries: 0"));

        let g1 = get_call(&srv, "simple", None, None).unwrap();
        assert!(g1.contains("engineering.simplicity"));
        assert!(g1.contains("# projection: tier=full "), "{g1}");
        assert!(!g1.contains("dedup_hits="), "{g1}");

        let g2 = get_call(&srv, "engineering.simplicity", None, None).unwrap();
        assert!(g2.starts_with("[already_hydrated] id=engineering.simplicity"));
        assert!(g2.contains("# projection: tier=full "), "{g2}");
        assert!(g2.contains("dedup_hits=1 saved_tokens="), "{g2}");

        let g3 = get_call(&srv, "engineering.simplicity", None, Some(true)).unwrap();
        assert_eq!(
            g3.rsplit_once("# projection:").unwrap().0,
            g1.rsplit_once("# projection:").unwrap().0
        );
        assert!(g3.contains("dedup_hits=1 saved_tokens="), "{g3}");

        // Session savings now appear on prime and search footers too, respecting budgets:
        let prime_after = call_text(srv.prime(Parameters(PrimeArgs {
            budget: None,
            max_tokens: None,
            tier: None,
        })))
        .unwrap();
        assert!(
            prime_after.contains("dedup_hits=1 saved_tokens="),
            "{prime_after}"
        );

        let s2 = call_text(srv.search(Parameters(SearchArgs {
            query: "arch".into(),
            limit: None,
            budget: None,
        })))
        .unwrap();
        assert!(s2.contains("# search: matches="), "{s2}");
        assert!(s2.contains("dedup_hits=1 saved_tokens="), "{s2}");
        assert!(
            call_text(srv.search(Parameters(SearchArgs {
                query: "arch".into(),
                limit: None,
                budget: Some(s2.len() - 1),
            })))
            .is_err()
        );
    }

    #[test]
    fn session_resolve_dedup_and_budget_safety() {
        let srv = test_server(&["engineering"], Vec::new());
        assert!(get_call(&srv, "simple", None, None).is_ok());

        let r1 = resolve_call(&srv, &["arch"], None).unwrap();
        assert!(r1.contains("engineering.architect"));
        assert!(r1.contains("[already_hydrated] id=engineering.simplicity"));
        assert!(!r1.contains("## Simplicity policy"));

        let r2 = resolve_call(&srv, &["arch"], None).unwrap();
        assert!(r2.contains("[already_hydrated] id=engineering.simplicity"));
        assert!(r2.contains("[already_hydrated] id=engineering.architect"));

        let before_status = srv.status();
        assert!(resolve_call(&srv, &["rev"], Some(8)).is_err());
        assert_eq!(srv.status(), before_status);

        let compact_rev = resolve_call(&srv, &["rev"], Some(450)).unwrap();
        assert!(compact_rev.contains("engineering.simplicity"));
        assert!(compact_rev.contains("engineering.reviewer"));
        assert!(compact_rev.contains("# projection: tier="));

        let final_status = srv.status();
        assert!(
            final_status.contains("session_hydrated_entries: "),
            "{final_status}"
        );
        assert!(
            final_status.contains("session_dedup_hits: 3"),
            "{final_status}"
        );
        assert!(
            !final_status.contains("session_saved_tokens: 0\n"),
            "{final_status}"
        );
    }
}
