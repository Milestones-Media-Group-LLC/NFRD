use super::{DEFAULT_BUDGET, Encoding, GraphKind, extract_context, resolve, status};
use agentkit_core::{Error, Query, Registry, get, index, prime};
use rmcp::{ServiceExt, handler::server::wrapper::Parameters, model::{CallToolResult, ContentBlock}, schemars, tool, tool_router, transport::stdio};
use serde::Deserialize;

#[derive(Clone)]
struct Server { registry: Registry }

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PrimeArgs { budget: Option<usize> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchArgs { query: String, limit: Option<usize> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct LinksArgs { id: String, budget: Option<usize> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct GetArgs { id: String, section: Option<String>, format: Option<Encoding>, budget: Option<usize> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ResolveArgs { ids: Vec<String>, format: Option<Encoding>, budget: Option<usize> }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunArgs { id: String, input: String }
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScanArgs { text: String }

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExtractArgs { kind: GraphKind, text: String, budget: Option<usize> }

fn result(output: Result<String, Error>) -> CallToolResult {
    match output {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(error) => CallToolResult::error(vec![ContentBlock::text(error.to_string())]),
    }
}

#[tool_router(server_handler)]
impl Server {
    #[tool(description = "Start here before substantial work: discover enabled personas, policies and native skills, their shortcut IDs, and how to hydrate context. Budget is UTF-8 bytes, not tokens.")]
    fn prime(&self, Parameters(args): Parameters<PrimeArgs>) -> CallToolResult {
        result(prime(&self.registry, args.budget.unwrap_or(DEFAULT_BUDGET)))
    }

    #[tool(description = "Search enabled agent context and skills by ID, alias, intent keywords or fuzzy terms. Returns a compact TSV index.")]
    fn search(&self, Parameters(args): Parameters<SearchArgs>) -> CallToolResult {
        result(self.registry.search(Query { text: &args.query, limit: args.limit.unwrap_or(10) }).map(|nodes| index(nodes)))
    }

    #[tool(description = "Inspect direct enabled capability relationships by ID or alias. Compact TSV; budget is UTF-8 bytes. No workspace or filesystem access.")]
    fn links(&self, Parameters(args): Parameters<LinksArgs>) -> CallToolResult {
        result(self.registry.links(&args.id, args.budget.unwrap_or(DEFAULT_BUDGET)))
    }

    #[tool(description = "Hydrate a capability by ID or alias, optionally only a named section. For mandatory dependencies use resolve. Format: markdown, yaml, tsv. Budget is UTF-8 bytes.")]
    fn get(&self, Parameters(args): Parameters<GetArgs>) -> CallToolResult {
        result(get(&self.registry, &args.id, args.section.as_deref(), args.format.unwrap_or_default().into(), args.budget.unwrap_or(DEFAULT_BUDGET)))
    }

    #[tool(description = "Compile selected personas and policies with mandatory dependencies, once each, in dependency order. Optional recommendations are not hydrated. Budget is UTF-8 bytes.")]
    fn resolve(&self, Parameters(args): Parameters<ResolveArgs>) -> CallToolResult {
        result(resolve(&self.registry, &args.ids, args.format.unwrap_or_default(), args.budget.unwrap_or(DEFAULT_BUDGET)))
    }

    #[tool(description = "Run an enabled native skill by exact ID or alias. Input is literal text, not an arbitrary shell command. Discover supported skills with prime/search.")]
    fn run(&self, Parameters(args): Parameters<RunArgs>) -> CallToolResult {
        result(self.registry.run(&args.id, &args.input))
    }

    #[tool(description = "Inspect untrusted skill text without executing it. Returns lexical security findings only; not a safety certification. No path, URL, shell, or network access.")]
    fn scan(&self, Parameters(args): Parameters<ScanArgs>) -> String {
        agentkit_core::security::scan_text(&args.text).to_tsv()
    }

    #[tool(description = "Extract a bounded untrusted evidence graph from literal text. Kinds: markdown (ATX headings only), skill-text (lexical scanner findings only). No source snippets, paths, code execution or network. Not a safety verdict.")]
    fn extract(&self, Parameters(args): Parameters<ExtractArgs>) -> CallToolResult {
        match extract_context(args.kind, &args.text, args.budget.unwrap_or(DEFAULT_BUDGET)) {
            Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(error.to_string())]),
        }
    }

    #[tool(description = "Show the runtime version and compiled/enabled features for this server session.")]
    fn status(&self) -> String { status(&self.registry) }
}

pub async fn serve(registry: Registry) -> Result<(), Box<dyn std::error::Error>> {
    let service = Server { registry }.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{from_str, to_value};

    #[test]
    fn model_inputs_fail_closed() {
        assert!(from_str::<PrimeArgs>(r#"{}"#).is_ok());
        assert!(from_str::<PrimeArgs>(r#"{"enable":["engineering"]}"#).is_err());
        assert!(from_str::<PrimeArgs>(r#"{"budget":-1}"#).is_err());
        assert!(from_str::<SearchArgs>(r#"{"query":"review"}"#).is_ok());
        assert!(from_str::<SearchArgs>(r#"{"query":42}"#).is_err());
        assert!(from_str::<LinksArgs>(r#"{"id":"arch","path":"secret"}"#).is_err());
        assert!(from_str::<GetArgs>(r#"{"id":"arch","format":"yaml"}"#).is_ok());
        assert!(from_str::<GetArgs>(r#"{"id":"arch","format":"shell"}"#).is_err());
        assert!(from_str::<ResolveArgs>(r#"{"ids":"arch"}"#).is_err());
        assert!(from_str::<RunArgs>(r#"{"id":"core.text-metrics","input":"x","shell":true}"#).is_err());
        assert!(from_str::<ScanArgs>(r#"{"text":"review evidence"}"#).is_ok());
        assert!(from_str::<ScanArgs>(r#"{"text":"x","path":"secret"}"#).is_err());
        assert!(from_str::<ScanArgs>(r#"{"url":"https://example.invalid"}"#).is_err());
        assert!(from_str::<ExtractArgs>(r#"{"kind":"skill-text","text":"literal"}"#).is_ok());
        assert!(from_str::<ExtractArgs>(r#"{"kind":"shell","text":"literal"}"#).is_err());
        assert!(from_str::<ExtractArgs>(r#"{"kind":"markdown","text":"literal","path":"secret"}"#).is_err());
    }

    #[test]
    fn scanner_schema_is_closed_and_literal_only() {
        let schema = to_value(schemars::schema_for!(ScanArgs)).unwrap();
        let properties = schema["properties"].as_object().unwrap();
        assert_eq!(properties.len(), 1);
        assert_eq!(properties["text"]["type"], "string");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["required"], serde_json::json!(["text"]));
    }
}
