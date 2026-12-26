use super::Server;
use super::args::{
    ExtractArgs, GetArgs, LinksArgs, PrimeArgs, ResolveArgs, RunArgs, ScanArgs, SearchArgs,
};
use nfrd_core::{FailureLoopTracker, HydrationLedger, Registry, WorkspaceFact, builtin};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::schemars;
use serde_json::{from_str, to_value};
use std::sync::{Arc, Mutex};

fn test_server(features: &[&str], facts: Vec<WorkspaceFact>) -> Server {
    let feats: Vec<String> = features.iter().map(|s| (*s).to_string()).collect();
    let registry = Registry::new(builtin(), &feats).unwrap();
    Server {
        registry,
        facts,
        upstream_status: String::new(),
        ledger: Arc::new(Mutex::new(HydrationLedger::default())),
        loop_tracker: Arc::new(Mutex::new(FailureLoopTracker::new(3))),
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

fn prime_call(srv: &Server, max_tokens: Option<usize>) -> Result<String, String> {
    call_text(srv.prime(Parameters(PrimeArgs {
        budget: None,
        max_tokens,
        tier: None,
    })))
}

fn search_call(srv: &Server, query: &str, budget: Option<usize>) -> Result<String, String> {
    call_text(srv.search(Parameters(SearchArgs {
        query: query.into(),
        limit: None,
        budget,
    })))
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
        from_str::<GetArgs>(r#"{"id":"arch","format":"yaml","force":true,"tier":"index"}"#).is_ok()
    );
    assert!(from_str::<GetArgs>(r#"{"id":"arch","format":"shell"}"#).is_err());
    assert!(from_str::<ResolveArgs>(r#"{"ids":["arch"],"max_tokens":200}"#).is_ok());
    assert!(from_str::<ResolveArgs>(r#"{"ids":"arch"}"#).is_err());
    assert!(from_str::<RunArgs>(r#"{"id":"core.text-metrics","input":"x","shell":true}"#).is_err());
    assert!(from_str::<ScanArgs>(r#"{"text":"review evidence"}"#).is_ok());
    assert!(from_str::<ScanArgs>(r#"{"text":"{}","target":"mcp-tools","format":"sarif"}"#).is_ok());
    assert!(from_str::<ScanArgs>(r#"{"text":"x","target":"shell"}"#).is_err());
    assert!(from_str::<ScanArgs>(r#"{"text":"x","path":"secret"}"#).is_err());
    assert!(from_str::<ScanArgs>(r#"{"url":"https://example.invalid"}"#).is_err());
    assert!(from_str::<ExtractArgs>(r#"{"kind":"skill-text","text":"literal"}"#).is_ok());
    assert!(from_str::<ExtractArgs>(r#"{"kind":"rust","text":"fn f() {}"}"#).is_ok());
    assert!(from_str::<ExtractArgs>(r#"{"kind":"shell","text":"literal"}"#).is_err());
    assert!(
        from_str::<ExtractArgs>(r#"{"kind":"markdown","text":"literal","path":"secret"}"#).is_err()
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
    assert!(
        total_bytes < 4096,
        "schema footprint grew to {total_bytes} bytes"
    );
}

#[test]
fn session_prime_tiers_and_initial_search_meter() {
    let facts = vec![WorkspaceFact {
        id: "repo.check".into(),
        summary: "Run workspace test suite".into(),
        command_hint: Some("cargo test".into()),
        source_path: Some("Cargo.toml".into()),
    }];
    let srv = test_server(&["engineering"], facts);

    let prime_full = prime_call(&srv, None).unwrap();
    assert!(prime_full.contains("repo.check") && prime_full.contains("cargo test"));
    assert!(
        prime_full.contains("# projection: tier=full "),
        "{prime_full}"
    );
    assert!(!prime_full.contains("omitted="), "{prime_full}");
    assert!(!prime_full.contains("dedup_hits="), "{prime_full}");

    let s1 = search_call(&srv, "arch", None).unwrap();
    assert!(s1.contains("# search: matches="), "{s1}");
    assert!(!s1.contains("dedup_hits="), "{s1}");

    let prime_ref = prime_call(&srv, Some(65)).unwrap();
    assert!(prime_ref.contains("tier=reference-only"), "{prime_ref}");
}

#[test]
fn session_get_dedup_and_footer_savings() {
    let srv = test_server(&["engineering"], Vec::new());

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

    let prime_after = prime_call(&srv, None).unwrap();
    assert!(
        prime_after.contains("dedup_hits=1 saved_tokens="),
        "{prime_after}"
    );

    let s2 = search_call(&srv, "arch", None).unwrap();
    assert!(s2.contains("# search: matches="), "{s2}");
    assert!(s2.contains("dedup_hits=1 saved_tokens="), "{s2}");
    assert!(search_call(&srv, "arch", Some(s2.len() - 1)).is_err());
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

#[test]
fn session_failure_loop_tracker_warns_and_resets() {
    let srv = test_server(&["engineering"], Vec::new());

    let e1 = get_call(&srv, "nonexistent.cap", None, None).unwrap_err();
    assert!(!e1.contains("[loop_warning]"), "{e1}");
    let e2 = get_call(&srv, "nonexistent.cap", None, None).unwrap_err();
    assert!(!e2.contains("[loop_warning]"), "{e2}");
    let e3 = get_call(&srv, "nonexistent.cap", None, None).unwrap_err();
    assert!(
        e3.contains("[loop_warning] tool=get repeats=3 turn_failures=3"),
        "{e3}"
    );
    assert!(srv.status().contains("session_loop_warnings: 1\n"));

    assert!(get_call(&srv, "engineering.simplicity", None, None).is_ok());
    let e4 = get_call(&srv, "nonexistent.cap", None, None).unwrap_err();
    assert!(
        e4.contains("[loop_warning] tool=get repeats=4 turn_failures=1"),
        "{e4}"
    );
    assert!(srv.status().contains("session_loop_warnings: 2\n"));
}
