use agentkit_core::{Capability, Content, Error, Feature, Format, Link, Query, Registry, Relation, Request, builtin, get, prime, render};

fn core() -> Registry { Registry::new(builtin(), &[]).unwrap() }

#[test]
fn pure_skill_and_budget() {
    let r = core();
    assert_eq!(r.run("core.text-metrics", "a é").unwrap(), "bytes: 4\nscalars: 3\nwords: 2\n");
    assert!(matches!(prime(&r, 1), Err(Error::BudgetExceeded { .. })));
    assert!(prime(&r, 8192).unwrap().contains("core.text-metrics"));
}

#[cfg(feature = "engineering")]
#[test]
fn feature_isolation_and_fuzzy_discovery() {
    let r = core();
    assert!(matches!(r.get("engineering.architect"), Err(Error::Disabled(_))));
    assert!(r.search(Query { text: "architect", limit: 10 }).unwrap().is_empty());
    let r = Registry::new(builtin(), &["engineering".into()]).unwrap();
    assert_eq!(r.get("arch").unwrap().id, "engineering.architect");
    assert_eq!(r.search(Query { text: "archtect", limit: 1 }).unwrap()[0].id, "engineering.architect");
    assert!(matches!(r.run("arch", ""), Err(Error::NotExecutable(_))));
}

#[cfg(feature = "engineering")]
#[test]
fn closure_is_deterministic_deduplicated_and_budgeted() {
    let r = Registry::new(builtin(), &["engineering".into()]).unwrap();
    let a = r.resolve(Request { ids: &["arch", "rev", "arch"] }).unwrap();
    let b = r.resolve(Request { ids: &["rev", "arch"] }).unwrap();
    let text = render(&a, Format::Yaml, 8192).unwrap();
    assert_eq!(text, render(&b, Format::Yaml, 8192).unwrap());
    assert_eq!(a.nodes[0].id, "engineering.simplicity");
    assert_eq!(a.nodes.len(), 3);
    assert!(matches!(render(&a, Format::Yaml, text.len() - 1), Err(Error::BudgetExceeded { .. })));
    assert!(get(&r, "arch", Some("approach"), Format::Markdown, 8192).unwrap().contains("deterministic"));
    let only_review = r.resolve(Request { ids: &["rev"] }).unwrap();
    assert_eq!(only_review.nodes.len(), 2); // recommendation is not hydrated
}

fn node(id: &'static str, links: &'static [Link]) -> Capability {
    Capability { id, feature: Feature::Core, version: "0.1.0", title: id, aliases: &[], summary: "test", sections: &[], links, content: Content::Policy }
}

#[test]
fn invalid_graph_is_rejected() {
    let a = node("a", &[Link { target: "b", relation: Relation::Requires }]);
    let b = node("b", &[Link { target: "a", relation: Relation::Requires }]);
    assert!(matches!(Registry::new(vec![a, b], &[]), Err(Error::InvalidCatalog(_))));
    assert!(matches!(Registry::new(vec![a], &[]), Err(Error::InvalidCatalog(_))));
    assert!(matches!(Registry::new(vec![node("a", &[]), node("a", &[])], &[]), Err(Error::InvalidCatalog(_))));
}

#[test]
fn disabled_dependency_cannot_be_resolved() {
    let mut a = node("a", &[Link { target: "b", relation: Relation::Requires }]);
    a.aliases = &["alpha"];
    let mut b = node("b", &[]);
    b.feature = Feature::Engineering;
    let r = Registry::new(vec![a, b], &[]).unwrap();
    assert!(matches!(r.resolve(Request { ids: &["alpha"] }), Err(Error::Disabled(_))));
}

#[test]
fn alias_collisions_fail_closed() {
    let mut a = node("a", &[]);
    let mut b = node("b", &[]);
    a.aliases = &["shared", "b"];
    b.aliases = &["shared"];
    let r = Registry::new(vec![a, b], &[]).unwrap();
    assert!(matches!(r.get("shared"), Err(Error::Ambiguous(_))));
    assert_eq!(r.get("b").unwrap().id, "b");
}
