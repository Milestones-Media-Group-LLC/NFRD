use agentkit_core::{
    Capability, Content, Error, Feature, Link, Provenance, Query, Registry, Relation, Request,
    Section, bounded_index, builtin, prime,
};
#[cfg(feature = "engineering")]
use agentkit_core::{Format, LinkMode, get, render};
use std::borrow::Cow;

fn core() -> Registry {
    Registry::new(builtin(), &[]).unwrap()
}

#[test]
fn pure_skill_and_budget() {
    let r = core();
    assert_eq!(
        r.run("core.text-metrics", "a é").unwrap(),
        "bytes: 4\nscalars: 3\nwords: 2\n"
    );
    assert!(matches!(prime(&r, 1), Err(Error::BudgetExceeded { .. })));
    let p = prime(&r, 8192).unwrap();
    assert!(p.contains("core.text-metrics"));
    assert!(
        p.len() < 1024,
        "prime bootstrap must stay compact: {} bytes",
        p.len()
    );
    let hits = r
        .search(Query {
            text: "text",
            limit: 10,
        })
        .unwrap();
    assert!(bounded_index(hits.iter().copied(), 8192).is_ok());
    assert!(matches!(
        bounded_index(hits, 5),
        Err(Error::BudgetExceeded { .. })
    ));
}

#[cfg(feature = "engineering")]
#[test]
fn feature_isolation_and_fuzzy_discovery() {
    let r = core();
    assert!(matches!(
        r.get("engineering.architect"),
        Err(Error::Disabled(_))
    ));
    assert!(
        r.search(Query {
            text: "architect",
            limit: 10
        })
        .unwrap()
        .is_empty()
    );
    let r = Registry::new(builtin(), &["engineering".into()]).unwrap();
    assert_eq!(r.get("arch").unwrap().id, "engineering.architect");
    assert_eq!(
        r.search(Query {
            text: "archtect",
            limit: 1
        })
        .unwrap()[0]
            .id,
        "engineering.architect"
    );
    assert!(matches!(r.run("arch", ""), Err(Error::NotExecutable(_))));
}

#[cfg(feature = "engineering")]
#[test]
fn closure_is_deterministic_deduplicated_and_budgeted() {
    let r = Registry::new(builtin(), &["engineering".into()]).unwrap();
    let a = r
        .resolve(Request {
            ids: &["arch", "rev", "arch"],
        })
        .unwrap();
    let b = r
        .resolve(Request {
            ids: &["rev", "arch"],
        })
        .unwrap();
    let text = render(&a, Format::Yaml, 8192).unwrap();
    assert_eq!(text, render(&b, Format::Yaml, 8192).unwrap());
    assert_eq!(a.nodes[0].id, "engineering.simplicity");
    assert_eq!(a.nodes.len(), 3);
    assert!(matches!(
        render(&a, Format::Yaml, text.len() - 1),
        Err(Error::BudgetExceeded { .. })
    ));
    assert!(
        get(&r, "arch", Some("approach"), Format::Markdown, 8192)
            .unwrap()
            .contains("deterministic")
    );
    let only_review = r.resolve(Request { ids: &["rev"] }).unwrap();
    assert_eq!(only_review.nodes.len(), 2); // recommendation is not hydrated

    // Incoming and reverse-impact capability queries:
    let incoming = r
        .links_mode("engineering.simplicity", LinkMode::Incoming, 8192)
        .unwrap();
    assert!(incoming.contains("engineering.architect\tRequires\tengineering.simplicity"));
    assert!(incoming.contains("engineering.reviewer\tRequires\tengineering.simplicity"));

    let impact = r
        .links_mode("engineering.simplicity", LinkMode::Impact, 8192)
        .unwrap();
    assert!(impact.contains("engineering.architect\tImpactedBy\tengineering.simplicity"));
    assert!(impact.contains("engineering.reviewer\tImpactedBy\tengineering.simplicity"));
}

fn node(id: &'static str, links: Vec<Link>) -> Capability {
    Capability {
        id: Cow::Borrowed(id),
        feature: Feature::Core,
        version: Cow::Borrowed("0.1.0"),
        title: Cow::Borrowed(id),
        aliases: Cow::Borrowed(&[]),
        summary: Cow::Borrowed("test"),
        sections: Cow::Owned(Vec::<Section>::new()),
        links: Cow::Owned(links),
        content: Content::Policy,
        provenance: Provenance::Builtin,
    }
}

#[test]
fn invalid_graph_is_rejected() {
    let a = node("a", vec![Link::borrowed("b", Relation::Requires)]);
    let b = node("b", vec![Link::borrowed("a", Relation::Requires)]);
    assert!(matches!(
        Registry::new(vec![a.clone(), b], &[]),
        Err(Error::InvalidCatalog(_))
    ));
    assert!(matches!(
        Registry::new(vec![a], &[]),
        Err(Error::InvalidCatalog(_))
    ));
    assert!(matches!(
        Registry::new(vec![node("a", vec![]), node("a", vec![])], &[]),
        Err(Error::InvalidCatalog(_))
    ));
}

#[test]
fn disabled_dependency_cannot_be_resolved() {
    let mut a = node("a", vec![Link::borrowed("b", Relation::Requires)]);
    a.aliases = Cow::Owned(vec![Cow::Borrowed("alpha")]);
    let mut b = node("b", vec![]);
    b.feature = Feature::Engineering;
    let r = Registry::new(vec![a, b], &[]).unwrap();
    assert!(matches!(
        r.resolve(Request { ids: &["alpha"] }),
        Err(Error::Disabled(_))
    ));
}

#[test]
fn alias_collisions_fail_closed() {
    let mut a = node("a", vec![]);
    let mut b = node("b", vec![]);
    a.aliases = Cow::Owned(vec![Cow::Borrowed("shared"), Cow::Borrowed("b")]);
    b.aliases = Cow::Owned(vec![Cow::Borrowed("shared")]);
    let r = Registry::new(vec![a, b], &[]).unwrap();
    assert!(matches!(r.get("shared"), Err(Error::Ambiguous(_))));
    assert_eq!(r.get("b").unwrap().id, "b");
}
