use agentkit_core::{
    Registry, builtin,
    graph::{
        Graph, GraphError, MAX_NODES,
        strategy::{DependencyOrder, Direction, ImpactSet, InducedView, Neighbors, Strategy},
    },
    security::flow::{Coverage, FlowRelation, secret_to_network},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Edge {
    Requires,
    Related,
}

#[test]
fn deterministic_closure_and_cycle_separation() {
    let mut g = Graph::new([4, 2, 1, 3]).unwrap();
    for (a, b) in [(1, 3), (1, 2), (2, 4), (3, 4)] {
        g.add_edge(a, Edge::Requires, b).unwrap();
    }
    g.add_edge(4, Edge::Related, 1).unwrap();
    assert_eq!(
        g.dependency_order([1, 1], Edge::Requires).unwrap(),
        vec![4, 2, 3, 1]
    );
    assert_eq!(g.path(&1, &4, Edge::Requires).unwrap(), Some(vec![1, 2, 4]));
    assert_eq!(g.path(&4, &1, Edge::Requires).unwrap(), None);
    // Reverse impact from node 4 finds 4, then 2 & 3, then 1:
    assert_eq!(
        g.reverse_impact([4], Edge::Requires).unwrap(),
        vec![4, 2, 3, 1]
    );
    g.add_edge(4, Edge::Requires, 1).unwrap();
    assert!(matches!(
        g.dependency_order([1], Edge::Requires),
        Err(GraphError::Cycle(_))
    ));
    // Reverse impact tolerates cycles via visited set:
    assert_eq!(
        (ImpactSet {
            roots: vec![4],
            relation: Edge::Requires,
            max_nodes: 10,
        })
        .execute(&g)
        .unwrap(),
        vec![4, 2, 3, 1]
    );
    assert_eq!(
        (ImpactSet {
            roots: vec![4],
            relation: Edge::Requires,
            max_nodes: 2,
        })
        .execute(&g),
        Err(GraphError::Limit)
    );
}

#[test]
fn neighbors_strategy_respects_depth_direction_and_caps() {
    let mut g = Graph::new([1, 2, 3, 4]).unwrap();
    g.add_edge(1, Edge::Requires, 2).unwrap();
    g.add_edge(2, Edge::Requires, 3).unwrap();
    g.add_edge(4, Edge::Requires, 2).unwrap();
    g.add_edge(2, Edge::Related, 1).unwrap();

    let one_hop_both = (Neighbors {
        root: 2,
        direction: Direction::Both,
        relations: [Edge::Requires].into_iter().collect(),
        max_depth: 1,
        max_nodes: 10,
        max_edges: 10,
    })
    .execute(&g)
    .unwrap();
    assert_eq!(one_hop_both.nodes, vec![1, 2, 3, 4]);
    assert_eq!(
        one_hop_both.edges,
        vec![
            (1, Edge::Requires, 2),
            (2, Edge::Requires, 3),
            (4, Edge::Requires, 2)
        ]
    );

    let limited = Neighbors {
        root: 1,
        direction: Direction::Outgoing,
        relations: [Edge::Requires].into_iter().collect(),
        max_depth: 2,
        max_nodes: 2,
        max_edges: 10,
    };
    assert_eq!(limited.execute(&g), Err(GraphError::Limit));
}

#[test]
fn graph_rejects_invalid_inputs_and_handles_deep_chains() {
    assert!(matches!(
        Graph::<_, Edge>::new([1, 1]),
        Err(GraphError::DuplicateNode(1))
    ));
    assert!(matches!(
        Graph::<_, Edge>::new(0..=MAX_NODES),
        Err(GraphError::Limit)
    ));
    let mut g = Graph::new(0..MAX_NODES).unwrap();
    assert_eq!(
        g.add_edge(0, Edge::Requires, MAX_NODES),
        Err(GraphError::UnknownNode(MAX_NODES))
    );
    for i in 1..MAX_NODES {
        g.add_edge(i - 1, Edge::Requires, i).unwrap();
    }
    let order = g.dependency_order([0], Edge::Requires).unwrap();
    assert_eq!(order.len(), MAX_NODES);
    assert_eq!(order[0], MAX_NODES - 1);
    assert_eq!(order[MAX_NODES - 1], 0);
}

#[test]
fn modeled_data_flow_is_not_call_reachability() {
    let mut g = Graph::new([1, 2, 3, 4]).unwrap();
    g.add_edge(1, FlowRelation::DataFlow, 2).unwrap();
    g.add_edge(2, FlowRelation::Calls, 3).unwrap();
    let report = secret_to_network(&g, &[1], &[3], Coverage::Partial).unwrap();
    assert!(report.paths.is_empty());
    assert_eq!(report.coverage, Coverage::Partial);
    g.add_edge(2, FlowRelation::DataFlow, 4).unwrap();
    g.add_edge(4, FlowRelation::DataFlow, 3).unwrap();
    g.add_edge(4, FlowRelation::DataFlow, 2).unwrap();
    let report = secret_to_network(&g, &[1, 1], &[3], Coverage::Partial).unwrap();
    assert_eq!(report.paths, vec![vec![1, 2, 4, 3]]);
    assert_eq!(
        secret_to_network(&g, &[99], &[], Coverage::Partial),
        Err(GraphError::UnknownNode(99))
    );
    assert_eq!(
        secret_to_network(&g, &[1; 33], &[3], Coverage::Partial),
        Err(GraphError::Limit)
    );
}

#[test]
fn links_budget_and_feature_boundary() {
    let r = Registry::new(builtin(), &[]).unwrap();
    assert_eq!(
        r.links("core.text-metrics", 8192).unwrap(),
        "source\trelation\ttarget\n"
    );
    assert!(r.links("core.text-metrics", 1).is_err());
    assert!(r.links("engineering.architect", 8192).is_err());
    #[cfg(feature = "engineering")]
    {
        let r = Registry::new(builtin(), &["engineering".into()]).unwrap();
        assert!(
            r.links("arch", 8192)
                .unwrap()
                .contains("Requires\tengineering.simplicity")
        );
    }
}

#[test]
fn graph_view_is_induced_relation_filtered_and_bounded() {
    let mut g = Graph::new([3, 1, 2]).unwrap();
    g.add_edge(1, Edge::Requires, 2).unwrap();
    g.add_edge(2, Edge::Requires, 3).unwrap();
    g.add_edge(2, Edge::Related, 1).unwrap();
    let view = |max_edges| InducedView {
        nodes: [1, 2].into_iter().collect(),
        relations: [Edge::Requires].into_iter().collect(),
        max_nodes: 2,
        max_edges,
    };
    let projected = view(1).execute(&g).unwrap();
    assert_eq!(projected.nodes, vec![1, 2]);
    assert_eq!(projected.edges, vec![(1, Edge::Requires, 2)]);
    assert_eq!(view(0).execute(&g), Err(GraphError::Limit));
    assert_eq!(
        DependencyOrder {
            roots: vec![1],
            relation: Edge::Requires
        }
        .execute(&g)
        .unwrap(),
        vec![3, 2, 1]
    );
    let invalid = InducedView {
        nodes: [99].into_iter().collect(),
        ..view(1)
    };
    assert_eq!(invalid.execute(&g), Err(GraphError::UnknownNode(99)));
}
