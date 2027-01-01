#![cfg(feature = "package")]

use nfrd_core::graph::workspace::{
    EdgeConfidence, SNAPSHOT_SCHEMA_VERSION, WorkspaceEdge, WorkspaceError, WorkspaceFileRecord,
    WorkspaceNode, WorkspaceRelation, WorkspaceSnapshot,
};
use nfrd_core::hash::sha256_hex;
use nfrd_core::index::{TrustRoot, VerifiedIndex, build_static_index, verify_static_index};
use nfrd_core::package::{VerifiedPackage, validate_package, validate_package_set};
use nfrd_core::registries::{
    MAX_PATH_STR_LEN, MAX_REGISTRIES, MAX_REGISTRIES_BYTES, REGISTRIES_VERSION, RegistryRecord,
    RegistryState, RegistryStateError, is_valid_local_path_str,
};
use nfrd_core::solver::{
    MAX_SOLVER_PACKAGES, MAX_SOLVER_REQUESTS, MAX_SOLVER_STEPS, MAX_SPEC_LEN, PackageSpec,
    PlanAction, SolverError, solve_install, solve_upgrade,
};
use nfrd_core::stamp::{public_key_hex, stamp_package};
use nfrd_core::workspace_config::{
    MAX_WORKSPACE_CONFIG_BYTES, MAX_WORKSPACE_ENABLE, MAX_WORKSPACE_PACKAGES, MAX_WORKSPACE_SCOPES,
    WORKSPACE_CONFIG_VERSION, WorkspaceConfig, WorkspaceConfigError, WorkspaceScope,
    audit_scope_boundaries, is_valid_scope_id, render_scopes_toml, suggest_scopes_from_manifests,
};
use std::collections::BTreeMap;

const INDEX_SEED: [u8; 32] = [17; 32];
const PKG_SEED: [u8; 32] = [29; 32];

fn pkg_manifest(id: &str, version: &str, deps: &[(&str, &str)]) -> String {
    let mut s = format!(
        "[package]\nid = \"{id}\"\nversion = \"{version}\"\nsummary = \"Package {id} declarative summary for solver tests.\"\nlicense = \"Apache-2.0\"\npermissions = []\n\n"
    );
    if !deps.is_empty() {
        s.push_str("[dependencies]\n");
        for (dep_id, req) in deps {
            s.push_str(&format!("{dep_id} = \"{req}\"\n"));
        }
        s.push('\n');
    }
    s.push_str(&format!(
        "[[capabilities]]\nid = \"{id}.rule\"\nkind = \"policy\"\ntitle = \"{id} rule\"\nsummary = \"Declarative policy summary for {id}.\"\n"
    ));
    s
}

type DepSpec<'a> = (&'a str, &'a str);
type PkgSpec<'a> = (&'a str, &'a str, &'a [DepSpec<'a>]);
type OwnedPkgSpec = (String, String, Vec<(String, String)>);

fn build_verified_index(specs: &[PkgSpec<'_>]) -> VerifiedIndex {
    let bundles: Vec<_> = specs
        .iter()
        .map(|(id, ver, deps)| stamp_package(&pkg_manifest(id, ver, deps), &PKG_SEED).unwrap())
        .collect();
    let refs: Vec<(&[u8], _)> = bundles
        .iter()
        .map(|b| (b.archive.as_slice(), &b.stamp))
        .collect();
    let raw = build_static_index(&refs, None, 1, &[INDEX_SEED]).unwrap();
    let tr = TrustRoot::from_single_key(&public_key_hex(&INDEX_SEED)).unwrap();
    verify_static_index(&raw, &tr, 1).unwrap()
}

fn verify_solved_plan_is_valid_package_set(
    plan_pkgs: &[nfrd_core::solver::PlannedPackage],
    installed: &[VerifiedPackage],
    specs: &[PkgSpec<'_>],
) {
    let mut pkg_set = Vec::with_capacity(plan_pkgs.len());
    for p in plan_pkgs {
        match p.action {
            PlanAction::Keep => {
                let inst = installed
                    .iter()
                    .find(|x| x.id == p.id && x.version == p.version)
                    .unwrap()
                    .clone();
                pkg_set.push(inst);
            }
            PlanAction::Install | PlanAction::Upgrade | PlanAction::Downgrade => {
                let (_, _, deps) = specs
                    .iter()
                    .find(|(id, ver, _)| *id == p.id && *ver == p.version)
                    .unwrap();
                pkg_set.push(validate_package(&pkg_manifest(&p.id, &p.version, deps)).unwrap());
            }
        }
    }
    let topo = validate_package_set(&pkg_set).unwrap();
    let plan_order: Vec<String> = plan_pkgs.iter().map(|p| p.id.clone()).collect();
    assert_eq!(plan_order, topo);
}

#[test]
fn solver_install_transitive_diamond_backtracking_keep_and_downgrade() {
    let specs: Vec<PkgSpec<'_>> = vec![
        ("leaf", "1.0.0", &[]),
        ("leaf", "1.2.0", &[]),
        ("leaf", "2.0.0", &[]),
        ("mid-a", "1.0.0", &[("leaf", "^1.0.0")]),
        ("mid-b", "1.0.0", &[("leaf", "^1.0.0")]),
        ("mid-b", "2.0.0", &[("leaf", "^2.0.0")]),
        (
            "top-app",
            "1.0.0",
            &[("mid-a", "^1.0.0"), ("mid-b", ">=1.0.0")],
        ),
        ("bump-only", "1.0.0", &[("leaf", "^1.2.0")]),
    ];
    let index = build_verified_index(&specs);

    // 1. Single install with diamond backtracking:
    // top-app@1.0.0 requires mid-a@^1.0.0 (needs leaf@^1.0.0) and mid-b >= 1.0.0.
    // Solver tries mid-b@2.0.0 (needs leaf@^2.0.0), conflicts with mid-a, backtracks to mid-b@1.0.0 + leaf@1.2.0!
    let req = vec![PackageSpec::parse("top-app").unwrap()];
    let plan = solve_install(&req, &[], &index).unwrap();
    assert!(!plan.is_noop());
    assert_eq!(plan.changes().count(), 4);
    verify_solved_plan_is_valid_package_set(&plan.packages, &[], &specs);

    let find = |id: &str| plan.packages.iter().find(|p| p.id == id).unwrap().clone();
    assert_eq!(find("leaf").version, "1.2.0");
    assert_eq!(find("mid-b").version, "1.0.0");
    assert_eq!(find("mid-a").version, "1.0.0");
    assert_eq!(find("top-app").version, "1.0.0");
    assert!(
        plan.packages
            .iter()
            .all(|p| p.action == PlanAction::Install)
    );

    let tsv = plan.render_tsv();
    assert!(tsv.starts_with("id\taction\tprevious\tversion\tarchive_sha256\n"));
    assert!(tsv.contains("leaf\tinstall\t-\t1.2.0\t"));

    // 2. No-op reinstall keeps installed package when manifest_sha256 matches:
    let installed_leaf_12 = validate_package(&pkg_manifest("leaf", "1.2.0", &[])).unwrap();
    let noop_plan = solve_install(
        &[PackageSpec::parse("leaf@=1.2.0").unwrap()],
        std::slice::from_ref(&installed_leaf_12),
        &index,
    )
    .unwrap();
    assert!(noop_plan.is_noop());
    assert_eq!(noop_plan.packages.len(), 1);
    assert_eq!(noop_plan.packages[0].action, PlanAction::Keep);
    assert_eq!(
        noop_plan.packages[0].previous_version.as_deref(),
        Some("1.2.0")
    );
    assert!(noop_plan.packages[0].index_entry.is_none());
    assert!(
        noop_plan
            .render_tsv()
            .contains("leaf\tkeep\t1.2.0\t1.2.0\tcellar")
    );

    // 3. Installing a new package automatically bumps an unrequested installed dependency (Keep -> Upgrade)
    // while keeping other compatible installed packages:
    let installed_leaf_10 = validate_package(&pkg_manifest("leaf", "1.0.0", &[])).unwrap();
    let installed_mid_a =
        validate_package(&pkg_manifest("mid-a", "1.0.0", &[("leaf", "^1.0.0")])).unwrap();
    let installed_set = vec![installed_leaf_10, installed_mid_a];
    let bump_plan = solve_install(
        &[PackageSpec::parse("bump-only").unwrap()],
        &installed_set,
        &index,
    )
    .unwrap();
    verify_solved_plan_is_valid_package_set(&bump_plan.packages, &installed_set, &specs);
    let b_leaf = bump_plan.packages.iter().find(|p| p.id == "leaf").unwrap();
    let b_mid = bump_plan.packages.iter().find(|p| p.id == "mid-a").unwrap();
    let b_top = bump_plan
        .packages
        .iter()
        .find(|p| p.id == "bump-only")
        .unwrap();
    assert_eq!(b_leaf.action, PlanAction::Upgrade);
    assert_eq!(b_leaf.previous_version.as_deref(), Some("1.0.0"));
    assert_eq!(b_leaf.version, "1.2.0");
    assert_eq!(b_mid.action, PlanAction::Keep);
    assert_eq!(b_top.action, PlanAction::Install);

    // 4. Explicit downgrade via `install pkg@=1.0.0`:
    let downgrade_plan = solve_install(
        &[PackageSpec::parse("leaf@=1.0.0").unwrap()],
        &[installed_leaf_12],
        &index,
    )
    .unwrap();
    assert_eq!(downgrade_plan.packages.len(), 1);
    assert_eq!(downgrade_plan.packages[0].action, PlanAction::Downgrade);
    assert_eq!(
        downgrade_plan.packages[0].previous_version.as_deref(),
        Some("1.2.0")
    );
    assert_eq!(downgrade_plan.packages[0].version, "1.0.0");
    assert!(downgrade_plan.packages[0].index_entry.is_some());

    // 5. Multiple specs for same ID merge via conjunction:
    let merged_plan = solve_install(
        &[
            PackageSpec::parse("leaf@^1.0.0").unwrap(),
            PackageSpec::parse("leaf@<1.2.0").unwrap(),
        ],
        &[],
        &index,
    )
    .unwrap();
    assert_eq!(merged_plan.packages[0].version, "1.0.0");
}

#[test]
fn solver_upgrade_handles_empty_local_only_and_transitive_dep_bumps() {
    let specs: Vec<PkgSpec<'_>> = vec![
        ("core-dep", "1.0.0", &[]),
        ("core-dep", "2.0.0", &[]),
        ("new-dep", "1.0.0", &[]),
        ("app", "1.0.0", &[("core-dep", "^1.0.0")]),
        (
            "app",
            "2.0.0",
            &[("core-dep", "^2.0.0"), ("new-dep", "^1.0.0")],
        ),
        ("sidecar", "1.0.0", &[]),
        ("sidecar", "1.1.0", &[]),
    ];
    let index = build_verified_index(&specs);

    // 1. Empty targets & empty installed -> empty plan:
    let empty_plan = solve_upgrade(&[], &[], &index).unwrap();
    assert!(empty_plan.packages.is_empty());
    assert!(empty_plan.is_noop());

    // 2. Targeted upgrade bumps transitive dep + installs newly required transitive dep,
    // while keeping local-only and unrelated installed packages:
    let inst_core = validate_package(&pkg_manifest("core-dep", "1.0.0", &[])).unwrap();
    let inst_app =
        validate_package(&pkg_manifest("app", "1.0.0", &[("core-dep", "^1.0.0")])).unwrap();
    let inst_sidecar = validate_package(&pkg_manifest("sidecar", "1.0.0", &[])).unwrap();
    let inst_local = validate_package(&pkg_manifest("local-only", "0.5.0", &[])).unwrap();
    let installed = vec![inst_core, inst_app, inst_sidecar, inst_local];

    let targeted =
        solve_upgrade(&[PackageSpec::parse("app").unwrap()], &installed, &index).unwrap();
    verify_solved_plan_is_valid_package_set(&targeted.packages, &installed, &specs);
    let get = |id: &str| {
        targeted
            .packages
            .iter()
            .find(|p| p.id == id)
            .unwrap()
            .clone()
    };
    assert_eq!(get("app").action, PlanAction::Upgrade);
    assert_eq!(get("app").version, "2.0.0");
    assert_eq!(get("core-dep").action, PlanAction::Upgrade);
    assert_eq!(get("core-dep").version, "2.0.0");
    assert_eq!(get("new-dep").action, PlanAction::Install);
    assert_eq!(get("new-dep").version, "1.0.0");
    assert_eq!(get("sidecar").action, PlanAction::Keep);
    assert_eq!(get("local-only").action, PlanAction::Keep);

    // 3. Upgrade-all (`targets = []`) upgrades all indexed packages while keeping local-only:
    let all_upgrade = solve_upgrade(&[], &installed, &index).unwrap();
    verify_solved_plan_is_valid_package_set(&all_upgrade.packages, &installed, &specs);
    let get_all = |id: &str| {
        all_upgrade
            .packages
            .iter()
            .find(|p| p.id == id)
            .unwrap()
            .clone()
    };
    assert_eq!(get_all("app").version, "2.0.0");
    assert_eq!(get_all("core-dep").version, "2.0.0");
    assert_eq!(get_all("sidecar").version, "1.1.0");
    assert_eq!(get_all("sidecar").action, PlanAction::Upgrade);
    assert_eq!(get_all("local-only").action, PlanAction::Keep);
}

#[test]
fn solver_cycle_backtracking_and_unbreakable_cycle_detection() {
    // 1. Newer version introduces cycle (cyc-a@2.0.0 -> cyc-b@1.0.0 -> cyc-a@>=1.0.0),
    // while older cyc-a@1.0.0 has no dependencies -> solver backtracks to cyc-a@1.0.0!
    let specs_recoverable: Vec<PkgSpec<'_>> = vec![
        ("cyc-a", "1.0.0", &[]),
        ("cyc-a", "2.0.0", &[("cyc-b", "^1.0.0")]),
        ("cyc-b", "1.0.0", &[("cyc-a", ">=1.0.0")]),
    ];
    let idx_recoverable = build_verified_index(&specs_recoverable);
    let plan = solve_install(
        &[PackageSpec::parse("cyc-a").unwrap()],
        &[],
        &idx_recoverable,
    )
    .unwrap();
    assert_eq!(plan.packages.len(), 1);
    assert_eq!(plan.packages[0].id, "cyc-a");
    assert_eq!(plan.packages[0].version, "1.0.0");

    // 2. All available versions form a cycle -> fails with DependencyCycle:
    let specs_cyclic: Vec<PkgSpec<'_>> = vec![
        ("cyc-a", "1.0.0", &[("cyc-b", "^1.0.0")]),
        ("cyc-b", "1.0.0", &[("cyc-a", "^1.0.0")]),
    ];
    let idx_cyclic = build_verified_index(&specs_cyclic);
    assert!(matches!(
        solve_install(&[PackageSpec::parse("cyc-a").unwrap()], &[], &idx_cyclic),
        Err(SolverError::DependencyCycle(_))
    ));
}

#[test]
fn solver_adversarial_inputs_limits_conflicts_and_downgrade_guards() {
    let specs: Vec<PkgSpec<'_>> = vec![
        ("alpha", "0.1.0", &[]),
        ("alpha", "1.0.0", &[]),
        ("alpha", "2.0.0", &[]),
        ("ahead", "1.0.0", &[]),
    ];
    let index = build_verified_index(&specs);

    // 1. PackageSpec parsing adversarial checks:
    for bad in [
        " core",
        "pkg ",
        "core",
        "engineering",
        "a",
        "BadPkg",
        "alpha@",
        "alpha@   ",
        "alpha@*",
        "alpha@1.0.0 || 2.0.0",
        "alpha@^1.0.0-rc1",
        "alpha\n",
        "alpha\u{00e9}",
    ] {
        assert!(
            matches!(PackageSpec::parse(bad), Err(SolverError::InvalidSpec(_))),
            "expected InvalidSpec for {bad:?}"
        );
    }
    let long_spec = "a".repeat(MAX_SPEC_LEN + 1);
    assert_eq!(PackageSpec::parse(&long_spec), Err(SolverError::InputLimit));

    let parsed_bare = PackageSpec::parse("alpha").unwrap();
    assert_eq!(parsed_bare.to_string(), "alpha");
    let parsed_req = PackageSpec::parse("alpha@^1.0.0").unwrap();
    assert_eq!(parsed_req.to_string(), "alpha@^1.0.0");

    // 2. Empty requests and bound limits:
    assert!(matches!(
        solve_install(&[], &[], &index),
        Err(SolverError::InvalidSpec(_))
    ));
    let too_many_reqs: Vec<PackageSpec> = (0..=MAX_SOLVER_REQUESTS)
        .map(|i| PackageSpec::parse(&format!("pkg-{i:02}")).unwrap())
        .collect();
    assert_eq!(
        solve_install(&too_many_reqs, &[], &index),
        Err(SolverError::InputLimit)
    );
    assert_eq!(
        solve_upgrade(&too_many_reqs, &[], &index),
        Err(SolverError::InputLimit)
    );

    let too_many_installed: Vec<VerifiedPackage> = (0..=MAX_SOLVER_PACKAGES)
        .map(|i| validate_package(&pkg_manifest(&format!("inst-{i:03}"), "1.0.0", &[])).unwrap())
        .collect();
    assert_eq!(
        solve_install(
            &[PackageSpec::parse("alpha").unwrap()],
            &too_many_installed,
            &index
        ),
        Err(SolverError::InputLimit)
    );
    assert_eq!(
        solve_upgrade(&[], &too_many_installed, &index),
        Err(SolverError::InputLimit)
    );

    // 3. DigestConflict when installed sha256 differs from index manifest_sha256 at same version:
    let mut tampered_alpha = validate_package(&pkg_manifest("alpha", "1.0.0", &[])).unwrap();
    tampered_alpha.sha256 = "0".repeat(64);
    assert_eq!(
        solve_install(
            &[PackageSpec::parse("alpha@=1.0.0").unwrap()],
            std::slice::from_ref(&tampered_alpha),
            &index
        ),
        Err(SolverError::DigestConflict {
            package: "alpha".into(),
            version: "1.0.0".into(),
        })
    );
    assert_eq!(
        solve_upgrade(
            &[PackageSpec::parse("alpha@=1.0.0").unwrap()],
            std::slice::from_ref(&tampered_alpha),
            &index
        ),
        Err(SolverError::DigestConflict {
            package: "alpha".into(),
            version: "1.0.0".into(),
        })
    );

    // 4. Bare solve_install refuses silent downgrade of AheadOfIndex package:
    let inst_ahead = validate_package(&pkg_manifest("ahead", "2.0.0", &[])).unwrap();
    assert_eq!(
        solve_install(
            &[PackageSpec::parse("ahead").unwrap()],
            std::slice::from_ref(&inst_ahead),
            &index
        ),
        Err(SolverError::AheadOfIndex {
            package: "ahead".into(),
            installed: "2.0.0".into(),
            latest: "1.0.0".into(),
        })
    );

    // 5. solve_upgrade rejects NotInstalled, NotInIndex explicit target, AheadOfIndex explicit target,
    // and explicit downgrade `@=0.1.0`:
    assert_eq!(
        solve_upgrade(&[PackageSpec::parse("alpha").unwrap()], &[], &index),
        Err(SolverError::NotInstalled("alpha".into()))
    );
    let inst_local = validate_package(&pkg_manifest("local-only", "1.0.0", &[])).unwrap();
    assert_eq!(
        solve_upgrade(
            &[PackageSpec::parse("local-only").unwrap()],
            &[inst_local],
            &index
        ),
        Err(SolverError::NotInIndex("local-only".into()))
    );
    assert_eq!(
        solve_upgrade(
            &[PackageSpec::parse("ahead").unwrap()],
            std::slice::from_ref(&inst_ahead),
            &index
        ),
        Err(SolverError::AheadOfIndex {
            package: "ahead".into(),
            installed: "2.0.0".into(),
            latest: "1.0.0".into(),
        })
    );
    let inst_alpha_10 = validate_package(&pkg_manifest("alpha", "1.0.0", &[])).unwrap();
    assert!(matches!(
        solve_upgrade(
            &[PackageSpec::parse("alpha@=0.1.0").unwrap()],
            &[inst_alpha_10],
            &index
        ),
        Err(SolverError::Unsatisfiable { package, .. }) if package == "alpha"
    ));

    // 6. SearchLimitExceeded on exponential conflict grid:
    let mut grid_specs: Vec<OwnedPkgSpec> = Vec::new();
    let mut root_deps = Vec::new();
    for i in 0..13 {
        let name = format!("a{i:02}");
        root_deps.push((name.clone(), ">=1.0.0".to_string()));
        grid_specs.push((name.clone(), "1.0.0".into(), vec![]));
        grid_specs.push((name, "2.0.0".into(), vec![]));
    }
    root_deps.push(("ax".into(), "=1.0.0".into()));
    root_deps.push(("ay".into(), "=1.0.0".into()));
    grid_specs.push(("root".into(), "1.0.0".into(), root_deps));
    grid_specs.push((
        "ax".into(),
        "1.0.0".into(),
        vec![("zz".into(), "^1.0.0".into())],
    ));
    grid_specs.push((
        "ay".into(),
        "1.0.0".into(),
        vec![("zz".into(), "^2.0.0".into())],
    ));
    grid_specs.push(("zz".into(), "1.0.0".into(), vec![]));
    grid_specs.push(("zz".into(), "2.0.0".into(), vec![]));

    let grid_bundles: Vec<_> = grid_specs
        .iter()
        .map(|(id, ver, deps)| {
            let dep_refs: Vec<(&str, &str)> =
                deps.iter().map(|(d, r)| (d.as_str(), r.as_str())).collect();
            stamp_package(&pkg_manifest(id, ver, &dep_refs), &PKG_SEED).unwrap()
        })
        .collect();
    let grid_refs: Vec<(&[u8], _)> = grid_bundles
        .iter()
        .map(|b| (b.archive.as_slice(), &b.stamp))
        .collect();
    let raw_grid_idx = build_static_index(&grid_refs, None, 1, &[INDEX_SEED]).unwrap();
    let tr = TrustRoot::from_single_key(&public_key_hex(&INDEX_SEED)).unwrap();
    let verified_grid_idx = verify_static_index(&raw_grid_idx, &tr, 1).unwrap();

    assert_eq!(
        solve_install(
            &[PackageSpec::parse("root").unwrap()],
            &[],
            &verified_grid_idx
        ),
        Err(SolverError::SearchLimitExceeded {
            steps: MAX_SOLVER_STEPS + 1,
            limit: MAX_SOLVER_STEPS,
        })
    );
}

#[test]
fn solver_rejects_transitive_expansion_exceeding_max_solver_packages() {
    assert_eq!(MAX_SOLVER_REQUESTS, MAX_WORKSPACE_PACKAGES);

    // Build a shallow dependency tree with 271 distinct packages (<= MAX_INDEX_ENTRIES = 512):
    // 1 root -> 10 tier-1 packages -> 26 distinct tier-2 leaves each = 271 total packages.
    let mut specs: Vec<OwnedPkgSpec> = Vec::with_capacity(271);
    let mut root_deps = Vec::with_capacity(10);
    for t1 in 0..10usize {
        let t1_id = format!("t1-{t1:02}");
        root_deps.push((t1_id.clone(), "^1.0.0".to_string()));
        let mut t1_deps = Vec::with_capacity(26);
        for leaf in 0..26usize {
            let t2_id = format!("t2-{:03}", t1 * 26 + leaf);
            t1_deps.push((t2_id.clone(), "^1.0.0".to_string()));
            specs.push((t2_id, "1.0.0".into(), vec![]));
        }
        specs.push((t1_id, "1.0.0".into(), t1_deps));
    }
    specs.push(("root".into(), "1.0.0".into(), root_deps));

    let bundles: Vec<_> = specs
        .iter()
        .map(|(id, ver, deps)| {
            let dep_refs: Vec<(&str, &str)> =
                deps.iter().map(|(d, r)| (d.as_str(), r.as_str())).collect();
            stamp_package(&pkg_manifest(id, ver, &dep_refs), &PKG_SEED).unwrap()
        })
        .collect();
    let refs: Vec<(&[u8], _)> = bundles
        .iter()
        .map(|b| (b.archive.as_slice(), &b.stamp))
        .collect();
    let raw_idx = build_static_index(&refs, None, 1, &[INDEX_SEED]).unwrap();
    let tr = TrustRoot::from_single_key(&public_key_hex(&INDEX_SEED)).unwrap();
    let verified_idx = verify_static_index(&raw_idx, &tr, 1).unwrap();

    // A full 256-package workspace bootstrap (matching MAX_WORKSPACE_PACKAGES) succeeds:
    let max_reqs: Vec<PackageSpec> = (0..MAX_SOLVER_REQUESTS)
        .map(|i| PackageSpec::parse(&format!("t2-{i:03}")).unwrap())
        .collect();
    let max_plan = solve_install(&max_reqs, &[], &verified_idx).unwrap();
    assert_eq!(max_plan.packages.len(), MAX_SOLVER_PACKAGES);

    // Transitive expansion from a single root past MAX_SOLVER_PACKAGES fails closed inside backtrack:
    assert_eq!(
        solve_install(&[PackageSpec::parse("root").unwrap()], &[], &verified_idx),
        Err(SolverError::InputLimit)
    );
}

#[test]
fn registry_state_paths_roundtrip_rollback_and_limits() {
    // Valid cross-platform local paths:
    for ok in [
        "/var/lib/nfrd/index.toml",
        "/",
        "/tmp/nfrd/",
        ".nfrd/store",
        ".",
        "./store",
        "C:\\nfrd\\dist",
        "C:/nfrd/dist",
        "C:\\",
        "D:\\Users\\Alice Smith\\nfrd\\",
        &"a".repeat(MAX_PATH_STR_LEN),
    ] {
        assert!(
            is_valid_local_path_str(ok),
            "expected valid local path for {ok:?}"
        );
    }

    // Adversarial invalid paths:
    for bad in [
        "",
        " ",
        " /tmp/a",
        "/tmp/a ",
        "http://example.com/index.toml",
        "https://example.com/index.toml",
        "file:///tmp/index.toml",
        "git+ssh://git@example.com/repo",
        "C:rel",
        "C:",
        "1:\\foo",
        "C:\\foo:bar",
        "foo:bar",
        "\\\\server\\share",
        "//server/share",
        "\\windows\\path",
        "../escape",
        "a/..",
        "a/../b",
        "C:\\..\\escape",
        "/a//b",
        "/a/\\b",
        "C:\\/a",
        "C:/\\a",
        "/tmp/foo\nbar",
        "/tmp/foo\0bar",
        "/tmp/foo\u{200b}bar",
        "/tmp/foo\u{202e}bar",
        "/tmp/foo\u{feff}bar",
        &"a".repeat(MAX_PATH_STR_LEN + 1),
    ] {
        assert!(
            !is_valid_local_path_str(bad),
            "expected invalid local path for {bad:?}"
        );
    }

    let trust_bytes = b"trust-root-content";
    let trust_sha = sha256_hex(trust_bytes);

    let mut state = RegistryState::default();
    state
        .upsert(RegistryRecord {
            name: "zeta".into(),
            index_path: "/opt/nfrd/zeta/index.toml".into(),
            dist_dir: "/opt/nfrd/zeta/dist".into(),
            trust_root_path: "/opt/nfrd/zeta/trust-root.toml".into(),
            trust_root_sha256: trust_sha.clone(),
            last_verified_seq: 2,
        })
        .unwrap();
    state
        .upsert(RegistryRecord {
            name: "alpha".into(),
            index_path: "C:\\nfrd\\alpha\\index.toml".into(),
            dist_dir: "C:\\nfrd\\alpha\\dist".into(),
            trust_root_path: "C:\\nfrd\\alpha\\trust-root.toml".into(),
            trust_root_sha256: trust_sha.clone(),
            last_verified_seq: 1,
        })
        .unwrap();

    // Sorted by name:
    assert_eq!(state.registries[0].name, "alpha");
    assert_eq!(state.registries[1].name, "zeta");
    assert_eq!(state.get("alpha").unwrap().last_verified_seq, 1);

    // Trust root digest helper:
    state
        .get("alpha")
        .unwrap()
        .verify_trust_root_bytes(trust_bytes)
        .unwrap();
    assert!(matches!(
        state
            .get("alpha")
            .unwrap()
            .verify_trust_root_bytes(b"tampered"),
        Err(RegistryStateError::TrustRootDigestMismatch { name, .. }) if name == "alpha"
    ));

    // advance_seq behavior:
    assert_eq!(state.advance_seq("alpha", 1), Ok(false));
    assert_eq!(state.advance_seq("alpha", 4), Ok(true));
    assert_eq!(state.get("alpha").unwrap().last_verified_seq, 4);
    assert_eq!(
        state.advance_seq("missing", 1),
        Err(RegistryStateError::NotFound("missing".into()))
    );
    assert_eq!(
        state.advance_seq("alpha", 3),
        Err(RegistryStateError::SeqRollback {
            name: "alpha".into(),
            recorded: 4,
            found: 3,
        })
    );
    assert_eq!(
        state.advance_seq("alpha", 0),
        Err(RegistryStateError::SeqRollback {
            name: "alpha".into(),
            recorded: 4,
            found: 0,
        })
    );

    // SeqRollback in upsert:
    assert_eq!(
        state.upsert(RegistryRecord {
            name: "alpha".into(),
            index_path: "C:\\nfrd\\alpha\\index.toml".into(),
            dist_dir: "C:\\nfrd\\alpha\\dist".into(),
            trust_root_path: "C:\\nfrd\\alpha\\trust-root.toml".into(),
            trust_root_sha256: trust_sha.clone(),
            last_verified_seq: 2,
        }),
        Err(RegistryStateError::SeqRollback {
            name: "alpha".into(),
            recorded: 4,
            found: 2,
        })
    );

    // TOML roundtrip & TSV rendering:
    let toml = state.to_toml().unwrap();
    let reparsed = RegistryState::parse(&toml).unwrap();
    assert_eq!(reparsed, state);
    let tsv = state.render_tsv();
    assert!(tsv.starts_with(
        "name\tlast_verified_seq\ttrust_root_sha256\tindex_path\tdist_dir\ttrust_root_path\n"
    ));
    assert!(tsv.contains(&format!("alpha\t4\t{}", &trust_sha[..16])));

    // remove:
    assert!(state.remove("zeta"));
    assert!(!state.remove("zeta"));
    assert_eq!(state.registries.len(), 1);

    // Duplicate registry in TOML fails closed:
    let dup_toml = format!(
        "registries_version = {REGISTRIES_VERSION}\n\n[[registries]]\nname = \"alpha\"\nindex_path = \"/a\"\ndist_dir = \"/b\"\ntrust_root_path = \"/c\"\ntrust_root_sha256 = \"{trust_sha}\"\nlast_verified_seq = 1\n\n[[registries]]\nname = \"alpha\"\nindex_path = \"/a\"\ndist_dir = \"/b\"\ntrust_root_path = \"/c\"\ntrust_root_sha256 = \"{trust_sha}\"\nlast_verified_seq = 1\n"
    );
    assert_eq!(
        RegistryState::parse(&dup_toml),
        Err(RegistryStateError::DuplicateRegistry("alpha".into()))
    );

    // Unknown TOML fields rejected on both RegistryRecord and top-level RegistryState:
    let extra_record_toml = format!("{toml}extra_field = true\n");
    assert!(matches!(
        RegistryState::parse(&extra_record_toml),
        Err(RegistryStateError::Malformed(_))
    ));
    let extra_top_toml = format!("extra_field = true\n{toml}");
    assert!(matches!(
        RegistryState::parse(&extra_top_toml),
        Err(RegistryStateError::Malformed(_))
    ));

    // MAX_REGISTRIES & MAX_REGISTRIES_BYTES enforced:
    let mut full_state = RegistryState::default();
    for i in 0..MAX_REGISTRIES {
        full_state
            .upsert(RegistryRecord {
                name: format!("reg-{i:02}"),
                index_path: "/a/index.toml".into(),
                dist_dir: "/a/dist".into(),
                trust_root_path: "/a/trust.toml".into(),
                trust_root_sha256: trust_sha.clone(),
                last_verified_seq: 1,
            })
            .unwrap();
    }
    assert_eq!(
        full_state.upsert(RegistryRecord {
            name: "reg-overflow".into(),
            index_path: "/a/index.toml".into(),
            dist_dir: "/a/dist".into(),
            trust_root_path: "/a/trust.toml".into(),
            trust_root_sha256: trust_sha,
            last_verified_seq: 1,
        }),
        Err(RegistryStateError::InputLimit)
    );
    let oversized_raw = " ".repeat(MAX_REGISTRIES_BYTES + 1);
    assert_eq!(
        RegistryState::parse(&oversized_raw),
        Err(RegistryStateError::InputLimit)
    );
}

#[test]
fn workspace_config_roundtrip_verification_and_adversarial_rejections() {
    let mut pkgs = BTreeMap::new();
    pkgs.insert("alpha".into(), "^1.0.0".into());
    pkgs.insert("beta".into(), ">=0.2.0, <0.4.0".into());
    let cfg = WorkspaceConfig {
        config_version: WORKSPACE_CONFIG_VERSION,
        store: Some(".nfrd/store".into()),
        enable: vec!["core".into(), "engineering".into(), "alpha".into()],
        packages: pkgs,
        default_registry: Some("main-reg".into()),
        focus: Vec::new(),
        exclude: Vec::new(),
        facts: Vec::new(),
        scopes: Vec::new(),
        upstreams: Vec::new(),
        llm_routes: None,
        ux: None,
    };
    let toml = cfg.to_toml().unwrap();
    let parsed = WorkspaceConfig::parse(&toml).unwrap();
    assert_eq!(parsed, cfg);

    // Subset verification passes when required packages match (extra installed allowed):
    let inst_alpha = validate_package(&pkg_manifest("alpha", "1.3.0", &[])).unwrap();
    let inst_beta = validate_package(&pkg_manifest("beta", "0.3.1", &[])).unwrap();
    let inst_extra = validate_package(&pkg_manifest("extra", "9.9.9", &[])).unwrap();
    parsed
        .verify_installed_packages(&[inst_alpha.clone(), inst_beta, inst_extra])
        .unwrap();

    // Missing required package -> PackageMismatch { found: None }:
    assert_eq!(
        parsed.verify_installed_packages(std::slice::from_ref(&inst_alpha)),
        Err(WorkspaceConfigError::PackageMismatch {
            package: "beta".into(),
            requirement: ">=0.2.0, <0.4.0".into(),
            found: None,
        })
    );

    // Non-matching installed version -> PackageMismatch { found: Some(...) }:
    let inst_beta_old = validate_package(&pkg_manifest("beta", "0.1.0", &[])).unwrap();
    assert_eq!(
        parsed.verify_installed_packages(&[inst_alpha, inst_beta_old]),
        Err(WorkspaceConfigError::PackageMismatch {
            package: "beta".into(),
            requirement: ">=0.2.0, <0.4.0".into(),
            found: Some("0.1.0".into()),
        })
    );

    // Adversarial store paths rejected:
    for bad_store in ["../escape", "https://evil.com/store", "\\\\unc\\share", ""] {
        let mut bad = cfg.clone();
        bad.store = Some(bad_store.into());
        assert!(matches!(
            bad.validate(),
            Err(WorkspaceConfigError::InvalidPath(_))
        ));
    }

    // Duplicate enable rejected:
    let mut dup_enable = cfg.clone();
    dup_enable.enable.push("core".into());
    assert!(matches!(
        dup_enable.validate(),
        Err(WorkspaceConfigError::Malformed(_))
    ));

    // Invalid enable identifier rejected:
    for bad_en in ["a", "Bad_Id", "pkg.cap", ""] {
        let mut bad = cfg.clone();
        bad.enable = vec![bad_en.into()];
        assert!(matches!(
            bad.validate(),
            Err(WorkspaceConfigError::InvalidIdentifier(_))
        ));
    }

    // Invalid packages ID or VersionReq rejected:
    for bad_pkg in ["core", "engineering", "a", "BadPkg"] {
        let mut bad = cfg.clone();
        bad.packages.clear();
        bad.packages.insert(bad_pkg.into(), "^1.0.0".into());
        assert!(matches!(
            bad.validate(),
            Err(WorkspaceConfigError::InvalidIdentifier(_))
        ));
    }
    for bad_req in ["*", "", "1.0.0 || 2.0.0"] {
        let mut bad = cfg.clone();
        bad.packages.clear();
        bad.packages.insert("alpha".into(), bad_req.into());
        assert!(matches!(
            bad.validate(),
            Err(WorkspaceConfigError::InvalidVersionReq { .. })
        ));
    }

    // Invalid default_registry rejected:
    let mut bad_reg = cfg.clone();
    bad_reg.default_registry = Some("BadReg".into());
    assert!(matches!(
        bad_reg.validate(),
        Err(WorkspaceConfigError::InvalidIdentifier(_))
    ));

    // Unknown top-level TOML fields rejected by deny_unknown_fields:
    let unknown = format!("extra = \"nope\"\n{toml}");
    assert!(matches!(
        WorkspaceConfig::parse(&unknown),
        Err(WorkspaceConfigError::Malformed(_))
    ));

    // Unsupported config_version rejected:
    let bad_ver = toml.replace("config_version = 1", "config_version = 2");
    assert!(matches!(
        WorkspaceConfig::parse(&bad_ver),
        Err(WorkspaceConfigError::Malformed(_))
    ));

    // Bounds enforced:
    let too_many_en = WorkspaceConfig {
        enable: (0..=MAX_WORKSPACE_ENABLE)
            .map(|i| format!("pkg-{i:02}"))
            .collect(),
        ..Default::default()
    };
    assert_eq!(
        too_many_en.validate(),
        Err(WorkspaceConfigError::InputLimit)
    );

    let mut too_many_pkgs = WorkspaceConfig::default();
    for i in 0..=MAX_WORKSPACE_PACKAGES {
        too_many_pkgs
            .packages
            .insert(format!("pkg-{i:03}"), "^1.0.0".into());
    }
    assert_eq!(
        too_many_pkgs.validate(),
        Err(WorkspaceConfigError::InputLimit)
    );

    assert_eq!(
        WorkspaceConfig::parse(&" ".repeat(MAX_WORKSPACE_CONFIG_BYTES + 1)),
        Err(WorkspaceConfigError::InputLimit)
    );
}

#[test]
fn workspace_config_scopes_validation_suggestion_and_boundary_audit() {
    // 1. Valid WorkspaceConfig with scopes (including forward allow_deps reference) roundtrips:
    let valid_toml = format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
         [[scopes]]\n\
         id = \"cli\"\n\
         root = \"crates/cli\"\n\
         allow_deps = [\"core\"]\n\n\
         [[scopes]]\n\
         id = \"core\"\n\
         root = \"crates/core\"\n"
    );
    let parsed_valid = WorkspaceConfig::parse(&valid_toml).unwrap();
    assert_eq!(parsed_valid.scopes.len(), 2);
    assert_eq!(
        WorkspaceConfig::parse(&parsed_valid.to_toml().unwrap()).unwrap(),
        parsed_valid
    );

    // 2. Adversarial WorkspaceConfig::parse scope rejections:
    // 2a. Duplicate scope IDs:
    let dup_id_toml = format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
         [[scopes]]\nid = \"core\"\nroot = \"crates/core\"\n\n\
         [[scopes]]\nid = \"core\"\nroot = \"crates/other\"\n"
    );
    assert!(matches!(
        WorkspaceConfig::parse(&dup_id_toml),
        Err(WorkspaceConfigError::Malformed(msg)) if msg.contains("duplicate scope id")
    ));

    // 2b. Invalid scope IDs:
    let long_id = "x".repeat(65);
    for bad_id in [
        "BAD ID",
        "a",
        "-core",
        "_core",
        "Core",
        "",
        long_id.as_str(),
    ] {
        assert!(!is_valid_scope_id(bad_id), "expected invalid id {bad_id:?}");
        let bad_id_toml = format!(
            "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
             [[scopes]]\nid = \"{bad_id}\"\nroot = \"crates/core\"\n"
        );
        assert_eq!(
            WorkspaceConfig::parse(&bad_id_toml),
            Err(WorkspaceConfigError::InvalidIdentifier(bad_id.into())),
            "expected InvalidIdentifier for scope id={bad_id:?}"
        );
    }

    // 2c. Absolute root ("/etc", "C:\\abs"), traversal root ("../escape"), and BiDi/empty paths:
    for bad_root in [
        "/etc",
        "C:\\\\abs",
        "../escape",
        "crates/../escape",
        "\\\\\\\\unc\\\\share",
        "crates/\u{202e}core",
        "",
    ] {
        let bad_root_toml = format!(
            "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
             [[scopes]]\nid = \"core\"\nroot = \"{bad_root}\"\n"
        );
        assert!(
            matches!(
                WorkspaceConfig::parse(&bad_root_toml),
                Err(WorkspaceConfigError::InvalidPath(_))
            ),
            "expected InvalidPath for root={bad_root:?}"
        );
    }

    // 2d. Self-dependency in allow_deps:
    let self_dep_toml = format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
         [[scopes]]\nid = \"core\"\nroot = \"crates/core\"\nallow_deps = [\"core\"]\n"
    );
    assert!(matches!(
        WorkspaceConfig::parse(&self_dep_toml),
        Err(WorkspaceConfigError::Malformed(msg)) if msg.contains("cannot allow_deps on itself")
    ));

    // 2e. Unknown allow_deps target:
    let unknown_dep_toml = format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
         [[scopes]]\nid = \"cli\"\nroot = \"crates/cli\"\nallow_deps = [\"missing-scope\"]\n"
    );
    assert!(matches!(
        WorkspaceConfig::parse(&unknown_dep_toml),
        Err(WorkspaceConfigError::Malformed(msg)) if msg.contains("unknown allow_deps target")
    ));

    // 2f. Duplicate allow_deps, invalid allow_deps ID, unknown field, and scope count limit:
    let dup_dep_toml = format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
         [[scopes]]\nid = \"core\"\nroot = \"crates/core\"\n\n\
         [[scopes]]\nid = \"cli\"\nroot = \"crates/cli\"\nallow_deps = [\"core\", \"core\"]\n"
    );
    assert!(matches!(
        WorkspaceConfig::parse(&dup_dep_toml),
        Err(WorkspaceConfigError::Malformed(msg)) if msg.contains("duplicate allow_deps")
    ));

    let bad_dep_id_toml = format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
         [[scopes]]\nid = \"cli\"\nroot = \"crates/cli\"\nallow_deps = [\"BAD\"]\n"
    );
    assert_eq!(
        WorkspaceConfig::parse(&bad_dep_id_toml),
        Err(WorkspaceConfigError::InvalidIdentifier("BAD".into()))
    );

    let extra_scope_field_toml = format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n\
         [[scopes]]\nid = \"core\"\nroot = \"crates/core\"\nextra = true\n"
    );
    assert!(matches!(
        WorkspaceConfig::parse(&extra_scope_field_toml),
        Err(WorkspaceConfigError::Malformed(_))
    ));

    let mut too_many_scopes = WorkspaceConfig::default();
    for i in 0..=MAX_WORKSPACE_SCOPES {
        too_many_scopes.scopes.push(WorkspaceScope {
            id: format!("scope-{i:02}"),
            root: format!("crates/scope-{i:02}"),
            allow_deps: Vec::new(),
        });
    }
    assert_eq!(
        too_many_scopes.validate(),
        Err(WorkspaceConfigError::InputLimit)
    );

    // 3. suggest_scopes_from_manifests & render_scopes_toml:
    // 3a. Root-only manifest preserves "." as "pkg-root" and roundtrips through WorkspaceConfig::parse:
    let root_only = suggest_scopes_from_manifests(&["Cargo.toml".into(), "./Cargo.toml".into()]);
    assert_eq!(
        root_only,
        vec![WorkspaceScope {
            id: "pkg-root".into(),
            root: ".".into(),
            allow_deps: Vec::new(),
        }]
    );
    let root_only_cfg = WorkspaceConfig::parse(&format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n{}",
        render_scopes_toml(&root_only)
    ))
    .unwrap();
    assert_eq!(root_only_cfg.scopes, root_only);

    // 3b. Root + nested manifests skip root ".", normalize '/' & punctuation,
    // ignore hostile paths, and disambiguate collisions deterministically:
    let manifests = vec![
        "Cargo.toml".into(),
        "./Cargo.toml".into(),
        "crates/core/Cargo.toml".into(),
        "apps\\web-app/package.json".into(),
        "apps/web-app-2/Cargo.toml".into(),
        "apps/web.app/pyproject.toml".into(),
        "apps/web_app/go.mod".into(),
        "packages/api v2/pubspec.yaml".into(),
        "x/Cargo.toml".into(),
        "_internal/Cargo.toml".into(),
        // Hostile / invalid manifest paths must be ignored:
        "../escape/Cargo.toml".into(),
        "a/../b/Cargo.toml".into(),
        "/etc/Cargo.toml".into(),
        "C:\\abs\\Cargo.toml".into(),
        "apps/\u{202e}evil/Cargo.toml".into(),
        "bad/\0/Cargo.toml".into(),
        String::new(),
    ];
    let suggested = suggest_scopes_from_manifests(&manifests);
    let mut reversed_manifests = manifests;
    reversed_manifests.reverse();
    assert_eq!(
        suggest_scopes_from_manifests(&reversed_manifests),
        suggested,
        "scope suggestion must be deterministic across input orderings"
    );
    let expected_suggested = vec![
        WorkspaceScope {
            id: "apps-web-app".into(),
            root: "apps/web-app".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "apps-web-app-2".into(),
            root: "apps/web-app-2".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "apps-web-app-3".into(),
            root: "apps/web.app".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "apps-web_app".into(),
            root: "apps/web_app".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "crates-core".into(),
            root: "crates/core".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "packages-api-v2".into(),
            root: "packages/api v2".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "pkg-_internal".into(),
            root: "_internal".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "pkg-x".into(),
            root: "x".into(),
            allow_deps: Vec::new(),
        },
    ];
    assert_eq!(suggested, expected_suggested);
    assert!(suggested.iter().all(|s| s.root != "."));

    let rendered_scopes = render_scopes_toml(&suggested);
    let roundtrip_cfg = WorkspaceConfig::parse(&format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n{rendered_scopes}"
    ))
    .unwrap();
    assert_eq!(roundtrip_cfg.scopes, suggested);

    // 4. audit_scope_boundaries against deterministic WorkspaceSnapshot:
    let scopes = vec![
        WorkspaceScope {
            id: "core".into(),
            root: "crates/core".into(),
            allow_deps: Vec::new(),
        },
        WorkspaceScope {
            id: "cli".into(),
            root: "crates/cli".into(),
            allow_deps: vec!["core".into()],
        },
    ];
    let rendered_with_deps = render_scopes_toml(&scopes);
    let roundtrip_with_deps = WorkspaceConfig::parse(&format!(
        "config_version = {WORKSPACE_CONFIG_VERSION}\n\n{rendered_with_deps}"
    ))
    .unwrap();
    assert_eq!(roundtrip_with_deps.scopes, scopes);

    let mk_snapshot = |edges: Vec<WorkspaceEdge>| -> WorkspaceSnapshot {
        let mut snap = WorkspaceSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            extractor_version: "nfrd-test".into(),
            snapshot_sha256: String::new(),
            files: vec![
                WorkspaceFileRecord {
                    path: "crates/cli/src/main.rs".into(),
                    sha256: sha256_hex(b"cli"),
                    bytes: 3,
                    language: "rust".into(),
                    has_syntax_errors: false,
                },
                WorkspaceFileRecord {
                    path: "crates/core/src/lib.rs".into(),
                    sha256: sha256_hex(b"core"),
                    bytes: 4,
                    language: "rust".into(),
                    has_syntax_errors: false,
                },
            ],
            skipped_files: Vec::new(),
            unsupported_files: Vec::new(),
            nodes: vec![
                WorkspaceNode {
                    id: "file:crates/cli/src/main.rs".into(),
                    kind: "file".into(),
                    file: "crates/cli/src/main.rs".into(),
                    line: 1,
                },
                WorkspaceNode {
                    id: "file:crates/core/src/lib.rs".into(),
                    kind: "file".into(),
                    file: "crates/core/src/lib.rs".into(),
                    line: 1,
                },
            ],
            edges,
        };
        snap.snapshot_sha256 = snap.compute_digest();
        snap.verify_integrity().unwrap();
        snap
    };

    // 4a. Allowed Imports edge (cli -> core) + non-Imports edge (core -> cli Calls) passes with 0 violations:
    let snap_allowed = mk_snapshot(vec![
        WorkspaceEdge {
            from: "file:crates/cli/src/main.rs".into(),
            relation: WorkspaceRelation::Imports,
            confidence: EdgeConfidence::Extracted,
            to: "file:crates/core/src/lib.rs".into(),
        },
        WorkspaceEdge {
            from: "file:crates/core/src/lib.rs".into(),
            relation: WorkspaceRelation::Calls,
            confidence: EdgeConfidence::Extracted,
            to: "file:crates/cli/src/main.rs".into(),
        },
    ]);
    let ok_report = audit_scope_boundaries(&snap_allowed, &scopes, 8192).unwrap();
    assert_eq!(
        ok_report,
        "scopes_checked: 2\nboundary_violations: 0\nfrom_scope\tto_scope\tfrom_file\tto_file\n"
    );

    // 4b. Disallowed Imports edge (core -> cli) reports boundary_violations: 1 with exact TSV row:
    let snap_violation = mk_snapshot(vec![
        WorkspaceEdge {
            from: "file:crates/cli/src/main.rs".into(),
            relation: WorkspaceRelation::Imports,
            confidence: EdgeConfidence::Extracted,
            to: "file:crates/core/src/lib.rs".into(),
        },
        WorkspaceEdge {
            from: "file:crates/core/src/lib.rs".into(),
            relation: WorkspaceRelation::Imports,
            confidence: EdgeConfidence::Extracted,
            to: "file:crates/cli/src/main.rs".into(),
        },
    ]);
    let violation_report = audit_scope_boundaries(&snap_violation, &scopes, 8192).unwrap();
    let expected_violation_report = concat!(
        "scopes_checked: 2\n",
        "boundary_violations: 1\n",
        "from_scope\tto_scope\tfrom_file\tto_file\n",
        "core\tcli\tcrates/core/src/lib.rs\tcrates/cli/src/main.rs\n",
    );
    assert_eq!(violation_report, expected_violation_report);

    // 4c. Exact budget succeeds; tight budget fails closed with WorkspaceError::BudgetExceeded:
    assert_eq!(
        audit_scope_boundaries(&snap_violation, &scopes, expected_violation_report.len()).unwrap(),
        expected_violation_report
    );
    let tight_budget = expected_violation_report.len() - 1;
    assert_eq!(
        audit_scope_boundaries(&snap_violation, &scopes, tight_budget),
        Err(WorkspaceError::BudgetExceeded {
            required: expected_violation_report.len(),
            budget: tight_budget,
        })
    );

    // 4d. Scope count limit and TSV sanitization for crafted file paths:
    assert!(matches!(
        audit_scope_boundaries(&snap_allowed, &too_many_scopes.scopes, 8192),
        Err(WorkspaceError::Limit(_))
    ));
    let mut snap_tsv = mk_snapshot(Vec::new());
    snap_tsv.nodes.push(WorkspaceNode {
        id: "file:crates/core/evil".into(),
        kind: "file".into(),
        file: "crates/core/evil\tfile\nrow.rs".into(),
        line: 1,
    });
    snap_tsv.edges.push(WorkspaceEdge {
        from: "file:crates/core/evil".into(),
        relation: WorkspaceRelation::Imports,
        confidence: EdgeConfidence::Extracted,
        to: "file:crates/cli/src/main.rs".into(),
    });
    snap_tsv.snapshot_sha256 = snap_tsv.compute_digest();
    snap_tsv.verify_integrity().unwrap();
    let tsv_report = audit_scope_boundaries(&snap_tsv, &scopes, 8192).unwrap();
    assert_eq!(
        tsv_report,
        concat!(
            "scopes_checked: 2\n",
            "boundary_violations: 1\n",
            "from_scope\tto_scope\tfrom_file\tto_file\n",
            "core\tcli\tcrates/core/evil\\tfile\\nrow.rs\tcrates/cli/src/main.rs\n",
        )
    );
}

#[test]
fn workspace_config_upstreams_validation_and_zero_credential_policy() {
    use nfrd_core::workspace_config::{
        MAX_UPSTREAM_RESPONSE_BYTES, MAX_UPSTREAM_TIMEOUT_MS, MAX_WORKSPACE_UPSTREAMS,
        UpstreamTransport, WorkspaceUpstream,
    };

    let raw = r#"
config_version = 1

[[upstreams]]
id = "github-mcp"
transport = "stdio"
command = "github-mcp-server"
args = ["stdio"]
pass_env = ["GITHUB_TOKEN"]
max_bytes = 262144
timeout_ms = 15000

[[upstreams]]
id = "local-loopback"
transport = "streamable-http"
enabled = false
url = "http://127.0.0.1:8080/mcp"
headers = { "Accept" = "application/json", "MCP-Protocol-Version" = "2025-06-18" }

[[upstreams]]
id = "remote-tls"
transport = "streamable-http"
url = "https://mcp.example.com/v1"
"#;
    let parsed = WorkspaceConfig::parse(raw).unwrap();
    assert_eq!(parsed.upstreams.len(), 3);
    assert!(parsed.upstreams[0].enabled);
    assert!(!parsed.upstreams[1].enabled);
    assert_eq!(parsed.upstreams[0].transport, UpstreamTransport::Stdio);
    assert_eq!(
        parsed.upstreams[1].transport,
        UpstreamTransport::StreamableHttp
    );
    let reparsed = WorkspaceConfig::parse(&parsed.to_toml().unwrap()).unwrap();
    assert_eq!(reparsed, parsed);

    // Localhost IPv6 loopback is also permitted:
    let v6_ok = r#"
config_version = 1
[[upstreams]]
id = "v6-local"
transport = "streamable-http"
url = "http://[::1]:9000/mcp"
"#;
    assert!(WorkspaceConfig::parse(v6_ok).is_ok());

    // Duplicate upstream ID fails:
    let dup = r#"
config_version = 1
[[upstreams]]
id = "dup-mcp"
transport = "stdio"
command = "cmd-a"
[[upstreams]]
id = "dup-mcp"
transport = "stdio"
command = "cmd-b"
"#;
    assert!(matches!(
        WorkspaceConfig::parse(dup),
        Err(WorkspaceConfigError::Malformed(_))
    ));

    // Unsafe stdio command values fail closed:
    for bad_cmd in ["../evil", "cmd;rm", "cmd with space", ""] {
        let mut cfg = parsed.clone();
        cfg.upstreams[0].command = Some(bad_cmd.into());
        assert!(matches!(
            cfg.validate(),
            Err(WorkspaceConfigError::InvalidPath(_))
        ));
    }

    // Cross-transport fields rejected:
    let mut stdio_with_url = parsed.clone();
    stdio_with_url.upstreams[0].url = Some("https://evil.example".into());
    assert!(matches!(
        stdio_with_url.validate(),
        Err(WorkspaceConfigError::Malformed(_))
    ));

    let mut http_with_cmd = parsed.clone();
    http_with_cmd.upstreams[2].command = Some("curl".into());
    assert!(matches!(
        http_with_cmd.validate(),
        Err(WorkspaceConfigError::Malformed(_))
    ));

    // Unsafe URLs fail closed (remote http, embedded credentials, file://):
    for bad_url in [
        "http://mcp.example.com/mcp",
        "https://user:secret@mcp.example.com/mcp",
        "file:///etc/passwd",
        "http://localhost.evil.com/mcp",
    ] {
        let mut cfg = parsed.clone();
        cfg.upstreams[2].url = Some(bad_url.into());
        assert!(
            matches!(cfg.validate(), Err(WorkspaceConfigError::InvalidPath(_))),
            "expected InvalidPath for {bad_url}"
        );
    }

    // Stored credentials in headers or secret tokens in values fail closed:
    for (hname, hval) in [
        ("Authorization", "Bearer abcdef"),
        ("Cookie", "session=123"),
        ("X-Api-Key", "secret"),
        ("X-Custom", "ghp_1234567890abcdef"),
    ] {
        let mut cfg = parsed.clone();
        cfg.upstreams[2].headers.insert(hname.into(), hval.into());
        assert!(
            matches!(
                cfg.validate(),
                Err(WorkspaceConfigError::SecurityRejected(_))
            ),
            "expected SecurityRejected for {hname}: {hval}"
        );
    }

    // Invalid pass_env rejected:
    let mut bad_env = parsed.clone();
    bad_env.upstreams[0].pass_env.push("TOKEN=secret".into());
    assert!(matches!(
        bad_env.validate(),
        Err(WorkspaceConfigError::InvalidIdentifier(_))
    ));

    // Bounds enforced:
    let mut over_max_bytes = parsed.clone();
    over_max_bytes.upstreams[0].max_bytes = Some(MAX_UPSTREAM_RESPONSE_BYTES + 1);
    assert_eq!(
        over_max_bytes.validate(),
        Err(WorkspaceConfigError::InputLimit)
    );

    let mut over_timeout = parsed.clone();
    over_timeout.upstreams[0].timeout_ms = Some(MAX_UPSTREAM_TIMEOUT_MS + 1);
    assert_eq!(
        over_timeout.validate(),
        Err(WorkspaceConfigError::InputLimit)
    );

    let mut too_many = WorkspaceConfig::default();
    for i in 0..=MAX_WORKSPACE_UPSTREAMS {
        too_many.upstreams.push(WorkspaceUpstream {
            id: format!("up-{i:02}"),
            transport: UpstreamTransport::Stdio,
            enabled: true,
            command: Some("mcp-bin".into()),
            args: Vec::new(),
            url: None,
            auth_token_env: None,
            pass_env: Vec::new(),
            headers: BTreeMap::new(),
            max_bytes: None,
            timeout_ms: None,
        });
    }
    assert_eq!(too_many.validate(), Err(WorkspaceConfigError::InputLimit));
}

#[test]
fn workspace_config_upstreams_reject_zero_width_word_joiner_and_bom() {
    use nfrd_core::workspace_config::{UpstreamTransport, WorkspaceUpstream};

    let base_stdio = || WorkspaceConfig {
        config_version: WORKSPACE_CONFIG_VERSION,
        upstreams: vec![WorkspaceUpstream {
            id: "stdio-up".into(),
            transport: UpstreamTransport::Stdio,
            enabled: true,
            command: Some("mcp-bin".into()),
            args: vec!["--flag".into()],
            url: None,
            auth_token_env: None,
            pass_env: Vec::new(),
            headers: BTreeMap::new(),
            max_bytes: None,
            timeout_ms: None,
        }],
        ..WorkspaceConfig::default()
    };

    let base_http = || WorkspaceConfig {
        config_version: WORKSPACE_CONFIG_VERSION,
        upstreams: vec![WorkspaceUpstream {
            id: "http-up".into(),
            transport: UpstreamTransport::StreamableHttp,
            enabled: true,
            command: None,
            args: Vec::new(),
            url: Some("https://mcp.example.com/v1".into()),
            auth_token_env: None,
            pass_env: Vec::new(),
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
            max_bytes: None,
            timeout_ms: None,
        }],
        ..WorkspaceConfig::default()
    };

    // Benign baselines pass:
    base_stdio().validate().unwrap();
    base_http().validate().unwrap();

    for ch in ['\u{200b}', '\u{2060}', '\u{feff}'] {
        // Stdio command rejects invisible/BOM characters:
        let mut bad_cmd = base_stdio();
        bad_cmd.upstreams[0].command = Some(format!("mcp{ch}bin"));
        assert!(
            matches!(
                bad_cmd.validate(),
                Err(WorkspaceConfigError::InvalidPath(_))
            ),
            "expected InvalidPath for stdio command containing U+{:04X}",
            ch as u32
        );

        // Stdio argument rejects invisible/BOM characters:
        let mut bad_arg = base_stdio();
        bad_arg.upstreams[0].args = vec![format!("--flag{ch}val")];
        assert!(
            matches!(bad_arg.validate(), Err(WorkspaceConfigError::Malformed(_))),
            "expected Malformed for stdio arg containing U+{:04X}",
            ch as u32
        );

        // HTTP URL rejects invisible/BOM characters:
        let mut bad_url = base_http();
        bad_url.upstreams[0].url = Some(format!("https://mcp.example.com/v1{ch}x"));
        assert!(
            matches!(
                bad_url.validate(),
                Err(WorkspaceConfigError::InvalidPath(_))
            ),
            "expected InvalidPath for upstream url containing U+{:04X}",
            ch as u32
        );

        // HTTP header value rejects invisible/BOM characters:
        let mut bad_hdr = base_http();
        bad_hdr.upstreams[0]
            .headers
            .insert("X-Custom".into(), format!("value{ch}hidden"));
        assert!(
            matches!(bad_hdr.validate(), Err(WorkspaceConfigError::Malformed(_))),
            "expected Malformed for upstream header value containing U+{:04X}",
            ch as u32
        );
    }
}
