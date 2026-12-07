#![cfg(feature = "package")]

use agentkit_core::hash::sha256_hex;
use agentkit_core::index::{TrustRoot, VerifiedIndex, build_static_index, verify_static_index};
use agentkit_core::package::{VerifiedPackage, validate_package, validate_package_set};
use agentkit_core::registries::{
    MAX_PATH_STR_LEN, MAX_REGISTRIES, MAX_REGISTRIES_BYTES, REGISTRIES_VERSION, RegistryRecord,
    RegistryState, RegistryStateError, is_valid_local_path_str,
};
use agentkit_core::solver::{
    MAX_SOLVER_PACKAGES, MAX_SOLVER_REQUESTS, MAX_SOLVER_STEPS, MAX_SPEC_LEN, PackageSpec,
    PlanAction, SolverError, solve_install, solve_upgrade,
};
use agentkit_core::stamp::{public_key_hex, stamp_package};
use agentkit_core::workspace_config::{
    MAX_WORKSPACE_CONFIG_BYTES, MAX_WORKSPACE_ENABLE, MAX_WORKSPACE_PACKAGES,
    WORKSPACE_CONFIG_VERSION, WorkspaceConfig, WorkspaceConfigError,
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
    plan_pkgs: &[agentkit_core::solver::PlannedPackage],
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
        "/var/lib/agentkit/index.toml",
        "/",
        "/tmp/agentkit/",
        ".agentkit/store",
        ".",
        "./store",
        "C:\\agentkit\\dist",
        "C:/agentkit/dist",
        "C:\\",
        "D:\\Users\\Alice Smith\\agentkit\\",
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
            index_path: "/opt/agentkit/zeta/index.toml".into(),
            dist_dir: "/opt/agentkit/zeta/dist".into(),
            trust_root_path: "/opt/agentkit/zeta/trust-root.toml".into(),
            trust_root_sha256: trust_sha.clone(),
            last_verified_seq: 2,
        })
        .unwrap();
    state
        .upsert(RegistryRecord {
            name: "alpha".into(),
            index_path: "C:\\agentkit\\alpha\\index.toml".into(),
            dist_dir: "C:\\agentkit\\alpha\\dist".into(),
            trust_root_path: "C:\\agentkit\\alpha\\trust-root.toml".into(),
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
            index_path: "C:\\agentkit\\alpha\\index.toml".into(),
            dist_dir: "C:\\agentkit\\alpha\\dist".into(),
            trust_root_path: "C:\\agentkit\\alpha\\trust-root.toml".into(),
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
        store: Some(".agentkit/store".into()),
        enable: vec!["core".into(), "engineering".into(), "alpha".into()],
        packages: pkgs,
        default_registry: Some("main-reg".into()),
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
