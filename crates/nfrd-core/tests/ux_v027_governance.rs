#![cfg(all(feature = "design", feature = "package"))]

use nfrd_core::skills::design::{
    GoldenManifestEntry, GoldenSplit, audit_ux_matrix, baseline_from_report_json,
    compare_ux_baseline, filter_golden_entries, parse_golden_manifest, parse_ux_baseline,
    render_baseline_diff_tsv, render_golden_manifest, render_ux_baseline_json, upsert_golden_entry,
};
use nfrd_core::workspace_config::WorkspaceConfig;
use serde_json::{Value, json};

type Res = Result<(), Box<dyn std::error::Error>>;

fn run_json(prefix: &str, scene: &Value) -> Result<Value, Box<dyn std::error::Error>> {
    let raw = audit_ux_matrix(&format!("format:json\n{prefix}{scene}"))?;
    Ok(serde_json::from_str(&raw)?)
}

fn high_rules(rep: &Value) -> Vec<String> {
    rep["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["severity"] == "High")
        .filter_map(|f| f["rule"].as_str().map(String::from))
        .collect()
}

#[test]
fn inline_prose_and_flush_full_size_targets_match_wcag_258() -> Res {
    let scene = json!({
        "scene_version": 1,
        "profile": "universal-accessible",
        "viewports": [{
            "tier": "phone", "width": 390.0, "height": 844.0,
            "nodes": [
                { "id": "para", "role": "text", "rect": { "x": 16.0, "y": 16.0, "w": 358.0, "h": 96.0 }, "fg": "#111111", "bg": "#ffffff", "font_size_px": 16.0 },
                { "id": "link_a", "role": "link", "parent_id": "para", "rect": { "x": 16.0, "y": 36.0, "w": 180.0, "h": 20.0 }, "fg": "#005a9c", "bg": "#ffffff", "font_size_px": 16.0, "interactive": true, "inline_prose": true },
                { "id": "link_b", "role": "link", "parent_id": "para", "rect": { "x": 40.0, "y": 54.0, "w": 160.0, "h": 20.0 }, "fg": "#005a9c", "bg": "#ffffff", "font_size_px": 16.0, "interactive": true, "inline_prose": true },
                { "id": "nav", "role": "container", "rect": { "x": 16.0, "y": 140.0, "w": 358.0, "h": 48.0 } },
                { "id": "btn_menu", "role": "button", "parent_id": "nav", "rect": { "x": 16.0, "y": 140.0, "w": 48.0, "h": 48.0 }, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true },
                { "id": "btn_search", "role": "button", "parent_id": "nav", "rect": { "x": 64.0, "y": 140.0, "w": 48.0, "h": 48.0 }, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true }
            ]
        }]
    });
    let rep = run_json("matrix:wcag-2.2-aa\nscope:viewport\n", &scene)?;
    assert!(high_rules(&rep).is_empty(), "unexpected Highs: {rep}");
    assert_ne!(rep["verdict"], "High");

    // Counterfactual: non-prose overlapping buttons MUST still trigger DSN-015 High.
    let mut bad_ov = scene.clone();
    bad_ov["viewports"][0]["nodes"][5]["rect"]["x"] = json!(40.0);
    let rep_ov = run_json("matrix:wcag-2.2-aa\nscope:viewport\n", &bad_ov)?;
    assert!(high_rules(&rep_ov).iter().any(|r| r == "DSN-015"));

    // Counterfactual: adjacent undersized 16x16px buttons MUST still trigger DSN-017 High.
    let mut bad_sz = scene;
    bad_sz["viewports"][0]["nodes"][4]["rect"] =
        json!({"x": 16.0, "y": 140.0, "w": 16.0, "h": 16.0});
    bad_sz["viewports"][0]["nodes"][5]["rect"] =
        json!({"x": 34.0, "y": 140.0, "w": 16.0, "h": 16.0});
    let rep_sz = run_json("matrix:wcag-2.2-aa\nscope:viewport\n", &bad_sz)?;
    assert!(high_rules(&rep_sz).iter().any(|r| r == "DSN-017"));
    Ok(())
}

#[test]
fn wcag_presets_keep_sparse_whitespace_advisory_and_aaa_touch_strict() -> Res {
    let sparse = json!({
        "scene_version": 1,
        "profile": "universal-accessible",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "nodes": [
                { "id": "h1", "role": "heading", "level": 1, "rect": { "x": 120.0, "y": 80.0, "w": 400.0, "h": 44.0 }, "fg": "#111111", "bg": "#ffffff", "font_size_px": 32.0 },
                { "id": "p1", "role": "text", "rect": { "x": 120.0, "y": 140.0, "w": 480.0, "h": 48.0 }, "fg": "#111111", "bg": "#ffffff", "font_size_px": 16.0 }
            ]
        }]
    });
    let aa = run_json("matrix:wcag-2.2-aa\nscope:viewport\n", &sparse)?;
    assert!(
        high_rules(&aa).is_empty(),
        "sparse page should not be High under wcag-2.2-aa: {aa}"
    );

    // WCAG 2.2 AAA (44px) has no spacing exception for an isolated 28px mobile target.
    let isolated_28 = json!({
        "scene_version": 1,
        "profile": "universal-accessible",
        "viewports": [{
            "tier": "phone", "width": 390.0, "height": 844.0,
            "nodes": [
                { "id": "b1", "role": "button", "rect": { "x": 100.0, "y": 200.0, "w": 28.0, "h": 28.0 }, "fg": "#ffffff", "bg": "#111111", "font_size_px": 14.0, "interactive": true }
            ]
        }]
    });
    let aa_28 = run_json("matrix:wcag-2.2-aa\nscope:viewport\n", &isolated_28)?;
    assert!(high_rules(&aa_28).is_empty());
    let aaa_28 = run_json("matrix:wcag-2.2-aaa\nscope:viewport\n", &isolated_28)?;
    assert!(high_rules(&aaa_28).iter().any(|r| r == "DSN-017"));
    Ok(())
}

fn sample_two_vp_scene() -> serde_json::Value {
    json!({
        "scene_version": 1, "profile": "editorial-longform",
        "viewports": [
            { "tier": "phone", "width": 390.0, "height": 844.0, "coverage": { "eligible_nodes": 2, "collected_nodes": 2, "truncated": false }, "nodes": [
                { "id": "h1", "role": "heading", "level": 1, "rect": { "x": 16.0, "y": 24.0, "w": 358.0, "h": 48.0 }, "fg": "#111111", "bg": "#ffffff", "font_size_px": 32.0 },
                { "id": "b1", "role": "button", "rect": { "x": 16.0, "y": 100.0, "w": 160.0, "h": 48.0 }, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true }
            ]},
            { "tier": "desktop", "width": 1440.0, "height": 900.0, "coverage": { "eligible_nodes": 2, "collected_nodes": 2, "truncated": false }, "nodes": [
                { "id": "h1", "role": "heading", "level": 1, "rect": { "x": 120.0, "y": 48.0, "w": 640.0, "h": 56.0 }, "fg": "#111111", "bg": "#ffffff", "font_size_px": 40.0 },
                { "id": "b1", "role": "button", "rect": { "x": 120.0, "y": 140.0, "w": 180.0, "h": 48.0 }, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true }
            ]}
        ]
    })
}

#[test]
fn baseline_manifold_symmetry_migration_hints_and_metadata_tags() -> Res {
    let scene = sample_two_vp_scene();
    let rep_no_curve = audit_ux_matrix(&format!("format:json\nmatrix:golden-30\n{scene}"))?;
    let rep_curve = audit_ux_matrix(&format!(
        "format:json\nmatrix:golden-30\ncurve:golden-30\n{scene}"
    ))?;
    let base_no_curve = baseline_from_report_json(&rep_no_curve)?.with_metadata(
        Some("https://example.org".into()),
        Some("2027-01-01".into()),
        vec!["swiss-grid".into(), "web-app".into(), "swiss-grid".into()],
    )?;
    assert_eq!(base_no_curve.tags, vec!["swiss-grid", "web-app"]);
    let rt = parse_ux_baseline(&render_ux_baseline_json(&base_no_curve)?)?;
    assert_eq!(rt.source_url.as_deref(), Some("https://example.org"));
    assert_eq!(rt.captured_at.as_deref(), Some("2027-01-01"));

    // Symmetric manifold check: baseline WITHOUT manifold vs current WITH manifold MUST regress.
    let diff = compare_ux_baseline(&rt, &baseline_from_report_json(&rep_curve)?, 0.05)?;
    assert!(diff.regressed && diff.migration_hint.is_some());
    assert!(
        diff.mismatches
            .iter()
            .any(|m| m.contains("missing in baseline"))
    );
    assert!(render_baseline_diff_tsv(&diff).contains("migration_hint:"));

    // Legacy v0.2.5 baseline missing per-viewport coverage entries MUST fail with migration hint.
    let mut legacy = rt.clone();
    legacy.coverage.clear();
    let d_leg = compare_ux_baseline(&legacy, &rt, 0.05)?;
    assert!(d_leg.regressed && d_leg.migration_hint.is_some());
    assert!(
        d_leg
            .mismatches
            .iter()
            .any(|m| m.contains("legacy baseline"))
    );

    // Invalid tags/URLs fail closed.
    let bad_url = baseline_from_report_json(&rep_no_curve)?.with_metadata(
        Some("javascript:alert(1)".into()),
        None,
        vec![],
    );
    let bad_tag = baseline_from_report_json(&rep_no_curve)?.with_metadata(
        None,
        None,
        vec!["BAD TAG!".into()],
    );
    assert!(bad_url.is_err() && bad_tag.is_err());
    Ok(())
}

#[test]
fn golden_manifest_roundtrip_tag_filter_and_heldout_isolation() -> Res {
    let hex_a = "a".repeat(64);
    let hex_b = "b".repeat(64);
    let mut list = Vec::new();
    upsert_golden_entry(
        &mut list,
        GoldenManifestEntry {
            slug: "acme_app".into(),
            split: GoldenSplit::Reference,
            surface: "web-app".into(),
            tags: vec!["dark-studio".into(), "web-app".into()],
            url: "https://app.acme.example".into(),
            captured_at: "2027-01-01".into(),
            preset: "wcag-2.2-aa".into(),
            scene_file: "reference/acme_app.scene.json".into(),
            baseline_file: "reference/acme_app.baseline.json".into(),
            scene_sha256: hex_a.clone(),
            baseline_sha256: hex_b.clone(),
        },
    )?;
    upsert_golden_entry(
        &mut list,
        GoldenManifestEntry {
            slug: "held_app".into(),
            split: GoldenSplit::Heldout,
            surface: "web-app".into(),
            tags: vec!["dark-studio".into(), "web-app".into()],
            url: "https://held.acme.example".into(),
            captured_at: "2027-01-01".into(),
            preset: "wcag-2.2-aa".into(),
            scene_file: "heldout/held_app.scene.json".into(),
            baseline_file: "heldout/held_app.baseline.json".into(),
            scene_sha256: hex_a,
            baseline_sha256: hex_b,
        },
    )?;
    let tsv = render_golden_manifest(&list);
    let parsed = parse_golden_manifest(&tsv)?;
    assert_eq!(parsed.len(), 2);

    // Calibration filter (include_heldout=false) MUST exclude heldout even when tags match.
    let fit = filter_golden_entries(&parsed, &["web-app".into()], None, false);
    assert_eq!(fit.len(), 1);
    assert_eq!(fit[0].slug, "acme_app");

    // Verification filter (include_heldout=true) includes both.
    let all = filter_golden_entries(&parsed, &["web-app".into()], None, true);
    assert_eq!(all.len(), 2);
    Ok(())
}

#[test]
fn workspace_ux_config_org_defaults_roundtrip_and_reject_unsafe_paths() -> Res {
    let toml = r#"
config_version = 1

[ux]
goldens_dir = ".nfrd/goldens"
default_preset = "wcag-2.2-aa"
default_curve = ".nfrd/org.manifold.json"
default_scope = "viewport"
default_tags = ["web-app", "dark-studio"]
"#;
    let cfg = WorkspaceConfig::parse(toml)?;
    let ux = cfg.ux.as_ref().expect("ux table parsed");
    assert_eq!(ux.goldens_dir.as_deref(), Some(".nfrd/goldens"));
    assert_eq!(ux.default_tags, vec!["web-app", "dark-studio"]);
    assert_eq!(WorkspaceConfig::parse(&cfg.to_toml()?)?, cfg);

    // Absolute or escaping goldens_dir must be rejected fail-closed.
    let bad_path = "config_version = 1\n[ux]\ngoldens_dir = \"../escape\"\n";
    assert!(WorkspaceConfig::parse(bad_path).is_err());
    let bad_abs = "config_version = 1\n[ux]\ngoldens_dir = \"/etc/goldens\"\n";
    assert!(WorkspaceConfig::parse(bad_abs).is_err());
    let bad_tag = "config_version = 1\n[ux]\ndefault_tags = [\"web-app\", \"web-app\"]\n";
    assert!(WorkspaceConfig::parse(bad_tag).is_err());
    Ok(())
}

fn split_fixture_entries() -> Vec<GoldenManifestEntry> {
    let (hex_a, hex_b) = ("a".repeat(64), "b".repeat(64));
    let mk =
        |slug: &str, split: GoldenSplit, surface: &str, url: &str, dir: &str| GoldenManifestEntry {
            slug: slug.into(),
            split,
            surface: surface.into(),
            tags: vec!["swiss-grid".into(), surface.into()],
            url: url.into(),
            captured_at: "2027-01-01".into(),
            preset: "wcag-2.2-aa".into(),
            scene_file: format!("{dir}/{slug}.scene.json"),
            baseline_file: format!("{dir}/{slug}.baseline.json"),
            scene_sha256: hex_a.clone(),
            baseline_sha256: hex_b.clone(),
        };
    vec![
        mk(
            "ref_site",
            GoldenSplit::Reference,
            "website",
            "https://ref.example",
            "reference",
        ),
        mk(
            "held_site",
            GoldenSplit::Heldout,
            "website",
            "https://held.example",
            "heldout",
        ),
        mk(
            "gt_case",
            GoldenSplit::Controlled,
            "controlled",
            "controlled:gt_case",
            "controlled",
        ),
    ]
}

#[test]
fn v028_calibration_requires_complete_evidence_and_isolates_reference_split() -> Res {
    use nfrd_core::skills::design::{
        calibrate_matrix_spec, distill_ux_manifold, select_reference_for_calibration,
        validate_golden_entry,
    };
    let entries = split_fixture_entries();
    assert_eq!(select_reference_for_calibration(&entries, &[]).len(), 1);
    assert_eq!(
        select_reference_for_calibration(&entries, &["swiss-grid".into()])[0].slug,
        "ref_site"
    );

    // Cross-split smuggling in MANIFEST.tsv must fail closed.
    let mut smuggled = entries[0].clone();
    smuggled.scene_file = "controlled/gt_case.scene.json".into();
    assert!(validate_golden_entry(&smuggled).is_err());
    let mut bad_ctrl = entries[2].clone();
    bad_ctrl.surface = "website".into();
    assert!(validate_golden_entry(&bad_ctrl).is_err());

    // Reference fitting MUST reject missing coverage, truncated coverage, and forged hybrid scenes.
    let node = json!({"id": "h1", "role": "heading", "level": 1, "rect": {"x": 120.0, "y": 48.0, "w": 640.0, "h": 56.0}, "fg": "#111111", "bg": "#ffffff", "font_size_px": 36.0});
    let no_cov = json!({"scene_version": 1, "profile": "editorial-longform", "viewports": [{"tier": "desktop", "width": 1440.0, "height": 900.0, "nodes": [node]}]}).to_string();
    assert_eq!(
        distill_ux_manifold("bad-nocov", &[&no_cov]),
        Err("incomplete_evidence")
    );
    assert_eq!(
        calibrate_matrix_spec("bad-nocov", &[&no_cov]),
        Err("incomplete_evidence")
    );

    let truncated = json!({"scene_version": 1, "profile": "editorial-longform", "viewports": [{"tier": "desktop", "width": 1440.0, "height": 900.0, "coverage": {"eligible_nodes": 10, "collected_nodes": 1, "truncated": true}, "nodes": [node]}]}).to_string();
    assert_eq!(
        distill_ux_manifold("bad-trunc", &[&truncated]),
        Err("incomplete_evidence")
    );
    assert_eq!(
        calibrate_matrix_spec("bad-trunc", &[&truncated]),
        Err("incomplete_evidence")
    );

    let forged_hybrid = json!({"scene_version": 1, "profile": "editorial-longform", "viewports": [{"tier": "desktop", "width": 1440.0, "height": 900.0, "source": "hybrid", "coverage": {"eligible_nodes": 1, "collected_nodes": 1, "truncated": false}, "nodes": [node]}]}).to_string();
    assert!(distill_ux_manifold("bad-hybrid", &[&forged_hybrid]).is_err());
    assert!(calibrate_matrix_spec("bad-hybrid", &[&forged_hybrid]).is_err());
    Ok(())
}

fn mock_measured_report(c: &str, t: &str, col: &str) -> String {
    let v = if [c, t, col].contains(&"MeasuredFail") {
        "High"
    } else {
        "Clean"
    };
    json!({
        "verdict": v, "coverage_status": "complete", "truncated": false,
        "coverage": [{"tier": "desktop", "analyzed_nodes": 3, "eligible_nodes": 3, "truncated": false}],
        "measurements": {
            "contrast": {"state": c, "applicable_items": 3, "measured_items": 3, "unmeasured_items": 0},
            "target": {"state": t, "applicable_items": 2, "measured_items": 2, "unmeasured_items": 0},
            "collision": {"state": col, "applicable_items": 3, "measured_items": 3, "unmeasured_items": 0}
        },
        "findings": []
    }).to_string()
}

#[test]
fn v028_ground_truth_accuracy_evaluator_computes_confusion_matrices() -> Res {
    use nfrd_core::skills::design::{
        evaluate_ground_truth_accuracy, parse_ground_truth_suite, render_ground_truth_accuracy_tsv,
    };
    use std::collections::BTreeMap;

    let gt = json!({
        "schema_version": 1, "oracle": "axe-core 4.14.1",
        "cases": [
            { "slug": "c_clean", "html_file": "controlled/html/c_clean.html", "expected_ground_truth": { "contrast": "pass", "target": "pass", "collision": "pass" } },
            { "slug": "c_defects", "html_file": "controlled/html/c_defects.html", "expected_ground_truth": { "contrast": "fail", "target": "fail", "collision": "fail" } }
        ]
    });
    let suite = parse_ground_truth_suite(&gt.to_string())?;
    let mut good = BTreeMap::new();
    good.insert(
        "c_clean".into(),
        mock_measured_report("MeasuredPass", "MeasuredPass", "MeasuredPass"),
    );
    good.insert(
        "c_defects".into(),
        mock_measured_report("MeasuredFail", "MeasuredFail", "MeasuredFail"),
    );
    let rep_ok = evaluate_ground_truth_accuracy(&suite, &good)?;
    assert!(rep_ok.all_matched() && rep_ok.has_positive_coverage());
    assert_eq!((rep_ok.contrast.tp, rep_ok.contrast.tn), (1, 1));
    let tsv = render_ground_truth_accuracy_tsv(&rep_ok, "controlled/ground_truth.json");
    assert!(tsv.contains("check_kind: defect_detection_accuracy"));
    assert!(tsv.contains("positive_coverage: complete"));

    let mut missed = good;
    missed.insert(
        "c_defects".into(),
        mock_measured_report("MeasuredPass", "MeasuredFail", "MeasuredFail"),
    );
    let rep_fn = evaluate_ground_truth_accuracy(&suite, &missed)?;
    assert!(!rep_fn.all_matched() && rep_fn.contrast.fn_count == 1);
    assert!(
        rep_fn.rows[1]
            .detail
            .contains("contrast(DSN-024=MeasuredPass)")
    );
    Ok(())
}
