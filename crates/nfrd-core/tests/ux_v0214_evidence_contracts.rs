#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    audit_ux_matrix, baseline_from_report_json, compute_ground_truth_provenance_sha256,
    evaluate_ground_truth_accuracy, parse_ground_truth_suite, parse_ux_baseline,
    validate_complete_controlled_scene_for_preset, validate_scene_provenance_contract,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

type Res = Result<(), Box<dyn std::error::Error>>;

fn repo_root() -> Result<&'static Path, Box<dyn std::error::Error>> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| "workspace root".into())
}

fn read_rel(rel: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::fs::read_to_string(repo_root()?.join(rel))?)
}

fn eval_json(scene: &str) -> Result<(String, Value), Box<dyn std::error::Error>> {
    let raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{scene}"
    ))?;
    let val = serde_json::from_str(&raw)?;
    Ok((raw, val))
}

fn has_high(rep: &Value, rule: &str) -> bool {
    rep["findings"].as_array().is_some_and(|fs| {
        fs.iter()
            .any(|f| f["rule"] == rule && f["severity"] == "High")
    })
}

fn with_phone_node(base: &str, node: Value) -> Result<String, Box<dyn std::error::Error>> {
    let mut doc: Value = serde_json::from_str(base)?;
    let vp = &mut doc["viewports"][0];
    vp["nodes"].as_array_mut().ok_or("nodes")?.push(node);
    let len = vp["nodes"].as_array().ok_or("nodes")?.len();
    vp["coverage"]["eligible_nodes"] = json!(len);
    vp["coverage"]["collected_nodes"] = json!(len);
    Ok(doc.to_string())
}

fn v1_suite(
    slug: &str,
) -> Result<nfrd_core::skills::design::GroundTruthSuite, Box<dyn std::error::Error>> {
    Ok(parse_ground_truth_suite(
        &json!({
            "schema_version": 1,
            "oracle": "axe-core 4.14.1",
            "cases": [{
                "slug": slug,
                "html_file": "controlled/html/gt_01_clean_light.html",
                "expected_ground_truth": {"contrast": "pass", "target": "pass", "collision": "pass"}
            }]
        })
        .to_string(),
    )?)
}

#[test]
fn v0214_adv15_nav_link_inline_prose_and_collision_bypass_blocked() -> Res {
    let adv15 = read_rel("goldens/adversarial/adv_15_nav_link_8x8_inline_prose_bypass.scene.json")?;
    let (_, rep) = eval_json(&adv15)?;
    assert_eq!(rep["verdict"], "High", "{rep}");
    assert!(has_high(&rep, "DSN-017"), "{rep}");
    assert_eq!(rep["measurements"]["target"]["state"], "MeasuredFail");
    assert_eq!(rep["measurements"]["target"]["exempt_items"], 0);

    let gt01 = read_rel("goldens/controlled/gt_01_clean_light.scene.json")?;
    let inline_ok = with_phone_node(
        &gt01,
        json!({
            "id": "a-prose-inline", "role": "link", "inline_prose": true, "interactive": true,
            "parent_id": "p-section-clear-hierarchy-generous-spacing",
            "rect": {"x": 200.0, "y": 740.0, "w": 80.0, "h": 20.0},
            "fg": "#111111", "bg": "#f3f4f6", "font_size_px": 16.0
        }),
    )?;
    let (_, ok_rep) = eval_json(&inline_ok)?;
    assert_eq!(ok_rep["measurements"]["target"]["exempt_items"], 1);
    assert_eq!(ok_rep["measurements"]["target"]["state"], "MeasuredPass");

    let root_spoof = with_phone_node(
        &gt01,
        json!({
            "id": "a-root-inline", "role": "link", "inline_prose": true, "interactive": true,
            "parent_id": "section-main-action-panel-clear-hierarchy-",
            "rect": {"x": 200.0, "y": 800.3, "w": 100.0, "h": 44.0},
            "fg": "#111111", "bg": "#f3f4f6", "font_size_px": 16.0
        }),
    )?;
    let (_, rs_rep) = eval_json(&root_spoof)?;
    assert_eq!(rs_rep["measurements"]["target"]["exempt_items"], 0);
    assert_eq!(rs_rep["measurements"]["target"]["measured_items"], 5);

    let mut ov: Value = serde_json::from_str(&gt01)?;
    let nodes = ov["viewports"][0]["nodes"].as_array_mut().ok_or("nodes")?;
    for n in nodes.iter_mut() {
        if n["id"] == "a-nav-docs" || n["id"] == "a-nav-pricing" {
            n["inline_prose"] = json!(true);
            n["rect"] = json!({"x": 132.2, "y": 50.8, "w": 110.0, "h": 45.6});
        }
    }
    let (_, col_rep) = eval_json(&ov.to_string())?;
    assert!(has_high(&col_rep, "DSN-015"), "{col_rep}");
    assert_eq!(
        col_rep["measurements"]["collision"]["state"],
        "MeasuredFail"
    );
    Ok(())
}

#[test]
fn v0214_per_landmark_nav_target_applicability() -> Res {
    let mut doc: Value = serde_json::from_str(&read_rel(
        "goldens/controlled/gt_01_clean_light.scene.json",
    )?)?;
    let vp = &mut doc["viewports"][0];
    let nodes = vp["nodes"].as_array_mut().ok_or("nodes")?;
    nodes.retain(|n| n["id"] != "a-nav-docs" && n["id"] != "a-nav-pricing");
    assert_eq!(nodes.len(), 16);
    vp["coverage"]["eligible_nodes"] = json!(16);
    vp["coverage"]["collected_nodes"] = json!(16);
    let scene = doc.to_string();

    assert_eq!(
        validate_complete_controlled_scene_for_preset(
            &scene,
            Some("wcag-2.2-aa"),
            Some("viewport")
        ),
        Err("partial_interactive_evidence")
    );
    let (_, rep) = eval_json(&scene)?;
    let target = &rep["measurements"]["target"];
    assert_eq!(target["state"], "PartialMeasurement", "{rep}");
    assert_eq!(target["applicable_items"], 3);
    assert_eq!(target["measured_items"], 2);
    assert_eq!(target["unmeasured_items"], 1);
    assert_eq!(rep["evidence_complete"], false);
    assert_eq!(rep["measurement_status"], "partial");
    assert_eq!(
        rep["measurements"]["unmeasured_breakdown"]["target"]["unmeasured_nav_landmark"],
        1
    );
    Ok(())
}

#[test]
fn v0214_adv16_and_rollup_invariants_rejected() -> Res {
    let adv16 =
        read_rel("goldens/adversarial/adv_16_contradictory_viewport_vs_aggregate_report.json")?;
    assert!(baseline_from_report_json(&adv16).is_err());
    let suite = v1_suite("gt_adv16")?;
    let mut reps = BTreeMap::new();
    reps.insert("gt_adv16".to_string(), adv16);
    assert!(evaluate_ground_truth_accuracy(&suite, &reps).is_err());

    let (_, clean) = eval_json(&read_rel(
        "goldens/controlled/gt_01_clean_light.scene.json",
    )?)?;
    let mut bad_status = clean.clone();
    bad_status["measurements"]["viewports"][0]["target"] = json!({
        "state": "PartialMeasurement", "applicable_items": 4, "measured_items": 2,
        "unmeasured_items": 2, "uncertain_items": 0, "exempt_items": 0
    });
    assert!(baseline_from_report_json(&bad_status.to_string()).is_err());

    let mut bad_trunc = clean.clone();
    bad_trunc["truncated"] = json!(true);
    bad_trunc["evidence_complete"] = json!(true);
    assert!(baseline_from_report_json(&bad_trunc.to_string()).is_err());

    let mut bad_rule = clean.clone();
    bad_rule["measurements"]["rules"]["DSN-024"] = json!("MeasuredFail");
    assert!(baseline_from_report_json(&bad_rule.to_string()).is_err());

    let mut bad_sum = clean.clone();
    bad_sum["measurements"]["viewports"][0]["contrast"]["applicable_items"] = json!(99);
    assert!(baseline_from_report_json(&bad_sum.to_string()).is_err());

    let mut no_vps = clean;
    no_vps["measurements"]
        .as_object_mut()
        .ok_or("meas")?
        .remove("viewports");
    assert!(baseline_from_report_json(&no_vps.to_string()).is_err());
    Ok(())
}

#[test]
fn v0214_verdict_clean_contradictions_rejected_in_report_and_baseline() -> Res {
    let scene = read_rel("crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.json")?;
    let raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:editorial-craft\n{scene}"
    ))?;
    let rep: Value = serde_json::from_str(&raw)?;
    assert_eq!(rep["verdict"], "Clean");
    let base_raw =
        read_rel("crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.baseline.json")?;
    let base: Value = serde_json::from_str(&base_raw)?;

    for state in ["PartialMeasurement", "InsufficientEvidence"] {
        let mut r = rep.clone();
        r["measurements"]["contrast"]["state"] = json!(state);
        assert!(
            baseline_from_report_json(&r.to_string()).is_err(),
            "{state}"
        );
        let mut b = base.clone();
        b["measurements"]["contrast"] = json!(state);
        assert!(parse_ux_baseline(&b.to_string()).is_err(), "{state}");
    }
    let mut ec = rep;
    ec["measurements"]["contrast"] = json!({
        "state": "PartialMeasurement", "applicable_items": 10, "measured_items": 8,
        "unmeasured_items": 2, "uncertain_items": 0, "exempt_items": 0
    });
    ec["measurement_status"] = json!("partial");
    ec["evidence_complete"] = json!(true);
    ec["verdict"] = json!("Review");
    assert!(baseline_from_report_json(&ec.to_string()).is_err());
    Ok(())
}

#[test]
fn v0214_adv17_exact_1to1_viewport_spec_provenance() -> Res {
    let adv17 = read_rel("goldens/adversarial/adv_17_missing_viewport_spec_provenance.json")?;
    assert!(parse_ground_truth_suite(&adv17).is_err());

    let gt01 = read_rel("goldens/controlled/gt_01_clean_light.scene.json")?;
    let mut suite = parse_ground_truth_suite(&read_rel("goldens/controlled/ground_truth.json")?)?;
    let mut prov = suite.provenance.clone().ok_or("provenance")?;
    prov.viewport_specs.remove("desktop");
    assert_eq!(
        validate_scene_provenance_contract(&gt01, &prov),
        Err("missing_viewport_spec")
    );
    let mut resized: Value = serde_json::from_str(&gt01)?;
    resized["viewports"][1]["width"] = json!(1280.0);
    resized["viewports"][1]["height"] = json!(800.0);
    assert_eq!(
        validate_scene_provenance_contract(&resized.to_string(), &prov),
        Err("missing_viewport_spec")
    );

    suite
        .provenance
        .as_mut()
        .ok_or("prov")?
        .viewport_specs
        .clear();
    let digest = compute_ground_truth_provenance_sha256(&suite)?;
    suite.provenance.as_mut().ok_or("prov")?.labels_sha256 = digest;
    assert!(parse_ground_truth_suite(&serde_json::to_string(&suite)?).is_err());
    Ok(())
}
