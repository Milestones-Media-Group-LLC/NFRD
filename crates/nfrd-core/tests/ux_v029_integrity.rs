#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    calibrate_matrix_spec, distill_ux_manifold, evaluate_ground_truth_accuracy,
    parse_ground_truth_suite, render_ground_truth_accuracy_tsv, validate_complete_ux_scene_json,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Res = Result<(), Box<dyn std::error::Error>>;

fn complete_report(findings: Value) -> String {
    json!({
        "verdict": if findings.as_array().is_some_and(|a| !a.is_empty()) { "High" } else { "Clean" },
        "coverage_status": "complete",
        "truncated": false,
        "coverage": [{"tier": "desktop", "analyzed_nodes": 4, "eligible_nodes": 4, "truncated": false}],
        "measurements": {
            "contrast": {"state": "MeasuredPass", "applicable_items": 2, "measured_items": 2, "unmeasured_items": 0},
            "target": {"state": "MeasuredPass", "applicable_items": 2, "measured_items": 2, "unmeasured_items": 0},
            "collision": {"state": "MeasuredPass", "applicable_items": 4, "measured_items": 4, "unmeasured_items": 0}
        },
        "findings": findings
    })
    .to_string()
}

fn single_heading_node() -> Value {
    json!({
        "id": "h1", "role": "heading", "level": 1,
        "rect": { "x": 16.0, "y": 16.0, "w": 240.0, "h": 40.0 },
        "fg": "#111111", "bg": "#ffffff", "font_size_px": 32.0
    })
}

#[test]
fn shared_evidence_contract_rejects_empty_and_zero_eligible_scenes() {
    let empty_nodes = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 0, "collected_nodes": 0, "truncated": false },
            "nodes": []
        }]
    })
    .to_string();
    assert!(validate_complete_ux_scene_json(&empty_nodes).is_err());
    assert!(distill_ux_manifold("empty-test", &[&empty_nodes]).is_err());
    assert!(calibrate_matrix_spec("empty-test", &[&empty_nodes]).is_err());

    let zero_eligible = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 0, "collected_nodes": 1, "truncated": false },
            "nodes": [single_heading_node()]
        }]
    })
    .to_string();
    assert!(validate_complete_ux_scene_json(&zero_eligible).is_err());
}

#[test]
fn shared_evidence_contract_rejects_missing_truncated_and_forged_scenes() {
    let node = single_heading_node();
    let bad_scenes = [
        json!({"scene_version": 1, "profile": "editorial-longform", "viewports": [{"tier": "desktop", "width": 1440.0, "height": 900.0, "nodes": [node]}]}),
        json!({"scene_version": 1, "profile": "editorial-longform", "viewports": [{"tier": "desktop", "width": 1440.0, "height": 900.0, "coverage": {"eligible_nodes": 5, "collected_nodes": 1, "truncated": true}, "nodes": [node]}]}),
        json!({"scene_version": 1, "profile": "editorial-longform", "viewports": [{"tier": "desktop", "width": 1440.0, "height": 900.0, "source": "hybrid", "coverage": {"eligible_nodes": 1, "collected_nodes": 1, "truncated": false}, "nodes": [node]}]}),
    ];
    for s in bad_scenes {
        assert!(validate_complete_ux_scene_json(&s.to_string()).is_err());
    }
    let valid = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 1, "collected_nodes": 1, "truncated": false },
            "nodes": [node]
        }]
    })
    .to_string();
    assert!(validate_complete_ux_scene_json(&valid).is_ok());
}

#[test]
fn accuracy_evaluator_enforces_bijection_duplicate_rejection_and_complete_reports() -> Res {
    let dup_gt = json!({
        "schema_version": 1, "oracle": "axe-core 4.14.1",
        "cases": [
            { "slug": "dup_case", "html_file": "controlled/html/a.html", "expected_ground_truth": { "contrast": "pass", "target": "pass", "collision": "pass" } },
            { "slug": "dup_case", "html_file": "controlled/html/b.html", "expected_ground_truth": { "contrast": "fail", "target": "pass", "collision": "pass" } }
        ]
    })
    .to_string();
    assert!(parse_ground_truth_suite(&dup_gt).is_err());

    let gt = parse_ground_truth_suite(
        &json!({
            "schema_version": 1, "oracle": "axe-core 4.14.1",
            "cases": [{ "slug": "c1", "html_file": "controlled/html/c1.html", "expected_ground_truth": { "contrast": "fail", "target": "fail", "collision": "fail" } }]
        })
        .to_string(),
    )?;
    let mut extra = BTreeMap::new();
    extra.insert("c1".into(), complete_report(json!([])));
    extra.insert("c2_unlabeled".into(), complete_report(json!([])));
    assert!(evaluate_ground_truth_accuracy(&gt, &extra).is_err());
    assert!(evaluate_ground_truth_accuracy(&gt, &BTreeMap::new()).is_err());

    for bad_report in [
        json!({"verdict": "Incomplete", "coverage_status": "complete", "truncated": false, "coverage": [{"analyzed_nodes": 1}], "findings": []}).to_string(),
        json!({"verdict": "Clean", "coverage_status": "incomplete", "truncated": false, "coverage": [{"analyzed_nodes": 1}], "findings": []}).to_string(),
        json!({"verdict": "Clean", "coverage_status": "complete", "truncated": true, "coverage": [{"analyzed_nodes": 1}], "findings": []}).to_string(),
        json!({"verdict": "Clean", "coverage_status": "complete", "truncated": false, "coverage": [], "findings": []}).to_string(),
        json!({"verdict": "Clean", "coverage_status": "complete", "truncated": false, "coverage": [{"analyzed_nodes": 0}], "findings": []}).to_string(),
    ] {
        let mut reps = BTreeMap::new();
        reps.insert("c1".into(), bad_report);
        assert!(evaluate_ground_truth_accuracy(&gt, &reps).is_err());
    }
    Ok(())
}

#[test]
fn zero_positive_samples_never_report_perfect_recall_or_passing_accuracy() -> Res {
    let all_pass_gt = parse_ground_truth_suite(
        &json!({
            "schema_version": 1, "oracle": "axe-core 4.14.1",
            "cases": [{ "slug": "c_clean", "html_file": "controlled/html/c_clean.html", "expected_ground_truth": { "contrast": "pass", "target": "pass", "collision": "pass" } }]
        })
        .to_string(),
    )?;
    let mut reps = BTreeMap::new();
    reps.insert("c_clean".into(), complete_report(json!([])));
    let rep = evaluate_ground_truth_accuracy(&all_pass_gt, &reps)?;
    assert_eq!(rep.contrast.recall(), None);
    assert_eq!(rep.target.recall(), None);
    assert_eq!(rep.collision.recall(), None);
    assert!(!rep.has_positive_coverage());
    assert!(!rep.all_matched());
    let tsv = render_ground_truth_accuracy_tsv(&rep, "controlled/ground_truth.json");
    assert!(tsv.contains("positive_coverage: insufficient"));
    assert!(tsv.contains("recall=n/a"));
    assert!(!tsv.contains("recall=1.000"));
    Ok(())
}
