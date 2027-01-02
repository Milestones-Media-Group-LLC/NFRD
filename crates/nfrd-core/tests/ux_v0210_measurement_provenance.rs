#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    RuleMeasurementState, audit_ux_matrix, baseline_from_report_json, calibrate_matrix_spec,
    compare_ux_baseline, distill_ux_manifold, evaluate_ground_truth_accuracy,
    parse_ground_truth_suite, render_ground_truth_accuracy_tsv, validate_complete_ux_scene_json,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

type Res = Result<(), Box<dyn std::error::Error>>;

fn adv_scene(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let path: PathBuf = root.join("goldens/adversarial").join(name);
    Ok(std::fs::read_to_string(path)?)
}

fn eval_json(scene: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{scene}"
    ))?;
    Ok(serde_json::from_str(&raw)?)
}

#[test]
fn stripped_contrast_and_interactive_adversarial_goldens_never_return_clean() -> Res {
    let stripped_c = adv_scene("adv_01_stripped_contrast.scene.json")?;
    let rep_c = eval_json(&stripped_c)?;
    assert_eq!(
        rep_c["measurements"]["contrast"]["state"],
        "InsufficientEvidence"
    );
    assert_eq!(rep_c["measurement_status"], "insufficient");
    assert_ne!(rep_c["verdict"], "Clean");
    assert!(validate_complete_ux_scene_json(&stripped_c).is_err());
    assert!(distill_ux_manifold("adv-c", &[&stripped_c]).is_err());
    assert!(calibrate_matrix_spec("adv-c", &[&stripped_c]).is_err());

    let stripped_i = adv_scene("adv_02_stripped_interactive_nav.scene.json")?;
    let rep_i = eval_json(&stripped_i)?;
    assert_eq!(
        rep_i["measurements"]["target"]["state"],
        "InsufficientEvidence"
    );
    assert_ne!(rep_i["verdict"], "Clean");
    assert!(validate_complete_ux_scene_json(&stripped_i).is_err());
    assert!(distill_ux_manifold("adv-i", &[&stripped_i]).is_err());
    assert!(calibrate_matrix_spec("adv-i", &[&stripped_i]).is_err());

    let partial_c = adv_scene("adv_04_partial_contrast_omitted.scene.json")?;
    let rep_p = eval_json(&partial_c)?;
    assert_eq!(
        rep_p["measurements"]["contrast"]["state"],
        "PartialMeasurement"
    );
    assert_eq!(rep_p["measurement_status"], "partial");
    assert_eq!(rep_p["evidence_complete"], false);
    assert_ne!(rep_p["verdict"], "Clean");
    Ok(())
}

#[test]
fn desktop_only_target_is_not_applicable_and_never_counted_as_true_negative() -> Res {
    let desktop_only = adv_scene("adv_03_desktop_only_no_mobile_targets.scene.json")?;
    let rep_raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{desktop_only}"
    ))?;
    let rep_v: Value = serde_json::from_str(&rep_raw)?;
    assert_eq!(rep_v["measurements"]["contrast"]["state"], "MeasuredPass");
    assert_eq!(rep_v["measurements"]["target"]["state"], "NotApplicable");
    assert_eq!(rep_v["measurements"]["collision"]["state"], "MeasuredPass");

    let gt = parse_ground_truth_suite(
        &json!({
            "schema_version": 1, "oracle": "axe-core 4.14.1",
            "cases": [{
                "slug": "c_desk",
                "html_file": "controlled/html/c_desk.html",
                "expected_ground_truth": {"contrast": "pass", "target": "pass", "collision": "pass"}
            }]
        })
        .to_string(),
    )?;
    let mut reps = BTreeMap::new();
    reps.insert("c_desk".into(), rep_raw);
    let acc = evaluate_ground_truth_accuracy(&gt, &reps)?;
    assert_eq!(acc.target.tn, 0, "NotApplicable must never count as TN");
    assert_eq!(acc.target.insufficient_evidence, 1);
    assert!(!acc.rows[0].target_ok);
    assert!(!acc.all_matched());
    let tsv = render_ground_truth_accuracy_tsv(&acc, "test");
    assert!(tsv.contains("insufficient_evidence: 1"));
    assert!(tsv.contains("target(DSN-017=NotApplicable)"));
    Ok(())
}

#[test]
fn stripped_contrast_in_accuracy_eval_credits_zero_true_negatives() -> Res {
    let stripped = adv_scene("adv_01_stripped_contrast.scene.json")?;
    let rep_raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{stripped}"
    ))?;
    let gt = parse_ground_truth_suite(
        &json!({
            "schema_version": 1, "oracle": "axe-core 4.14.1",
            "cases": [{
                "slug": "c_strip",
                "html_file": "controlled/html/c_strip.html",
                "expected_ground_truth": {"contrast": "pass", "target": "pass", "collision": "pass"}
            }]
        })
        .to_string(),
    )?;
    let mut reps = BTreeMap::new();
    reps.insert("c_strip".into(), rep_raw);
    let acc = evaluate_ground_truth_accuracy(&gt, &reps)?;
    assert_eq!(acc.contrast.tn, 0, "InsufficientEvidence must never be TN");
    assert_eq!(acc.contrast.insufficient_evidence, 1);
    assert!(!acc.all_matched());
    assert_eq!(
        acc.rows[0].observed.contrast,
        RuleMeasurementState::InsufficientEvidence
    );
    Ok(())
}

#[test]
fn baseline_diff_detects_measurement_degradation_and_v2_provenance_detects_tamper() -> Res {
    let clean_scene = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "phone", "width": 390.0, "height": 844.0,
            "coverage": {"eligible_nodes": 2, "collected_nodes": 2, "truncated": false},
            "nodes": [
                {"id": "h1", "role": "heading", "level": 1, "rect": {"x": 16.0, "y": 24.0, "w": 358.0, "h": 48.0}, "fg": "#111111", "bg": "#ffffff", "font_size_px": 32.0},
                {"id": "cta", "role": "button", "rect": {"x": 16.0, "y": 112.0, "w": 180.0, "h": 48.0}, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true}
            ]
        }]
    })
    .to_string();
    let stripped = adv_scene("adv_04_partial_contrast_omitted.scene.json")?;
    let base_rep = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{clean_scene}"
    ))?;
    let cur_rep = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{stripped}"
    ))?;
    let base = baseline_from_report_json(&base_rep)?;
    let cur = baseline_from_report_json(&cur_rep)?;
    let diff = compare_ux_baseline(&base, &cur, 0.05)?;
    assert!(diff.regressed);
    assert!(
        diff.regressions
            .iter()
            .any(|d| d.kind == "measurement_degraded" && d.rule == "DSN-024")
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let gt_raw = std::fs::read_to_string(root.join("goldens/controlled/ground_truth.json"))?;
    assert!(parse_ground_truth_suite(&gt_raw).is_ok());

    let mut tampered: Value = serde_json::from_str(&gt_raw)?;
    tampered["cases"][0]["expected_ground_truth"]["contrast"] = json!("fail");
    tampered["cases"][0]["expected_measurement"]["contrast"] = json!("MeasuredFail");
    assert!(parse_ground_truth_suite(&tampered.to_string()).is_err());
    Ok(())
}
