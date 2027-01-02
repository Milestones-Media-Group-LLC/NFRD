#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    RuleMeasurementState, audit_ux_matrix, baseline_from_report_json, compare_ux_baseline,
    evaluate_ground_truth_accuracy, parse_ground_truth_suite, render_ground_truth_accuracy_tsv,
    validate_complete_controlled_scene_json,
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

fn eval_json(scene: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{scene}"
    ))?;
    Ok(serde_json::from_str(&raw)?)
}

#[test]
fn v0211_controlled_2_of_22_partial_contrast_is_never_measured_pass_or_true_negative() -> Res {
    let adv_p = repo_root()?
        .join("goldens/adversarial/adv_06_controlled_partial_contrast_2_of_22.scene.json");
    let partial_scene = std::fs::read_to_string(adv_p)?;
    assert_eq!(
        validate_complete_controlled_scene_json(&partial_scene),
        Err("partial_contrast_evidence")
    );

    let rep_raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{partial_scene}"
    ))?;
    let rep: Value = serde_json::from_str(&rep_raw)?;
    assert_eq!(
        rep["measurements"]["contrast"]["state"],
        "PartialMeasurement"
    );
    assert_eq!(rep["measurements"]["contrast"]["applicable_items"], 22);
    assert_eq!(rep["measurements"]["contrast"]["measured_items"], 2);
    assert_eq!(rep["measurements"]["contrast"]["unmeasured_items"], 20);
    assert_eq!(rep["measurement_status"], "partial");
    assert_eq!(rep["evidence_complete"], false);
    assert_ne!(rep["verdict"], "Clean");

    // PartialMeasurement MUST NEVER be counted as a true negative in accuracy evaluation.
    let gt = json!({
        "schema_version": 1,
        "oracle": "axe-core 4.14.1",
        "cases": [{
            "slug": "gt_partial_2_of_22",
            "html_file": "controlled/html/gt_01_clean_light.html",
            "expected_ground_truth": {"contrast": "pass", "target": "pass", "collision": "pass"}
        }]
    });
    let suite = parse_ground_truth_suite(&gt.to_string())?;
    let mut reports = BTreeMap::new();
    reports.insert("gt_partial_2_of_22".into(), rep_raw);
    let acc = evaluate_ground_truth_accuracy(&suite, &reports)?;
    assert_eq!(acc.contrast.tn, 0);
    assert_eq!(acc.contrast.partial_measurement, 1);
    assert_eq!(acc.total_partial_measurement(), 1);
    assert!(!acc.rows[0].contrast_ok);
    assert!(!acc.all_matched());
    let tsv = render_ground_truth_accuracy_tsv(&acc, "controlled/ground_truth.json");
    assert!(tsv.contains("partial_measurement: 1"));
    assert!(tsv.contains("partial=1"));
    Ok(())
}

#[test]
fn v0211_evidence_completeness_is_orthogonal_to_finding_severity() -> Res {
    let adv_p = repo_root()?
        .join("goldens/adversarial/adv_05_incomplete_with_spacing_violation.scene.json");
    let spacing_scene = std::fs::read_to_string(adv_p)?;
    let rep_spacing = eval_json(&spacing_scene)?;
    assert_eq!(rep_spacing["verdict"], "Incomplete");
    assert_eq!(rep_spacing["evidence_complete"], false);
    assert_eq!(rep_spacing["measurement_status"], "insufficient");
    assert_eq!(
        rep_spacing["measurements"]["contrast"]["state"],
        "InsufficientEvidence"
    );
    assert!(
        rep_spacing["findings"]
            .as_array()
            .is_some_and(|f| f.iter().any(|x| x["relation"] == "target_gap"))
    );

    // Adding a confirmed High failure to a partial (2/22) scene keeps measurement_status=partial
    // and evidence_complete=false while preserving the confirmed High verdict.
    let p2_path = repo_root()?
        .join("goldens/adversarial/adv_06_controlled_partial_contrast_2_of_22.scene.json");
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(p2_path)?)?;
    for vp in v["viewports"].as_array_mut().ok_or("viewports")? {
        if let Some(n) = vp["nodes"]
            .as_array_mut()
            .and_then(|ns| ns.iter_mut().find(|n| n.get("fg").is_some()))
        {
            n["fg"] = json!("#9a9a9a");
            n["bg"] = json!("#ffffff");
        }
    }
    let rep_high = eval_json(&v.to_string())?;
    assert_eq!(rep_high["verdict"], "High");
    assert_eq!(
        rep_high["measurements"]["contrast"]["state"],
        "MeasuredFail"
    );
    assert_eq!(rep_high["measurements"]["contrast"]["unmeasured_items"], 20);
    assert_eq!(rep_high["measurement_status"], "partial");
    assert_eq!(rep_high["evidence_complete"], false);
    Ok(())
}

#[test]
fn v0211_baseline_diff_flags_measured_pass_to_partial_measurement_degradation() -> Res {
    let clean_raw = std::fs::read_to_string(
        repo_root()?.join("goldens/controlled/gt_01_clean_light.scene.json"),
    )?;
    let partial_raw = std::fs::read_to_string(
        repo_root()?
            .join("goldens/adversarial/adv_06_controlled_partial_contrast_2_of_22.scene.json"),
    )?;
    let base_rep = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{clean_raw}"
    ))?;
    let cur_rep = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{partial_raw}"
    ))?;
    let base = baseline_from_report_json(&base_rep)?;
    let cur = baseline_from_report_json(&cur_rep)?;
    assert_eq!(
        base.measurements.map(|m| m.contrast),
        Some(RuleMeasurementState::MeasuredPass)
    );
    assert_eq!(
        cur.measurements.map(|m| m.contrast),
        Some(RuleMeasurementState::PartialMeasurement)
    );
    let diff = compare_ux_baseline(&base, &cur, 0.05)?;
    assert!(diff.regressed);
    assert!(
        diff.regressions
            .iter()
            .any(|d| d.kind == "measurement_degraded" && d.rule == "DSN-024")
    );
    Ok(())
}
