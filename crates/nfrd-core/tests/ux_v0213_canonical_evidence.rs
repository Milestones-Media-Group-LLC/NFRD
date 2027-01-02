#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    RuleMeasurementState, audit_ux_matrix, baseline_from_report_json, compare_ux_baseline,
    evaluate_ground_truth_accuracy, parse_ground_truth_suite, parse_ux_baseline,
    validate_complete_controlled_scene_for_preset, validate_scene_capture_contract,
    validate_scene_provenance_contract,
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

fn read_scene(rel: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::fs::read_to_string(repo_root()?.join(rel))?)
}

fn run_matrix(
    format: &str,
    preset: &str,
    scene: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    Ok(audit_ux_matrix(&format!(
        "format:{format}\nscope:viewport\nmatrix:{preset}\n{scene}"
    ))?)
}

fn eval_json(scene: &str) -> Result<(String, Value), Box<dyn std::error::Error>> {
    let raw = run_matrix("json", "wcag-2.2-aa", scene)?;
    let val = serde_json::from_str(&raw)?;
    Ok((raw, val))
}

fn has_high_finding(rep: &Value, rule: &str) -> bool {
    rep["findings"].as_array().is_some_and(|fs| {
        fs.iter()
            .any(|f| f["rule"] == rule && f["severity"] == "High")
    })
}

fn overlay_probe_scene(non_text: bool, with_colors: bool) -> String {
    let mut link = json!({
        "id": "a-overlay-probe",
        "role": "link",
        "rect": {"x": 32.0, "y": 139.2, "w": 356.2, "h": 729.1},
        "parent_id": "main-root-benchmark-page-structured-editor",
        "font_size_px": 16.0,
        "interactive": true,
        "non_text": non_text
    });
    if with_colors {
        link["fg"] = json!("#f3f4f6");
        link["bg"] = json!("#f3f4f6");
    }
    json!({
        "scene_version": 1,
        "profile": "universal-accessible",
        "scope": "viewport",
        "viewports": [{
            "tier": "phone",
            "width": 390.0,
            "height": 844.0,
            "coverage": {"eligible_nodes": 4, "collected_nodes": 4, "truncated": false},
            "nodes": [
                {"id": "h1", "role": "heading", "level": 1, "rect": {"x": 56.0, "y": 163.2, "w": 280.0, "h": 40.0}, "fg": "#111111", "bg": "#f3f4f6", "font_size_px": 32.0},
                {"id": "copy", "role": "text", "rect": {"x": 56.0, "y": 220.0, "w": 280.0, "h": 64.0}, "fg": "#111111", "bg": "#f3f4f6", "font_size_px": 16.0},
                {"id": "cta", "role": "button", "rect": {"x": 56.0, "y": 320.0, "w": 140.0, "h": 44.0}, "fg": "#ffffff", "bg": "#111827", "font_size_px": 16.0, "interactive": true, "primary_cta": true},
                link
            ]
        }]
    })
    .to_string()
}

fn mutate_phone_nodes(
    base_json: &str,
    f: impl Fn(&mut Value),
) -> Result<String, Box<dyn std::error::Error>> {
    let mut doc: Value = serde_json::from_str(base_json)?;
    let nodes = doc["viewports"][0]["nodes"]
        .as_array_mut()
        .ok_or("phone nodes")?;
    for node in nodes {
        f(node);
    }
    Ok(doc.to_string())
}

#[test]
fn v0213_adv12_stripped_cta_reports_2_of_4_partial_and_breakdown() -> Res {
    let adv12 = read_scene("goldens/adversarial/adv_12_stripped_cta_target_2_of_4.scene.json")?;
    assert_eq!(
        validate_complete_controlled_scene_for_preset(
            &adv12,
            Some("wcag-2.2-aa"),
            Some("viewport")
        ),
        Err("partial_interactive_evidence")
    );
    let (_, rep) = eval_json(&adv12)?;
    let target = &rep["measurements"]["target"];
    assert_eq!(target["state"], "PartialMeasurement", "{rep}");
    assert_eq!(target["applicable_items"], 4);
    assert_eq!(target["measured_items"], 2);
    assert_eq!(target["unmeasured_items"], 2);
    assert_eq!(rep["evidence_complete"], false);
    assert_eq!(rep["measurement_status"], "partial");
    assert_eq!(
        rep["measurements"]["unmeasured_breakdown"]["target"]["stripped_interactive_target"],
        2
    );
    let tsv = run_matrix("tsv", "wcag-2.2-aa", &adv12)?;
    let detail = tsv
        .lines()
        .find(|l| l.starts_with("measurement_detail:"))
        .ok_or("missing measurement_detail TSV line")?;
    assert!(
        detail.contains("target=2/4") && detail.contains("stripped_interactive_target=2"),
        "{detail}"
    );
    Ok(())
}

#[test]
fn v0213_adv13_overlay_link_1to1_fails_loudly_without_exemption() -> Res {
    let adv13 = read_scene(
        "goldens/adversarial/adv_13_overlay_link_1to1_contrast_contradiction.scene.json",
    )?;
    let (_, rep) = eval_json(&adv13)?;
    assert_eq!(rep["verdict"], "High", "{rep}");
    assert!(has_high_finding(&rep, "DSN-024"), "{rep}");
    assert_eq!(rep["measurements"]["contrast"]["state"], "MeasuredFail");
    assert_eq!(rep["measurements"]["contrast"]["exempt_items"], 0);

    let (_, nt_rep) = eval_json(&overlay_probe_scene(true, true))?;
    assert_eq!(nt_rep["verdict"], "High", "{nt_rep}");
    assert!(has_high_finding(&nt_rep, "DSN-024"), "{nt_rep}");
    assert_eq!(nt_rep["measurements"]["contrast"]["state"], "MeasuredFail");
    assert_eq!(nt_rep["measurements"]["contrast"]["exempt_items"], 0);

    let (_, miss_rep) = eval_json(&overlay_probe_scene(false, false))?;
    let c = &miss_rep["measurements"]["contrast"];
    assert_eq!(c["state"], "PartialMeasurement", "{miss_rep}");
    assert!(
        c["unmeasured_items"].as_u64().unwrap_or(0) >= 1,
        "{miss_rep}"
    );
    assert_eq!(c["exempt_items"], 0);
    Ok(())
}

#[test]
fn v0213_adv14_relabelled_phone_as_desktop_rejected() -> Res {
    let adv14 = read_scene("goldens/adversarial/adv_14_relabelled_phone_as_desktop.scene.json")?;
    let (_, rep) = eval_json(&adv14)?;
    assert_eq!(rep["evidence_complete"], false, "{rep}");
    assert_eq!(
        validate_complete_controlled_scene_for_preset(
            &adv14,
            Some("wcag-2.2-aa"),
            Some("viewport")
        ),
        Err("viewport_tier_dims_mismatch")
    );
    let declared = vec!["phone".to_string(), "desktop".to_string()];
    assert_eq!(
        validate_scene_capture_contract(&adv14, &declared, "viewport"),
        Err("viewport_tier_dims_mismatch")
    );
    Ok(())
}

#[test]
fn v0213_redteam_stripped_destructive_and_spoofed_inline_prose() -> Res {
    let adv12 = read_scene("goldens/adversarial/adv_12_stripped_cta_target_2_of_4.scene.json")?;
    let destructive = mutate_phone_nodes(&adv12, |node| {
        if node["primary_cta"] == true
            && let Some(obj) = node.as_object_mut()
        {
            obj.remove("primary_cta");
            obj.insert("destructive".into(), json!(true));
        }
    })?;
    let (_, d_rep) = eval_json(&destructive)?;
    assert_eq!(
        d_rep["measurements"]["target"]["state"],
        "PartialMeasurement"
    );
    assert_eq!(d_rep["measurements"]["target"]["applicable_items"], 4);
    assert_eq!(d_rep["measurements"]["target"]["measured_items"], 2);
    assert_eq!(d_rep["measurements"]["target"]["unmeasured_items"], 2);
    assert_eq!(
        d_rep["measurements"]["unmeasured_breakdown"]["target"]["stripped_interactive_target"],
        2
    );

    let gt01 = read_scene("goldens/controlled/gt_01_clean_light.scene.json")?;
    let spoofed = mutate_phone_nodes(&gt01, |node| {
        if node["id"] == "button-section-primary-action" {
            node["inline_prose"] = json!(true);
        }
        if node["id"] == "a-nav-docs" {
            node["inline_prose"] = json!(true);
            node["primary_cta"] = json!(true);
        }
    })?;
    let (_, s_rep) = eval_json(&spoofed)?;
    let target = &s_rep["measurements"]["target"];
    assert_eq!(target["exempt_items"], 0, "{s_rep}");
    assert_eq!(target["applicable_items"], 4);
    assert_eq!(target["measured_items"], 4);
    assert_eq!(target["state"], "MeasuredPass");
    Ok(())
}

#[test]
fn v0213_redteam_forged_report_contradiction_rejected() -> Res {
    let gt01 = read_scene("goldens/controlled/gt_01_clean_light.scene.json")?;
    let (_, clean_rep) = eval_json(&gt01)?;
    let suite = parse_ground_truth_suite(
        &json!({
            "schema_version": 1,
            "oracle": "axe-core 4.14.1",
            "cases": [{
                "slug": "gt_forged",
                "html_file": "controlled/html/gt_01_clean_light.html",
                "expected_ground_truth": {"contrast": "pass", "target": "pass", "collision": "pass"}
            }]
        })
        .to_string(),
    )?;
    for (rule, dim) in [
        ("DSN-024", "contrast"),
        ("DSN-017", "target"),
        ("DSN-015", "collision"),
    ] {
        let mut forged = clean_rep.clone();
        forged["measurements"][dim]["state"] = json!("MeasuredPass");
        forged["findings"] = json!([{
            "rule": rule, "severity": "High", "category": "redteam", "viewport": "phone",
            "score": -600, "value": 1.0, "threshold": 4.5, "relation": "below_floor",
            "refs": ["n0"], "scope": "viewport", "confidence": "high",
            "evidence": "dom", "action": "fix"
        }]);
        let mut reps = BTreeMap::new();
        reps.insert("gt_forged".to_string(), forged.to_string());
        let err = evaluate_ground_truth_accuracy(&suite, &reps).unwrap_err();
        assert!(err.to_string().contains("contradictory"), "{rule}: {err}");
    }
    Ok(())
}

#[test]
fn v0213_redteam_declared_provenance_binding_enforced() -> Res {
    let gt01 = read_scene("goldens/controlled/gt_01_clean_light.scene.json")?;
    let gt_suite = parse_ground_truth_suite(&read_scene("goldens/controlled/ground_truth.json")?)?;
    let prov = gt_suite.provenance.as_ref().ok_or("provenance")?;
    let mut resized: Value = serde_json::from_str(&gt01)?;
    resized["viewports"][1]["width"] = json!(1280.0);
    resized["viewports"][1]["height"] = json!(800.0);
    assert_eq!(
        validate_scene_provenance_contract(&resized.to_string(), prov),
        Err("declared_viewport_dims_mismatch")
    );
    let shot_desktop = json!({
        "scene_version": 1,
        "profile": "universal-accessible",
        "scope": "viewport",
        "viewports": [
            {"tier": "phone", "source": "dom", "width": 390.0, "height": 844.0, "nodes": []},
            {"tier": "desktop", "source": "screenshot", "width": 1440.0, "height": 900.0, "nodes": []}
        ]
    })
    .to_string();
    assert_eq!(
        validate_scene_provenance_contract(&shot_desktop, prov),
        Err("declared_capture_source_mismatch")
    );
    Ok(())
}

#[test]
fn v0213_baseline_locks_measurements_and_viewport_dims() -> Res {
    let scene = read_scene("crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.json")?;
    let base_raw =
        read_scene("crates/nfrd-core/tests/fixtures/ux_golden/milestones_viewport.baseline.json")?;
    let raw = run_matrix("json", "editorial-craft", &scene)?;
    let rep: Value = serde_json::from_str(&raw)?;
    assert_eq!(rep["verdict"], "Clean", "{rep}");
    assert_eq!(rep["evidence_complete"], true, "{rep}");

    let base = parse_ux_baseline(&base_raw)?;
    let locked = base.measurements.ok_or("baseline missing measurements")?;
    assert_eq!(locked.contrast, RuleMeasurementState::MeasuredPass);
    assert_eq!(locked.target, RuleMeasurementState::MeasuredPass);
    assert_eq!(locked.collision, RuleMeasurementState::MeasuredPass);

    let curr = baseline_from_report_json(&raw)?;
    let ok_diff = compare_ux_baseline(&base, &curr, 0.05)?;
    assert!(!ok_diff.regressed, "{ok_diff:?}");

    let mut degraded = curr.clone();
    degraded.verdict = "Review".into();
    degraded.measurements.as_mut().ok_or("curr meas")?.contrast =
        RuleMeasurementState::PartialMeasurement;
    let deg_diff = compare_ux_baseline(&base, &degraded, 0.05)?;
    assert!(deg_diff.regressed);
    assert!(
        deg_diff
            .regressions
            .iter()
            .any(|d| d.kind == "measurement_degraded" && d.rule == "DSN-024"),
        "{deg_diff:?}"
    );

    let mut resized = curr.clone();
    let desktop = resized
        .coverage
        .iter_mut()
        .find(|c| c.viewport == "desktop")
        .ok_or("desktop coverage")?;
    desktop.width = Some(1280.0);
    desktop.height = Some(800.0);
    let dim_diff = compare_ux_baseline(&curr, &resized, 0.05)?;
    assert!(dim_diff.regressed);
    assert!(
        dim_diff
            .mismatches
            .iter()
            .any(|m| m.contains("viewport_dims mismatch")),
        "{dim_diff:?}"
    );
    Ok(())
}
