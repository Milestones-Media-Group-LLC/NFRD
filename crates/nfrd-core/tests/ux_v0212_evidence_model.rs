#![cfg(feature = "design")]

use nfrd_core::hash::sha256_hex;
use nfrd_core::skills::design::{
    RuleMeasurementState, audit_ux_matrix, calibrate_matrix_spec,
    compute_ground_truth_provenance_sha256, distill_ux_manifold, evaluate_ground_truth_accuracy,
    parse_ground_truth_suite, validate_complete_controlled_scene_for_preset,
    validate_complete_ux_scene_json, validate_scene_capture_contract,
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

fn adv_scene(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::fs::read_to_string(
        repo_root()?.join("goldens/adversarial").join(name),
    )?)
}

fn eval_json(scene: &str) -> Result<(String, Value), Box<dyn std::error::Error>> {
    let raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{scene}"
    ))?;
    let val = serde_json::from_str(&raw)?;
    Ok((raw, val))
}

fn single_case_accuracy(
    slug: &str,
    report_raw: String,
) -> Result<bool, Box<dyn std::error::Error>> {
    let suite = parse_ground_truth_suite(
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
    )?;
    let mut reps = BTreeMap::new();
    reps.insert(slug.to_string(), report_raw);
    let acc = evaluate_ground_truth_accuracy(&suite, &reps)?;
    assert_eq!(acc.contrast.tn, 0, "uncertain/partial must never be TN");
    assert!(!acc.rows[0].matched);
    Ok(acc.all_matched())
}

#[test]
fn v0212_animated_and_translucent_uncertain_contrast_never_measured_pass() -> Res {
    for (file, expected_ev) in [
        (
            "adv_07_animated_uncertain_contrast.scene.json",
            "animated_uncertain",
        ),
        (
            "adv_08_translucent_uncertain_contrast.scene.json",
            "translucent_uncertain",
        ),
    ] {
        let scene = adv_scene(file)?;
        assert_eq!(
            validate_complete_controlled_scene_for_preset(
                &scene,
                Some("wcag-2.2-aa"),
                Some("viewport")
            ),
            Err("uncertain_contrast_evidence"),
            "{file}"
        );
        let (raw, rep) = eval_json(&scene)?;
        assert_eq!(
            rep["measurements"]["contrast"]["state"], "PartialMeasurement",
            "{file}: {rep}"
        );
        assert_eq!(
            rep["measurements"]["contrast"]["uncertain_items"], 2,
            "{file}"
        );
        assert_eq!(
            rep["measurements"]["contrast"]["unmeasured_items"], 2,
            "{file}"
        );
        assert_eq!(rep["measurement_status"], "partial", "{file}");
        assert_eq!(rep["evidence_complete"], false, "{file}");
        assert_ne!(rep["verdict"], "Clean", "{file}");
        assert!(
            rep["findings"].as_array().is_some_and(|fs| fs
                .iter()
                .any(|f| f["evidence"] == expected_ev && f["severity"] == "Review")),
            "{file}: expected {expected_ev} finding"
        );
        assert!(!single_case_accuracy("gt_uncertain", raw)?);
    }
    Ok(())
}

#[test]
fn v0212_unmeasured_nontext_interactive_control_in_denominator_and_decorative_exempt() -> Res {
    let scene = adv_scene("adv_09_unmeasured_nontext_interactive_control.scene.json")?;
    assert_eq!(
        validate_complete_controlled_scene_for_preset(
            &scene,
            Some("wcag-2.2-aa"),
            Some("viewport")
        ),
        Err("partial_contrast_evidence")
    );
    let (raw, rep) = eval_json(&scene)?;
    assert_eq!(
        rep["measurements"]["contrast"]["state"], "PartialMeasurement",
        "{rep}"
    );
    assert_eq!(rep["measurements"]["contrast"]["unmeasured_items"], 2);
    assert_eq!(rep["measurements"]["contrast"]["exempt_items"], 0);
    assert_eq!(rep["measurement_status"], "partial");
    assert_eq!(rep["evidence_complete"], false);
    assert_ne!(rep["verdict"], "Clean");
    assert!(!single_case_accuracy("gt_nontext_int", raw)?);

    // Non-interactive decorative non_text node is explicitly exempted (exempt_items == 1),
    // while a measured non_text interactive control is counted in applicable + measured.
    let explicit_scene = json!({
        "scene_version": 1,
        "profile": "universal-accessible",
        "scope": "viewport",
        "viewports": [{
            "tier": "phone",
            "width": 390.0,
            "height": 844.0,
            "coverage": {"eligible_nodes": 4, "collected_nodes": 4, "truncated": false},
            "nodes": [
                {"id": "h1", "role": "heading", "level": 1, "rect": {"x": 16.0, "y": 24.0, "w": 358.0, "h": 48.0}, "fg": "#111111", "bg": "#ffffff", "font_size_px": 32.0},
                {"id": "cta", "role": "button", "rect": {"x": 16.0, "y": 112.0, "w": 180.0, "h": 48.0}, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true},
                {"id": "icon-btn", "role": "button", "rect": {"x": 220.0, "y": 112.0, "w": 44.0, "h": 44.0}, "fg": "#111827", "bg": "#f3f4f6", "interactive": true, "non_text": true},
                {"id": "deco-badge", "role": "badge", "rect": {"x": 16.0, "y": 200.0, "w": 24.0, "h": 24.0}, "interactive": false, "non_text": true}
            ]
        }]
    })
    .to_string();
    let (_, ex_rep) = eval_json(&explicit_scene)?;
    assert_eq!(ex_rep["measurements"]["contrast"]["state"], "MeasuredPass");
    assert_eq!(ex_rep["measurements"]["contrast"]["applicable_items"], 3);
    assert_eq!(ex_rep["measurements"]["contrast"]["measured_items"], 3);
    assert_eq!(ex_rep["measurements"]["contrast"]["unmeasured_items"], 0);
    assert_eq!(ex_rep["measurements"]["contrast"]["exempt_items"], 1);
    assert_eq!(ex_rep["evidence_complete"], true);
    Ok(())
}

#[test]
fn v0212_per_viewport_completeness_prevents_tablet_masking_phone() -> Res {
    let scene = adv_scene("adv_10_tablet_masks_missing_phone_evidence.scene.json")?;
    assert_eq!(
        validate_complete_ux_scene_json(&scene),
        Err("insufficient_interactive_evidence")
    );
    assert_eq!(
        validate_complete_controlled_scene_for_preset(
            &scene,
            Some("wcag-2.2-aa"),
            Some("viewport")
        ),
        Err("insufficient_interactive_evidence")
    );
    assert!(distill_ux_manifold("adv-vp", &[&scene]).is_err());
    assert!(calibrate_matrix_spec("adv-vp", &[&scene]).is_err());

    let (_, rep) = eval_json(&scene)?;
    assert_eq!(rep["verdict"], "Incomplete", "{rep}");
    assert_eq!(rep["measurement_status"], "insufficient", "{rep}");
    assert_eq!(rep["evidence_complete"], false, "{rep}");
    assert_eq!(
        rep["measurements"]["target"]["state"], "InsufficientEvidence",
        "{rep}"
    );
    let vps = rep["measurements"]["viewports"]
        .as_array()
        .ok_or("viewports array")?;
    let phone = vps
        .iter()
        .find(|v| v["viewport"] == "phone")
        .ok_or("phone")?;
    let tablet = vps
        .iter()
        .find(|v| v["viewport"] == "tablet")
        .ok_or("tablet")?;
    assert_eq!(phone["target"]["state"], "InsufficientEvidence");
    assert_eq!(tablet["target"]["state"], "MeasuredPass");
    Ok(())
}

#[test]
fn v0212_tablet_contrast_never_masks_missing_phone_contrast() -> Res {
    let contrast_split = json!({
        "scene_version": 1,
        "profile": "universal-accessible",
        "scope": "viewport",
        "viewports": [
            {
                "tier": "phone",
                "width": 390.0,
                "height": 844.0,
                "coverage": {"eligible_nodes": 2, "collected_nodes": 2, "truncated": false},
                "nodes": [
                    {"id": "h1", "role": "heading", "level": 1, "rect": {"x": 16.0, "y": 24.0, "w": 358.0, "h": 48.0}, "font_size_px": 32.0},
                    {"id": "cta", "role": "button", "rect": {"x": 16.0, "y": 112.0, "w": 180.0, "h": 48.0}, "font_size_px": 16.0, "interactive": true}
                ]
            },
            {
                "tier": "tablet",
                "width": 768.0,
                "height": 1024.0,
                "coverage": {"eligible_nodes": 2, "collected_nodes": 2, "truncated": false},
                "nodes": [
                    {"id": "h1", "role": "heading", "level": 1, "rect": {"x": 32.0, "y": 32.0, "w": 640.0, "h": 48.0}, "fg": "#111111", "bg": "#ffffff", "font_size_px": 32.0},
                    {"id": "cta", "role": "button", "rect": {"x": 32.0, "y": 120.0, "w": 180.0, "h": 48.0}, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true}
                ]
            }
        ]
    })
    .to_string();
    assert_eq!(
        validate_complete_controlled_scene_for_preset(
            &contrast_split,
            Some("wcag-2.2-aa"),
            Some("viewport")
        ),
        Err("insufficient_contrast_evidence")
    );
    let (_, c_rep) = eval_json(&contrast_split)?;
    assert_eq!(c_rep["verdict"], "Incomplete");
    assert_eq!(
        c_rep["measurements"]["contrast"]["state"],
        "InsufficientEvidence"
    );
    assert_eq!(c_rep["evidence_complete"], false);
    assert_eq!(
        c_rep["measurements"]["viewports"][0]["contrast"]["state"],
        "InsufficientEvidence"
    );
    assert_eq!(
        c_rep["measurements"]["viewports"][1]["contrast"]["state"],
        "MeasuredPass"
    );
    Ok(())
}

#[test]
fn v0212_declared_benchmark_provenance_enforces_viewports_and_scope() -> Res {
    let adv11 = adv_scene("adv_11_missing_declared_desktop_viewport.scene.json")?;
    let declared = vec!["phone".to_string(), "desktop".to_string()];
    assert_eq!(
        validate_scene_capture_contract(&adv11, &declared, "viewport"),
        Err("declared_viewports_mismatch")
    );
    assert_eq!(
        validate_scene_capture_contract(&adv11, &["phone".to_string()], "full_document"),
        Err("declared_scope_mismatch")
    );

    // Even with recomputed valid scene_sha256 + labels_sha256, evaluate_ground_truth_accuracy
    // MUST reject a report whose viewports omit the declared `desktop` viewport.
    let gt_raw =
        std::fs::read_to_string(repo_root()?.join("goldens/controlled/ground_truth.json"))?;
    let mut suite = parse_ground_truth_suite(&gt_raw)?;
    let adv11_sha = sha256_hex(adv11.as_bytes());
    suite.cases[0].scene_sha256 = Some(adv11_sha);
    let new_digest = compute_ground_truth_provenance_sha256(&suite)?;
    suite.provenance.as_mut().ok_or("provenance")?.labels_sha256 = new_digest;
    let re_parsed = parse_ground_truth_suite(&serde_json::to_string(&suite)?)?;

    let mut reports = BTreeMap::new();
    for case in &re_parsed.cases {
        let sc_raw = if case.slug == "gt_01_clean_light" {
            adv11.clone()
        } else {
            let rel = case.scene_file.as_deref().ok_or("scene_file")?;
            std::fs::read_to_string(repo_root()?.join("goldens").join(rel))?
        };
        let (rep_raw, _) = eval_json(&sc_raw)?;
        reports.insert(case.slug.clone(), rep_raw);
    }
    let err = evaluate_ground_truth_accuracy(&re_parsed, &reports).unwrap_err();
    assert!(
        err.to_string()
            .contains("declared provenance viewports mismatch"),
        "unexpected error: {err}"
    );
    let _ = RuleMeasurementState::MeasuredPass;
    Ok(())
}
