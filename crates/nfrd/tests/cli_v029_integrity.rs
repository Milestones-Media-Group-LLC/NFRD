#![cfg(all(feature = "design", feature = "package"))]

use nfrd_core::hash::sha256_hex;
use nfrd_core::skills::design::{GoldenManifestEntry, GoldenSplit, render_golden_manifest};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

type Res = Result<(), Box<dyn std::error::Error>>;

const NFRD_BIN: &str = env!("CARGO_BIN_EXE_nfrd");

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn unique_tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nfrd-v029-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

fn empty_scene_json() -> String {
    json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 0, "collected_nodes": 0, "truncated": false },
            "nodes": []
        }]
    })
    .to_string()
}

fn valid_clean_scene_json() -> String {
    json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 2, "collected_nodes": 2, "truncated": false },
            "nodes": [
                { "id": "h1", "role": "heading", "level": 1, "rect": { "x": 120.0, "y": 48.0, "w": 640.0, "h": 56.0 }, "fg": "#111111", "bg": "#ffffff", "font_size_px": 36.0 },
                { "id": "b1", "role": "button", "rect": { "x": 120.0, "y": 140.0, "w": 160.0, "h": 48.0 }, "fg": "#ffffff", "bg": "#111111", "font_size_px": 16.0, "interactive": true }
            ]
        }]
    })
    .to_string()
}

fn controlled_manifest(scene_raw: &str, base_raw: &str) -> String {
    render_golden_manifest(&[GoldenManifestEntry {
        slug: "c_empty".into(),
        split: GoldenSplit::Controlled,
        surface: "controlled".into(),
        tags: vec!["controlled".into()],
        url: "controlled:c_empty".into(),
        captured_at: "2027-01-01".into(),
        preset: "wcag-2.2-aa".into(),
        scene_file: "controlled/c_empty.scene.json".into(),
        baseline_file: "controlled/c_empty.baseline.json".into(),
        scene_sha256: sha256_hex(scene_raw.as_bytes()),
        baseline_sha256: sha256_hex(base_raw.as_bytes()),
    }])
}

fn write_org_config(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let cfg = dir.join("nfrd.toml");
    std::fs::write(
        &cfg,
        "config_version = 1\n\n[ux]\ngoldens_dir = \".nfrd/goldens\"\ndefault_preset = \"strict-wcag\"\ndefault_scope = \"viewport\"\ndefault_tags = [\"web-app\"]\n",
    )?;
    Ok(cfg)
}

fn desktop_provenance_spec()
-> std::collections::BTreeMap<String, nfrd_core::skills::design::ViewportCaptureSpec> {
    std::collections::BTreeMap::from([(
        "desktop".into(),
        nfrd_core::skills::design::ViewportCaptureSpec {
            width: 1440,
            height: 900,
            source: "dom".into(),
        },
    )])
}

fn write_v2_single_gt(dir: &Path, html_raw: &str, scene_raw: &str, target_state: &str) -> Res {
    use nfrd_core::skills::design::{
        ExpectedGroundTruth, ExpectedMeasurementStates, GroundTruthCase, GroundTruthProvenance,
        GroundTruthSuite, RuleMeasurementState, compute_ground_truth_provenance_sha256,
    };
    let html_sha = sha256_hex(html_raw.as_bytes());
    let scene_sha = sha256_hex(scene_raw.as_bytes());
    let target_label = if target_state == "NotApplicable" {
        "na"
    } else {
        "pass"
    };
    let mut suite = GroundTruthSuite {
        schema_version: 2,
        oracle: "axe-core 4.14.1".into(),
        provenance: Some(GroundTruthProvenance {
            oracle: "axe-core 4.14.1".into(),
            oracle_version: "4.14.1".into(),
            collector_version: "nfrd-ux-collector/1".into(),
            captured_at: "2027-01-01".into(),
            viewports: vec!["desktop".into()],
            viewport_specs: desktop_provenance_spec(),
            preset: "wcag-2.2-aa".into(),
            scope: "viewport".into(),
            labels_sha256: String::new(),
        }),
        cases: vec![GroundTruthCase {
            slug: "c_empty".into(),
            html_file: "controlled/html/c_empty.html".into(),
            html_sha256: Some(html_sha.clone()),
            scene_file: Some("controlled/c_empty.scene.json".into()),
            scene_sha256: Some(scene_sha.clone()),
            expected_ground_truth: ExpectedGroundTruth {
                contrast: "pass".into(),
                target: target_label.into(),
                collision: "pass".into(),
                semantic: "pass".into(),
            },
            expected_measurement: Some(ExpectedMeasurementStates {
                contrast: RuleMeasurementState::MeasuredPass,
                target: RuleMeasurementState::parse(target_state).expect("state"),
                collision: RuleMeasurementState::MeasuredPass,
            }),
            independent_oracle_axe_4_14_1: vec![],
        }],
    };
    let digest = compute_ground_truth_provenance_sha256(&suite)?;
    suite.provenance.as_mut().expect("prov").labels_sha256 = digest;
    std::fs::write(
        dir.join("controlled/ground_truth.json"),
        serde_json::to_string(&suite)?,
    )?;
    Ok(())
}

#[test]
fn cli_eval_accuracy_rejects_empty_hash_valid_scene_and_zero_positives() -> Res {
    let tmp = unique_tmp("eval-empty");
    let ctrl_dir = tmp.join("controlled");
    std::fs::create_dir_all(ctrl_dir.join("html"))?;
    let html_raw = "<!doctype html><html><body><h1>Clean</h1></body></html>\n";
    std::fs::write(ctrl_dir.join("html/c_empty.html"), html_raw)?;
    let empty_scene = empty_scene_json();
    let fake_base = "{\"baseline_version\":1}\n";
    std::fs::write(ctrl_dir.join("c_empty.scene.json"), &empty_scene)?;
    std::fs::write(ctrl_dir.join("c_empty.baseline.json"), fake_base)?;
    std::fs::write(
        tmp.join("MANIFEST.tsv"),
        controlled_manifest(&empty_scene, fake_base),
    )?;
    write_v2_single_gt(&tmp, html_raw, &empty_scene, "NotApplicable")?;

    let empty_out = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&tmp)
        .output()?;
    assert!(!empty_out.status.success());
    assert!(String::from_utf8_lossy(&empty_out.stderr).contains("evidence contract"));

    let clean_scene = valid_clean_scene_json();
    std::fs::write(ctrl_dir.join("c_empty.scene.json"), &clean_scene)?;
    std::fs::write(
        tmp.join("MANIFEST.tsv"),
        controlled_manifest(&clean_scene, fake_base),
    )?;
    write_v2_single_gt(&tmp, html_raw, &clean_scene, "NotApplicable")?;
    let zero_pos = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&tmp)
        .output()?;
    assert_eq!(zero_pos.status.code(), Some(2));
    let zp_out = String::from_utf8(zero_pos.stdout)?;
    assert!(zp_out.contains("positive_coverage: insufficient"));
    assert!(zp_out.contains("recall=n/a"));
    assert!(!zp_out.contains("recall=1.000"));
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn cli_eval_accuracy_rejects_dropped_and_duplicate_ground_truth_cases() -> Res {
    let tmp = unique_tmp("eval-gt-bijection");
    let goldens = repo_root().join("goldens");
    let committed_gt: Value = serde_json::from_str(&std::fs::read_to_string(
        goldens.join("controlled/ground_truth.json"),
    )?)?;
    let mut dropped = committed_gt.clone();
    dropped["cases"].as_array_mut().expect("cases").pop();
    let dropped_path = tmp.join("dropped_gt.json");
    std::fs::write(&dropped_path, dropped.to_string())?;
    let drop_out = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&goldens)
        .arg("--ground-truth")
        .arg(&dropped_path)
        .output()?;
    assert!(!drop_out.status.success());

    let mut duped = committed_gt;
    let first = duped["cases"][0].clone();
    duped["cases"].as_array_mut().expect("cases").push(first);
    let duped_path = tmp.join("duped_gt.json");
    std::fs::write(&duped_path, duped.to_string())?;
    let dup_out = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&goldens)
        .arg("--ground-truth")
        .arg(&duped_path)
        .output()?;
    assert!(!dup_out.status.success());
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn cli_golden_record_rejects_empty_scene() -> Res {
    let tmp = unique_tmp("record-empty");
    let cfg_path = write_org_config(&tmp)?;
    let empty_path = tmp.join("empty.scene.json");
    std::fs::write(&empty_path, empty_scene_json())?;
    let rec_empty = Command::new(NFRD_BIN)
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "ux-golden",
            "record",
            "--slug",
            "acme_empty",
            "--url",
            "https://empty.acme.example",
            "--surface",
            "web-app",
            "--scene",
        ])
        .arg(&empty_path)
        .output()?;
    assert!(!rec_empty.status.success());
    assert!(String::from_utf8_lossy(&rec_empty.stderr).contains("incomplete coverage"));
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn cli_org_default_tags_never_narrow_verify_list_or_calibrate() -> Res {
    let tmp = unique_tmp("org-tags-non-narrow");
    let cfg_path = write_org_config(&tmp)?;
    let sample = tmp.join("valid.scene.json");
    std::fs::write(&sample, valid_clean_scene_json())?;
    for (slug, surface, tag) in [
        ("acme_webapp", "web-app", "web-app"),
        ("acme_editorial", "website", "editorial"),
    ] {
        let rec = Command::new(NFRD_BIN)
            .arg("--config")
            .arg(&cfg_path)
            .args([
                "ux-golden",
                "record",
                "--slug",
                slug,
                "--url",
                "https://acme.example",
                "--surface",
                surface,
                "--tag",
                tag,
                "--scene",
            ])
            .arg(&sample)
            .output()?;
        assert!(rec.status.success());
    }
    let ver = Command::new(NFRD_BIN)
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-golden", "verify"])
        .output()?;
    assert!(
        ver.status.success() && String::from_utf8(ver.stdout)?.contains("checked: 2 (reference=2")
    );
    let lst = Command::new(NFRD_BIN)
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-golden", "list"])
        .output()?;
    assert!(lst.status.success() && String::from_utf8(lst.stdout)?.contains("acme_editorial"));
    let cal = Command::new(NFRD_BIN)
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-calibrate", "--id", "acme-all", "--manifold"])
        .output()?;
    let cal_doc: Value = serde_json::from_slice(&cal.stdout)?;
    assert!(cal.status.success() && cal_doc["sample_bundles"] == 2);
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn cli_run_applies_org_ux_defaults_and_help_matches_limits() -> Res {
    let tmp = unique_tmp("org-run-defaults");
    let cfg_path = write_org_config(&tmp)?;
    let sample = tmp.join("valid.scene.json");
    std::fs::write(&sample, valid_clean_scene_json())?;

    let run_def = Command::new(NFRD_BIN)
        .arg("--config")
        .arg(&cfg_path)
        .args(["run", "design.ux-matrix", "--file"])
        .arg(&sample)
        .output()?;
    assert!(run_def.status.success());
    let run_out = String::from_utf8(run_def.stdout)?;
    assert!(run_out.contains("matrix_preset: strict-wcag"), "{run_out}");
    assert!(run_out.contains("scope: viewport"), "{run_out}");

    let inline = format!("matrix:apple-hig\n{}", valid_clean_scene_json());
    let run_inline = Command::new(NFRD_BIN)
        .arg("--config")
        .arg(&cfg_path)
        .args(["run", "design.ux-matrix", "--input", &inline])
        .output()?;
    assert!(run_inline.status.success());
    let inline_out = String::from_utf8(run_inline.stdout)?;
    assert!(inline_out.contains("matrix_preset: apple-hig"));
    assert!(inline_out.contains("scope: viewport"));

    let help = Command::new(NFRD_BIN)
        .args(["ux-calibrate", "--help"])
        .output()?;
    let help_txt = String::from_utf8(help.stdout)?;
    assert!(help.status.success() && help_txt.contains("1..=64") && !help_txt.contains("1..=32"));
    assert!(help_txt.contains("SHA-256") && help_txt.contains("controlled"));

    let ghelp = Command::new(NFRD_BIN)
        .args(["ux-golden", "--help"])
        .output()?;
    assert!(ghelp.status.success() && String::from_utf8(ghelp.stdout)?.contains("eval-accuracy"));
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn cli_ux_visual_applies_org_ux_defaults_consistently() -> Res {
    use nfrd_core::skills::design::vision::{RgbaImage, encode_png_rgba};
    let tmp = unique_tmp("ux-visual-defaults");
    let cfg_path = write_org_config(&tmp)?;
    let png_path = tmp.join("desktop.png");
    let img = RgbaImage {
        width: 480,
        height: 320,
        pixels: [244u8, 246, 248, 255].repeat(480 * 320),
    };
    std::fs::write(&png_path, encode_png_rgba(&img)?)?;
    let out = Command::new(NFRD_BIN)
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "ux-visual",
            "--viewport",
            &format!("desktop={}", png_path.display()),
        ])
        .output()?;
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("matrix_preset: strict-wcag"), "{stdout}");
    assert!(stdout.contains("scope: viewport"), "{stdout}");
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
