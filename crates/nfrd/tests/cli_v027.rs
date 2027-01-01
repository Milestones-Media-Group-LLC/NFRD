#![cfg(all(feature = "design", feature = "package"))]

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

type Res = Result<(), Box<dyn std::error::Error>>;

fn nfrd_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nfrd")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn unique_tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nfrd-v027-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

#[test]
fn cli_ux_golden_verify_committed_corpus_and_independent_ground_truth() -> Res {
    let goldens = repo_root().join("goldens");
    let out = Command::new(nfrd_bin())
        .args(["ux-golden", "verify", "--dir"])
        .arg(&goldens)
        .output()?;
    assert!(
        out.status.success(),
        "ux-golden verify failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("skill: design.ux-golden"));
    assert!(stdout.contains("check_kind: baseline_reproducibility"));
    assert!(stdout.contains("checked: 66 (reference=42, heldout=10, controlled=14)"));
    assert!(stdout.contains("\tweb-app\t"));
    assert!(stdout.contains("\tnews\t"));
    assert!(stdout.contains("\tmedia\t"));
    assert!(stdout.contains("\tsocial\t"));
    assert!(stdout.contains("\theldout\t"));
    assert!(stdout.contains("\tcontrolled\t"));

    // Dedicated defect-detection accuracy check against independent controlled/ground_truth.json.
    let acc = Command::new(nfrd_bin())
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&goldens)
        .output()?;
    assert!(
        acc.status.success(),
        "ux-golden eval-accuracy failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&acc.stdout),
        String::from_utf8_lossy(&acc.stderr)
    );
    let acc_out = String::from_utf8(acc.stdout)?;
    assert!(acc_out.contains("check_kind: defect_detection_accuracy"));
    assert!(acc_out.contains("matched: 14/14"));
    assert!(acc_out.contains("precision=1.000 recall=1.000"));

    // Calibrating from committed goldens MUST verify SHA-256 and fit ONLY the 42 reference entries
    // (excluding all 10 heldout and 14 controlled entries).
    let cal_all = Command::new(nfrd_bin())
        .args([
            "ux-calibrate",
            "--id",
            "ref-corpus-check",
            "--manifold",
            "--goldens-dir",
        ])
        .arg(&goldens)
        .output()?;
    assert!(
        cal_all.status.success(),
        "ux-calibrate on committed goldens failed: {}",
        String::from_utf8_lossy(&cal_all.stderr)
    );
    let cal_doc: Value = serde_json::from_slice(&cal_all.stdout)?;
    assert_eq!(cal_doc["sample_bundles"], 42);
    assert_eq!(cal_doc["sample_viewports"], 168);

    Ok(())
}

#[test]
fn cli_org_workflow_record_verify_tamper_and_calibrate_excluding_heldout() -> Res {
    let tmp = unique_tmp("org-workflow");
    let goldens = tmp.join(".nfrd/goldens");
    let cfg_path = tmp.join("nfrd.toml");
    let sample_a = repo_root().join("goldens/reference/linear.scene.json");
    let sample_b = repo_root().join("goldens/heldout/w3_org.scene.json");

    std::fs::write(
        &cfg_path,
        "config_version = 1\n\n[ux]\ngoldens_dir = \".nfrd/goldens\"\ndefault_preset = \"wcag-2.2-aa\"\ndefault_scope = \"viewport\"\ndefault_tags = [\"web-app\", \"dark-studio\"]\n",
    )?;

    // Record a reference web-app golden using org defaults from --config nfrd.toml.
    let rec1 = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "ux-golden",
            "record",
            "--slug",
            "acme_ref",
            "--url",
            "https://app.acme.example",
            "--surface",
            "web-app",
            "--scene",
        ])
        .arg(&sample_a)
        .output()?;
    assert!(
        rec1.status.success(),
        "record ref failed: {}",
        String::from_utf8_lossy(&rec1.stderr)
    );

    // Record a heldout golden with matching tags.
    let rec2 = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "ux-golden",
            "record",
            "--slug",
            "acme_held",
            "--url",
            "https://held.acme.example",
            "--surface",
            "web-app",
            "--split",
            "heldout",
            "--scene",
        ])
        .arg(&sample_b)
        .output()?;
    assert!(
        rec2.status.success(),
        "record heldout failed: {}",
        String::from_utf8_lossy(&rec2.stderr)
    );

    // Record a controlled golden with matching tags (must ALSO be excluded from calibration).
    let sample_ctrl = repo_root().join("goldens/controlled/gt_01_clean_light.scene.json");
    let rec3 = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "ux-golden",
            "record",
            "--slug",
            "acme_ctrl",
            "--url",
            "controlled:acme_ctrl",
            "--surface",
            "controlled",
            "--split",
            "controlled",
            "--tag",
            "web-app",
            "--tag",
            "dark-studio",
            "--scene",
        ])
        .arg(&sample_ctrl)
        .output()?;
    assert!(
        rec3.status.success(),
        "record controlled failed: {}",
        String::from_utf8_lossy(&rec3.stderr)
    );

    // Recording a truncated scene MUST fail closed.
    let trunc_scene_path = tmp.join("trunc.scene.json");
    let trunc_json = serde_json::json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 12, "collected_nodes": 1, "truncated": true },
            "nodes": [{ "id": "h1", "role": "heading", "level": 1, "rect": { "x": 120.0, "y": 48.0, "w": 640.0, "h": 56.0 }, "fg": "#111111", "bg": "#ffffff", "font_size_px": 36.0 }]
        }]
    });
    std::fs::write(&trunc_scene_path, trunc_json.to_string())?;
    let rec_trunc = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args([
            "ux-golden",
            "record",
            "--slug",
            "acme_trunc",
            "--url",
            "https://trunc.acme.example",
            "--surface",
            "web-app",
            "--scene",
        ])
        .arg(&trunc_scene_path)
        .output()?;
    assert!(!rec_trunc.status.success());
    assert!(String::from_utf8_lossy(&rec_trunc.stderr).contains("incomplete coverage"));

    // Verify succeeds via --config defaults.
    let ver = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-golden", "verify"])
        .output()?;
    assert!(ver.status.success());

    // Calibrate manifold via --config defaults MUST exclude BOTH heldout and controlled (sample_bundles == 1).
    let cal = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-calibrate", "--id", "acme-org", "--manifold"])
        .output()?;
    assert!(
        cal.status.success(),
        "calibrate failed: {}",
        String::from_utf8_lossy(&cal.stderr)
    );
    let m: Value = serde_json::from_slice(&cal.stdout)?;
    assert_eq!(m["id"], "acme-org");
    assert_eq!(m["sample_bundles"], 1);

    // Windows core.autocrlf=true simulation: CRLF line endings must preserve SHA-256 verification & calibration.
    let sc_path = goldens.join("reference/acme_ref.scene.json");
    let bl_path = goldens.join("reference/acme_ref.baseline.json");
    let mf_path = goldens.join("MANIFEST.tsv");
    for p in [&sc_path, &bl_path, &mf_path] {
        let crlf = std::fs::read_to_string(p)?.replace('\n', "\r\n");
        std::fs::write(p, crlf)?;
    }
    let crlf_ver = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-golden", "verify"])
        .output()?;
    assert!(
        crlf_ver.status.success(),
        "CRLF verify failed: {}",
        String::from_utf8_lossy(&crlf_ver.stdout)
    );
    let crlf_cal = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-calibrate", "--id", "acme-crlf", "--manifold"])
        .output()?;
    assert!(crlf_cal.status.success());

    // Tampering a committed baseline fails BOTH verify (exit 2) AND ux-calibrate (cryptographic integrity).
    let mut bl_txt = std::fs::read_to_string(&bl_path)?;
    bl_txt.push(' ');
    std::fs::write(&bl_path, bl_txt)?;
    let bad = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-golden", "verify"])
        .output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stdout).contains("HashMismatch"));
    let bad_cal_bl = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-calibrate", "--id", "acme-bad-bl", "--manifold"])
        .output()?;
    assert!(!bad_cal_bl.status.success());
    assert!(String::from_utf8_lossy(&bad_cal_bl.stderr).contains("sha256 mismatch"));

    // Tampering the scene itself also fails ux-calibrate fail-closed.
    let mut sc_txt = std::fs::read_to_string(&sc_path)?;
    sc_txt.push(' ');
    std::fs::write(&sc_path, sc_txt)?;
    let bad_cal_sc = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-calibrate", "--id", "acme-bad-sc", "--manifold"])
        .output()?;
    assert!(!bad_cal_sc.status.success());
    assert!(String::from_utf8_lossy(&bad_cal_sc.stderr).contains("scene sha256 mismatch"));

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
