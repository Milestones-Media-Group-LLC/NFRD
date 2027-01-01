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
    assert!(stdout.contains("\tweb-app\t"));
    assert!(stdout.contains("\tnews\t"));
    assert!(stdout.contains("\tmedia\t"));
    assert!(stdout.contains("\tsocial\t"));
    assert!(stdout.contains("\theldout\t"));
    assert!(stdout.contains("\tcontrolled\t"));

    // Independently validate all 14 controlled cases against ground_truth.json.
    let gt_raw = std::fs::read_to_string(goldens.join("controlled/ground_truth.json"))?;
    let gt: Value = serde_json::from_str(&gt_raw)?;
    let cases = gt["cases"].as_array().expect("ground truth cases");
    assert_eq!(cases.len(), 14);
    for case in cases {
        let slug = case["slug"].as_str().unwrap();
        let scene_path = goldens.join(format!("controlled/{slug}.scene.json"));
        let scene_raw = std::fs::read_to_string(&scene_path)?;
        let mut child = Command::new(nfrd_bin())
            .args([
                "--enable",
                "design",
                "run",
                "design.ux-matrix",
                "--preset",
                "wcag-2.2-aa",
                "--scope",
                "viewport",
                "--stdin",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"format:json\n")?;
            stdin.write_all(scene_raw.as_bytes())?;
        }
        let rep_out = child.wait_with_output()?;
        assert!(
            rep_out.status.success(),
            "audit failed for {slug}: {}",
            String::from_utf8_lossy(&rep_out.stderr)
        );
        let doc: Value = serde_json::from_slice(&rep_out.stdout)?;
        let findings = doc["findings"].as_array().unwrap();
        let has_high = |rule: &str| {
            findings
                .iter()
                .any(|f| f["rule"] == rule && f["severity"] == "High")
        };
        let exp = &case["expected_ground_truth"];
        assert_eq!(
            has_high("DSN-024"),
            exp["contrast"] == "fail",
            "{slug} contrast mismatch"
        );
        assert_eq!(
            has_high("DSN-017"),
            exp["target"] == "fail",
            "{slug} target mismatch"
        );
        assert_eq!(
            has_high("DSN-015"),
            exp["collision"] == "fail",
            "{slug} collision mismatch"
        );
    }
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

    // Verify succeeds via --config defaults.
    let ver = Command::new(nfrd_bin())
        .arg("--config")
        .arg(&cfg_path)
        .args(["ux-golden", "verify"])
        .output()?;
    assert!(ver.status.success());

    // Calibrate manifold via --config defaults MUST exclude heldout (sample_bundles == 1).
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

    // Windows core.autocrlf=true simulation: CRLF line endings must preserve SHA-256 verification.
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

    // Tampering a committed baseline fails verification with exit 2 (hash mismatch).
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

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
