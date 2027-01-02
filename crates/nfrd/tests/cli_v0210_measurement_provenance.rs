#![cfg(all(feature = "design", feature = "package"))]

use nfrd_core::skills::design::{manifold_config_digest, parse_ux_manifold};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

type Res = Result<(), Box<dyn std::error::Error>>;

const NFRD_BIN: &str = env!("CARGO_BIN_EXE_nfrd");

fn repo_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "workspace root".into())
}

fn unique_tmp(name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("nfrd-v0210-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn copy_controlled_subset(dst_root: &Path) -> Res {
    let src = repo_root()?.join("goldens");
    std::fs::create_dir_all(dst_root.join("controlled/html"))?;
    let manifest = std::fs::read_to_string(src.join("MANIFEST.tsv"))?;
    let header = manifest.lines().next().ok_or("header")?;
    let mut lines = vec![header.to_string()];
    for line in manifest.lines().skip(1) {
        if line.split('\t').nth(1) == Some("controlled") {
            lines.push(line.to_string());
            let sc = line.split('\t').nth(7).ok_or("scene")?;
            let bl = line.split('\t').nth(8).ok_or("base")?;
            std::fs::copy(src.join(sc), dst_root.join(sc))?;
            std::fs::copy(src.join(bl), dst_root.join(bl))?;
        }
    }
    std::fs::write(dst_root.join("MANIFEST.tsv"), lines.join("\n") + "\n")?;
    std::fs::copy(
        src.join("controlled/ground_truth.json"),
        dst_root.join("controlled/ground_truth.json"),
    )?;
    for entry in std::fs::read_dir(src.join("controlled/html"))? {
        let p = entry?.path();
        if let Some(name) = p.file_name().filter(|_| p.is_file()) {
            std::fs::copy(&p, dst_root.join("controlled/html").join(name))?;
        }
    }
    Ok(())
}

fn setup_custom_manifold_env(tmp: &Path) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let goldens = tmp.join(".nfrd/goldens");
    let manifold_path = tmp.join(".nfrd/acme.manifold.json");
    std::fs::create_dir_all(tmp.join(".nfrd"))?;
    let sample = repo_root()?.join("goldens/reference/linear.scene.json");
    let cal = Command::new(NFRD_BIN)
        .args([
            "ux-calibrate",
            "--id",
            "acme-custom",
            "--manifold",
            "--scene",
        ])
        .arg(&sample)
        .output()?;
    assert!(
        cal.status.success(),
        "{}",
        String::from_utf8_lossy(&cal.stderr)
    );
    std::fs::write(&manifold_path, &cal.stdout)?;
    let parsed = parse_ux_manifold(&String::from_utf8(cal.stdout)?)?;
    let digest = manifold_config_digest(&parsed);
    let cfg = tmp.join("nfrd.toml");
    std::fs::write(
        &cfg,
        "config_version = 1\n\n[ux]\ngoldens_dir = \".nfrd/goldens\"\ndefault_preset = \"wcag-2.2-aa\"\ndefault_curve = \".nfrd/acme.manifold.json\"\ndefault_scope = \"viewport\"\n",
    )?;
    let rec = Command::new(NFRD_BIN)
        .args(["--config"])
        .arg(&cfg)
        .args([
            "ux-golden",
            "record",
            "--slug",
            "acme_app",
            "--url",
            "https://app.acme.example",
            "--surface",
            "web-app",
            "--scene",
        ])
        .arg(&sample)
        .output()?;
    assert!(
        rec.status.success(),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let persisted = goldens
        .join("manifolds")
        .join(format!("{digest}.manifold.json"));
    assert!(
        persisted.is_file(),
        "custom manifold must persist by digest"
    );
    Ok((cfg, persisted))
}

#[test]
fn cli_p1_custom_manifold_record_verify_and_tamper_detection() -> Res {
    let tmp = unique_tmp("custom-manifold")?;
    let (cfg, persisted) = setup_custom_manifold_env(&tmp)?;

    // Verify MUST resolve persisted custom manifold by digest and PASS.
    let ver = Command::new(NFRD_BIN)
        .args(["--config"])
        .arg(&cfg)
        .args(["ux-golden", "verify"])
        .output()?;
    assert!(
        ver.status.success(),
        "verify failed:\n{}\n{}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );

    // Tampering persisted manifold JSON MUST fail verify closed (exit 2, HashMismatch).
    let mut tampered: Value = serde_json::from_str(&std::fs::read_to_string(&persisted)?)?;
    tampered["mad_scale"][0] = json!(0.9999);
    std::fs::write(&persisted, tampered.to_string())?;
    let bad = Command::new(NFRD_BIN)
        .args(["--config"])
        .arg(&cfg)
        .args(["ux-golden", "verify"])
        .output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stdout).contains("HashMismatch"));

    // Deleting persisted manifold JSON MUST fail verify closed with ManifoldMissing.
    std::fs::remove_file(&persisted)?;
    let missing = Command::new(NFRD_BIN)
        .args(["--config"])
        .arg(&cfg)
        .args(["ux-golden", "verify"])
        .output()?;
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stdout).contains("ManifoldMissing"));
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn cli_p0_record_and_calibrate_reject_stripped_adversarial_goldens() -> Res {
    let tmp = unique_tmp("adv-contract")?;
    let adv_dir = repo_root()?.join("goldens/adversarial");
    for name in [
        "adv_01_stripped_contrast.scene.json",
        "adv_02_stripped_interactive_nav.scene.json",
    ] {
        let scene = adv_dir.join(name);
        let rec = Command::new(NFRD_BIN)
            .args(["ux-golden", "record", "--dir"])
            .arg(&tmp)
            .args([
                "--slug",
                "adv_bad",
                "--url",
                "https://adv.example",
                "--surface",
                "website",
                "--scene",
            ])
            .arg(&scene)
            .output()?;
        assert!(!rec.status.success(), "{name} should be rejected by record");
        let cal = Command::new(NFRD_BIN)
            .args(["ux-calibrate", "--id", "adv-cal", "--manifold", "--scene"])
            .arg(&scene)
            .output()?;
        assert!(
            !cal.status.success(),
            "{name} should be rejected by calibrate"
        );
    }
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

fn assert_eval_accuracy_fails(dir: &Path, extra: &[&str], expected_err: &str) -> Res {
    let out = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(dir)
        .args(extra)
        .output()?;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains(expected_err));
    Ok(())
}

#[test]
fn cli_p2_eval_accuracy_rejects_v1_downgrade_html_tamper_and_scene_swap() -> Res {
    let tmp = unique_tmp("p2-provenance")?;
    copy_controlled_subset(&tmp)?;

    // Baseline clean copy MUST pass with verified v2 provenance.
    let ok = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&tmp)
        .output()?;
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8(ok.stdout)?.contains("provenance: verified (schema v2)"));

    // 1. Downgrading schema_version to 1 MUST fail closed.
    let mut v1: Value = serde_json::from_str(&std::fs::read_to_string(
        tmp.join("controlled/ground_truth.json"),
    )?)?;
    v1["schema_version"] = json!(1);
    let v1_path = tmp.join("v1_gt.json");
    std::fs::write(&v1_path, v1.to_string())?;
    let v1_str = v1_path.to_string_lossy().into_owned();
    assert_eval_accuracy_fails(&tmp, &["--ground-truth", &v1_str], "schema_version 2")?;

    // 2. Tampering a canonical HTML fixture MUST fail closed (html_sha256 mismatch).
    let html_p = tmp.join("controlled/html/gt_01_clean_light.html");
    let orig_html = std::fs::read_to_string(&html_p)?;
    std::fs::write(&html_p, format!("{orig_html}<!-- tamper -->\n"))?;
    assert_eval_accuracy_fails(&tmp, &[], "html fixture sha256 mismatch")?;
    std::fs::write(&html_p, orig_html)?;

    // 3. Swapping a captured scene + updating MANIFEST.tsv without ground_truth binding MUST fail.
    let sc1 = tmp.join("controlled/gt_01_clean_light.scene.json");
    let sc2 = std::fs::read_to_string(tmp.join("controlled/gt_02_clean_dark.scene.json"))?;
    let sc2_sha = nfrd_core::hash::sha256_hex(sc2.as_bytes());
    let sc1_sha = nfrd_core::hash::sha256_hex(std::fs::read_to_string(&sc1)?.as_bytes());
    std::fs::write(&sc1, sc2)?;
    let mf_p = tmp.join("MANIFEST.tsv");
    std::fs::write(
        &mf_p,
        std::fs::read_to_string(&mf_p)?.replace(&sc1_sha, &sc2_sha),
    )?;
    assert_eval_accuracy_fails(&tmp, &[], "binding mismatch")?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
