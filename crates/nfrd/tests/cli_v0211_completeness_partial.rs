#![cfg(all(feature = "design", feature = "package"))]

use nfrd_core::hash::sha256_hex;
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
    let dir = std::env::temp_dir().join(format!("nfrd-v0211-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_require_complete(
    scene: &Path,
    fail_on: Option<&str>,
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(NFRD_BIN);
    cmd.args([
        "run",
        "design.ux-matrix",
        "--preset",
        "wcag-2.2-aa",
        "--scope",
        "viewport",
        "--require-complete",
    ]);
    if let Some(gate) = fail_on {
        cmd.args(["--fail-on", gate]);
    }
    Ok(cmd.arg("--file").arg(scene).output()?)
}

#[test]
fn cli_v0211_require_complete_is_monotonic_across_spacing_and_high_findings() -> Res {
    let adv = repo_root()?.join("goldens/adversarial");
    let spacing = adv.join("adv_05_incomplete_with_spacing_violation.scene.json");
    let partial = adv.join("adv_06_controlled_partial_contrast_2_of_22.scene.json");

    // 1. Incomplete audit with added spacing violation MUST exit 2 under --require-complete
    //    (both alone and paired with --fail-on high).
    for gate in [None, Some("high"), Some("review")] {
        let out = run_require_complete(&spacing, gate)?;
        assert_eq!(out.status.code(), Some(2), "gate={gate:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("evidence_complete: false"), "{stdout}");
        assert!(
            stdout.contains("measurement_status: insufficient"),
            "{stdout}"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("--require-complete failed"));
    }

    // 2. Partial (2/22) controlled scene MUST exit 2 under --require-complete, both as-is
    //    and after mutating a measured node into a High contrast failure.
    let p_out = run_require_complete(&partial, None)?;
    assert_eq!(p_out.status.code(), Some(2));
    let p_stdout = String::from_utf8_lossy(&p_out.stdout);
    assert!(p_stdout.contains("evidence_complete: false"), "{p_stdout}");
    assert!(
        p_stdout.contains("measurement_status: partial"),
        "{p_stdout}"
    );
    assert!(
        p_stdout.contains("contrast=PartialMeasurement"),
        "{p_stdout}"
    );

    let tmp = unique_tmp("partial-high")?;
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&partial)?)?;
    for vp in v["viewports"].as_array_mut().ok_or("viewports")? {
        if let Some(n) = vp["nodes"]
            .as_array_mut()
            .and_then(|ns| ns.iter_mut().find(|n| n.get("fg").is_some()))
        {
            n["fg"] = json!("#9a9a9a");
            n["bg"] = json!("#ffffff");
        }
    }
    let mutated = tmp.join("partial_plus_high.scene.json");
    std::fs::write(&mutated, v.to_string())?;
    let m_out = run_require_complete(&mutated, None)?;
    assert_eq!(m_out.status.code(), Some(2));
    let m_stdout = String::from_utf8_lossy(&m_out.stdout);
    assert!(m_stdout.contains("verdict: High"), "{m_stdout}");
    assert!(m_stdout.contains("evidence_complete: false"), "{m_stdout}");
    assert!(
        m_stdout.contains("measurement_status: partial"),
        "{m_stdout}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

fn copy_controlled_with_partial_gt01(dst_root: &Path) -> Res {
    let src = repo_root()?.join("goldens");
    std::fs::create_dir_all(dst_root.join("controlled/html"))?;
    let partial_raw = std::fs::read_to_string(
        src.join("adversarial/adv_06_controlled_partial_contrast_2_of_22.scene.json"),
    )?;
    let partial_sha = sha256_hex(partial_raw.as_bytes());
    let manifest = std::fs::read_to_string(src.join("MANIFEST.tsv"))?;
    let mut lines = vec![manifest.lines().next().ok_or("header")?.to_string()];
    let mut orig_sha = String::new();
    for line in manifest.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.get(1) == Some(&"controlled") {
            let (sc, bl) = (cols[7], cols[8]);
            std::fs::copy(src.join(bl), dst_root.join(bl))?;
            if cols[0] == "gt_01_clean_light" {
                orig_sha = cols[9].to_string();
                std::fs::write(dst_root.join(sc), &partial_raw)?;
                lines.push(line.replace(&orig_sha, &partial_sha));
            } else {
                std::fs::copy(src.join(sc), dst_root.join(sc))?;
                lines.push(line.to_string());
            }
        }
    }
    std::fs::write(dst_root.join("MANIFEST.tsv"), lines.join("\n") + "\n")?;
    let gt = std::fs::read_to_string(src.join("controlled/ground_truth.json"))?
        .replace(&orig_sha, &partial_sha);
    std::fs::write(dst_root.join("controlled/ground_truth.json"), gt)?;
    for entry in std::fs::read_dir(src.join("controlled/html"))? {
        let p = entry?.path();
        if let Some(name) = p.file_name().filter(|_| p.is_file()) {
            std::fs::copy(&p, dst_root.join("controlled/html").join(name))?;
        }
    }
    Ok(())
}

#[test]
fn cli_v0211_controlled_partial_2_of_22_rejected_by_record_verify_and_eval_accuracy() -> Res {
    let tmp = unique_tmp("partial-controlled")?;
    let partial = repo_root()?
        .join("goldens/adversarial/adv_06_controlled_partial_contrast_2_of_22.scene.json");

    // 1. ux-golden record --split controlled MUST reject partial 2/22 contrast.
    let rec = Command::new(NFRD_BIN)
        .args(["ux-golden", "record", "--dir"])
        .arg(&tmp)
        .args([
            "--slug",
            "gt_partial",
            "--url",
            "controlled:gt_partial",
            "--split",
            "controlled",
            "--surface",
            "controlled",
            "--scene",
        ])
        .arg(&partial)
        .output()?;
    assert!(!rec.status.success());
    assert!(String::from_utf8_lossy(&rec.stderr).contains("partial_contrast_evidence"));

    // 2. ux-golden verify and eval-accuracy MUST reject controlled 2/22 partial scene even with valid hashes.
    let ctrl_dir = unique_tmp("partial-verify")?;
    copy_controlled_with_partial_gt01(&ctrl_dir)?;
    let ver = Command::new(NFRD_BIN)
        .args(["ux-golden", "verify", "--dir"])
        .arg(&ctrl_dir)
        .output()?;
    assert_eq!(ver.status.code(), Some(2));
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_out.contains("IncompleteEvidence"), "{ver_out}");
    assert!(ver_out.contains("partial_contrast_evidence"), "{ver_out}");

    let acc = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&ctrl_dir)
        .output()?;
    assert!(!acc.status.success());
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(&ctrl_dir);
    Ok(())
}
