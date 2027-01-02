#![cfg(all(feature = "design", feature = "package"))]

use nfrd_core::hash::sha256_hex;
use nfrd_core::skills::design::{compute_ground_truth_provenance_sha256, parse_ground_truth_suite};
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
    let dir = std::env::temp_dir().join(format!("nfrd-v0214-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn clone_controlled_with_swapped_gt01(dst_root: &Path, replacement_scene: &Path) -> Res {
    let src = repo_root()?.join("goldens");
    std::fs::create_dir_all(dst_root.join("controlled/html"))?;
    let rep_raw = std::fs::read_to_string(replacement_scene)?.replace("\r\n", "\n");
    let rep_sha = sha256_hex(rep_raw.as_bytes());
    let manifest = std::fs::read_to_string(src.join("MANIFEST.tsv"))?;
    let mut lines = vec![manifest.lines().next().ok_or("header")?.to_string()];
    for line in manifest.lines().skip(1) {
        let mut cols: Vec<String> = line.split('\t').map(String::from).collect();
        if cols.get(1).map(String::as_str) == Some("controlled") {
            let (sc, bl) = (cols[7].clone(), cols[8].clone());
            std::fs::copy(src.join(&bl), dst_root.join(&bl))?;
            if cols[0] == "gt_01_clean_light" {
                std::fs::write(dst_root.join(&sc), &rep_raw)?;
                cols[9] = rep_sha.clone();
            } else {
                std::fs::copy(src.join(&sc), dst_root.join(&sc))?;
            }
            lines.push(cols.join("\t"));
        }
    }
    std::fs::write(dst_root.join("MANIFEST.tsv"), lines.join("\n") + "\n")?;
    let mut suite = parse_ground_truth_suite(&std::fs::read_to_string(
        src.join("controlled/ground_truth.json"),
    )?)?;
    for c in &mut suite.cases {
        if c.slug == "gt_01_clean_light" {
            c.scene_sha256 = Some(rep_sha.clone());
        }
    }
    let labels_sha = compute_ground_truth_provenance_sha256(&suite)?;
    suite.provenance.as_mut().ok_or("provenance")?.labels_sha256 = labels_sha;
    std::fs::write(
        dst_root.join("controlled/ground_truth.json"),
        serde_json::to_string_pretty(&suite)? + "\n",
    )?;
    for entry in std::fs::read_dir(src.join("controlled/html"))? {
        let p = entry?.path();
        if let Some(name) = p.file_name().filter(|_| p.is_file()) {
            std::fs::copy(&p, dst_root.join("controlled/html").join(name))?;
        }
    }
    Ok(())
}

#[test]
fn cli_v0214_adv15_nav_link_inline_prose_fails_high_and_accuracy() -> Res {
    let adv15 =
        repo_root()?.join("goldens/adversarial/adv_15_nav_link_8x8_inline_prose_bypass.scene.json");
    let run = Command::new(NFRD_BIN)
        .args([
            "run",
            "design.ux-matrix",
            "--preset",
            "wcag-2.2-aa",
            "--scope",
            "viewport",
            "--fail-on",
            "high",
            "--file",
        ])
        .arg(&adv15)
        .output()?;
    assert_eq!(run.status.code(), Some(2), "adv15 --fail-on high");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("verdict: High") && stdout.contains("target=MeasuredFail"),
        "{stdout}"
    );

    let ctrl_dir = unique_tmp("adv15")?;
    clone_controlled_with_swapped_gt01(&ctrl_dir, &adv15)?;
    let acc = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&ctrl_dir)
        .output()?;
    let _ = std::fs::remove_dir_all(&ctrl_dir);
    assert_eq!(acc.status.code(), Some(2), "adv15 eval-accuracy");
    let acc_out = String::from_utf8_lossy(&acc.stdout);
    assert!(
        acc_out.contains("gt_01_clean_light") && acc_out.contains("MeasuredFail"),
        "{acc_out}"
    );
    Ok(())
}

fn write_stripped_nav_scene(root: &Path, dst: &Path) -> Res {
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(
        root.join("goldens/controlled/gt_01_clean_light.scene.json"),
    )?)?;
    let vp = &mut doc["viewports"][0];
    vp["nodes"]
        .as_array_mut()
        .ok_or("nodes")?
        .retain(|n| n["id"] != "a-nav-docs" && n["id"] != "a-nav-pricing");
    vp["coverage"]["eligible_nodes"] = json!(16);
    vp["coverage"]["collected_nodes"] = json!(16);
    std::fs::write(dst, serde_json::to_string_pretty(&doc)? + "\n")?;
    Ok(())
}

fn record_gt01_baseline(root: &Path, tmp: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    use std::io::Write;
    let mut child = Command::new(NFRD_BIN)
        .args(["run", "design.ux-matrix", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let payload = format!(
        "format:json\nscope:viewport\nmatrix:wcag-2.2-aa\n{}",
        std::fs::read_to_string(root.join("goldens/controlled/gt_01_clean_light.scene.json"))?
    );
    child
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(payload.as_bytes())?;
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    let (rep_path, base_path) = (tmp.join("gt01_rep.json"), tmp.join("gt01_base.json"));
    std::fs::write(&rep_path, &out.stdout)?;
    assert!(
        Command::new(NFRD_BIN)
            .args(["ux-baseline", "record", "--report"])
            .arg(&rep_path)
            .arg("--out")
            .arg(&base_path)
            .status()?
            .success()
    );
    Ok(base_path)
}

#[test]
fn cli_v0214_stripped_nav_landmark_fails_complete_record_and_accuracy() -> Res {
    let (root, tmp) = (repo_root()?, unique_tmp("nav-landmark")?);
    let scene_path = tmp.join("stripped_nav.scene.json");
    write_stripped_nav_scene(&root, &scene_path)?;
    let rc = Command::new(NFRD_BIN)
        .args([
            "run",
            "design.ux-matrix",
            "--preset",
            "wcag-2.2-aa",
            "--scope",
            "viewport",
            "--require-complete",
            "--file",
        ])
        .arg(&scene_path)
        .output()?;
    assert_eq!(rc.status.code(), Some(2));
    let out = String::from_utf8_lossy(&rc.stdout);
    assert!(
        out.contains("measurement_status: partial") && out.contains("unmeasured_nav_landmark=1"),
        "{out}"
    );
    let ctrl_dir = tmp.join("ctrl");
    clone_controlled_with_swapped_gt01(&ctrl_dir, &scene_path)?;
    let rec = Command::new(NFRD_BIN)
        .args(["ux-golden", "record", "--dir"])
        .arg(&ctrl_dir)
        .args([
            "--slug",
            "gt_nav_test",
            "--url",
            "controlled:gt_nav_test",
            "--split",
            "controlled",
            "--surface",
            "controlled",
            "--preset",
            "wcag-2.2-aa",
            "--scope",
            "viewport",
            "--scene",
        ])
        .arg(&scene_path)
        .output()?;
    let acc = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&ctrl_dir)
        .output()?;
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(!rec.status.success() && !acc.status.success());
    Ok(())
}

#[test]
fn cli_v0214_adv16_and_adv17_rejected() -> Res {
    let (root, tmp) = (repo_root()?, unique_tmp("adv16-17")?);
    let adv16 =
        root.join("goldens/adversarial/adv_16_contradictory_viewport_vs_aggregate_report.json");
    let adv17 = root.join("goldens/adversarial/adv_17_missing_viewport_spec_provenance.json");
    let rec16 = Command::new(NFRD_BIN)
        .args(["ux-baseline", "record", "--report"])
        .arg(&adv16)
        .arg("--out")
        .arg(tmp.join("out.json"))
        .output()?;
    assert!(!rec16.status.success(), "ux-baseline record accepted adv16");

    let base_path = record_gt01_baseline(&root, &tmp)?;
    let diff16 = Command::new(NFRD_BIN)
        .args(["ux-baseline", "diff", "--baseline"])
        .arg(&base_path)
        .arg("--current")
        .arg(&adv16)
        .output()?;
    assert!(!diff16.status.success(), "ux-baseline diff accepted adv16");

    let acc17 = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(root.join("goldens"))
        .arg("--ground-truth")
        .arg(&adv17)
        .output()?;
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(!acc17.status.success(), "eval-accuracy accepted adv17");
    Ok(())
}
