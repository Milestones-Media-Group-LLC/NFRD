#![cfg(all(feature = "design", feature = "package"))]

use nfrd_core::hash::sha256_hex;
use nfrd_core::skills::design::{compute_ground_truth_provenance_sha256, parse_ground_truth_suite};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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
    let dir = std::env::temp_dir().join(format!("nfrd-v0213-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_matrix_flag(
    flag: &str,
    val: Option<&str>,
    scene: &Path,
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(NFRD_BIN);
    cmd.args([
        "run",
        "design.ux-matrix",
        "--preset",
        "wcag-2.2-aa",
        "--scope",
        "viewport",
        flag,
    ]);
    if let Some(v) = val {
        cmd.arg(v);
    }
    Ok(cmd.arg("--file").arg(scene).output()?)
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

struct GateCase {
    tag: &'static str,
    file: &'static str,
    expected_reason: &'static str,
    detail_needle: Option<(&'static str, &'static str)>,
}

fn run_record_verify_eval_fail(ctrl_dir: &Path, scene_path: &Path, c: &GateCase) -> Res {
    let rec = Command::new(NFRD_BIN)
        .args(["ux-golden", "record", "--dir"])
        .arg(ctrl_dir)
        .args([
            "--slug",
            "gt_adv_test",
            "--url",
            "controlled:gt_adv_test",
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
        .arg(scene_path)
        .output()?;
    assert!(!rec.status.success(), "{}: record passed", c.tag);
    let rec_err = String::from_utf8_lossy(&rec.stderr);
    assert!(rec_err.contains(c.expected_reason), "{}: {rec_err}", c.tag);

    let ver = Command::new(NFRD_BIN)
        .args(["ux-golden", "verify", "--dir"])
        .arg(ctrl_dir)
        .output()?;
    assert_eq!(ver.status.code(), Some(2), "{}: verify code", c.tag);
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_out.contains("IncompleteEvidence") && ver_out.contains(c.expected_reason),
        "{}: {ver_out}",
        c.tag
    );

    let acc = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(ctrl_dir)
        .output()?;
    assert!(!acc.status.success(), "{}: eval-accuracy passed", c.tag);
    let acc_err = String::from_utf8_lossy(&acc.stderr);
    assert!(acc_err.contains(c.expected_reason), "{}: {acc_err}", c.tag);
    Ok(())
}

#[test]
fn cli_v0213_adv12_and_adv14_fail_closed_across_all_gates() -> Res {
    let adv_dir = repo_root()?.join("goldens/adversarial");
    let cases = [
        GateCase {
            tag: "adv12",
            file: "adv_12_stripped_cta_target_2_of_4.scene.json",
            expected_reason: "partial_interactive_evidence",
            detail_needle: Some(("target=2/4", "stripped_interactive_target=2")),
        },
        GateCase {
            tag: "adv14",
            file: "adv_14_relabelled_phone_as_desktop.scene.json",
            expected_reason: "viewport_tier_dims_mismatch",
            detail_needle: None,
        },
    ];
    for c in &cases {
        let scene_path = adv_dir.join(c.file);
        let rc = run_matrix_flag("--require-complete", None, &scene_path)?;
        assert_eq!(rc.status.code(), Some(2), "{}: --require-complete", c.tag);
        let stdout = String::from_utf8_lossy(&rc.stdout);
        assert!(
            stdout.contains("evidence_complete: false"),
            "{}: {stdout}",
            c.tag
        );
        if let Some((ratio, reason)) = c.detail_needle {
            let line = stdout
                .lines()
                .find(|l| l.starts_with("measurement_detail:"))
                .ok_or("missing measurement_detail")?;
            assert!(line.contains(ratio) && line.contains(reason), "{line}");
        }
        let ctrl_dir = unique_tmp(c.tag)?;
        clone_controlled_with_swapped_gt01(&ctrl_dir, &scene_path)?;
        let res = run_record_verify_eval_fail(&ctrl_dir, &scene_path, c);
        let _ = std::fs::remove_dir_all(&ctrl_dir);
        res?;
    }
    Ok(())
}

#[test]
fn cli_v0213_adv13_overlay_link_1to1_fails_high_and_accuracy() -> Res {
    let scene_path = repo_root()?
        .join("goldens/adversarial/adv_13_overlay_link_1to1_contrast_contradiction.scene.json");
    let run = run_matrix_flag("--fail-on", Some("high"), &scene_path)?;
    assert_eq!(run.status.code(), Some(2), "adv13 --fail-on high");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("verdict: High") && stdout.contains("contrast=MeasuredFail"),
        "{stdout}"
    );

    let ctrl_dir = unique_tmp("adv13")?;
    clone_controlled_with_swapped_gt01(&ctrl_dir, &scene_path)?;
    let acc = Command::new(NFRD_BIN)
        .args(["ux-golden", "eval-accuracy", "--dir"])
        .arg(&ctrl_dir)
        .output()?;
    let _ = std::fs::remove_dir_all(&ctrl_dir);
    assert_eq!(acc.status.code(), Some(2), "adv13 eval-accuracy code");
    let acc_out = String::from_utf8_lossy(&acc.stdout);
    assert!(
        acc_out.contains("gt_01_clean_light") && acc_out.contains("MeasuredFail"),
        "{acc_out}"
    );
    Ok(())
}
