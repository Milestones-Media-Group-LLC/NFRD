#![cfg(all(feature = "design", feature = "package"))]

use nfrd_core::hash::sha256_hex;
use nfrd_core::skills::design::{compute_ground_truth_provenance_sha256, parse_ground_truth_suite};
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
    let dir = std::env::temp_dir().join(format!("nfrd-v0212-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_require_complete(scene: &Path) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    Ok(Command::new(NFRD_BIN)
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
        .arg(scene)
        .output()?)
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
    let gt_raw = std::fs::read_to_string(src.join("controlled/ground_truth.json"))?;
    let mut suite = parse_ground_truth_suite(&gt_raw)?;
    for c in &mut suite.cases {
        if c.slug == "gt_01_clean_light" {
            c.scene_sha256 = Some(rep_sha.clone());
        }
    }
    let new_labels_sha = compute_ground_truth_provenance_sha256(&suite)?;
    suite.provenance.as_mut().ok_or("provenance")?.labels_sha256 = new_labels_sha;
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

fn build_3vp_controlled_dir(dst_root: &Path, adv10_path: &Path) -> Res {
    let src = repo_root()?.join("goldens");
    std::fs::create_dir_all(dst_root.join("controlled/html"))?;
    let html_src = src.join("controlled/html/gt_01_clean_light.html");
    std::fs::copy(
        &html_src,
        dst_root.join("controlled/html/gt_01_clean_light.html"),
    )?;
    let html_sha = sha256_hex(
        std::fs::read_to_string(&html_src)?
            .replace("\r\n", "\n")
            .as_bytes(),
    );
    let sc_raw = std::fs::read_to_string(adv10_path)?.replace("\r\n", "\n");
    let sc_sha = sha256_hex(sc_raw.as_bytes());
    let bl_raw = std::fs::read_to_string(src.join("controlled/gt_01_clean_light.baseline.json"))?
        .replace("\r\n", "\n");
    let bl_sha = sha256_hex(bl_raw.as_bytes());
    std::fs::write(
        dst_root.join("controlled/gt_01_clean_light.scene.json"),
        &sc_raw,
    )?;
    std::fs::write(
        dst_root.join("controlled/gt_01_clean_light.baseline.json"),
        &bl_raw,
    )?;
    let header = "slug\tsplit\tsurface\ttags\turl\tcaptured_at\tpreset\tscene_file\tbaseline_file\tscene_sha256\tbaseline_sha256";
    let row = format!(
        "gt_01_clean_light\tcontrolled\tcontrolled\tcontrolled,wcag-2-2-aa\tcontrolled:gt_01_clean_light\t2027-01-01\twcag-2.2-aa\tcontrolled/gt_01_clean_light.scene.json\tcontrolled/gt_01_clean_light.baseline.json\t{sc_sha}\t{bl_sha}"
    );
    std::fs::write(dst_root.join("MANIFEST.tsv"), format!("{header}\n{row}\n"))?;
    let mut suite = parse_ground_truth_suite(&std::fs::read_to_string(
        src.join("controlled/ground_truth.json"),
    )?)?;
    suite.cases.retain(|c| c.slug == "gt_01_clean_light");
    suite.cases[0].html_sha256 = Some(html_sha);
    suite.cases[0].scene_sha256 = Some(sc_sha);
    let prov = suite.provenance.as_mut().ok_or("provenance")?;
    prov.viewports = vec!["phone".into(), "tablet".into(), "desktop".into()];
    prov.viewport_specs.insert(
        "tablet".into(),
        nfrd_core::skills::design::ViewportCaptureSpec {
            width: 768,
            height: 1024,
            source: "dom".into(),
        },
    );
    let new_sha = compute_ground_truth_provenance_sha256(&suite)?;
    suite.provenance.as_mut().ok_or("provenance")?.labels_sha256 = new_sha;
    std::fs::write(
        dst_root.join("controlled/ground_truth.json"),
        serde_json::to_string_pretty(&suite)? + "\n",
    )?;
    Ok(())
}

struct AdvCase {
    tag: &'static str,
    file: &'static str,
    expect_req_complete_fail: bool,
    use_3vp: bool,
    expected_reason: &'static str,
    expected_verify_verdict: &'static str,
}

fn assert_verify_and_eval_fail(ctrl_dir: &Path, c: &AdvCase) -> Res {
    let ver = Command::new(NFRD_BIN)
        .args(["ux-golden", "verify", "--dir"])
        .arg(ctrl_dir)
        .output()?;
    assert_eq!(ver.status.code(), Some(2), "{}: verify exit code", c.tag);
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_out.contains(c.expected_verify_verdict) && ver_out.contains(c.expected_reason),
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

fn assert_adversarial_case(adv_dir: &Path, c: &AdvCase) -> Res {
    let scene_path = adv_dir.join(c.file);
    if c.expect_req_complete_fail {
        let rc = run_require_complete(&scene_path)?;
        assert_eq!(rc.status.code(), Some(2), "{}: --require-complete", c.tag);
        let stdout = String::from_utf8_lossy(&rc.stdout);
        assert!(
            stdout.contains("evidence_complete: false"),
            "{}: {stdout}",
            c.tag
        );
        assert!(
            !stdout.contains("measurement_status: complete"),
            "{}: {stdout}",
            c.tag
        );
    }
    let ctrl_dir = unique_tmp(c.tag)?;
    if c.use_3vp {
        build_3vp_controlled_dir(&ctrl_dir, &scene_path)?;
    } else {
        clone_controlled_with_swapped_gt01(&ctrl_dir, &scene_path)?;
    }
    let rec = Command::new(NFRD_BIN)
        .args(["ux-golden", "record", "--dir"])
        .arg(&ctrl_dir)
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
        .arg(&scene_path)
        .output()?;
    assert!(!rec.status.success(), "{}: record succeeded", c.tag);
    let rec_err = String::from_utf8_lossy(&rec.stderr);
    assert!(rec_err.contains(c.expected_reason), "{}: {rec_err}", c.tag);
    assert_verify_and_eval_fail(&ctrl_dir, c)?;
    let _ = std::fs::remove_dir_all(&ctrl_dir);
    Ok(())
}

#[test]
fn cli_v0212_all_five_adversarial_variations_fail_closed_across_all_gates() -> Res {
    let adv_dir = repo_root()?.join("goldens/adversarial");
    let cases = [
        AdvCase {
            tag: "adv07",
            file: "adv_07_animated_uncertain_contrast.scene.json",
            expect_req_complete_fail: true,
            use_3vp: false,
            expected_reason: "uncertain_contrast_evidence",
            expected_verify_verdict: "IncompleteEvidence",
        },
        AdvCase {
            tag: "adv08",
            file: "adv_08_translucent_uncertain_contrast.scene.json",
            expect_req_complete_fail: true,
            use_3vp: false,
            expected_reason: "uncertain_contrast_evidence",
            expected_verify_verdict: "IncompleteEvidence",
        },
        AdvCase {
            tag: "adv09",
            file: "adv_09_unmeasured_nontext_interactive_control.scene.json",
            expect_req_complete_fail: true,
            use_3vp: false,
            expected_reason: "partial_contrast_evidence",
            expected_verify_verdict: "IncompleteEvidence",
        },
        AdvCase {
            tag: "adv10",
            file: "adv_10_tablet_masks_missing_phone_evidence.scene.json",
            expect_req_complete_fail: true,
            use_3vp: true,
            expected_reason: "insufficient_interactive_evidence",
            expected_verify_verdict: "IncompleteEvidence",
        },
        AdvCase {
            tag: "adv11",
            file: "adv_11_missing_declared_desktop_viewport.scene.json",
            expect_req_complete_fail: false,
            use_3vp: false,
            expected_reason: "declared_viewports_mismatch",
            expected_verify_verdict: "ProvenanceMismatch",
        },
    ];
    for c in &cases {
        assert_adversarial_case(&adv_dir, c)?;
    }
    Ok(())
}
