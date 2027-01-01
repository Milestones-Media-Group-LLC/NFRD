use std::error::Error;
#[cfg(feature = "design")]
use std::fs;
#[cfg(feature = "design")]
use std::io::Write;
#[cfg(feature = "design")]
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(feature = "design")]
use std::process::{Output, Stdio};

type Res = Result<(), Box<dyn Error>>;
#[cfg(feature = "design")]
const GOLDEN_SCENE: &str = r##"{"scene_version":1,"profile":"saas-dashboard","viewports":[{"tier":"desktop","width":1440,"height":900,"coverage":{"eligible_nodes":1,"collected_nodes":1,"truncated":false},"nodes":[{"id":"g","role":"text","font_size_px":16,"fg":"#18181b","bg":"#f8fafc","rect":{"x":220,"y":150,"w":1000,"h":600}}]}]}"##;

#[cfg(feature = "design")]
struct TempDir(PathBuf);

#[cfg(feature = "design")]
impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("nfrd-v021-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "design")]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "design")]
fn run_stdin(args: &[&str], input: &[u8]) -> Result<Output, Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input)?;
    }
    Ok(child.wait_with_output()?)
}

#[test]
fn issue_131_binary_version_is_0_2_1_without_dev_suffix() -> Res {
    let out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .arg("--version")
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let txt = String::from_utf8(out.stdout)?;
    assert_eq!(txt.trim(), format!("nfrd {}", env!("CARGO_PKG_VERSION")));
    assert!(!txt.contains("-dev"), "{txt}");
    Ok(())
}

#[cfg(feature = "design")]
#[test]
fn issue_136_fail_on_exit_codes_for_ux_matrix() -> Res {
    let review = r##"{"scene_version":1,"profile":"product-launch-landing","viewports":[{"tier":"desktop","width":1440,"height":900,"nodes":[{"id":"r","role":"text","font_size_px":16,"fg":"#000000","bg":"#ffffff","rect":{"x":220,"y":150,"w":1000,"h":600}}]}]}"##;
    let high = r##"{"scene_version":1,"profile":"saas-dashboard","viewports":[{"tier":"desktop","width":1440,"height":900,"nodes":[{"id":"h","role":"text","font_size_px":16,"rendered_contrast":2.1,"rect":{"x":220,"y":150,"w":1000,"h":600}}]}]}"##;
    let incomplete = "{bad json";
    for payload in [high, incomplete] {
        let out = run_stdin(
            &["--enable", "design", "run", "design.ux-matrix", "--stdin"],
            payload.as_bytes(),
        )?;
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }
    let matrix = [
        ("high", GOLDEN_SCENE, 0, "verdict: Clean"),
        ("high", review, 0, "verdict: Review"),
        ("high", high, 2, "verdict: High"),
        ("high", incomplete, 2, "verdict: Incomplete"),
        ("review", GOLDEN_SCENE, 0, "verdict: Clean"),
        ("review", review, 2, "verdict: Review"),
        ("review", high, 2, "verdict: High"),
        ("review", incomplete, 2, "verdict: Incomplete"),
        ("incomplete", GOLDEN_SCENE, 0, "verdict: Clean"),
        ("incomplete", review, 0, "verdict: Review"),
        ("incomplete", high, 0, "verdict: High"),
        ("incomplete", incomplete, 2, "verdict: Incomplete"),
    ];
    for (gate, payload, code, expected) in matrix {
        let out = run_stdin(
            &[
                "--enable",
                "design",
                "run",
                "design.ux-matrix",
                "--stdin",
                "--fail-on",
                gate,
            ],
            payload.as_bytes(),
        )?;
        assert_eq!(out.status.code(), Some(code), "{gate}: {out:?}");
        assert!(String::from_utf8(out.stdout)?.contains(expected), "{gate}");
    }
    Ok(())
}

#[cfg(feature = "design")]
#[test]
fn issue_137_calibrate_and_matrix_spec_roundtrip() -> Res {
    let tmp = TempDir::new("matrix-spec")?;
    let gold_path = tmp.path().join("gold.json");
    fs::write(&gold_path, GOLDEN_SCENE)?;

    let cal = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-calibrate",
            "--id",
            "team-gold",
            "--scene",
            gold_path.to_str().ok_or("path")?,
        ])
        .output()?;
    assert!(cal.status.success(), "{cal:?}");
    let spec_path = tmp.path().join("team-gold.json");
    fs::write(&spec_path, &cal.stdout)?;

    let run = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--matrix-spec",
            spec_path.to_str().ok_or("spec")?,
            "--file",
            gold_path.to_str().ok_or("gold")?,
        ])
        .output()?;
    assert!(run.status.success(), "{run:?}");
    let run_txt = String::from_utf8(run.stdout)?;
    assert!(run_txt.contains("matrix_preset: team-gold"), "{run_txt}");
    Ok(())
}

#[cfg(feature = "design")]
#[test]
fn issue_137_matrix_spec_fail_closed_guards() -> Res {
    let tmp = TempDir::new("matrix-guards")?;
    let gold_path = tmp.path().join("gold.json");
    let spec_path = tmp.path().join("spec.json");
    let bad_spec = tmp.path().join("bad.json");
    fs::write(&gold_path, GOLDEN_SCENE)?;
    fs::write(
        &spec_path,
        r#"{"spec_version":1,"id":"team-gold","anti_halation":false,"whitespace":[0.05,0.1,0.15,0.9,0.95,1.0],"align_pass":0.75,"align_fail":0.95,"contrast_floor":4.5,"touch_floor":24.0,"balance_pass":0.35}"#,
    )?;
    fs::write(&bad_spec, "{CANARY_SPEC_CONTENT")?;

    let bad_out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--matrix-spec",
            bad_spec.to_str().ok_or("bad")?,
            "--file",
            gold_path.to_str().ok_or("gold")?,
        ])
        .output()?;
    assert!(!bad_out.status.success(), "{bad_out:?}");
    assert!(!String::from_utf8_lossy(&bad_out.stderr).contains("CANARY_SPEC_CONTENT"));

    let conflict = format!("matrix:material-3\n{GOLDEN_SCENE}");
    let conf_out = run_stdin(
        &[
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--matrix-spec",
            spec_path.to_str().ok_or("spec")?,
            "--stdin",
        ],
        conflict.as_bytes(),
    )?;
    assert!(!conf_out.status.success(), "{conf_out:?}");
    Ok(())
}

#[cfg(all(feature = "design", unix))]
#[test]
fn issue_137_matrix_spec_symlink_rejected() -> Res {
    let tmp = TempDir::new("matrix-symlink")?;
    let gold_path = tmp.path().join("gold.json");
    let spec_path = tmp.path().join("spec.json");
    let link = tmp.path().join("spec-link.json");
    fs::write(&gold_path, GOLDEN_SCENE)?;
    fs::write(
        &spec_path,
        r#"{"spec_version":1,"id":"team-gold","anti_halation":false,"whitespace":[0.05,0.1,0.15,0.9,0.95,1.0],"align_pass":0.75,"align_fail":0.95,"contrast_floor":4.5,"touch_floor":24.0,"balance_pass":0.35}"#,
    )?;
    std::os::unix::fs::symlink(&spec_path, &link)?;
    let link_out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--matrix-spec",
            link.to_str().ok_or("link")?,
            "--file",
            gold_path.to_str().ok_or("gold")?,
        ])
        .output()?;
    assert!(!link_out.status.success(), "{link_out:?}");
    Ok(())
}

#[cfg(feature = "design-vision")]
fn write_box_png(path: &Path, bg: [u8; 4], fg: [u8; 4]) -> Res {
    use nfrd_core::skills::design::vision::{RgbaImage, encode_png_rgba};
    let (w, h) = (320u32, 240u32);
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        pixels.extend_from_slice(&bg);
    }
    for y in 90..150u32 {
        for x in 40..280u32 {
            if !(56..264).contains(&x) || !(102..138).contains(&y) {
                let off = ((y * w + x) * 4) as usize;
                pixels[off..off + 4].copy_from_slice(&fg);
            }
        }
    }
    let bytes = encode_png_rgba(&RgbaImage {
        width: w,
        height: h,
        pixels,
    })?;
    fs::write(path, bytes)?;
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn ux_visual_matrix_spec_and_fail_on_exit_codes() -> Res {
    let tmp = TempDir::new("vis-v021")?;
    let clean_png = tmp.path().join("clean.png");
    let low_png = tmp.path().join("low.png");
    let spec_path = tmp.path().join("spec.json");
    write_box_png(&clean_png, [244, 246, 248, 255], [31, 36, 48, 255])?;
    write_box_png(&low_png, [176, 176, 176, 255], [132, 132, 132, 255])?;
    fs::write(
        &spec_path,
        r#"{"spec_version":1,"id":"team-gold","anti_halation":false,"whitespace":[0.05,0.1,0.15,0.9,0.95,1.0],"align_pass":0.75,"align_fail":0.95,"contrast_floor":4.5,"touch_floor":24.0,"balance_pass":0.35}"#,
    )?;

    let ok_out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-visual",
            "--matrix-spec",
            spec_path.to_str().ok_or("spec")?,
            "--viewport",
            &format!("phone={}", clean_png.display()),
            "--fail-on",
            "high",
        ])
        .output()?;
    assert_eq!(ok_out.status.code(), Some(0), "{ok_out:?}");
    assert!(String::from_utf8(ok_out.stdout)?.contains("matrix_preset: team-gold"));

    let hi_out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-visual",
            "--viewport",
            &format!("phone={}", low_png.display()),
            "--fail-on",
            "high",
        ])
        .output()?;
    assert_eq!(hi_out.status.code(), Some(2), "{hi_out:?}");
    assert!(String::from_utf8(hi_out.stdout)?.contains("verdict: High"));
    Ok(())
}
