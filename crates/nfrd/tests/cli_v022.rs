use std::error::Error;
#[cfg(feature = "design")]
use std::io::Write;
use std::process::Command;
#[cfg(feature = "design")]
use std::process::{Output, Stdio};

type Res = Result<(), Box<dyn Error>>;
#[cfg(feature = "design")]
const BELOW_FOLD_SCENE: &str = r##"{"scene_version":1,"profile":"saas-dashboard","viewports":[{"tier":"desktop","width":1440,"height":900,"nodes":[{"id":"top","role":"text","font_size_px":16,"fg":"#18181b","bg":"#f8fafc","rect":{"x":220,"y":150,"w":1000,"h":600}},{"id":"btm","role":"text","font_size_px":16,"rendered_contrast":2.0,"rect":{"x":220,"y":1100,"w":400,"h":80}}]}]}"##;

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
fn v022_binary_version_is_0_2_2_without_dev_suffix() -> Res {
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
fn issue_140_cli_scope_flag_and_fail_closed_guards() -> Res {
    let vp_out = run_stdin(
        &[
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--scope",
            "viewport",
            "--stdin",
        ],
        BELOW_FOLD_SCENE.as_bytes(),
    )?;
    assert!(vp_out.status.success(), "{vp_out:?}");
    let vp_txt = String::from_utf8(vp_out.stdout)?;
    assert!(vp_txt.contains("scope: viewport"), "{vp_txt}");
    assert!(vp_txt.contains("verdict: Clean"), "{vp_txt}");

    let full_out = run_stdin(
        &[
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--scope",
            "full-document",
            "--stdin",
        ],
        BELOW_FOLD_SCENE.as_bytes(),
    )?;
    assert!(full_out.status.success(), "{full_out:?}");
    let full_txt = String::from_utf8(full_out.stdout)?;
    assert!(!full_txt.contains("scope:"), "{full_txt}");
    assert!(full_txt.contains("verdict: High"), "{full_txt}");

    let dup_scope = format!("scope:viewport\n{BELOW_FOLD_SCENE}");
    let dup_out = run_stdin(
        &[
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--scope",
            "viewport",
            "--stdin",
        ],
        dup_scope.as_bytes(),
    )?;
    assert!(!dup_out.status.success(), "{dup_out:?}");

    let bad_skill = run_stdin(
        &["run", "core.text-metrics", "--scope", "viewport", "--stdin"],
        b"one two",
    )?;
    assert!(!bad_skill.status.success(), "{bad_skill:?}");
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_140_ux_visual_scope_viewport_filters_below_fold() -> Res {
    use nfrd_core::skills::design::vision::{RgbaImage, encode_png_rgba};
    use std::fs;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nfrd-v022-vis-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let (w, h) = (480u32, 320u32);
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        pixels.extend_from_slice(&[244, 246, 248, 255]);
    }
    let png = encode_png_rgba(&RgbaImage {
        width: w,
        height: h,
        pixels,
    })?;
    let png_path = dir.join("desk.png");
    let scene_path = dir.join("scene.json");
    fs::write(&png_path, png)?;
    fs::write(
        &scene_path,
        r##"{"scene_version":1,"profile":"saas-dashboard","viewports":[{"tier":"desktop","width":480,"height":320,"nodes":[{"id":"top","role":"text","font_size_px":16,"fg":"#18181b","bg":"#f8fafc","rect":{"x":60,"y":60,"w":360,"h":200}},{"id":"btm","role":"text","font_size_px":16,"rendered_contrast":2.0,"rect":{"x":60,"y":400,"w":360,"h":60}}]}]}"##,
    )?;

    let out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-visual",
            "--viewport",
            &format!("desktop={}", png_path.display()),
            "--scene",
            scene_path.to_str().ok_or("scene")?,
            "--scope",
            "viewport",
        ])
        .output()?;
    let _ = fs::remove_dir_all(&dir);
    assert!(out.status.success(), "{out:?}");
    let txt = String::from_utf8(out.stdout)?;
    assert!(txt.contains("scope: viewport"), "{txt}");
    assert!(txt.contains("verdict: Clean"), "{txt}");
    Ok(())
}
