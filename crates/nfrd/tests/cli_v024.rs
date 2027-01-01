#[cfg(any(feature = "package", feature = "design", feature = "design-vision"))]
use std::error::Error;
#[cfg(any(feature = "package", feature = "design", feature = "design-vision"))]
use std::path::PathBuf;
#[cfg(any(feature = "package", feature = "design", feature = "design-vision"))]
use std::process::Command;
#[cfg(feature = "design")]
use std::process::Output;

#[cfg(any(feature = "package", feature = "design", feature = "design-vision"))]
type Res = Result<(), Box<dyn Error>>;
#[cfg(feature = "design")]
const OK_SCENE: &str = r##"{"scene_version":1,"profile":"saas-dashboard","scope":"viewport","viewports":[{"tier":"desktop","width":480,"height":320,"coverage":{"eligible_nodes":1,"collected_nodes":1,"truncated":false},"nodes":[{"id":"a","role":"text","fg":"#18181b","bg":"#f8fafc","rect":{"x":60,"y":60,"w":360,"h":200}}]}]}"##;
#[cfg(feature = "design")]
const BAD_SCENE: &str = r##"{"scene_version":1,"profile":"saas-dashboard","scope":"viewport","viewports":[{"tier":"desktop","width":480,"height":320,"coverage":{"eligible_nodes":1,"collected_nodes":1,"truncated":false},"nodes":[{"id":"a","role":"text","rendered_contrast":2.1,"rect":{"x":60,"y":60,"w":360,"h":200}}]}]}"##;
#[cfg(feature = "design-vision")]
const TWO_VP_SCENE: &str = r##"{"scene_version":1,"profile":"saas-dashboard","scope":"viewport","viewports":[{"tier":"desktop","width":480,"height":320,"coverage":{"eligible_nodes":1,"collected_nodes":1,"truncated":false},"nodes":[{"id":"a","role":"text","fg":"#18181b","bg":"#f8fafc","rect":{"x":60,"y":60,"w":360,"h":200}}]},{"tier":"ultrawide","width":480,"height":320,"coverage":{"eligible_nodes":1,"collected_nodes":1,"truncated":false},"nodes":[{"id":"a","role":"text","fg":"#18181b","bg":"#f8fafc","rect":{"x":60,"y":60,"w":360,"h":200}}]}]}"##;

#[cfg(any(feature = "package", feature = "design", feature = "design-vision"))]
struct TempDir(PathBuf);
#[cfg(any(feature = "package", feature = "design", feature = "design-vision"))]
impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let d = std::env::temp_dir().join(format!("nfrd-v024-{tag}-{}-{ns}", std::process::id()));
        std::fs::create_dir_all(&d)?;
        Ok(Self(d))
    }
}
#[cfg(any(feature = "package", feature = "design", feature = "design-vision"))]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "design")]
fn run_nfrd(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args(args)
        .output()?)
}

#[cfg(feature = "design-vision")]
const STUB_COLLECTOR: &str = r##"import argparse, json, os, struct, zlib
def png(path, w, h):
    raw = b"".join(b"\x00" + b"\xf4\xf6\xf8" * w for _ in range(h))
    c = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + c(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + c(b"IDAT", zlib.compress(raw)) + c(b"IEND", b""))
p = argparse.ArgumentParser()
for k in ["--url","--out-scene","--screenshot-dir","--prefix","--profile","--scope","--viewports"]: p.add_argument(k)
p.add_argument("--ignore-https-errors", action="store_true")
a = p.parse_args(); os.makedirs(a.screenshot_dir, exist_ok=True); vps = []
for t, w, h in [("phone", 390, 844), ("desktop", 1440, 900)]:
    png(os.path.join(a.screenshot_dir, f"{a.prefix}_{t}.png"), w, h)
    vps.append({"tier": t, "source": "dom", "width": w, "height": h, "coverage": {"eligible_nodes": 1, "collected_nodes": 1, "truncated": False},
        "nodes": [{"id": "h", "role": "text", "font_size_px": 16, "fg": "#18181b", "bg": "#f8fafc", "rect": {"x": round(w*0.15), "y": round(h*0.15), "w": round(w*0.7), "h": round(h*0.7)}}]})
open(a.out_scene, "w").write(json.dumps({"scene_version": 1, "profile": a.profile, "scope": a.scope.replace("-", "_"), "viewports": vps}))
"##;

#[cfg(feature = "design-vision")]
fn write_solid_png(path: &std::path::Path, w: u32, h: u32) -> Res {
    use nfrd_core::skills::design::vision::{RgbaImage, encode_png_rgba};
    let pixels = [244u8, 246, 248, 255].repeat((w * h) as usize);
    let img = RgbaImage {
        width: w,
        height: h,
        pixels,
    };
    std::fs::write(path, encode_png_rgba(&img)?)?;
    Ok(())
}

#[cfg(feature = "package")]
fn setup_fake_pw(
    root: &std::path::Path,
) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf), Box<dyn Error>> {
    let (col, cr, empty_pw, pp) = (
        root.join("c.py"),
        root.join("cr"),
        root.join("pw"),
        root.join("pp"),
    );
    for d in [
        &empty_pw,
        &root.join("h"),
        &pp.join("playwright"),
        &pp.join("playwright-1.0.dist-info"),
    ] {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&col, "# stub\n")?;
    std::fs::write(&cr, "#!/bin/sh\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cr, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::write(pp.join("playwright/__init__.py"), "")?;
    std::fs::write(pp.join("playwright/sync_api.py"), "")?;
    std::fs::write(
        pp.join("playwright-1.0.dist-info/METADATA"),
        "Name: playwright\nVersion: 1.0\n",
    )?;
    Ok((col, cr, empty_pw, pp))
}

#[cfg(feature = "package")]
#[test]
fn issue_155_doctor_accepts_explicit_and_env_chromium() -> Res {
    let tmp = TempDir::new("doc-chrome")?;
    let (col, cr, empty_pw, pp) = setup_fake_pw(&tmp.0)?;
    let home = tmp.0.join("h");
    for (explicit, needle) in [
        (true, "Chromium ready (explicit)"),
        (false, "Chromium ready (system)"),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nfrd"));
        cmd.args([
            "doctor",
            "--format",
            "json",
            "--collector",
            col.to_str().ok_or("c")?,
        ]);
        if explicit {
            cmd.args(["--browser-executable", cr.to_str().ok_or("cr")?]);
        } else {
            cmd.env("NFRD_CHROMIUM_PATH", &cr);
        }
        let out = cmd
            .env("PLAYWRIGHT_BROWSERS_PATH", &empty_pw)
            .env("HOME", &home)
            .env("PYTHONPATH", &pp)
            .output()?;
        let exp_issues = usize::from(!cfg!(feature = "design-vision"));
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(doc["issues_found"], serde_json::json!(exp_issues), "{doc}");
        assert_eq!(doc["checks"][4]["state"], "ok", "{doc}");
        assert!(
            doc["checks"][4]["summary"]
                .as_str()
                .is_some_and(|s| s.contains(needle)),
            "{doc}"
        );
    }
    let strict_out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "doctor",
            "--format",
            "json",
            "--strict",
            "--collector",
            col.to_str().ok_or("c")?,
            "--browser-executable",
            cr.to_str().ok_or("cr")?,
        ])
        .env("PLAYWRIGHT_BROWSERS_PATH", &empty_pw)
        .env("HOME", &home)
        .env("PYTHONPATH", &pp)
        .output()?;
    assert_eq!(strict_out.status.code(), Some(2), "{strict_out:?}");
    let sdoc: serde_json::Value = serde_json::from_slice(&strict_out.stdout)?;
    assert_eq!(sdoc["checks"][4]["state"], "warn", "{sdoc}");
    assert_eq!(
        sdoc["checks"][4]["summary"], "Chromium launch failed",
        "{sdoc}"
    );
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_156_ux_collect_forwards_preset_profile_and_effective_bands() -> Res {
    let tmp = TempDir::new("preset-prof")?;
    let col = tmp.0.join("stub.py");
    std::fs::write(&col, STUB_COLLECTOR)?;
    let out = run_nfrd(&[
        "ux-collect",
        "--url",
        "https://example.com",
        "--collector",
        col.to_str().ok_or("c")?,
        "--preset",
        "editorial-craft",
    ])?;
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let txt = String::from_utf8(out.stdout)?;
    assert!(
        txt.contains("profile: editorial-longform")
            && txt.contains("effective_bands: preset editorial-craft ("),
        "{txt}"
    );
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_158_159_ux_visual_scope_escalation_and_partial_hybrid() -> Res {
    let tmp = TempDir::new("esc-part")?;
    let (png, sc1, sc2) = (
        tmp.0.join("d.png"),
        tmp.0.join("s1.json"),
        tmp.0.join("s2.json"),
    );
    write_solid_png(&png, 480, 320)?;
    std::fs::write(&sc1, OK_SCENE)?;
    std::fs::write(&sc2, TWO_VP_SCENE)?;
    let vp = format!("desktop={}", png.display());
    let esc = run_nfrd(&[
        "ux-visual",
        "--scene",
        sc1.to_str().ok_or("s1")?,
        "--viewport",
        &vp,
        "--scope",
        "full-document",
        "--require-complete",
        "--format",
        "json",
    ])?;
    assert_eq!(esc.status.code(), Some(2), "{esc:?}");
    let ej: serde_json::Value = serde_json::from_slice(&esc.stdout)?;
    assert!(
        ej["coverage_status"] == "insufficient_scope"
            && ej["collected_scope"] == "viewport"
            && ej["scope"] == "full_document"
    );
    assert!(
        ej["coverage_warning"]
            .as_str()
            .is_some_and(|s| s.starts_with("SCOPE ESCALATION:"))
    );
    let part = run_nfrd(&[
        "ux-visual",
        "--scene",
        sc2.to_str().ok_or("s2")?,
        "--viewport",
        &vp,
        "--require-complete",
        "--format",
        "json",
    ])?;
    assert_eq!(part.status.code(), Some(2), "{part:?}");
    let pj: serde_json::Value = serde_json::from_slice(&part.stdout)?;
    assert!(
        pj["dom_coverage_status"] == "complete"
            && pj["pixel_coverage_status"] == "partial"
            && pj["coverage_status"] == "partial"
    );
    assert!(
        pj["coverage_warning"]
            .as_str()
            .is_some_and(|s| s.contains("PARTIAL HYBRID EVIDENCE"))
    );
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_162_ux_visual_baseline_hooks() -> Res {
    let tmp = TempDir::new("base-vis")?;
    let (png, ok_sc, bad_sc, base) = (
        tmp.0.join("d.png"),
        tmp.0.join("ok.json"),
        tmp.0.join("bad.json"),
        tmp.0.join("b.json"),
    );
    write_solid_png(&png, 480, 320)?;
    std::fs::write(&ok_sc, OK_SCENE)?;
    std::fs::write(&bad_sc, BAD_SCENE)?;
    let (vp, os, bs, bl) = (
        format!("desktop={}", png.display()),
        ok_sc.to_str().ok_or("o")?,
        bad_sc.to_str().ok_or("b")?,
        base.to_str().ok_or("bl")?,
    );
    let wr = run_nfrd(&[
        "ux-visual",
        "--scene",
        os,
        "--viewport",
        &vp,
        "--write-baseline",
        bl,
        "--format",
        "json",
    ])?;
    assert_eq!(wr.status.code(), Some(0), "{wr:?}");
    let same = run_nfrd(&[
        "ux-visual",
        "--scene",
        os,
        "--viewport",
        &vp,
        "--baseline",
        bl,
        "--format",
        "json",
    ])?;
    assert_eq!(same.status.code(), Some(0), "{same:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&same.stdout)?["baseline_diff"]["regressed"],
        serde_json::json!(false)
    );
    let reg = run_nfrd(&[
        "ux-visual",
        "--scene",
        bs,
        "--viewport",
        &vp,
        "--baseline",
        bl,
    ])?;
    assert_eq!(reg.status.code(), Some(2), "{reg:?}");
    assert!(String::from_utf8(reg.stdout)?.contains("regressed: true"));
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_162_ux_collect_baseline_hooks() -> Res {
    let tmp = TempDir::new("base-col")?;
    let (col, base) = (tmp.0.join("s.py"), tmp.0.join("cb.json"));
    std::fs::write(&col, STUB_COLLECTOR)?;
    let (cs, cbs) = (col.to_str().ok_or("c")?, base.to_str().ok_or("cb")?);
    let wr = run_nfrd(&[
        "ux-collect",
        "--url",
        "https://example.com",
        "--collector",
        cs,
        "--write-baseline",
        cbs,
    ])?;
    assert_eq!(wr.status.code(), Some(0), "{wr:?}");
    let ok = run_nfrd(&[
        "ux-collect",
        "--url",
        "https://example.com",
        "--collector",
        cs,
        "--baseline",
        cbs,
    ])?;
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    Ok(())
}

#[cfg(feature = "design")]
fn write_report(path: &std::path::Path, scene: &str) -> Res {
    let input = format!("format:json\n{scene}");
    let out = run_nfrd(&[
        "--enable",
        "design",
        "run",
        "design.ux-matrix",
        "--input",
        &input,
    ])?;
    assert!(out.status.success(), "{out:?}");
    std::fs::write(path, out.stdout)?;
    Ok(())
}

#[cfg(feature = "design")]
#[test]
fn issue_162_ux_baseline_record_and_diff_cli() -> Res {
    let tmp = TempDir::new("base-sub")?;
    let (ok_r, bad_r, base) = (
        tmp.0.join("ok.json"),
        tmp.0.join("bad.json"),
        tmp.0.join("b.json"),
    );
    write_report(&ok_r, OK_SCENE)?;
    write_report(&bad_r, BAD_SCENE)?;
    let (os, bs, bl) = (
        ok_r.to_str().ok_or("o")?,
        bad_r.to_str().ok_or("b")?,
        base.to_str().ok_or("bl")?,
    );
    assert_eq!(
        run_nfrd(&["ux-baseline", "record", "--report", os, "--out", bl])?
            .status
            .code(),
        Some(0)
    );
    let same = run_nfrd(&[
        "ux-baseline",
        "diff",
        "--baseline",
        bl,
        "--current",
        os,
        "--format",
        "json",
    ])?;
    assert_eq!(same.status.code(), Some(0), "{same:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&same.stdout)?["regressed"],
        serde_json::json!(false)
    );
    let diff = run_nfrd(&[
        "ux-baseline",
        "diff",
        "--baseline",
        bl,
        "--current",
        bs,
        "--format",
        "json",
    ])?;
    assert_eq!(diff.status.code(), Some(2), "{diff:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&diff.stdout)?["regressed"],
        serde_json::json!(true)
    );
    Ok(())
}
