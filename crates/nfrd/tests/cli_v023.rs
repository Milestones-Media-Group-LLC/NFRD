use std::error::Error;
#[cfg(feature = "design")]
use std::io::Write;
use std::process::Command;
#[cfg(feature = "design")]
use std::process::{Output, Stdio};

type Res = Result<(), Box<dyn Error>>;
#[cfg(feature = "design-vision")]
struct TempDir(std::path::PathBuf);
#[cfg(feature = "design-vision")]
impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("nfrd-v023-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}
#[cfg(feature = "design-vision")]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
fn v023_binary_version_is_0_2_3_without_dev_suffix() -> Res {
    let out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .arg("--version")
        .output()?;
    assert!(out.status.success(), "{out:?}");
    let txt = String::from_utf8(out.stdout)?;
    assert_eq!(txt.trim(), format!("nfrd {}", env!("CARGO_PKG_VERSION")));
    assert!(!txt.contains("-dev"), "{txt}");
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn ux_collect_help_and_missing_python_or_collector_errors() -> Res {
    let help = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args(["ux-collect", "--help"])
        .output()?;
    assert!(help.status.success(), "{help:?}");

    let bad_py = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-collect",
            "--url",
            "https://example.com",
            "--python",
            "nonexistent-python-xyz",
        ])
        .output()?;
    assert_eq!(bad_py.status.code(), Some(1), "{bad_py:?}");
    let py_err = String::from_utf8_lossy(&bad_py.stderr).to_ascii_lowercase();
    assert!(py_err.contains("python"), "{py_err}");

    let bad_col = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-collect",
            "--url",
            "https://example.com",
            "--collector",
            "/nonexistent/collector.py",
        ])
        .output()?;
    assert_eq!(bad_col.status.code(), Some(1), "{bad_col:?}");
    let col_err = String::from_utf8_lossy(&bad_col.stderr).to_ascii_lowercase();
    assert!(col_err.contains("collect"), "{col_err}");
    Ok(())
}

#[cfg(feature = "design-vision")]
const MOCK_COLLECTOR_OK: &str = r##"import argparse, json, os, struct, zlib
def write_png(path, w, h, rgb):
    raw = b"".join(b"\x00" + bytes(rgb) * w for _ in range(h))
    def ch(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", ihdr) + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b""))
p = argparse.ArgumentParser()
for k in ["--url","--out-scene","--screenshot-dir","--prefix","--profile","--scope","--viewports"]: p.add_argument(k)
p.add_argument("--ignore-https-errors", action="store_true")
a = p.parse_args()
os.makedirs(a.screenshot_dir, exist_ok=True)
vps = []
for tier, w, h in [("phone", 390, 844), ("desktop", 1440, 900)]:
    write_png(os.path.join(a.screenshot_dir, f"{a.prefix}_{tier}.png"), w, h, (244, 246, 248))
    vps.append({"tier": tier, "source": "dom", "width": w, "height": h,
        "coverage": {"eligible_nodes": 1, "collected_nodes": 1, "truncated": False},
        "nodes": [{"id": "hero", "role": "text", "font_size_px": 16, "fg": "#18181b", "bg": "#f8fafc",
            "rect": {"x": round(w*0.15), "y": round(h*0.15), "w": round(w*0.7), "h": round(h*0.7)}}]})
open(a.out_scene, "w").write(json.dumps({"scene_version": 1, "profile": a.profile, "scope": a.scope.replace("-", "_"), "viewports": vps}))
"##;

#[cfg(feature = "design-vision")]
#[test]
fn ux_collect_mock_happy_path_and_playwright_missing_hint() -> Res {
    let tmp = TempDir::new("collect-mock")?;
    let ok_py = tmp.0.join("ok_collector.py");
    let miss_py = tmp.0.join("miss_collector.py");
    std::fs::write(&ok_py, MOCK_COLLECTOR_OK)?;
    std::fs::write(
        &miss_py,
        "import sys\nsys.stderr.write(\"ModuleNotFoundError: No module named 'playwright'\\n\")\nsys.exit(1)\n",
    )?;
    let ok_out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-collect",
            "--url",
            "https://example.com",
            "--collector",
            ok_py.to_str().ok_or("ok_py")?,
            "--fail-on",
            "high",
            "--require-complete",
        ])
        .output()?;
    assert_eq!(ok_out.status.code(), Some(0), "{ok_out:?}");
    let txt = String::from_utf8(ok_out.stdout)?;
    assert!(txt.contains("verdict: Clean"), "{txt}");
    assert!(txt.contains("coverage: complete"), "{txt}");

    let miss_out = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-collect",
            "--url",
            "https://example.com",
            "--collector",
            miss_py.to_str().ok_or("miss_py")?,
        ])
        .output()?;
    assert_eq!(miss_out.status.code(), Some(1), "{miss_out:?}");
    let err = String::from_utf8_lossy(&miss_out.stderr);
    assert!(
        err.contains("pip install playwright && playwright install chromium"),
        "{err}"
    );
    Ok(())
}

#[cfg(feature = "design")]
#[test]
fn cli_preset_and_require_complete_gates() -> Res {
    let ed_phone = r##"{"scene_version":1,"profile":"editorial-longform","viewports":[{"tier":"phone","width":390,"height":844,"coverage":{"eligible_nodes":2,"collected_nodes":2,"truncated":false},"nodes":[{"id":"m","role":"media","rect":{"x":40,"y":120,"w":310,"h":480}},{"id":"b","role":"button","font_size_px":16,"fg":"#18181b","bg":"#f8fafc","rect":{"x":40,"y":650,"w":310,"h":28}}]}]}"##;
    let c_ok = run_stdin(
        &[
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--require-complete",
            "--stdin",
        ],
        ed_phone.as_bytes(),
    )?;
    assert_eq!(c_ok.status.code(), Some(0), "{c_ok:?}");

    let s_hi = run_stdin(
        &[
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "strict-wcag",
            "--fail-on",
            "high",
            "--stdin",
        ],
        ed_phone.as_bytes(),
    )?;
    assert_eq!(s_hi.status.code(), Some(2), "{s_hi:?}");

    let trunc = r##"{"scene_version":1,"profile":"saas-dashboard","viewports":[{"tier":"desktop","width":1440,"height":900,"coverage":{"eligible_nodes":50,"collected_nodes":1,"truncated":true},"nodes":[{"id":"c","role":"text","font_size_px":16,"fg":"#18181b","bg":"#f8fafc","rect":{"x":220,"y":150,"w":1000,"h":600}}]}]}"##;
    let legacy = r##"{"scene_version":1,"profile":"saas-dashboard","viewports":[{"tier":"desktop","width":1440,"height":900,"nodes":[{"id":"c","role":"text","font_size_px":16,"fg":"#18181b","bg":"#f8fafc","rect":{"x":220,"y":150,"w":1000,"h":600}}]}]}"##;
    for payload in [trunc, legacy] {
        let out = run_stdin(
            &[
                "--enable",
                "design",
                "run",
                "design.ux-matrix",
                "--require-complete",
                "--stdin",
            ],
            payload.as_bytes(),
        )?;
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--require-complete"));
    }
    Ok(())
}

#[cfg(feature = "design")]
#[test]
fn cli_require_complete_rejects_scoped_drop() -> Res {
    let scoped = r##"{"scene_version":1,"profile":"saas-dashboard","viewports":[{"tier":"desktop","width":1440,"height":900,"coverage":{"eligible_nodes":2,"collected_nodes":2,"truncated":false},"nodes":[{"id":"top","role":"text","fg":"#18181b","bg":"#f8fafc","rect":{"x":220,"y":150,"w":1000,"h":600}},{"id":"btm","role":"text","fg":"#18181b","bg":"#f8fafc","rect":{"x":220,"y":1100,"w":400,"h":60}}]}]}"##;
    let out = run_stdin(
        &[
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--scope",
            "viewport",
            "--require-complete",
            "--stdin",
        ],
        scoped.as_bytes(),
    )?;
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("WARNING:"), "{stderr}");
    assert!(stderr.contains("--require-complete"), "{stderr}");
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn ux_visual_preset_editorial_and_strict() -> Res {
    use nfrd_core::skills::design::vision::{RgbaImage, encode_png_rgba};
    let tmp = TempDir::new("vis-preset")?;
    let (w, h) = (390u32, 844u32);
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        pixels.extend_from_slice(&[244, 246, 248, 255]);
    }
    let png = tmp.0.join("phone.png");
    let sc = tmp.0.join("scene.json");
    std::fs::write(
        &png,
        encode_png_rgba(&RgbaImage {
            width: w,
            height: h,
            pixels,
        })?,
    )?;
    std::fs::write(
        &sc,
        r##"{"scene_version":1,"profile":"editorial-longform","viewports":[{"tier":"phone","width":390,"height":844,"nodes":[{"id":"m","role":"media","rect":{"x":40,"y":120,"w":310,"h":480}},{"id":"b","role":"button","font_size_px":16,"fg":"#18181b","bg":"#f8fafc","rect":{"x":40,"y":650,"w":310,"h":28}}]}]}"##,
    )?;
    let vp = format!("phone={}", png.display());
    let ok = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-visual",
            "--viewport",
            &vp,
            "--scene",
            sc.to_str().ok_or("sc")?,
            "--preset",
            "editorial-craft",
        ])
        .output()?;
    assert!(ok.status.success(), "{ok:?}");
    assert!(String::from_utf8(ok.stdout)?.contains("verdict: Clean"));

    let hi = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args([
            "ux-visual",
            "--viewport",
            &vp,
            "--scene",
            sc.to_str().ok_or("sc")?,
            "--preset",
            "strict-wcag",
            "--fail-on",
            "high",
        ])
        .output()?;
    assert_eq!(hi.status.code(), Some(2), "{hi:?}");
    Ok(())
}

#[cfg(feature = "package")]
#[test]
fn doctor_text_verbose_json_and_strict_exit_codes() -> Res {
    let base = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .arg("doctor")
        .output()?;
    assert!(base.status.success(), "{base:?}");
    let base_txt = String::from_utf8(base.stdout)?;
    assert!(base_txt.contains("status: healthy"), "{base_txt}");
    assert!(base_txt.contains("Doctor summary"), "{base_txt}");
    assert!(base_txt.contains("[✓] NFRD runtime"), "{base_txt}");

    let verb = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args(["doctor", "-v"])
        .output()?;
    assert!(verb.status.success(), "{verb:?}");
    assert!(String::from_utf8(verb.stdout)?.contains("• "));

    let js = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args(["doctor", "--format", "json"])
        .output()?;
    assert!(js.status.success(), "{js:?}");
    let parsed: serde_json::Value = serde_json::from_slice(&js.stdout)?;
    assert_eq!(parsed["status"], "healthy");
    assert_eq!(parsed["checks"].as_array().map(Vec::len), Some(5));

    let warn = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args(["doctor", "--python", "nonexistent-python-xyz"])
        .output()?;
    assert_eq!(warn.status.code(), Some(0), "{warn:?}");
    let warn_txt = String::from_utf8(warn.stdout)?;
    assert!(
        warn_txt.contains("[!] UX collector toolchain"),
        "{warn_txt}"
    );
    assert!(warn_txt.contains("Fix:"), "{warn_txt}");

    let strict = Command::new(env!("CARGO_BIN_EXE_nfrd"))
        .args(["doctor", "--python", "nonexistent-python-xyz", "--strict"])
        .output()?;
    assert_eq!(strict.status.code(), Some(2), "{strict:?}");
    assert!(String::from_utf8(strict.stdout)?.contains("[!] UX collector toolchain"));
    Ok(())
}
