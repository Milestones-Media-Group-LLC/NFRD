#![cfg(any(feature = "design", feature = "package", feature = "design-vision"))]

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Res<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let p =
            std::env::temp_dir().join(format!("nfrd-v025-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&p)?;
        Ok(Self(p))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../nfrd-core/tests/fixtures")
        .join(rel)
}

#[cfg(feature = "design")]
#[test]
fn v025_cli_help_baseline_curve_and_profile_override() -> Res {
    let bin = env!("CARGO_BIN_EXE_nfrd");
    let h_base = Command::new(bin).args(["ux-baseline", "--help"]).output()?;
    let h_base_txt = String::from_utf8_lossy(&h_base.stdout);
    assert!(
        h_base_txt.contains("0.05") && h_base_txt.contains("Exit codes:"),
        "{h_base_txt}"
    );

    #[cfg(feature = "design-vision")]
    {
        let h_col = Command::new(bin).args(["ux-collect", "--help"]).output()?;
        let h_col_txt = String::from_utf8_lossy(&h_col.stdout);
        assert!(
            h_col_txt.contains("0.05") && h_col_txt.contains("--write-baseline"),
            "{h_col_txt}"
        );
    }

    let scene = fixture("ux_golden/milestones_viewport.json");
    let base = fixture("ux_golden/milestones_viewport.baseline.json");
    let run_out = Command::new(bin)
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--require-complete",
            "--baseline",
            base.to_str().ok_or("b")?,
            "--file",
            scene.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(run_out.status.code(), Some(0), "{run_out:?}");
    let txt = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        txt.contains(
            "profile_override: preset editorial-craft overrides profile editorial-longform"
        ),
        "{txt}"
    );
    assert!(txt.contains("regressed: false"), "{txt}");

    // Adding --curve golden-30 against a baseline recorded without a manifold must fail symmetrically.
    let curve_mismatch = Command::new(bin)
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--curve",
            "golden-30",
            "--require-complete",
            "--baseline",
            base.to_str().ok_or("b")?,
            "--file",
            scene.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(curve_mismatch.status.code(), Some(2), "{curve_mismatch:?}");
    let curve_txt = String::from_utf8_lossy(&curve_mismatch.stdout);
    assert!(curve_txt.contains("curve_id: golden-30"), "{curve_txt}");
    assert!(curve_txt.contains("manifold mismatch:"), "{curve_txt}");
    assert!(curve_txt.contains("migration_hint:"), "{curve_txt}");

    let tmp = TempDir::new("manifold-rt")?;
    let cal = Command::new(bin)
        .args([
            "ux-calibrate",
            "--id",
            "test-curve",
            "--manifold",
            "--scene",
            scene.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(cal.status.code(), Some(0), "{cal:?}");
    let mf = tmp.0.join("m.json");
    std::fs::write(&mf, &cal.stdout)?;
    let custom = Command::new(bin)
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--curve-file",
            mf.to_str().ok_or("m")?,
            "--file",
            scene.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(custom.status.code(), Some(0), "{custom:?}");
    assert!(String::from_utf8_lossy(&custom.stdout).contains("curve_id: test-curve"));
    Ok(())
}

#[cfg(any(feature = "package", feature = "design-vision"))]
fn has_real_playwright_chromium() -> bool {
    const CHECK: &str = "\
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    b.close()";
    ["python3", "python"].iter().any(|py| {
        Command::new(py)
            .args(["-c", CHECK])
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

#[cfg(feature = "package")]
const FAKE_SYNC_API: &str = r##"import sys
class _Browser:
    def close(self):
        pass
class _Chromium:
    def launch(self, **kw):
        exe = kw.get("executable_path", "")
        if "broken" in exe:
            sys.stderr.write(
                "Traceback (most recent call last):\n"
                '  File "fake.py", line 1, in launch\n'
                "error while loading shared libraries: libnss3.so (exit 127)\n"
            )
            raise RuntimeError("launch failed")
        return _Browser()
class _Playwright:
    chromium = _Chromium()
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
def sync_playwright():
    return _Playwright()
"##;

#[cfg(feature = "package")]
fn setup_fake_pw(root: &std::path::Path) -> Res<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf)> {
    let (col, bad_cr, ok_cr, empty_pw, pp) = (
        root.join("c.py"),
        root.join("broken-chrome"),
        root.join("working-chrome"),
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
    std::fs::write(&bad_cr, "#!/bin/sh\nexit 127\n")?;
    std::fs::write(&ok_cr, "#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [&bad_cr, &ok_cr] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    std::fs::write(pp.join("playwright/__init__.py"), "")?;
    std::fs::write(pp.join("playwright/sync_api.py"), FAKE_SYNC_API)?;
    std::fs::write(
        pp.join("playwright-1.0.dist-info/METADATA"),
        "Name: playwright\nVersion: 1.0\n",
    )?;
    Ok((col, bad_cr, ok_cr, empty_pw, pp))
}

#[cfg(feature = "package")]
#[test]
fn v025_doctor_strict_preserves_launch_error_and_passes_real_chromium() -> Res {
    let bin = env!("CARGO_BIN_EXE_nfrd");
    let tmp = TempDir::new("strict-doc")?;
    let (col, bad_cr, ok_cr, empty_pw, pp) = setup_fake_pw(&tmp.0)?;
    let home = tmp.0.join("h");

    let bad = Command::new(bin)
        .args([
            "doctor",
            "--strict",
            "--format",
            "json",
            "--collector",
            col.to_str().ok_or("c")?,
            "--browser-executable",
            bad_cr.to_str().ok_or("b")?,
        ])
        .env("PLAYWRIGHT_BROWSERS_PATH", &empty_pw)
        .env("HOME", &home)
        .env("PYTHONPATH", &pp)
        .output()?;
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    let bad_doc: serde_json::Value = serde_json::from_slice(&bad.stdout)?;
    assert_eq!(bad_doc["checks"][4]["state"], "warn", "{bad_doc}");
    assert_eq!(
        bad_doc["checks"][4]["summary"], "Chromium launch failed",
        "{bad_doc}"
    );
    let det = bad_doc["checks"][4]["details"].to_string();
    assert!(det.contains("libnss3.so"), "{det}");

    let ok = Command::new(bin)
        .args([
            "doctor",
            "--strict",
            "--format",
            "json",
            "--collector",
            col.to_str().ok_or("c")?,
            "--browser-executable",
            ok_cr.to_str().ok_or("o")?,
        ])
        .env("PLAYWRIGHT_BROWSERS_PATH", &empty_pw)
        .env("HOME", &home)
        .env("PYTHONPATH", &pp)
        .output()?;
    let exp_issues = usize::from(!cfg!(feature = "design-vision"));
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    let ok_doc: serde_json::Value = serde_json::from_slice(&ok.stdout)?;
    assert_eq!(
        ok_doc["issues_found"],
        serde_json::json!(exp_issues),
        "{ok_doc}"
    );
    assert!(
        ok_doc["checks"][4]["details"]
            .to_string()
            .contains("Chromium launch probe: passed"),
        "{ok_doc}"
    );

    if has_real_playwright_chromium() {
        let real = Command::new(bin)
            .args(["doctor", "--strict", "--format", "json"])
            .output()?;
        assert_eq!(real.status.code(), Some(0), "{real:?}");
        let real_doc: serde_json::Value = serde_json::from_slice(&real.stdout)?;
        assert!(
            real_doc["checks"][4]["details"]
                .to_string()
                .contains("Chromium launch probe: passed"),
            "{real_doc}"
        );
    }
    Ok(())
}

#[cfg(feature = "design-vision")]
const STUB_COLLECTOR_4VP: &str = r##"import argparse, json, os, struct, zlib
def png(path, w, h):
    raw = b"".join(b"\x00" + b"\xf4\xf6\xf8" * w for _ in range(h))
    c = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    data = b"\x89PNG\r\n\x1a\n" + c(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + c(b"IDAT", zlib.compress(raw, 1)) + c(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(data)
p = argparse.ArgumentParser()
for k in ["--url", "--out-scene", "--screenshot-dir", "--prefix", "--profile", "--scope", "--viewports"]:
    p.add_argument(k)
p.add_argument("--ignore-https-errors", action="store_true")
a, _ = p.parse_known_args()
os.makedirs(a.screenshot_dir, exist_ok=True)
vps = []
for t, w, h in [("phone", 390, 844), ("tablet", 768, 1024), ("desktop", 1440, 900), ("ultrawide", 1920, 1080)]:
    png(os.path.join(a.screenshot_dir, f"{a.prefix}_{t}.png"), w, h)
    vps.append({
        "tier": t, "source": "dom", "width": w, "height": h,
        "coverage": {"eligible_nodes": 1, "collected_nodes": 1, "truncated": False},
        "pixel_capture": {"width": w, "height": h, "dpr": 1.0, "full_page": False},
        "nodes": [{"id": "hero", "role": "text", "font_size_px": 16, "fg": "#18181b", "bg": "#f8fafc",
            "rect": {"x": round(w * 0.15), "y": round(h * 0.15), "w": round(w * 0.7), "h": round(h * 0.7)}}]
    })
with open(a.out_scene, "w", encoding="utf-8") as f:
    json.dump({"scene_version": 1, "profile": a.profile, "scope": a.scope.replace("-", "_"), "viewports": vps}, f)
"##;

#[cfg(feature = "design-vision")]
fn assert_clean_4vp_hybrid(ok_j: &serde_json::Value) {
    assert_eq!(ok_j["verdict"], "Clean", "{ok_j}");
    assert_eq!(ok_j["coverage_status"], "complete", "{ok_j}");
    assert_eq!(ok_j["pixel_coverage_status"], "complete", "{ok_j}");
    assert_eq!(
        ok_j["curve"]["hard_gate_passed"],
        serde_json::json!(true),
        "{ok_j}"
    );
    assert_eq!(ok_j["coverage"].as_array().map(Vec::len), Some(4), "{ok_j}");
    assert!(
        ok_j["coverage"]
            .as_array()
            .is_some_and(|arr| arr.iter().all(|c| c["evidence_mode"] == "hybrid")),
        "{ok_j}"
    );
}

#[cfg(feature = "design-vision")]
#[test]
fn v025_native_playwright_4vp_clean_and_broken_fixtures() -> Res {
    let bin = env!("CARGO_BIN_EXE_nfrd");
    let tmp = TempDir::new("pw4vp")?;
    let stub = tmp.0.join("stub4vp.py");
    std::fs::write(&stub, STUB_COLLECTOR_4VP)?;
    let stub_out = Command::new(bin)
        .args([
            "ux-collect",
            "--url",
            "https://example.com",
            "--collector",
            stub.to_str().ok_or("stub")?,
            "--viewports",
            "phone,tablet,desktop,ultrawide",
            "--scope",
            "viewport",
            "--preset",
            "editorial-craft",
            "--curve",
            "golden-30",
            "--require-complete",
            "--format",
            "json",
        ])
        .output()?;
    assert_eq!(
        stub_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&stub_out.stdout),
        String::from_utf8_lossy(&stub_out.stderr)
    );
    assert_clean_4vp_hybrid(&serde_json::from_slice(&stub_out.stdout)?);

    if !has_real_playwright_chromium() {
        return Ok(());
    }

    let clean_html = tmp.0.join("clean.html");
    std::fs::write(
        &clean_html,
        "<!doctype html><html><head><meta charset='utf-8'><style>\
*{box-sizing:border-box}\
body{margin:0;padding:6vh 8vw;background:#09090b;color:#f4f4f5;font-family:system-ui,sans-serif}\
main{background:#18181b;padding:24px;border-radius:12px}\
h1{font-size:36px;line-height:1.2;margin:0 0 12px;color:#f4f4f5}\
.lead{font-size:16px;line-height:1.6;margin:0 0 36px;min-height:12vh;color:#e4e4e7}\
.cols{display:grid;grid-template-columns:1fr 1fr;gap:24px;margin:0 0 24px}\
.panel{margin:0;min-height:30vh;padding:20px;border-radius:8px;background:#27272a;color:#f4f4f5;font-size:16px;line-height:1.5}\
.callout{margin:0;min-height:30vh;padding:20px;border-radius:8px;background:#f8fafc;color:rgba(0,0,0,0.8);font-size:16px;line-height:1.5}\
button{min-height:48px;min-width:160px;padding:12px 24px;font-size:16px;background:#e4e4e7;color:#18181b;border:0;border-radius:8px}\
</style></head><body><main><h1>Editorial Craft Verification</h1><p class='lead'>Responsive four-viewport dark surface with measured whitespace and clear heading proximity.</p><div class='cols'><p class='panel'>Left column dark surface balancing visual weight across every viewport tier.</p><p class='callout'>High contrast alpha ink over off-white surface with clear readability.</p></div><button type='button'>Continue</button></main></body></html>",
    )?;
    let ok = Command::new(bin)
        .args([
            "ux-collect",
            "--url",
            clean_html.to_str().ok_or("c")?,
            "--viewports",
            "phone,tablet,desktop,ultrawide",
            "--scope",
            "viewport",
            "--preset",
            "editorial-craft",
            "--curve",
            "golden-30",
            "--require-complete",
            "--format",
            "json",
        ])
        .output()?;
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_clean_4vp_hybrid(&serde_json::from_slice(&ok.stdout)?);

    let broken_html = tmp.0.join("broken.html");
    std::fs::write(
        &broken_html,
        "<!doctype html><html><head><meta charset='utf-8'><style>\
body{margin:0;background:#ffffff;font-family:system-ui,sans-serif;padding:24px}\
p{color:#b0b0b0;background:#ffffff;font-size:16px}\
.wrap{position:relative;height:80px}\
button{position:absolute;top:0;left:0;width:160px;height:48px}\
</style></head><body><main><p>Low contrast failure copy.</p><div class='wrap'><button id='a'>One</button><button id='b'>Two</button></div></main></body></html>",
    )?;
    let bad = Command::new(bin)
        .args([
            "ux-collect",
            "--url",
            broken_html.to_str().ok_or("b")?,
            "--viewports",
            "phone,tablet,desktop,ultrawide",
            "--scope",
            "viewport",
            "--preset",
            "editorial-craft",
            "--curve",
            "golden-30",
            "--fail-on",
            "high",
            "--format",
            "json",
        ])
        .output()?;
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    let bad_j: serde_json::Value = serde_json::from_slice(&bad.stdout)?;
    assert_eq!(bad_j["verdict"], "High", "{bad_j}");
    assert_eq!(
        bad_j["curve"]["hard_gate_passed"],
        serde_json::json!(false),
        "{bad_j}"
    );
    Ok(())
}
