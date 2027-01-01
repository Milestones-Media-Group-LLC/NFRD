#![cfg(any(feature = "design", feature = "design-vision"))]

use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Res<Self> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let p =
            std::env::temp_dir().join(format!("nfrd-v026-{tag}-{}-{nanos}", std::process::id()));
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
fn v026_cli_hard_failure_monotone_and_forged_hybrid_rejected() -> Res {
    let bin = env!("CARGO_BIN_EXE_nfrd");
    let tmp = TempDir::new("p0")?;

    // 1. Confirmed 4.3:1 contrast + unrelated animated uncertain element exits 2 (High).
    let scene_p0 = tmp.0.join("monotone.json");
    std::fs::write(
        &scene_p0,
        json!({
            "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
            "viewports": [{
                "tier": "desktop", "width": 1440.0, "height": 900.0,
                "coverage": { "eligible_nodes": 2, "collected_nodes": 2, "truncated": false },
                "nodes": [
                    { "id": "mild", "role": "text", "font_size_px": 16.0, "fg": "#7b7b7b", "bg": "#ffffff", "rect": { "x": 80.0, "y": 100.0, "w": 360.0, "h": 28.0 } },
                    { "id": "anim", "role": "text", "animated": true, "font_size_px": 16.0, "fg": "#777777", "bg": "#ffffff", "rect": { "x": 80.0, "y": 160.0, "w": 360.0, "h": 28.0 } }
                ]
            }]
        })
        .to_string(),
    )?;
    let out_hi = Command::new(bin)
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--fail-on",
            "high",
            "--file",
            scene_p0.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(out_hi.status.code(), Some(2), "{out_hi:?}");
    let txt_hi = String::from_utf8_lossy(&out_hi.stdout);
    assert!(txt_hi.contains("verdict: High"), "{txt_hi}");

    // 2. Forged "source": "hybrid" DOM scene fails --require-complete with unverified_hybrid_source.
    let dom_raw = std::fs::read_to_string(fixture("ux_golden/milestones_viewport.json"))?;
    let mut forged: Value = serde_json::from_str(&dom_raw)?;
    for vp in forged["viewports"].as_array_mut().ok_or("vps")? {
        vp["source"] = json!("hybrid");
    }
    let forged_path = tmp.0.join("forged_hybrid.json");
    std::fs::write(&forged_path, forged.to_string())?;
    let out_hyb = Command::new(bin)
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--require-complete",
            "--file",
            forged_path.to_str().ok_or("f")?,
        ])
        .output()?;
    assert_eq!(out_hyb.status.code(), Some(2), "{out_hyb:?}");
    let txt_hyb = String::from_utf8_lossy(&out_hyb.stdout);
    assert!(
        txt_hyb.contains("verdict: Incomplete")
            && txt_hyb.contains("incomplete_reason: unverified_hybrid_source"),
        "{txt_hyb}"
    );
    Ok(())
}

#[cfg(feature = "design")]
#[test]
fn v026_cli_manifold_locked_baseline_write_pass_and_reject() -> Res {
    let bin = env!("CARGO_BIN_EXE_nfrd");
    let tmp = TempDir::new("mfbase")?;
    let scene = fixture("ux_golden/milestones_viewport.json");
    let baseline = tmp.0.join("curve.baseline.json");

    let wr = Command::new(bin)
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
            "--write-baseline",
            baseline.to_str().ok_or("b")?,
            "--file",
            scene.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(wr.status.code(), Some(0), "{wr:?}");
    let bdoc: Value = serde_json::from_slice(&std::fs::read(&baseline)?)?;
    assert!(bdoc.get("manifold").is_some_and(Value::is_object), "{bdoc}");

    let ok = Command::new(bin)
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--curve",
            "golden-30",
            "--baseline",
            baseline.to_str().ok_or("b")?,
            "--file",
            scene.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    assert!(String::from_utf8_lossy(&ok.stdout).contains("regressed: false"));

    let bad = Command::new(bin)
        .args([
            "--enable",
            "design",
            "run",
            "design.ux-matrix",
            "--preset",
            "editorial-craft",
            "--baseline",
            baseline.to_str().ok_or("b")?,
            "--file",
            scene.to_str().ok_or("s")?,
        ])
        .output()?;
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    let bad_txt = String::from_utf8_lossy(&bad.stdout);
    assert!(bad_txt.contains("manifold mismatch"), "{bad_txt}");
    Ok(())
}

#[cfg(feature = "design-vision")]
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
#[test]
fn v026_ux_collect_4vp_golden30_stub_and_live() -> Res {
    let bin = env!("CARGO_BIN_EXE_nfrd");
    let tmp = TempDir::new("col4vp")?;
    let stub = tmp.0.join("stub4vp.py");
    std::fs::write(&stub, STUB_COLLECTOR_4VP)?;
    let out = Command::new(bin)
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
            "golden-30",
            "--curve",
            "golden-30",
            "--require-complete",
            "--format",
            "json",
        ])
        .output()?;
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let j: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(j["matrix_preset"], "golden-30", "{j}");
    assert_eq!(j["pixel_coverage_status"], "complete", "{j}");
    assert_eq!(j["curve"]["id"], "golden-30", "{j}");
    assert!(
        j["curve"]["config_digest"]
            .as_str()
            .is_some_and(|s| s.len() == 64),
        "{j}"
    );

    if !has_real_playwright_chromium() {
        return Ok(());
    }
    let page = tmp.0.join("ok.html");
    std::fs::write(
        &page,
        "<!doctype html><html><head><meta charset='utf-8'><style>\
body{margin:0;padding:48px;background:#f8fafc;color:#18181b;font-family:system-ui,sans-serif}\
h1{font-size:32px;margin:0 0 16px}p{font-size:16px;max-width:640px;margin:0 0 24px}\
button{min-height:48px;min-width:140px;padding:12px 24px;background:#18181b;color:#f8fafc;border:0;border-radius:6px}\
</style></head><body><main><h1>Golden 30 Live Check</h1><p>Normatively clean four-viewport page for v0.2.6 live collector verification.</p><button type='button'>Start</button></main></body></html>",
    )?;
    let live = Command::new(bin)
        .args([
            "ux-collect",
            "--url",
            page.to_str().ok_or("page")?,
            "--viewports",
            "phone,tablet,desktop,ultrawide",
            "--scope",
            "viewport",
            "--preset",
            "golden-30",
            "--curve",
            "golden-30",
            "--require-complete",
            "--format",
            "json",
        ])
        .output()?;
    assert_eq!(live.status.code(), Some(0), "{live:?}");
    let lj: Value = serde_json::from_slice(&live.stdout)?;
    assert_eq!(lj["coverage_status"], "complete", "{lj}");
    assert_eq!(lj["pixel_coverage_status"], "complete", "{lj}");
    assert_eq!(lj["curve"]["id"], "golden-30", "{lj}");
    assert_eq!(lj["curve"]["normative_status"], "pass", "{lj}");
    Ok(())
}
