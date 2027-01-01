#![cfg(feature = "design-vision")]

use nfrd_core::skills::design::vision::{
    RgbaImage, VisionError, VisualAuditOptions, audit_ux_visual, encode_png_rgba,
};
use serde_json::{Value, json};
use std::error::Error;

type Res = Result<(), Box<dyn Error>>;

fn solid_image(width: u32, height: u32, bg: [u8; 4]) -> RgbaImage {
    let mut pixels = Vec::with_capacity((width * height * 4) as usize);
    for _ in 0..(width * height) {
        pixels.extend_from_slice(&bg);
    }
    RgbaImage {
        width,
        height,
        pixels,
    }
}

fn fill_rect(img: &mut RgbaImage, rect: [u32; 4], rgba: [u8; 4]) {
    let [x0, y0, w, h] = rect;
    let x1 = (x0 + w).min(img.width);
    let y1 = (y0 + h).min(img.height);
    for y in y0..y1 {
        for x in x0..x1 {
            let off = ((y * img.width + x) * 4) as usize;
            img.pixels[off..off + 4].copy_from_slice(&rgba);
        }
    }
}

fn cell(parsed: &Value, rule: &str, col: &str) -> Value {
    parsed["matrix"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["rule"] == rule))
        .map(|row| row["cells"][col].clone())
        .unwrap_or(Value::Null)
}

fn single_box_scene(role: &str, fg: Option<&str>, bg: Option<&str>) -> String {
    let mut node = json!({
        "id": "box",
        "role": role,
        "font_size_px": 16.0,
        "rect": { "x": 60.0, "y": 60.0, "w": 360.0, "h": 200.0 }
    });
    if let (Some(f), Some(b)) = (fg, bg) {
        node["fg"] = json!(f);
        node["bg"] = json!(b);
    }
    json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{ "tier": "desktop", "width": 480.0, "height": 320.0, "nodes": [node] }]
    })
    .to_string()
}

fn gray_box_image() -> RgbaImage {
    let mut img = solid_image(480, 320, [208, 208, 208, 255]);
    fill_rect(&mut img, [80, 80, 320, 160], [184, 184, 184, 255]);
    img
}

#[test]
fn pixel_contrast_p02_median_p98_handles_sparse_typography() -> Res {
    let mut sparse_hi = solid_image(480, 320, [244, 246, 248, 255]);
    fill_rect(&mut sparse_hi, [80, 140, 320, 12], [31, 36, 48, 255]);
    let hi_png = encode_png_rgba(&sparse_hi)?;
    let scene = single_box_scene("text", None, None);
    let opts = VisualAuditOptions {
        hybrid_scene_json: Some(&scene),
        json_output: true,
        ..Default::default()
    };
    let hi_raw = audit_ux_visual(&[("desktop", &hi_png)], opts)?;
    let hi: Value = serde_json::from_str(&hi_raw)?;
    assert_eq!(hi["verdict"], "Clean", "{hi_raw}");
    assert!(
        cell(&hi, "DSN-024", "desktop")
            .as_f64()
            .is_some_and(|v| v >= 0.50),
        "{hi_raw}"
    );

    let mut sparse_lo = solid_image(480, 320, [208, 208, 208, 255]);
    fill_rect(&mut sparse_lo, [80, 140, 320, 12], [184, 184, 184, 255]);
    let lo_png = encode_png_rgba(&sparse_lo)?;
    let lo_raw = audit_ux_visual(&[("desktop", &lo_png)], opts)?;
    let lo: Value = serde_json::from_str(&lo_raw)?;
    assert_eq!(lo["verdict"], "High", "{lo_raw}");
    assert!(
        cell(&lo, "DSN-024", "desktop")
            .as_f64()
            .is_some_and(|v| v < 0.0)
    );
    Ok(())
}

#[test]
fn media_excluded_from_text_contrast() -> Res {
    let media_png = encode_png_rgba(&gray_box_image())?;
    let media_scene = single_box_scene("media", None, None);
    let m_raw = audit_ux_visual(
        &[("desktop", &media_png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&media_scene),
            json_output: true,
            ..Default::default()
        },
    )?;
    let m: Value = serde_json::from_str(&m_raw)?;
    assert!(cell(&m, "DSN-024", "desktop").is_null(), "{m_raw}");

    let shot_raw = audit_ux_visual(
        &[("desktop", &media_png)],
        VisualAuditOptions {
            profile: Some("saas-dashboard"),
            json_output: true,
            ..Default::default()
        },
    )?;
    let shot: Value = serde_json::from_str(&shot_raw)?;
    assert!(cell(&shot, "DSN-024", "desktop").is_null(), "{shot_raw}");
    Ok(())
}

#[test]
fn hybrid_preserves_calm_dom_unless_noisy_halo() -> Res {
    let calm_scene = single_box_scene("text", Some("#18181b"), Some("#f8fafc"));
    let opts = VisualAuditOptions {
        hybrid_scene_json: Some(&calm_scene),
        json_output: true,
        ..Default::default()
    };
    let calm_png = encode_png_rgba(&gray_box_image())?;
    let c_raw = audit_ux_visual(&[("desktop", &calm_png)], opts)?;
    let c: Value = serde_json::from_str(&c_raw)?;
    assert_eq!(c["verdict"], "Clean", "{c_raw}");
    assert_eq!(cell(&c, "DSN-024", "desktop"), json!(1.0));

    let mut noisy = gray_box_image();
    for y in 56..264u32 {
        for x in 56..424u32 {
            let inside = (60..420).contains(&x) && (60..260).contains(&y);
            if !inside && ((x / 4) + (y / 4)) % 2 == 0 {
                fill_rect(&mut noisy, [x, y, 1, 1], [24, 24, 27, 255]);
            }
        }
    }
    let noisy_png = encode_png_rgba(&noisy)?;
    let n_raw = audit_ux_visual(&[("desktop", &noisy_png)], opts)?;
    let n: Value = serde_json::from_str(&n_raw)?;
    assert_eq!(n["verdict"], "High", "{n_raw}");
    assert!(
        cell(&n, "DSN-024", "desktop")
            .as_f64()
            .is_some_and(|v| v < 0.0)
    );
    Ok(())
}

#[test]
fn visual_audit_accepts_custom_matrix_spec_and_rejects_invalid_json() -> Res {
    let mut bw_img = solid_image(200, 200, [229, 231, 235, 255]);
    fill_rect(&mut bw_img, [20, 25, 160, 75], [0, 0, 0, 255]);
    fill_rect(&mut bw_img, [20, 100, 160, 75], [255, 255, 255, 255]);
    let bw_png = encode_png_rgba(&bw_img)?;

    let spec = r#"{"spec_version":1,"id":"team-no-halo","anti_halation":false,"whitespace":[0.05,0.1,0.15,0.9,0.95,1.0],"align_pass":0.75,"align_fail":0.95,"contrast_floor":4.5,"touch_floor":24.0,"balance_pass":0.35}"#;
    let raw = audit_ux_visual(
        &[("desktop", &bw_png)],
        VisualAuditOptions {
            matrix_spec_json: Some(spec),
            json_output: true,
            ..Default::default()
        },
    )?;
    let parsed: Value = serde_json::from_str(&raw)?;
    assert_eq!(parsed["matrix_preset"], "team-no-halo", "{raw}");
    assert_eq!(parsed["verdict"], "Clean", "{raw}");
    assert!(cell(&parsed, "DSN-024", "desktop").is_null(), "{raw}");

    let err = audit_ux_visual(
        &[("desktop", &bw_png)],
        VisualAuditOptions {
            matrix_spec_json: Some("{bad"),
            ..Default::default()
        },
    );
    assert_eq!(err, Err(VisionError::ProfileInvalid));
    Ok(())
}
