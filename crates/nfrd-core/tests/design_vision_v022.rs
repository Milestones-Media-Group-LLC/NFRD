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

#[test]
fn issue_141_fold_straddling_caption_preserves_css_contrast() -> Res {
    let mut img = solid_image(768, 1024, [244, 246, 248, 255]);
    fill_rect(&mut img, [84, 592, 600, 420], [18, 22, 30, 255]);
    let png = encode_png_rgba(&img)?;
    let scene = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [{
            "tier": "tablet", "width": 768.0, "height": 1024.0,
            "nodes": [
                { "id": "photo", "role": "media", "rect": { "x": 84.0, "y": 592.0, "w": 600.0, "h": 420.0 } },
                { "id": "cap", "role": "text", "font_size_px": 14.0, "fg": "#55657a", "bg": "#ffffff", "rect": { "x": 84.0, "y": 1012.0, "w": 600.0, "h": 32.0 } }
            ]
        }]
    })
    .to_string();

    let raw = audit_ux_visual(
        &[("tablet", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )?;
    let parsed: Value = serde_json::from_str(&raw)?;
    assert_eq!(parsed["verdict"], "Clean", "{raw}");
    assert!(
        cell(&parsed, "DSN-024", "tablet")
            .as_f64()
            .is_some_and(|v| v >= 0.0),
        "{raw}"
    );
    Ok(())
}

#[test]
fn issue_141_per_side_halo_median_ignores_single_edge_photo_border() -> Res {
    let mut calm = solid_image(768, 1024, [244, 246, 248, 255]);
    fill_rect(&mut calm, [84, 200, 600, 420], [18, 22, 30, 255]);
    let scene = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [{
            "tier": "tablet", "width": 768.0, "height": 1024.0,
            "nodes": [
                { "id": "photo", "role": "media", "rect": { "x": 84.0, "y": 200.0, "w": 600.0, "h": 420.0 } },
                { "id": "cap", "role": "text", "font_size_px": 14.0, "fg": "#55657a", "bg": "#ffffff", "rect": { "x": 84.0, "y": 620.0, "w": 600.0, "h": 32.0 } }
            ]
        }]
    })
    .to_string();
    let opts = VisualAuditOptions {
        hybrid_scene_json: Some(&scene),
        json_output: true,
        ..Default::default()
    };
    let ok_png = encode_png_rgba(&calm)?;
    let ok_j: Value = serde_json::from_str(&audit_ux_visual(&[("tablet", &ok_png)], opts)?)?;
    assert_eq!(ok_j["verdict"], "Clean", "{ok_j}");

    let mut noisy = calm;
    for y in 616..656u32 {
        for x in 80..688u32 {
            let inside = (84..684).contains(&x) && (620..652).contains(&y);
            if !inside && ((x / 4) + (y / 4)) % 2 == 0 {
                fill_rect(&mut noisy, [x, y, 1, 1], [18, 22, 30, 255]);
            }
        }
    }
    let bad_png = encode_png_rgba(&noisy)?;
    let bad_j: Value = serde_json::from_str(&audit_ux_visual(&[("tablet", &bad_png)], opts)?)?;
    assert_eq!(bad_j["verdict"], "High", "{bad_j}");
    assert!(
        cell(&bad_j, "DSN-024", "tablet")
            .as_f64()
            .is_some_and(|v| v < 0.0)
    );
    Ok(())
}

#[test]
fn issue_141_non_uniform_aspect_skips_misaligned_pixel_sampling() -> Res {
    // 480x1600 tall PNG vs 480x320 viewport triggers uniform-scale guard, keeping CSS contrast.
    let tall = solid_image(480, 1600, [176, 176, 176, 255]);
    let png = encode_png_rgba(&tall)?;
    let scene = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop", "width": 480.0, "height": 320.0,
            "nodes": [{
                "id": "card", "role": "text", "font_size_px": 16.0,
                "fg": "#18181b", "bg": "#f8fafc",
                "rect": { "x": 60.0, "y": 60.0, "w": 360.0, "h": 200.0 }
            }]
        }]
    })
    .to_string();
    let raw = audit_ux_visual(
        &[("desktop", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )?;
    let parsed: Value = serde_json::from_str(&raw)?;
    assert_eq!(cell(&parsed, "DSN-024", "desktop"), json!(1.0), "{raw}");
    assert_eq!(parsed["pixel_coverage_status"], "mismatched", "{raw}");
    assert_eq!(parsed["coverage_status"], "partial", "{raw}");
    Ok(())
}

#[test]
fn issue_140_visual_audit_scope_filters_below_fold_and_rejects_bogus() -> Res {
    let png = encode_png_rgba(&solid_image(480, 320, [244, 246, 248, 255]))?;
    let scene = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop", "width": 480.0, "height": 320.0,
            "nodes": [
                { "id": "top", "role": "text", "font_size_px": 16.0, "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 60.0, "y": 60.0, "w": 360.0, "h": 200.0 } },
                { "id": "btm", "role": "text", "font_size_px": 16.0, "rendered_contrast": 2.0, "rect": { "x": 60.0, "y": 400.0, "w": 360.0, "h": 60.0 } }
            ]
        }]
    })
    .to_string();
    let raw = audit_ux_visual(
        &[("desktop", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            scope: Some("viewport"),
            json_output: true,
            ..Default::default()
        },
    )?;
    let parsed: Value = serde_json::from_str(&raw)?;
    assert_eq!(parsed["scope"], "viewport", "{raw}");
    assert_eq!(parsed["verdict"], "Clean", "{raw}");

    let err = audit_ux_visual(
        &[("desktop", &png)],
        VisualAuditOptions {
            scope: Some("bogus"),
            ..Default::default()
        },
    );
    assert_eq!(err, Err(VisionError::ProfileInvalid));
    Ok(())
}
