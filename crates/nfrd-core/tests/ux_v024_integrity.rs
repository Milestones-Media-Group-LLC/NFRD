#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    DEFAULT_BASELINE_TOLERANCE, audit_ux_matrix, baseline_from_report_json, compare_ux_baseline,
    parse_ux_baseline, render_baseline_diff_json, render_baseline_diff_tsv,
    render_ux_baseline_json,
};
use serde_json::{Value, json};
use std::error::Error;

type Res = Result<(), Box<dyn Error>>;

fn run_both(prefix: &str, scene: &Value) -> Result<(String, Value), Box<dyn Error>> {
    let tsv = audit_ux_matrix(&format!("{prefix}{scene}"))?;
    let raw = audit_ux_matrix(&format!("format:json\n{prefix}{scene}"))?;
    Ok((tsv, serde_json::from_str(&raw)?))
}

fn cell(parsed: &Value, rule: &str, col: &str) -> Value {
    parsed["matrix"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["rule"] == rule))
        .map(|r| r["cells"][col].clone())
        .unwrap_or(Value::Null)
}

#[cfg(feature = "design-vision")]
fn finding<'a>(parsed: &'a Value, rule: &str) -> Option<&'a Value> {
    parsed["findings"]
        .as_array()?
        .iter()
        .find(|f| f["rule"] == rule)
}

#[test]
fn issue_158_scope_escalation_is_never_complete() -> Res {
    let vp_scene = json!({
        "scene_version": 1, "profile": "saas-dashboard", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 1, "collected_nodes": 1, "truncated": false },
            "nodes": [{ "id": "hero", "role": "text", "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 220.0, "y": 150.0, "w": 1000.0, "h": 600.0 } }]
        }]
    });
    let (tsv, j) = run_both("scope:full_document\n", &vp_scene)?;
    assert_eq!(j["collected_scope"], "viewport");
    assert_eq!(j["scope"], "full_document");
    assert_eq!(j["coverage_status"], "insufficient_scope", "{j}");
    assert!(
        j["coverage_warning"]
            .as_str()
            .is_some_and(|w| w.starts_with("SCOPE ESCALATION:")),
        "{j}"
    );
    assert!(tsv.contains("collected_scope: viewport"), "{tsv}");

    let mut full = vp_scene;
    full["scope"] = json!("full_document");
    let (_, narrow) = run_both("scope:viewport\n", &full)?;
    assert_eq!(narrow["collected_scope"], "full_document");
    assert_eq!(narrow["scope"], "viewport");
    assert_eq!(narrow["coverage_status"], "complete", "{narrow}");
    Ok(())
}

#[test]
fn issue_160_equal_media_collision_sweep_and_exemptions() -> Res {
    let mk_pair = |dx: f64, dec: bool, z2: i32, scale: f64| -> Value {
        json!({
            "scene_version": 1, "profile": "saas-dashboard",
            "viewports": [{
                "tier": "desktop", "width": 1440.0, "height": 900.0,
                "nodes": [
                    { "id": "m1", "role": "media", "decorative_overlap": dec, "rect": { "x": 200.0, "y": 200.0, "w": 200.0 * scale, "h": 100.0 * scale } },
                    { "id": "m2", "role": "media", "z_index": z2, "rect": { "x": 200.0 + dx, "y": 200.0, "w": 200.0, "h": 100.0 } }
                ]
            }]
        })
    };
    for dx in [100.0, 42.0, 40.0, 20.0, 0.0] {
        let (_, j) = run_both("", &mk_pair(dx, false, 0, 1.0))?;
        assert_eq!(cell(&j, "DSN-015", "desktop"), json!(-1.0), "dx={dx}");
    }
    assert_eq!(
        cell(
            &run_both("", &mk_pair(0.0, true, 0, 1.0))?.1,
            "DSN-015",
            "desktop"
        ),
        json!(1.0)
    );
    assert_eq!(
        cell(
            &run_both("", &mk_pair(0.0, false, 1, 1.0))?.1,
            "DSN-015",
            "desktop"
        ),
        json!(1.0)
    );
    assert_eq!(
        cell(
            &run_both("", &mk_pair(50.0, false, 0, 2.0))?.1,
            "DSN-015",
            "desktop"
        ),
        json!(1.0)
    );
    Ok(())
}

#[cfg(feature = "design-vision")]
fn make_box_png(
    w: u32,
    h: u32,
    bg: [u8; 4],
    ink: [u8; 4],
    noisy_halo: bool,
) -> Result<Vec<u8>, Box<dyn Error>> {
    use nfrd_core::skills::design::vision::{RgbaImage, encode_png_rgba};
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        pixels.extend_from_slice(&bg);
    }
    for y in 140..152u32 {
        for x in 80..400u32 {
            let off = ((y * w + x) * 4) as usize;
            pixels[off..off + 4].copy_from_slice(&ink);
        }
    }
    if noisy_halo {
        for y in 56..264u32 {
            for x in 56..424u32 {
                let inside = (60..420).contains(&x) && (60..260).contains(&y);
                if !inside && ((x / 4) + (y / 4)) % 2 == 0 {
                    let off = ((y * w + x) * 4) as usize;
                    pixels[off..off + 4].copy_from_slice(&[80, 80, 80, 255]);
                }
            }
        }
    }
    Ok(encode_png_rgba(&RgbaImage {
        width: w,
        height: h,
        pixels,
    })?)
}

#[cfg(feature = "design-vision")]
fn two_vp_scene() -> String {
    json!({
        "scene_version": 1, "profile": "saas-dashboard", "scope": "viewport",
        "viewports": [
            { "tier": "desktop", "width": 480.0, "height": 320.0, "coverage": { "eligible_nodes": 1, "collected_nodes": 1, "truncated": false },
              "nodes": [{ "id": "a", "role": "text", "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 60.0, "y": 60.0, "w": 360.0, "h": 200.0 } }] },
            { "tier": "ultrawide", "width": 480.0, "height": 320.0, "coverage": { "eligible_nodes": 1, "collected_nodes": 1, "truncated": false },
              "nodes": [{ "id": "a", "role": "text", "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 60.0, "y": 60.0, "w": 360.0, "h": 200.0 } }] }
        ]
    })
    .to_string()
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_159_partial_hybrid_pixel_coverage() -> Res {
    use nfrd_core::skills::design::vision::{VisualAuditOptions, audit_ux_visual};
    let png = make_box_png(480, 320, [244, 246, 248, 255], [31, 36, 48, 255], false)?;
    let scene = two_vp_scene();
    let partial_raw = audit_ux_visual(
        &[("desktop", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )?;
    let pj: Value = serde_json::from_str(&partial_raw)?;
    assert_eq!(pj["dom_coverage_status"], "complete");
    assert_eq!(pj["pixel_coverage_status"], "partial");
    assert_eq!(pj["coverage_status"], "partial");
    assert!(
        pj["coverage_warning"]
            .as_str()
            .is_some_and(|w| w.contains("PARTIAL HYBRID EVIDENCE") && w.contains("ultrawide")),
        "{pj}"
    );
    assert_eq!(pj["coverage"][0]["evidence_mode"], "hybrid");
    assert_eq!(pj["coverage"][0]["has_pixels"], json!(true));
    assert_eq!(pj["coverage"][1]["evidence_mode"], "dom");
    assert_eq!(pj["coverage"][1]["has_pixels"], json!(false));
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_158_hybrid_scope_escalation_and_complete_both() -> Res {
    use nfrd_core::skills::design::vision::{VisualAuditOptions, audit_ux_visual};
    let png = make_box_png(480, 320, [244, 246, 248, 255], [31, 36, 48, 255], false)?;
    let scene = two_vp_scene();
    let full_raw = audit_ux_visual(
        &[("desktop", &png), ("ultrawide", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            scope: Some("full_document"),
            json_output: true,
            ..Default::default()
        },
    )?;
    let fj: Value = serde_json::from_str(&full_raw)?;
    assert_eq!(fj["pixel_coverage_status"], "viewport_only");
    assert!(
        fj["coverage_warning"]
            .as_str()
            .is_some_and(|w| w.contains("VIEWPORT PIXEL SCOPE")),
        "{fj}"
    );
    assert_eq!(fj["coverage_status"], "insufficient_scope", "{fj}");
    assert_eq!(fj["collected_scope"], "viewport");
    assert_eq!(fj["scope"], "full_document");

    let ok_both_raw = audit_ux_visual(
        &[("desktop", &png), ("ultrawide", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )?;
    let ob: Value = serde_json::from_str(&ok_both_raw)?;
    assert_eq!(ob["dom_coverage_status"], "complete");
    assert_eq!(ob["pixel_coverage_status"], "complete");
    assert_eq!(ob["coverage_status"], "complete", "{ob}");
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn issue_161_confidence_conflict_nav_exclusion_and_clean_pixel() -> Res {
    use nfrd_core::skills::design::vision::{VisualAuditOptions, audit_ux_visual};
    let mk_scene = |role: &str, fg: Option<&str>, bg: Option<&str>| -> String {
        let mut n = json!({ "id": "b", "role": role, "font_size_px": 16.0, "rect": { "x": 60.0, "y": 60.0, "w": 360.0, "h": 200.0 } });
        if let (Some(f), Some(b)) = (fg, bg) {
            n["fg"] = json!(f);
            n["bg"] = json!(b);
        }
        json!({ "scene_version": 1, "profile": "saas-dashboard", "viewports": [{ "tier": "desktop", "width": 480.0, "height": 320.0, "nodes": [n] }] }).to_string()
    };
    let low_clean = make_box_png(480, 320, [208, 208, 208, 255], [184, 184, 184, 255], false)?;
    let nav_j: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &low_clean)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&mk_scene("nav", None, None)),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert!(cell(&nav_j, "DSN-024", "desktop").is_null(), "{nav_j}");

    let px_j: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &low_clean)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&mk_scene("text", None, None)),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert_eq!(px_j["verdict"], "High", "{px_j}");
    let pf = finding(&px_j, "DSN-024").ok_or("missing DSN-024")?;
    assert_eq!(pf["confidence"], json!(0.85), "{pf}");
    assert_eq!(pf["evidence"], "pixel", "{pf}");

    let conflict_png = make_box_png(480, 320, [208, 208, 208, 255], [184, 184, 184, 255], true)?;
    let cj: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &conflict_png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&mk_scene("text", Some("#18181b"), Some("#f8fafc"))),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    let cf = finding(&cj, "DSN-024").ok_or("missing conflicting DSN-024")?;
    assert_eq!(cf["severity"], "Review", "{cf}");
    assert_eq!(cf["confidence"], json!(0.55), "{cf}");
    assert_eq!(cf["evidence"], "conflicting_evidence", "{cf}");
    assert_eq!(cf["conflicting_evidence"], json!(true), "{cf}");
    assert!(
        cf["declared_value"].is_number() && cf["measured_value"].is_number(),
        "{cf}"
    );
    Ok(())
}

#[test]
fn issue_162_baseline_roundtrip_diff_and_render() -> Res {
    let base_scene = json!({
        "scene_version": 1, "profile": "saas-dashboard", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 1, "collected_nodes": 1, "truncated": false },
            "nodes": [{ "id": "hero", "role": "text", "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 220.0, "y": 150.0, "w": 1000.0, "h": 600.0 } }]
        }]
    });
    let (_, report) = run_both("matrix:strict-wcag\n", &base_scene)?;
    let baseline = baseline_from_report_json(&report.to_string())?;
    let encoded = render_ux_baseline_json(&baseline)?;
    let decoded = parse_ux_baseline(&encoded)?;
    assert_eq!(decoded, baseline);

    let tol = DEFAULT_BASELINE_TOLERANCE;
    let same = compare_ux_baseline(&baseline, &decoded, tol)?;
    assert!(!same.regressed, "{same:?}");
    assert!(render_baseline_diff_tsv(&same).contains("regressed: false"));
    assert_eq!(
        serde_json::from_str::<Value>(&render_baseline_diff_json(&same)?)?["regressed"],
        json!(false)
    );

    let mut dropped_tol = decoded.clone();
    dropped_tol.matrix[0].cells.desktop = Some(0.90);
    assert!(compare_ux_baseline(&baseline, &dropped_tol, tol)?.regressed);

    let mut neg_cross = decoded.clone();
    neg_cross.matrix[0].cells.desktop = Some(-0.01);
    assert!(compare_ux_baseline(&baseline, &neg_cross, 0.50)?.regressed);

    let mut cell_gone = decoded.clone();
    cell_gone.matrix[0].cells.desktop = None;
    assert!(compare_ux_baseline(&baseline, &cell_gone, tol)?.regressed);

    let mut cov_down = decoded.clone();
    cov_down.coverage_status = "partial".into();
    assert!(compare_ux_baseline(&baseline, &cov_down, tol)?.regressed);

    let mut verdict_down = decoded.clone();
    verdict_down.verdict = "Review".into();
    assert!(compare_ux_baseline(&baseline, &verdict_down, tol)?.regressed);

    let mut mismatch = decoded;
    mismatch.scope = "full_document".into();
    let mm = compare_ux_baseline(&baseline, &mismatch, tol)?;
    assert!(mm.regressed && !mm.mismatches.is_empty(), "{mm:?}");
    Ok(())
}
