#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    UxManifold, audit_ux_matrix, baseline_from_report_json, builtin_ux_manifold,
    compare_ux_baseline, distill_ux_manifold, parse_ux_baseline, phi_basis,
};
use serde_json::{Value, json};
use std::path::Path;

type Res = Result<(), Box<dyn std::error::Error>>;

fn cell(v: &Value, rule: &str, col: &str) -> Value {
    v["matrix"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["rule"] == rule))
        .map(|r| r["cells"][col].clone())
        .unwrap_or(Value::Null)
}

fn clean_scene(profile: &str, fg: &str, bg: &str) -> String {
    json!({
        "scene_version": 1,
        "profile": profile,
        "scope": "viewport",
        "viewports": [{
            "tier": "desktop",
            "width": 1440.0,
            "height": 900.0,
            "coverage": { "eligible_nodes": 4, "collected_nodes": 4, "truncated": false },
            "nodes": [
                { "id": "h", "role": "heading", "level": 1, "font_size_px": 36.0, "fg": fg, "bg": bg, "rect": { "x": 120.0, "y": 96.0, "w": 600.0, "h": 64.0 } },
                { "id": "t1", "role": "text", "font_size_px": 16.0, "fg": fg, "bg": bg, "rect": { "x": 120.0, "y": 176.0, "w": 560.0, "h": 240.0 } },
                { "id": "t2", "role": "text", "font_size_px": 16.0, "fg": fg, "bg": bg, "rect": { "x": 760.0, "y": 176.0, "w": 560.0, "h": 240.0 } },
                { "id": "btn", "role": "button", "primary_cta": true, "font_size_px": 16.0, "fg": fg, "bg": bg, "rect": { "x": 120.0, "y": 460.0, "w": 200.0, "h": 48.0 } }
            ]
        }]
    })
    .to_string()
}

fn report_json(prefix: &str, body: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(audit_ux_matrix(&format!("format:json\n{prefix}{body}"))?)
}

#[test]
fn p0_baseline_integrity_rejects_incompatibilities_and_crossings() -> Res {
    let scene = clean_scene("editorial-longform", "#18181b", "#f8fafc");
    let r_ok = report_json("matrix:editorial-craft\n", &scene)?;
    let base = baseline_from_report_json(&r_ok)?;
    assert!(!compare_ux_baseline(&base, &base, 0.05)?.regressed);

    let r_prof = report_json(
        "matrix:editorial-craft\n",
        &clean_scene("saas-dashboard", "#18181b", "#f8fafc"),
    )?;
    let d_prof = compare_ux_baseline(&base, &baseline_from_report_json(&r_prof)?, 0.05)?;
    assert!(
        d_prof.regressed
            && d_prof
                .mismatches
                .iter()
                .any(|m| m.contains("profile mismatch"))
    );

    let r_preset = report_json("matrix:strict-wcag\n", &scene)?;
    let d_preset = compare_ux_baseline(&base, &baseline_from_report_json(&r_preset)?, 0.05)?;
    assert!(
        d_preset.regressed
            && d_preset
                .mismatches
                .iter()
                .any(|m| m.contains("matrix_preset"))
    );

    let spec_a = json!({"spec_version":1,"id":"custom","whitespace":[0.1,0.2,0.3,0.6,0.8,0.9],"align_pass":0.75,"align_fail":0.95,"contrast_floor":4.5,"touch_floor":24.0,"balance_pass":0.25});
    let spec_b = json!({"spec_version":1,"id":"custom","whitespace":[0.1,0.2,0.3,0.6,0.8,0.9],"align_pass":0.75,"align_fail":0.95,"contrast_floor":5.0,"touch_floor":24.0,"balance_pass":0.25});
    let ra = baseline_from_report_json(&report_json(&format!("matrix-json:{spec_a}\n"), &scene)?)?;
    let rb = baseline_from_report_json(&report_json(&format!("matrix-json:{spec_b}\n"), &scene)?)?;
    let d_spec = compare_ux_baseline(&ra, &rb, 0.05)?;
    assert!(
        d_spec.regressed
            && d_spec
                .mismatches
                .iter()
                .any(|m| m.contains("effective_bands"))
    );

    let r_scope = report_json("scope:full_document\nmatrix:editorial-craft\n", &scene)?;
    let d_scope = compare_ux_baseline(&base, &baseline_from_report_json(&r_scope)?, 0.05)?;
    assert!(
        d_scope.regressed
            && d_scope
                .mismatches
                .iter()
                .any(|m| m.contains("scope mismatch"))
    );

    let mut hybrid_base = base.clone();
    hybrid_base.pixel_coverage_status = Some("complete".into());
    hybrid_base
        .viewport_evidence
        .insert("desktop".into(), "hybrid".into());
    let d_hyb = compare_ux_baseline(&hybrid_base, &base, 0.05)?;
    assert!(d_hyb.regressed && d_hyb.mismatches.iter().any(|m| m.contains("evidence_mode")));
    assert!(
        d_hyb
            .mismatches
            .iter()
            .any(|m| m.contains("pixel_coverage_status"))
    );

    let mut cross_pos = base.clone();
    let mut cross_neg = base.clone();
    cross_pos.matrix[0].cells.desktop = Some(0.01);
    cross_neg.matrix[0].cells.desktop = Some(-0.01);
    let d_cross = compare_ux_baseline(&cross_pos, &cross_neg, 0.05)?;
    assert!(
        d_cross.regressed
            && d_cross
                .regressions
                .iter()
                .any(|r| r.kind == "cell_crossed_negative")
    );

    let mut missing_bands = serde_json::to_value(&base)?;
    missing_bands
        .as_object_mut()
        .ok_or("obj")?
        .remove("effective_bands");
    let mb = parse_ux_baseline(&serde_json::to_string(&missing_bands)?)?;
    assert!(compare_ux_baseline(&base, &mb, 0.05)?.regressed);
    Ok(())
}

#[test]
fn p1_srgb_alpha_compositing_contrast_accuracy() -> Res {
    let good: Value = serde_json::from_str(&report_json(
        "matrix:editorial-craft\n",
        &clean_scene("editorial-longform", "rgba(0, 0, 0, 0.8)", "#ffffff"),
    )?)?;
    assert_eq!(good["verdict"], "Clean", "{good}");
    assert_eq!(cell(&good, "DSN-024", "desktop"), json!(1.0), "{good}");

    let bad: Value = serde_json::from_str(&report_json(
        "matrix:editorial-craft\n",
        &clean_scene("editorial-longform", "rgba(0, 0, 0, 0.35)", "#ffffff"),
    )?)?;
    assert_eq!(bad["verdict"], "High", "{bad}");
    assert!(
        cell(&bad, "DSN-024", "desktop")
            .as_f64()
            .is_some_and(|v| v < 0.0),
        "{bad}"
    );
    Ok(())
}

#[test]
fn p2_measurement_confidence_caps_uncertain_failures_and_keeps_hard_failures() -> Res {
    let mk = |extra: Value| -> Result<Value, Box<dyn std::error::Error>> {
        let mut node = json!({
            "id": "n", "role": "text", "font_size_px": 16.0,
            "rect": { "x": 240.0, "y": 180.0, "w": 960.0, "h": 540.0 }
        });
        for (k, v) in extra.as_object().ok_or("obj")? {
            node[k] = v.clone();
        }
        let body = json!({
            "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
            "viewports": [{ "tier": "desktop", "width": 1440.0, "height": 900.0, "nodes": [node] }]
        })
        .to_string();
        Ok(serde_json::from_str(&report_json(
            "matrix:editorial-craft\n",
            &body,
        )?)?)
    };

    let grad = mk(json!({"bg_kind": "gradient", "pixel_contrast": 2.2}))?;
    assert_eq!(grad["verdict"], "Incomplete", "{grad}");
    assert_eq!(
        grad["measurements"]["contrast"]["state"],
        "InsufficientEvidence"
    );
    assert_eq!(grad["measurements"]["contrast"]["uncertain_items"], 1);
    assert_eq!(grad["findings"][0]["severity"], "Review", "{grad}");
    assert_eq!(
        grad["findings"][0]["evidence"], "gradient_uncertain",
        "{grad}"
    );
    assert!(
        grad["findings"][0]["confidence"]
            .as_f64()
            .is_some_and(|c| c <= 0.60)
    );

    let trans = mk(json!({"fg": "#ffffff", "bg": "rgba(0, 0, 0, 0.5)", "bg_kind": "translucent"}))?;
    assert_eq!(trans["verdict"], "Incomplete", "{trans}");
    assert_eq!(
        trans["measurements"]["contrast"]["state"],
        "InsufficientEvidence"
    );
    assert_eq!(trans["measurements"]["contrast"]["uncertain_items"], 1);
    assert_eq!(trans["findings"][0]["severity"], "Review", "{trans}");
    assert_eq!(
        trans["findings"][0]["evidence"], "translucent_uncertain",
        "{trans}"
    );

    let anim = mk(json!({"fg": "#9ca3af", "bg": "#ffffff", "animated": true}))?;
    assert_eq!(anim["verdict"], "Incomplete", "{anim}");
    assert_eq!(
        anim["measurements"]["contrast"]["state"],
        "InsufficientEvidence"
    );
    assert_eq!(anim["measurements"]["contrast"]["uncertain_items"], 1);
    assert_eq!(anim["findings"][0]["severity"], "Review", "{anim}");
    assert_eq!(
        anim["findings"][0]["evidence"], "animated_uncertain",
        "{anim}"
    );

    let solid = mk(json!({"fg": "#9ca3af", "bg": "#ffffff"}))?;
    assert_eq!(solid["verdict"], "High", "{solid}");

    let impossible_trans = mk(
        json!({"fg": "rgba(255, 255, 255, 0.2)", "bg": "rgba(255, 255, 255, 0.5)", "bg_kind": "translucent"}),
    )?;
    assert_eq!(impossible_trans["verdict"], "High", "{impossible_trans}");
    Ok(())
}

#[cfg(feature = "design-vision")]
fn make_img(w: u32, h: u32, bg: [u8; 4]) -> nfrd_core::skills::design::vision::RgbaImage {
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        pixels.extend_from_slice(&bg);
    }
    nfrd_core::skills::design::vision::RgbaImage {
        width: w,
        height: h,
        pixels,
    }
}

#[cfg(feature = "design-vision")]
fn fill(img: &mut nfrd_core::skills::design::vision::RgbaImage, r: [u32; 4], c: [u8; 4]) {
    for y in r[1]..(r[1] + r[3]).min(img.height) {
        for x in r[0]..(r[0] + r[2]).min(img.width) {
            let off = ((y * img.width + x) * 4) as usize;
            img.pixels[off..off + 4].copy_from_slice(&c);
        }
    }
}

#[cfg(feature = "design-vision")]
#[test]
fn p0_pixel_evidence_validation_and_p2_dark_mode_whitespace() -> Res {
    use nfrd_core::skills::design::vision::{VisualAuditOptions, audit_ux_visual, encode_png_rgba};
    let scene = clean_scene("editorial-longform", "#18181b", "#f8fafc");
    let png_1x = encode_png_rgba(&make_img(1440, 900, [248, 250, 252, 255]))?;
    let ok1: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &png_1x)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert_eq!(ok1["pixel_coverage_status"], "complete", "{ok1}");
    assert_eq!(ok1["coverage_status"], "complete", "{ok1}");

    let scene_2x = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1280.0, "height": 800.0,
            "coverage": { "eligible_nodes": 4, "collected_nodes": 4, "truncated": false },
            "nodes": [
                { "id": "h", "role": "heading", "level": 1, "font_size_px": 36.0, "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 120.0, "y": 96.0, "w": 480.0, "h": 64.0 } },
                { "id": "t1", "role": "text", "font_size_px": 16.0, "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 120.0, "y": 176.0, "w": 480.0, "h": 240.0 } },
                { "id": "t2", "role": "text", "font_size_px": 16.0, "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 680.0, "y": 176.0, "w": 480.0, "h": 240.0 } },
                { "id": "btn", "role": "button", "primary_cta": true, "font_size_px": 16.0, "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 120.0, "y": 460.0, "w": 200.0, "h": 48.0 } }
            ]
        }]
    })
    .to_string();
    let png_2x = encode_png_rgba(&make_img(2560, 1600, [248, 250, 252, 255]))?;
    let ok2: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &png_2x)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene_2x),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert_eq!(ok2["pixel_coverage_status"], "complete", "{ok2}");

    let bad_dpr = encode_png_rgba(&make_img(360, 225, [248, 250, 252, 255]))?;
    let md: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &bad_dpr)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert_eq!(md["pixel_coverage_status"], "mismatched", "{md}");

    let bad_aspect = encode_png_rgba(&make_img(1440, 1440, [248, 250, 252, 255]))?;
    let ma: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &bad_aspect)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert_eq!(ma["pixel_coverage_status"], "mismatched", "{ma}");

    let vo: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &png_1x)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            scope: Some("full_document"),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert_eq!(vo["pixel_coverage_status"], "viewport_only", "{vo}");

    // Calm dark mode (#09090b canvas, #18181b card, #f4f4f5 ink) should not be treated as cramped.
    let mut dark = make_img(480, 320, [9, 9, 11, 255]);
    fill(&mut dark, [48, 40, 384, 180], [24, 24, 27, 255]);
    fill(&mut dark, [72, 68, 220, 20], [244, 244, 245, 255]);
    fill(&mut dark, [72, 108, 300, 14], [212, 212, 216, 255]);
    let dark_png = encode_png_rgba(&dark)?;
    let dj: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &dark_png)],
        VisualAuditOptions {
            profile: Some("editorial-longform"),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert!(
        dj["findings"][0]["value"]
            .as_f64()
            .is_some_and(|ws| ws > 0.90),
        "{dj}"
    );

    // Balanced dark-mode editorial layout (~44% ink coverage, centered) passes DSN-023.
    let mut balanced = make_img(480, 320, [9, 9, 11, 255]);
    fill(&mut balanced, [24, 20, 432, 280], [24, 24, 27, 255]);
    fill(&mut balanced, [48, 36, 384, 48], [244, 244, 245, 255]);
    fill(&mut balanced, [48, 104, 180, 136], [212, 212, 216, 255]);
    fill(&mut balanced, [252, 104, 180, 136], [212, 212, 216, 255]);
    let bal_j: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &encode_png_rgba(&balanced)?)],
        VisualAuditOptions {
            profile: Some("editorial-longform"),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert!(
        cell(&bal_j, "DSN-023", "desktop")
            .as_f64()
            .is_some_and(|v| v >= 0.0),
        "{bal_j}"
    );

    // Cramped wall-to-wall high-contrast dark grid must still fail DSN-023.
    let mut cramped = make_img(480, 320, [9, 9, 11, 255]);
    for row in 0..8u32 {
        for col in 0..8u32 {
            fill(
                &mut cramped,
                [col * 60 + 2, row * 40 + 2, 56, 36],
                [228, 228, 231, 255],
            );
        }
    }
    let cj: Value = serde_json::from_str(&audit_ux_visual(
        &[("desktop", &encode_png_rgba(&cramped)?)],
        VisualAuditOptions {
            profile: Some("editorial-longform"),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert!(
        cell(&cj, "DSN-023", "desktop")
            .as_f64()
            .is_some_and(|v| v < 0.0),
        "{cj}"
    );
    Ok(())
}

fn verify_manifold_algebra(m: &UxManifold) {
    let mut sigma = [[0.0f64; 6]; 6];
    for i in 0..6 {
        assert!(m.chol_lower[i][i] > 1e-6);
        for &val in m.chol_lower[i].iter().skip(i + 1) {
            assert!(val.abs() <= 1e-12);
        }
        for j in 0..6 {
            sigma[i][j] = (0..6)
                .map(|k| m.chol_lower[i][k] * m.chol_lower[j][k])
                .sum();
        }
    }
    let norm = m.principal_axis.iter().map(|v| v * v).sum::<f64>().sqrt();
    assert!((norm - 1.0).abs() < 1e-6, "norm={norm}");
    for i in 0..6 {
        let av: f64 = (0..6).map(|j| sigma[i][j] * m.principal_axis[j]).sum();
        assert!(
            (av - m.principal_eigenvalue * m.principal_axis[i]).abs() < 1e-3,
            "i={i}"
        );
    }
    for w in [320.0, 390.0, 600.0, 768.0, 1024.0, 1440.0, 1920.0, 2560.0] {
        let sum: f64 = phi_basis(w).into_iter().sum();
        assert!((sum - 1.0).abs() < 1e-12, "w={w} sum={sum}");
    }
}

#[test]
fn phase2_golden_30_manifold_algebra_and_non_compensatory_gate() -> Res {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ux_golden_30");
    let mut paths: Vec<_> = std::fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    assert_eq!(paths.len(), 30);

    let mut jsons = Vec::with_capacity(30);
    for p in &paths {
        let raw = std::fs::read_to_string(p)?;
        assert!(raw.len() <= 64_000, "{p:?}");
        let j: Value = serde_json::from_str(&report_json(
            "scope:viewport\nmatrix:editorial-craft\n",
            &raw,
        )?)?;
        assert_eq!(j["coverage_status"], "complete", "{p:?}: {j}");
        jsons.push(raw);
    }
    let refs: Vec<&str> = jsons.iter().map(String::as_str).collect();
    let distilled = distill_ux_manifold("golden-30", &refs)?;
    let builtin = builtin_ux_manifold("golden-30").ok_or("missing golden-30")?;
    assert_eq!(distilled.manifold_version, builtin.manifold_version);
    assert_eq!(distilled.id, builtin.id);
    assert_eq!(distilled.sample_bundles, builtin.sample_bundles);
    assert_eq!(distilled.sample_viewports, builtin.sample_viewports);
    assert_eq!(distilled.axes, builtin.axes);
    let close = |a: f64, b: f64| assert!((a - b).abs() < 1e-12, "a={a} b={b}");
    for i in 0..6 {
        close(distilled.mad_scale[i], builtin.mad_scale[i]);
        close(distilled.principal_axis[i], builtin.principal_axis[i]);
        for k in 0..4 {
            close(distilled.trajectory_b[i][k], builtin.trajectory_b[i][k]);
        }
        for j in 0..6 {
            close(distilled.chol_lower[i][j], builtin.chol_lower[i][j]);
        }
    }
    close(distilled.principal_eigenvalue, builtin.principal_eigenvalue);
    verify_manifold_algebra(&builtin);

    let on_curve: Value = serde_json::from_str(&report_json(
        "scope:viewport\nmatrix:editorial-craft\ncurve:golden-30\n",
        &jsons[2],
    )?)?;
    assert!(
        on_curve["curve"]["score"].as_f64().is_some_and(|s| s > 0.0),
        "{on_curve}"
    );
    assert_eq!(
        on_curve["curve"]["hard_gate_passed"],
        json!(true),
        "{on_curve}"
    );

    let distorted = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "nodes": [
                {"id":"a","role":"text","font_size_px":11.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":13.0,"y":11.0,"w":420.0,"h":870.0}},
                {"id":"b","role":"text","font_size_px":15.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":436.0,"y":17.0,"w":510.0,"h":860.0}},
                {"id":"c","role":"text","font_size_px":21.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":949.0,"y":23.0,"w":480.0,"h":850.0}},
                {"id":"d","role":"text","font_size_px":29.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":1100.0,"y":31.0,"w":300.0,"h":800.0}},
                {"id":"e","role":"heading","level":2,"font_size_px":37.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":1200.0,"y":37.0,"w":220.0,"h":100.0}},
                {"id":"f","role":"heading","level":3,"font_size_px":49.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":1250.0,"y":145.0,"w":180.0,"h":100.0}}
            ]
        }]
    })
    .to_string();
    let off: Value = serde_json::from_str(&report_json(
        "scope:viewport\nmatrix:editorial-craft\ncurve:golden-30\n",
        &distorted,
    )?)?;
    assert!(
        off["curve"]["distance"].as_f64().is_some_and(|d| d > 2.0),
        "{off}"
    );
    assert!(
        off["curve"]["score"].as_f64().is_some_and(|s| s < 0.0),
        "{off}"
    );
    assert!(
        off["curve"]["residuals"]["whitespace"]
            .as_f64()
            .is_some_and(|w| w < -1.0),
        "{off}"
    );
    assert_eq!(off["curve"]["hard_gate_passed"], json!(false), "{off}");
    assert_eq!(off["verdict"], "High", "{off}");
    Ok(())
}
