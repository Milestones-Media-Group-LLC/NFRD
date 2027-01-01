#![cfg(feature = "design")]

use nfrd_core::skills::design::{audit_ux_matrix, parse_matrix_spec};
use serde_json::{Value, json};
use std::error::Error;

type Res = Result<(), Box<dyn Error>>;

const FIX_MMG_VP: &str = include_str!("fixtures/ux_golden/milestones_viewport.json");
const FIX_MMG_FULL: &str = include_str!("fixtures/ux_golden/milestones_full_regressions.json");
const FIX_EDITORIAL: &str = include_str!("fixtures/ux_golden/editorial_photo_hero_hybrid.json");
const FIX_SAAS: &str = include_str!("fixtures/ux_golden/saas_dashboard_strict.json");
const FIX_ECOM: &str = include_str!("fixtures/ux_golden/ecommerce_truncated_defects.json");

fn run_json(prefix: &str, body: &str) -> Result<(String, Value), Box<dyn Error>> {
    let tsv = audit_ux_matrix(&format!("{prefix}{body}"))?;
    let raw = audit_ux_matrix(&format!("format:json\n{prefix}{body}"))?;
    Ok((tsv, serde_json::from_str(&raw)?))
}

fn cell(parsed: &Value, rule: &str, col: &str) -> Value {
    parsed["matrix"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["rule"] == rule))
        .map(|r| r["cells"][col].clone())
        .unwrap_or(Value::Null)
}

fn finding<'a>(parsed: &'a Value, rule: &str) -> Option<&'a Value> {
    parsed["findings"]
        .as_array()?
        .iter()
        .find(|f| f["rule"] == rule)
}

#[test]
fn golden_milestones_viewport_editorial_craft_and_strict_wcag() -> Res {
    let (tsv, craft) = run_json("matrix:editorial-craft\n", FIX_MMG_VP)?;
    assert_eq!(craft["verdict"], "Clean", "{craft}");
    assert_eq!(craft["bell_state"], "healthy_bell", "{craft}");
    assert_eq!(craft["findings"].as_array().map(Vec::len), Some(0));
    assert_eq!(craft["coverage_status"], "complete", "{craft}");
    assert_eq!(craft["truncated"], json!(false));
    assert_eq!(craft["matrix_preset"], "editorial-craft");
    assert!(tsv.contains("coverage: complete"), "{tsv}");
    assert!(
        tsv.contains(
            "effective_bands: preset editorial-craft (contrast>=4.50, touch>=24px, type_scale<=7, anti_halation=true)"
        ),
        "{tsv}"
    );
    assert_eq!(craft["effective_bands"]["source"], "preset");
    assert_eq!(craft["effective_bands"]["contrast_floor"], json!(4.5));
    assert_eq!(craft["effective_bands"]["touch_floor"], json!(24.0));
    assert_eq!(craft["effective_bands"]["type_scale_max"], json!(7));
    assert_eq!(craft["effective_bands"]["anti_halation"], json!(true));

    let (_, strict) = run_json("matrix:strict-wcag\n", FIX_MMG_VP)?;
    assert_eq!(strict["verdict"], "High", "{strict}");
    assert!(
        cell(&strict, "DSN-017", "phone")
            .as_f64()
            .is_some_and(|v| v < 0.0),
        "{strict}"
    );
    assert!(
        cell(&strict, "DSN-024", "desktop")
            .as_f64()
            .is_some_and(|v| v < 0.0)
            || cell(&strict, "DSN-024", "phone")
                .as_f64()
                .is_some_and(|v| v < 0.0),
        "{strict}"
    );
    Ok(())
}

#[test]
fn golden_milestones_full_and_ecommerce_truncated_fail_high() -> Res {
    let (mmg_tsv, mmg) = run_json("matrix:editorial-craft\n", FIX_MMG_FULL)?;
    assert_eq!(mmg["verdict"], "High", "{mmg}");
    assert_eq!(mmg["coverage_status"], "partial", "{mmg}");
    assert_eq!(mmg["truncated"], json!(true));
    assert!(
        mmg["coverage_warning"]
            .as_str()
            .is_some_and(|s| s.starts_with("PARTIAL AUDIT:")),
        "{mmg}"
    );
    assert!(mmg_tsv.contains("coverage_warning: PARTIAL AUDIT:"));

    let (_, ecom) = run_json("", FIX_ECOM)?;
    assert_eq!(ecom["verdict"], "High", "{ecom}");
    assert_eq!(ecom["coverage_status"], "partial", "{ecom}");
    assert!(ecom["coverage_warning"].is_string(), "{ecom}");
    assert_eq!(
        finding(&ecom, "DSN-015").map(|v| &v["relation"]),
        Some(&json!("overflow"))
    );
    assert_eq!(
        finding(&ecom, "DSN-026").map(|v| &v["relation"]),
        Some(&json!("aspect_drift"))
    );
    Ok(())
}

#[test]
fn golden_editorial_hero_clean_and_backdrop_excluded_from_proximity() -> Res {
    let (_, ed) = run_json("matrix:editorial-craft\n", FIX_EDITORIAL)?;
    assert_eq!(ed["verdict"], "Clean", "{ed}");
    assert!(
        cell(&ed, "DSN-020", "desktop")
            .as_f64()
            .is_some_and(|v| v >= 0.0),
        "{ed}"
    );

    let prox = json!({
        "scene_version": 1, "profile": "editorial-longform",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "nodes": [
                { "id": "bg", "role": "media", "rect": { "x": 100.0, "y": 40.0, "w": 1240.0, "h": 560.0 } },
                { "id": "h", "role": "heading", "level": 1, "label_for": "cta", "font_size_px": 36.0, "fg": "#f8fafc", "bg": "#12161e", "rect": { "x": 160.0, "y": 180.0, "w": 600.0, "h": 80.0 } },
                { "id": "cta", "role": "button", "font_size_px": 16.0, "fg": "#f8fafc", "bg": "#12161e", "rect": { "x": 160.0, "y": 276.0, "w": 220.0, "h": 48.0 } },
                { "id": "next", "role": "text", "font_size_px": 16.0, "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 160.0, "y": 640.0, "w": 600.0, "h": 48.0 } }
            ]
        }]
    })
    .to_string();
    let (_, pj) = run_json("matrix:editorial-craft\n", &prox)?;
    assert_eq!(cell(&pj, "DSN-020", "desktop"), json!(1.0), "{pj}");
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn golden_editorial_hero_hybrid_with_dark_photo_and_white_caption() -> Res {
    use nfrd_core::skills::design::vision::{
        RgbaImage, VisualAuditOptions, audit_ux_visual, encode_png_rgba,
    };
    let make_png = |w: u32, h: u32, photo_rect: [u32; 4]| -> Result<Vec<u8>, Box<dyn Error>> {
        let mut pixels = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            pixels.extend_from_slice(&[244, 246, 248, 255]);
        }
        for y in photo_rect[1]..(photo_rect[1] + photo_rect[3]).min(h) {
            for x in photo_rect[0]..(photo_rect[0] + photo_rect[2]).min(w) {
                let off = ((y * w + x) * 4) as usize;
                pixels[off..off + 4].copy_from_slice(&[18, 22, 30, 255]);
            }
        }
        Ok(encode_png_rgba(&RgbaImage {
            width: w,
            height: h,
            pixels,
        })?)
    };
    let ph = make_png(390, 844, [24, 24, 342, 420])?;
    let dk = make_png(1440, 900, [120, 24, 1200, 544])?;
    let out = audit_ux_visual(
        &[("phone", &ph), ("desktop", &dk)],
        VisualAuditOptions {
            hybrid_scene_json: Some(FIX_EDITORIAL),
            matrix_preset: Some("editorial-craft"),
            json_output: true,
            ..Default::default()
        },
    )?;
    let parsed: Value = serde_json::from_str(&out)?;
    assert_eq!(parsed["verdict"], "Clean", "{out}");
    Ok(())
}

#[test]
fn golden_saas_strict_clean_and_counterfactuals_fail() -> Res {
    for preset in ["strict-wcag", "material-3"] {
        let (_, p) = run_json(&format!("matrix:{preset}\n"), FIX_SAAS)?;
        assert_eq!(p["verdict"], "Clean", "{preset}: {p}");
    }
    let mut partial: Value = serde_json::from_str(FIX_SAAS)?;
    partial["viewports"][1]["nodes"]
        .as_array_mut()
        .ok_or("nodes")?
        .push(json!({"id":"m2","role":"media","rect":{"x":520.0,"y":364.0,"w":880.0,"h":440.0}}));
    partial["viewports"][1]["coverage"] =
        json!({"eligible_nodes":6,"collected_nodes":6,"truncated":false});
    let (_, pp) = run_json("matrix:strict-wcag\n", &partial.to_string())?;
    assert_eq!(cell(&pp, "DSN-015", "desktop"), json!(-1.0), "{pp}");

    let mut conc: Value = serde_json::from_str(FIX_SAAS)?;
    conc["viewports"][1]["nodes"]
        .as_array_mut()
        .ok_or("nodes")?
        .push(json!({"id":"m2","role":"media","rect":{"x":280.0,"y":364.0,"w":880.0,"h":440.0}}));
    conc["viewports"][1]["coverage"] =
        json!({"eligible_nodes":6,"collected_nodes":6,"truncated":false});
    let (_, cp) = run_json("matrix:strict-wcag\n", &conc.to_string())?;
    assert_eq!(cell(&cp, "DSN-015", "desktop"), json!(-1.0), "{cp}");

    conc["viewports"][1]["nodes"][5]["decorative_overlap"] = json!(true);
    let (_, dec) = run_json("matrix:strict-wcag\n", &conc.to_string())?;
    assert_eq!(cell(&dec, "DSN-015", "desktop"), json!(1.0), "{dec}");

    conc["viewports"][1]["nodes"][5]["decorative_overlap"] = json!(false);
    conc["viewports"][1]["nodes"][5]["z_index"] = json!(1);
    let (_, zp) = run_json("matrix:strict-wcag\n", &conc.to_string())?;
    assert_eq!(cell(&zp, "DSN-015", "desktop"), json!(1.0), "{zp}");
    Ok(())
}

#[test]
fn golden_saas_contrast_target_and_proximity_counterfactuals() -> Res {
    let mut low_c: Value = serde_json::from_str(FIX_SAAS)?;
    low_c["viewports"][1]["nodes"][2]["rendered_contrast"] = json!(2.5);
    assert_eq!(
        run_json("matrix:strict-wcag\n", &low_c.to_string())?.1["verdict"],
        "High"
    );

    let mut tiny_t: Value = serde_json::from_str(FIX_SAAS)?;
    tiny_t["viewports"][0]["nodes"][4]["rect"]["h"] = json!(18.0);
    assert_eq!(
        run_json("matrix:strict-wcag\n", &tiny_t.to_string())?.1["verdict"],
        "High"
    );

    let mut crowd: Value = serde_json::from_str(FIX_SAAS)?;
    crowd["viewports"][1]["nodes"][1]["rect"]["y"] = json!(120.0);
    crowd["viewports"][1]["nodes"][2]["rect"]["y"] = json!(228.0);
    assert!(
        cell(
            &run_json("matrix:strict-wcag\n", &crowd.to_string())?.1,
            "DSN-020",
            "desktop"
        )
        .as_f64()
        .is_some_and(|v| v < 0.0)
    );
    Ok(())
}

#[test]
fn strict_coverage_invariants_and_post_scope_analyzed_nodes() -> Res {
    let mk = |cov: Value| -> String {
        json!({
            "scene_version": 1, "profile": "saas-dashboard",
            "viewports": [{
                "tier": "desktop", "width": 1440.0, "height": 900.0, "coverage": cov,
                "nodes": [{ "id": "a", "role": "text", "rect": { "x": 220.0, "y": 150.0, "w": 1000.0, "h": 600.0 } }]
            }]
        })
        .to_string()
    };
    for bad in [
        json!({"eligible_nodes": 5, "collected_nodes": 1, "truncated": false}),
        json!({"eligible_nodes": 5, "collected_nodes": 2, "truncated": true}),
        json!({"eligible_nodes": 0, "collected_nodes": 1, "truncated": false}),
    ] {
        let (_, j) = run_json("", &mk(bad))?;
        assert_eq!(j["verdict"], "Incomplete", "{j}");
        assert_eq!(j["incomplete_reason"], "invalid_coverage", "{j}");
    }
    let (_, explicit) = run_json(
        "",
        &mk(json!({"eligible_nodes": 1, "collected_nodes": 1, "truncated": true})),
    )?;
    assert_eq!(explicit["coverage_status"], "partial", "{explicit}");

    let full = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop", "width": 1440.0, "height": 900.0,
            "coverage": { "eligible_nodes": 2, "collected_nodes": 2, "truncated": false },
            "nodes": [
                { "id": "top", "role": "text", "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 220.0, "y": 150.0, "w": 1000.0, "h": 600.0 } },
                { "id": "btm", "role": "text", "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 220.0, "y": 1100.0, "w": 400.0, "h": 60.0 } }
            ]
        }]
    })
    .to_string();
    let (_, sc) = run_json("scope:viewport\n", &full)?;
    assert_eq!(sc["coverage"][0]["collected_nodes"], json!(2));
    assert_eq!(sc["coverage"][0]["analyzed_nodes"], json!(1));
    assert_eq!(sc["coverage_status"], "partial", "{sc}");
    assert!(
        sc["coverage_warning"]
            .as_str()
            .is_some_and(|s| s.starts_with("SCOPED AUDIT:")),
        "{sc}"
    );
    Ok(())
}

#[test]
fn touch_floor_24_ramp_and_type_scale_max_validation() -> Res {
    let score_for = |h: f64| -> Result<f64, Box<dyn Error>> {
        let s = json!({
            "scene_version": 1, "profile": "editorial-longform",
            "viewports": [{
                "tier": "phone", "width": 390.0, "height": 844.0,
                "nodes": [
                    { "id": "m", "role": "media", "rect": { "x": 40.0, "y": 120.0, "w": 310.0, "h": 480.0 } },
                    { "id": "b", "role": "button", "rect": { "x": 40.0, "y": 650.0, "w": 310.0, "h": h } }
                ]
            }]
        })
        .to_string();
        let (_, j) = run_json("matrix:editorial-craft\n", &s)?;
        cell(&j, "DSN-017", "phone")
            .as_f64()
            .ok_or_else(|| "missing DSN-017".into())
    };
    assert!((score_for(24.0)? - 0.0).abs() < 0.01);
    assert!(score_for(28.0)? > 0.0);
    assert!(score_for(21.7)? < 0.0);
    assert!((score_for(18.0)? + 0.5).abs() < 0.05);

    for bad_max in [1, 17] {
        let raw = json!({
            "spec_version": 1, "id": "bad-scale", "type_scale_max": bad_max,
            "whitespace": [0.1, 0.2, 0.3, 0.5, 0.7, 0.9],
            "align_pass": 0.7, "align_fail": 0.9, "contrast_floor": 4.5,
            "touch_floor": 24.0, "balance_pass": 0.2
        })
        .to_string();
        assert_eq!(parse_matrix_spec(&raw), Err("invalid_type_scale_max"));
    }
    Ok(())
}
