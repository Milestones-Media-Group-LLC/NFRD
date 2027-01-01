#![cfg(feature = "design")]

use nfrd_core::Error;
use nfrd_core::skills::design::audit_ux_matrix;
use serde_json::{Value, json};
use std::error::Error as StdError;

type Res = Result<(), Box<dyn StdError>>;

fn run_pair(prefix: &str, scene: &Value) -> Result<(String, Value), Box<dyn StdError>> {
    let tsv = audit_ux_matrix(&format!("{prefix}{scene}"))?;
    let raw = audit_ux_matrix(&format!("format:json\n{prefix}{scene}"))?;
    Ok((tsv, serde_json::from_str(&raw)?))
}

fn cell(parsed: &Value, rule: &str, col: &str) -> Value {
    parsed["matrix"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["rule"] == rule))
        .map(|row| row["cells"][col].clone())
        .unwrap_or(Value::Null)
}

fn finding<'a>(parsed: &'a Value, rule: &str) -> Option<&'a Value> {
    parsed["findings"]
        .as_array()?
        .iter()
        .find(|f| f["rule"] == rule)
}

fn node(id: &str, role: &str, rect: [f64; 4], font_size_px: f64) -> Value {
    json!({
        "id": id, "role": role,
        "rect": { "x": rect[0], "y": rect[1], "w": rect[2], "h": rect[3] },
        "font_size_px": font_size_px, "fg": "#18181b", "bg": "#f8fafc"
    })
}

fn desk_scene(nodes: Value) -> Value {
    json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [{ "tier": "desktop", "width": 1440.0, "height": 900.0, "nodes": nodes }]
    })
}

#[test]
fn issue_140_scope_viewport_vs_full_document_and_local_neighborhood() -> Res {
    let mut below = node("btm", "text", [220.0, 1100.0, 400.0, 80.0], 16.0);
    below["rendered_contrast"] = json!(2.0);
    let scene = desk_scene(json!([
        node("top", "text", [220.0, 150.0, 1000.0, 600.0], 16.0),
        below
    ]));

    let (full_tsv, full_j) = run_pair("", &scene)?;
    assert!(!full_tsv.contains("scope:"), "{full_tsv}");
    assert_eq!(full_j["scope"], "full_document");
    assert_eq!(full_j["verdict"], "High", "{full_j}");

    let (vp_tsv, vp_j) = run_pair("scope:viewport\n", &scene)?;
    assert!(vp_tsv.contains("scope: viewport"), "{vp_tsv}");
    assert_eq!(vp_j["scope"], "viewport");
    assert_eq!(vp_j["verdict"], "Clean", "{vp_j}");

    let mut json_scoped = scene;
    json_scoped["scope"] = json!("viewport");
    let (_, js_j) = run_pair("", &json_scoped)?;
    assert_eq!(js_j["verdict"], "Clean", "{js_j}");

    for bad in ["scope:bogus\n{}", "scope:viewport\nscope:full_document\n{}"] {
        assert!(matches!(audit_ux_matrix(bad), Err(Error::NotFound(_))));
    }

    // Distant external node > vp.height away must not distort local DSN-020 proximity.
    let mut h = node("h", "heading", [220.0, 100.0, 1000.0, 40.0], 32.0);
    h["level"] = json!(1);
    h["label_for"] = json!("p");
    let distant = desk_scene(json!([
        h,
        node("p", "text", [220.0, 148.0, 1000.0, 60.0], 16.0),
        node("far", "text", [220.0, 2200.0, 1000.0, 60.0], 16.0)
    ]));
    let (_, dj) = run_pair("", &distant)?;
    assert!(
        cell(&dj, "DSN-020", "desktop")
            .as_f64()
            .is_some_and(|v| v >= 0.0),
        "{dj}"
    );
    Ok(())
}

#[test]
fn issue_142_one_sided_proximity_and_detached_anchor() -> Res {
    let mut h_tight = node("h3", "heading", [220.0, 120.0, 1000.0, 40.0], 24.0);
    h_tight["label_for"] = json!("p");
    let tight = desk_scene(json!([
        h_tight,
        node("p", "text", [220.0, 160.0, 1000.0, 60.0], 16.0),
        node("next", "text", [220.0, 240.0, 1000.0, 60.0], 16.0)
    ]));
    let (_, tj) = run_pair("", &tight)?;
    assert_eq!(cell(&tj, "DSN-020", "desktop"), json!(1.0), "{tj}");

    let mut h_crowd = node("h", "heading", [220.0, 100.0, 1000.0, 40.0], 24.0);
    h_crowd["label_for"] = json!("p");
    let crowded = desk_scene(json!([
        h_crowd,
        node("p", "text", [220.0, 160.0, 1000.0, 60.0], 16.0),
        node("ext", "text", [220.0, 38.0, 1000.0, 40.0], 16.0)
    ]));
    let (_, cj) = run_pair("", &crowded)?;
    let cf = finding(&cj, "DSN-020").ok_or("missing DSN-020")?;
    assert_eq!(cf["relation"], "proximity", "{cf}");
    assert!(
        cell(&cj, "DSN-020", "desktop")
            .as_f64()
            .is_some_and(|v| v < 0.0)
    );

    let mut lbl = node("lbl", "label", [220.0, 40.0, 1000.0, 24.0], 14.0);
    lbl["label_for"] = json!("inp");
    let detached = desk_scene(json!([
        lbl,
        node("inp", "input", [220.0, 136.0, 1000.0, 48.0], 16.0)
    ]));
    let (_, dj) = run_pair("", &detached)?;
    let df = finding(&dj, "DSN-020").ok_or("missing anchor_detached")?;
    assert_eq!(df["relation"], "anchor_detached", "{df}");
    Ok(())
}

#[test]
fn issue_142_role_aware_typography_scale_and_inversion() -> Res {
    let mut mixed = Vec::new();
    let hs = [22.0, 26.0, 30.0, 36.0];
    let ts = [12.0, 14.0, 16.0, 18.0];
    for i in 0..4 {
        let x = 80.0 + i as f64 * 320.0;
        let mut h = node(&format!("h{i}"), "heading", [x, 80.0, 260.0, 40.0], hs[i]);
        h["label_for"] = json!(format!("t{i}"));
        mixed.push(h);
        mixed.push(node(
            &format!("t{i}"),
            "text",
            [x, 124.0, 260.0, 48.0],
            ts[i],
        ));
    }
    let (_, mj) = run_pair("", &desk_scene(json!(mixed)))?;
    assert_eq!(cell(&mj, "DSN-020", "desktop"), json!(1.0), "{mj}");

    let soup = |n: usize| -> Value {
        let arr: Vec<Value> = (0..n)
            .map(|i| {
                node(
                    &format!("t{i}"),
                    "text",
                    [120.0, 20.0 + i as f64 * 40.0, 600.0, 32.0],
                    10.0 + i as f64 * 2.0,
                )
            })
            .collect();
        desk_scene(json!(arr))
    };
    let (_, s7) = run_pair("", &soup(7))?;
    let f7 = finding(&s7, "DSN-020").ok_or("missing type_scale 7")?;
    assert_eq!(f7["severity"], "Review", "{f7}");
    assert_eq!(f7["relation"], "type_scale", "{f7}");
    assert_eq!(f7["scope"], "document", "{f7}");
    assert!(!f7["refs"].as_array().ok_or("refs")?.is_empty(), "{f7}");

    let (_, s9) = run_pair("", &soup(9))?;
    assert_eq!(cell(&s9, "DSN-020", "desktop"), json!(-1.0), "{s9}");

    let mut inv_h1 = node("h1", "heading", [220.0, 100.0, 1000.0, 48.0], 14.0);
    inv_h1["level"] = json!(1);
    let (_, ij) = run_pair(
        "",
        &desk_scene(json!([
            inv_h1,
            node("b", "text", [220.0, 160.0, 1000.0, 60.0], 16.0)
        ])),
    )?;
    assert_eq!(ij["verdict"], "High", "{ij}");
    assert_eq!(cell(&ij, "DSN-020", "desktop"), json!(-1.0));
    assert_eq!(
        finding(&ij, "DSN-020").map(|v| &v["relation"]),
        Some(&json!("type_hierarchy"))
    );
    Ok(())
}

#[test]
fn issue_143_intentional_media_layering() -> Res {
    let media_pair = desk_scene(json!([
        node("poster", "media", [200.0, 120.0, 800.0, 400.0], 16.0),
        node("video", "media", [200.0, 120.0, 800.0, 400.0], 16.0)
    ]));
    assert_eq!(
        cell(&run_pair("", &media_pair)?.1, "DSN-015", "desktop"),
        json!(-1.0)
    );

    let mut dec_poster = node("poster", "media", [200.0, 120.0, 800.0, 400.0], 16.0);
    dec_poster["decorative_overlap"] = json!(true);
    let dec_pair = desk_scene(json!([
        dec_poster,
        node("video", "media", [200.0, 120.0, 800.0, 400.0], 16.0)
    ]));
    assert_eq!(
        cell(&run_pair("", &dec_pair)?.1, "DSN-015", "desktop"),
        json!(1.0)
    );

    let mut z_video = node("video", "media", [200.0, 120.0, 800.0, 400.0], 16.0);
    z_video["z_index"] = json!(1);
    let z_pair = desk_scene(json!([
        node("poster", "media", [200.0, 120.0, 800.0, 400.0], 16.0),
        z_video
    ]));
    assert_eq!(
        cell(&run_pair("", &z_pair)?.1, "DSN-015", "desktop"),
        json!(1.0)
    );

    let backdrop = desk_scene(json!([
        node("bg-hero", "media", [200.0, 100.0, 1000.0, 500.0], 16.0),
        node("fg-link", "link", [320.0, 300.0, 300.0, 60.0], 16.0)
    ]));
    assert_eq!(
        cell(&run_pair("", &backdrop)?.1, "DSN-015", "desktop"),
        json!(1.0)
    );

    let bad_btn = desk_scene(json!([
        node("b1", "button", [200.0, 100.0, 200.0, 48.0], 16.0),
        node("b2", "button", [250.0, 100.0, 200.0, 48.0], 16.0)
    ]));
    let (_, bb) = run_pair("", &bad_btn)?;
    assert_eq!(bb["verdict"], "High");
    assert_eq!(cell(&bb, "DSN-015", "desktop"), json!(-1.0));
    Ok(())
}

#[test]
fn issue_143_responsive_crop_aspect_drift() -> Res {
    let media_vp = |tier: &str, w: f64, h: f64, mw: f64, mh: f64, crop: bool, nat: Option<f64>| {
        let mut m = node("hero", "media", [20.0, 40.0, mw, mh], 16.0);
        m["responsive_crop"] = json!(crop);
        if let Some(a) = nat {
            m["natural_aspect"] = json!(a);
        }
        json!({ "tier": tier, "width": w, "height": h, "nodes": [m] })
    };
    let cover = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [media_vp("phone", 390.0, 844.0, 100.0, 200.0, true, None), media_vp("desktop", 1440.0, 900.0, 400.0, 100.0, true, None)]
    });
    assert!(cell(&run_pair("", &cover)?.1, "DSN-026", "cross").is_null());

    let fill_bad = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [media_vp("phone", 390.0, 844.0, 100.0, 200.0, true, Some(4.0)), media_vp("desktop", 1440.0, 900.0, 400.0, 100.0, true, Some(4.0))]
    });
    assert!(
        cell(&run_pair("", &fill_bad)?.1, "DSN-026", "cross")
            .as_f64()
            .is_some_and(|v| v < 0.0)
    );

    let uncropped = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [media_vp("phone", 390.0, 844.0, 100.0, 200.0, false, None), media_vp("desktop", 1440.0, 900.0, 400.0, 100.0, false, None)]
    });
    assert!(
        cell(&run_pair("", &uncropped)?.1, "DSN-026", "cross")
            .as_f64()
            .is_some_and(|v| v < 0.0)
    );
    Ok(())
}

#[test]
fn issue_144_coverage_metadata_and_finding_diagnostics() -> Res {
    let mut bad_node = node("t", "text", [220.0, 150.0, 1000.0, 600.0], 16.0);
    bad_node["rendered_contrast"] = json!(2.0);
    let mut scene = desk_scene(json!([bad_node]));
    scene["viewports"][0]["coverage"] =
        json!({ "eligible_nodes": 320, "collected_nodes": 1, "truncated": true });
    let (tsv, j) = run_pair("", &scene)?;
    assert!(tsv.contains("truncated: true"), "{tsv}");
    assert_eq!(j["truncated"], json!(true));
    assert_eq!(j["coverage"][0]["eligible_nodes"], json!(320));
    assert_eq!(j["coverage"][0]["collected_nodes"], json!(1));
    assert_eq!(j["coverage"][0]["truncated"], json!(true));

    let f = finding(&j, "DSN-024").ok_or("missing DSN-024")?;
    assert!(f["scope"].is_string(), "{f}");
    assert!(f["confidence"].is_number(), "{f}");
    assert_eq!(f["evidence"], "dom", "{f}");

    for cov in [
        json!({ "eligible_nodes": 10, "collected_nodes": 20, "truncated": true }),
        json!({ "eligible_nodes": 300, "collected_nodes": 257, "truncated": true }),
    ] {
        let mut s = desk_scene(json!([]));
        s["viewports"][0]["coverage"] = cov;
        let (_, inc) = run_pair("", &s)?;
        assert_eq!(inc["verdict"], "Incomplete", "{inc}");
        assert_eq!(inc["incomplete_reason"], "invalid_coverage", "{inc}");
    }
    Ok(())
}
