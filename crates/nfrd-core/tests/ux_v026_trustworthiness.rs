#![cfg(feature = "design")]

use nfrd_core::skills::design::{
    UxManifold, VIEWPORT_KNOTS_PX, audit_ux_matrix, baseline_from_report_json,
    builtin_matrix_preset, builtin_ux_manifold, calibrate_matrix_spec, compare_ux_baseline,
    distill_ux_manifold, manifold_config_digest, parse_ux_baseline, render_ux_baseline_json,
};
use serde_json::{Value, json};
use std::path::Path;

type Res = Result<(), Box<dyn std::error::Error>>;

fn report_json(prefix: &str, body: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let raw = audit_ux_matrix(&format!("format:json\n{prefix}{body}"))?;
    Ok(serde_json::from_str(&raw)?)
}

fn fixture_dir(rel: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

fn load_cohort(rel: &str) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let mut entries: Vec<_> = std::fs::read_dir(fixture_dir(rel))?
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .collect();
    entries.sort_by_key(|e| e.file_name());
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let body = std::fs::read_to_string(entry.path())?;
        out.push((name, body));
    }
    Ok(out)
}

fn scene_with_nodes(profile: &str, nodes: Vec<Value>) -> String {
    json!({
        "scene_version": 1,
        "profile": profile,
        "scope": "viewport",
        "viewports": [{
            "tier": "desktop",
            "width": 1440.0,
            "height": 900.0,
            "coverage": { "eligible_nodes": nodes.len(), "collected_nodes": nodes.len(), "truncated": false },
            "nodes": nodes
        }]
    })
    .to_string()
}

fn text_node(id: &str, y: f64, fg: &str, bg: &str, extra: &[(&str, Value)]) -> Value {
    let mut obj = json!({
        "id": id,
        "role": "text",
        "font_size_px": 16.0,
        "fg": fg,
        "bg": bg,
        "rect": { "x": 120.0, "y": y, "w": 1200.0, "h": 140.0 }
    });
    if let Some(map) = obj.as_object_mut() {
        for (k, v) in extra {
            map.insert((*k).into(), v.clone());
        }
    }
    obj
}

fn has_finding(r: &Value, rule: &str, severity: &str, relation: &str) -> bool {
    r["findings"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|f| f["rule"] == rule && f["severity"] == severity && f["relation"] == relation)
    })
}

fn find_signatures(r: &Value) -> Vec<(String, String, String, String, String)> {
    r["findings"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|f| {
                    (
                        f["rule"].as_str().unwrap_or("").to_string(),
                        f["severity"].as_str().unwrap_or("").to_string(),
                        f["viewport"].as_str().unwrap_or("").to_string(),
                        f["score"].to_string(),
                        f["relation"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    fn go(cur: &mut Vec<usize>, used: &mut [bool], out: &mut Vec<Vec<usize>>) {
        if cur.len() == used.len() {
            out.push(cur.clone());
            return;
        }
        for i in 0..used.len() {
            if !used[i] {
                used[i] = true;
                cur.push(i);
                go(cur, used, out);
                cur.pop();
                used[i] = false;
            }
        }
    }
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut used = vec![false; n];
    go(&mut cur, &mut used, &mut out);
    out
}

#[test]
fn p0_solitary_uncertainty_stays_review_and_normative_pass() -> Res {
    let cases = [
        (
            "animated",
            text_node(
                "anim",
                360.0,
                "#949494",
                "#ffffff",
                &[("animated", json!(true))],
            ),
        ),
        (
            "gradient",
            json!({
                "id": "grad", "role": "text", "font_size_px": 16.0,
                "bg_kind": "gradient", "pixel_contrast": 3.0,
                "rect": { "x": 120.0, "y": 360.0, "w": 1200.0, "h": 140.0 }
            }),
        ),
        (
            "translucent",
            text_node(
                "trans",
                360.0,
                "#767676",
                "rgba(255,255,255,0.5)",
                &[("bg_kind", json!("translucent"))],
            ),
        ),
    ];
    for (label, node) in cases {
        let heading = json!({
            "id": "h", "role": "heading", "level": 1, "font_size_px": 32.0,
            "fg": "#18181b", "bg": "#f8fafc",
            "rect": { "x": 120.0, "y": 80.0, "w": 1200.0, "h": 240.0 }
        });
        let r = report_json(
            "scope:viewport\nmatrix:editorial-craft\ncurve:golden-30\n",
            &scene_with_nodes("editorial-longform", vec![heading, node]),
        )?;
        assert_eq!(r["verdict"], "Review", "{label}: {r}");
        assert!(
            r["min_hard"].is_null() || r["min_hard"].as_f64().is_some_and(|v| v >= 0.0),
            "{label}: {r}"
        );
        assert!(
            r["min_soft"].as_f64().is_some_and(|v| v < 0.0),
            "{label}: {r}"
        );
        assert_eq!(r["curve"]["normative_status"], "pass", "{label}: {r}");
    }
    Ok(())
}

#[test]
fn p0_uncertainty_never_suppresses_confirmed_failures_and_is_monotonic() -> Res {
    let mild_confirmed = text_node("mild", 80.0, "#7b7b7b", "#ffffff", &[]);
    let uncertain_nodes = [
        text_node(
            "anim",
            232.0,
            "#949494",
            "#ffffff",
            &[("animated", json!(true))],
        ),
        json!({
            "id": "grad", "role": "text", "font_size_px": 16.0,
            "bg_kind": "gradient", "pixel_contrast": 3.0,
            "rect": { "x": 120.0, "y": 384.0, "w": 1200.0, "h": 140.0 }
        }),
        text_node(
            "trans",
            536.0,
            "#767676",
            "rgba(255,255,255,0.5)",
            &[("bg_kind", json!("translucent"))],
        ),
        text_node("halation", 688.0, "#000000", "#ffffff", &[]),
    ];

    let base = report_json(
        "scope:viewport\nmatrix:editorial-craft\ncurve:golden-30\n",
        &scene_with_nodes("editorial-longform", vec![mild_confirmed.clone()]),
    )?;
    assert_eq!(base["verdict"], "High", "{base}");
    let base_hard = base["min_hard"].as_f64().ok_or("missing min_hard")?;
    assert!(base_hard < 0.0, "{base}");

    // Monotonicity: appending 1..=4 unrelated uncertain nodes never improves verdict or min_hard.
    for count in 1..=uncertain_nodes.len() {
        let mut nodes = vec![mild_confirmed.clone()];
        nodes.extend_from_slice(&uncertain_nodes[..count]);
        let r = report_json(
            "scope:viewport\nmatrix:editorial-craft\ncurve:golden-30\n",
            &scene_with_nodes("editorial-longform", nodes),
        )?;
        assert_eq!(r["verdict"], "High", "count={count}: {r}");
        let cur_hard = r["min_hard"].as_f64().ok_or("missing min_hard")?;
        assert!(cur_hard <= base_hard + 1e-9, "count={count}: {r}");
        assert_eq!(r["curve"]["hard_gate_passed"], false, "{r}");
        assert_eq!(r["curve"]["normative_status"], "fail", "{r}");
        assert!(
            has_finding(&r, "DSN-024", "High", "contrast"),
            "confirmed finding missing: {r}"
        );
        assert!(
            r["findings"].as_array().is_some_and(|arr| arr
                .iter()
                .any(|f| f["rule"] == "DSN-024" && f["severity"] == "Review")),
            "advisory finding missing: {r}"
        );
    }

    // Case 2: DSN-015 overlap + animated node remains High.
    let overlap_scene = scene_with_nodes(
        "editorial-longform",
        vec![
            text_node("ov1", 100.0, "#18181b", "#f8fafc", &[]),
            text_node("ov2", 110.0, "#18181b", "#f8fafc", &[]),
            uncertain_nodes[0].clone(),
        ],
    );
    let r_ov = report_json("scope:viewport\nmatrix:editorial-craft\n", &overlap_scene)?;
    assert_eq!(r_ov["verdict"], "High", "{r_ov}");
    assert!(has_finding(&r_ov, "DSN-015", "High", "overlap"), "{r_ov}");

    // Case 3: confirmed soft-rule High (DSN-017 clickable_div) + animated node remains High.
    let soft_high = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "phone", "width": 390.0, "height": 844.0,
            "nodes": [
                { "id": "cd", "role": "text", "clickable_div": true, "font_size_px": 16.0, "fg": "#18181b", "bg": "#f8fafc", "rect": { "x": 24.0, "y": 120.0, "w": 180.0, "h": 44.0 } },
                { "id": "anim", "role": "text", "animated": true, "font_size_px": 16.0, "fg": "#777777", "bg": "#ffffff", "rect": { "x": 24.0, "y": 240.0, "w": 220.0, "h": 28.0 } }
            ]
        }]
    })
    .to_string();
    let r_sh = report_json("scope:viewport\nmatrix:editorial-craft\n", &soft_high)?;
    assert_eq!(r_sh["verdict"], "High", "{r_sh}");
    assert!(
        has_finding(&r_sh, "DSN-017", "High", "clickable_div"),
        "{r_sh}"
    );
    Ok(())
}

#[test]
fn p0_exact_24_node_permutations_and_viewport_order_are_invariant() -> Res {
    let base_nodes = [
        text_node("mild", 100.0, "#7b7b7b", "#ffffff", &[]),
        text_node("severe", 160.0, "#cccccc", "#ffffff", &[]),
        text_node(
            "anim",
            220.0,
            "#777777",
            "#ffffff",
            &[("animated", json!(true))],
        ),
        json!({
            "id": "clean_h", "role": "heading", "level": 1, "font_size_px": 32.0,
            "fg": "#18181b", "bg": "#f8fafc",
            "rect": { "x": 80.0, "y": 32.0, "w": 420.0, "h": 48.0 }
        }),
    ];
    let perms = permutations(base_nodes.len());
    assert_eq!(perms.len(), 24);
    let mut ref_out: Option<Value> = None;
    let mut ref_sigs = Vec::new();
    for p in perms {
        let nodes = p.into_iter().map(|i| base_nodes[i].clone()).collect();
        let r = report_json(
            "scope:viewport\nmatrix:editorial-craft\ncurve:golden-30\n",
            &scene_with_nodes("editorial-longform", nodes),
        )?;
        let sigs = find_signatures(&r);
        match &ref_out {
            None => {
                ref_sigs = sigs;
                ref_out = Some(r);
            }
            Some(expected) => {
                assert_eq!(r["verdict"], expected["verdict"]);
                assert_eq!(r["min_hard"], expected["min_hard"]);
                assert_eq!(r["min_soft"], expected["min_soft"]);
                assert_eq!(r["min_cell"], expected["min_cell"]);
                assert_eq!(r["matrix"], expected["matrix"]);
                assert_eq!(r["curve"]["distance"], expected["curve"]["distance"]);
                assert_eq!(r["curve"]["score"], expected["curve"]["score"]);
                assert_eq!(
                    r["curve"]["worst_viewport"],
                    expected["curve"]["worst_viewport"]
                );
                assert_eq!(sigs, ref_sigs);
            }
        }
    }

    // Reversed viewport order on a 4-viewport fixture must produce identical evaluation.
    let linear_raw = std::fs::read_to_string(fixture_dir("ux_golden_30/03_linear.json"))?;
    let mut rev: Value = serde_json::from_str(&linear_raw)?;
    if let Some(vps) = rev["viewports"].as_array_mut() {
        vps.reverse();
    }
    let fwd_r = report_json(
        "scope:viewport\nmatrix:golden-30\ncurve:golden-30\n",
        &linear_raw,
    )?;
    let rev_r = report_json(
        "scope:viewport\nmatrix:golden-30\ncurve:golden-30\n",
        &rev.to_string(),
    )?;
    assert_eq!(rev_r["verdict"], fwd_r["verdict"]);
    assert_eq!(rev_r["min_hard"], fwd_r["min_hard"]);
    assert_eq!(rev_r["min_soft"], fwd_r["min_soft"]);
    assert_eq!(rev_r["min_cell"], fwd_r["min_cell"]);
    assert_eq!(rev_r["matrix"], fwd_r["matrix"]);
    assert_eq!(rev_r["curve"]["distance"], fwd_r["curve"]["distance"]);
    assert_eq!(rev_r["curve"]["score"], fwd_r["curve"]["score"]);
    assert_eq!(
        rev_r["curve"]["worst_viewport"],
        fwd_r["curve"]["worst_viewport"]
    );
    assert_eq!(find_signatures(&rev_r), find_signatures(&fwd_r));
    Ok(())
}

#[test]
fn p0_provenance_rejects_forged_hybrid_and_contradictory_states() -> Res {
    let dom_raw = std::fs::read_to_string(fixture_dir("ux_golden/milestones_viewport.json"))?;
    let mut bare_hybrid: Value = serde_json::from_str(&dom_raw)?;
    for vp in bare_hybrid["viewports"].as_array_mut().ok_or("vps")? {
        vp["source"] = json!("hybrid");
    }
    let r_bare = report_json(
        "scope:viewport\nmatrix:editorial-craft\n",
        &bare_hybrid.to_string(),
    )?;
    assert_eq!(r_bare["verdict"], "Incomplete", "{r_bare}");
    assert_eq!(
        r_bare["incomplete_reason"], "unverified_hybrid_source",
        "{r_bare}"
    );
    assert_ne!(r_bare["pixel_coverage_status"], "complete", "{r_bare}");

    // Stuffed hybrid with forged pixel_capture + pixel_stats + pixel_contrast + halo_luma_sigma.
    let mut stuffed_hybrid = bare_hybrid;
    for vp in stuffed_hybrid["viewports"].as_array_mut().ok_or("vps")? {
        vp["pixel_capture"] = json!({
            "width": vp["width"].as_f64().unwrap_or(1440.0) as u32,
            "height": vp["height"].as_f64().unwrap_or(900.0) as u32,
            "dpr": 1.0,
            "full_page": false
        });
        vp["pixel_stats"] = json!({
            "clutter_tile_ratio": 0.1,
            "centroid_x": 0.5,
            "centroid_y": 0.5,
            "halo_luma_sigma_max": 0.02,
            "harsh_bw_ratio": 0.01
        });
        if let Some(first) = vp["nodes"].as_array_mut().and_then(|a| a.first_mut()) {
            first["pixel_contrast"] = json!(12.0);
            first["halo_luma_sigma"] = json!(0.02);
        }
    }
    let r_stuffed = report_json(
        "scope:viewport\nmatrix:editorial-craft\n",
        &stuffed_hybrid.to_string(),
    )?;
    assert_eq!(r_stuffed["verdict"], "Incomplete", "{r_stuffed}");
    assert_eq!(
        r_stuffed["incomplete_reason"], "unverified_hybrid_source",
        "{r_stuffed}"
    );

    // Contradictory screenshot with DOM fg/bg.
    let ss_dom = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "source": "screenshot", "width": 1440.0, "height": 900.0,
            "nodes": [text_node("s0", 80.0, "#18181b", "#f8fafc", &[])]
        }]
    })
    .to_string();
    let r_ss_dom = report_json("scope:viewport\nmatrix:editorial-craft\n", &ss_dom)?;
    assert_eq!(r_ss_dom["verdict"], "Incomplete", "{r_ss_dom}");
    assert_eq!(
        r_ss_dom["incomplete_reason"], "contradictory_screenshot_dom",
        "{r_ss_dom}"
    );

    // Screenshot with stuffed pixel_stats.
    let ss_stuffed = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "source": "screenshot", "width": 1440.0, "height": 900.0,
            "pixel_stats": { "clutter_tile_ratio": 0.2, "centroid_x": 0.5, "centroid_y": 0.5 },
            "nodes": [{ "id": "seg_0", "role": "text", "rect": { "x": 80.0, "y": 80.0, "w": 200.0, "h": 40.0 } }]
        }]
    })
    .to_string();
    let r_ss_st = report_json("scope:viewport\nmatrix:editorial-craft\n", &ss_stuffed)?;
    assert_eq!(r_ss_st["verdict"], "Incomplete", "{r_ss_st}");
    assert_eq!(
        r_ss_st["incomplete_reason"], "unverified_pixel_source",
        "{r_ss_st}"
    );

    // Bare legacy screenshot JSON is marked unverified with has_pixels: false.
    let ss_bare = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "desktop", "source": "screenshot", "width": 1440.0, "height": 900.0,
            "nodes": [{ "id": "seg_0", "role": "text", "rect": { "x": 80.0, "y": 80.0, "w": 200.0, "h": 40.0 } }]
        }]
    })
    .to_string();
    let r_ss_bare = report_json("scope:viewport\nmatrix:editorial-craft\n", &ss_bare)?;
    assert_eq!(
        r_ss_bare["pixel_coverage_status"], "unverified",
        "{r_ss_bare}"
    );
    assert_eq!(r_ss_bare["coverage_status"], "partial", "{r_ss_bare}");
    if let Some(cov) = r_ss_bare["coverage"].as_array() {
        assert!(cov.iter().all(|c| c["has_pixels"] == false), "{r_ss_bare}");
    }

    // DOM with stuffed pixel_stats alone never claims complete pixel coverage.
    let mut dom_stats_only: Value = serde_json::from_str(&dom_raw)?;
    dom_stats_only["viewports"][0]["pixel_stats"] =
        json!({ "clutter_tile_ratio": 0.1, "centroid_x": 0.5, "centroid_y": 0.5 });
    let r_dom_only = report_json(
        "scope:viewport\nmatrix:editorial-craft\n",
        &dom_stats_only.to_string(),
    )?;
    assert_ne!(
        r_dom_only["pixel_coverage_status"], "complete",
        "{r_dom_only}"
    );
    assert!(
        r_dom_only["coverage"]
            .as_array()
            .is_some_and(|a| a.iter().all(|c| c["has_pixels"] == false)),
        "{r_dom_only}"
    );

    // DOM with stuffed pixel_capture + pixel_stats is rejected.
    let mut dom_stuffed = dom_stats_only;
    dom_stuffed["viewports"][0]["pixel_capture"] = json!({
        "width": 1440,
        "height": 900,
        "dpr": 1.0,
        "full_page": false
    });
    let r_dom_st = report_json(
        "scope:viewport\nmatrix:editorial-craft\n",
        &dom_stuffed.to_string(),
    )?;
    assert_eq!(r_dom_st["verdict"], "Incomplete", "{r_dom_st}");
    assert_eq!(
        r_dom_st["incomplete_reason"], "contradictory_evidence_state",
        "{r_dom_st}"
    );
    Ok(())
}

#[cfg(feature = "design-vision")]
#[test]
fn p0_vision_accepts_decoded_png_and_rejects_prestuffed_scene() -> Res {
    use nfrd_core::skills::design::vision::{
        RgbaImage, VisionError, VisualAuditOptions, audit_ux_visual, encode_png_rgba,
    };
    let (w, h) = (320u32, 240u32);
    let mut px = vec![248u8; (w * h * 4) as usize];
    for p in px.as_chunks_mut::<4>().0 {
        p[0] = 248;
        p[1] = 250;
        p[2] = 252;
        p[3] = 255;
    }
    for y in 40..72 {
        for x in 40..220 {
            let idx = ((y * w + x) * 4) as usize;
            px[idx] = 24;
            px[idx + 1] = 24;
            px[idx + 2] = 27;
        }
    }
    let png = encode_png_rgba(&RgbaImage {
        width: w,
        height: h,
        pixels: px,
    })?;

    // Positive screenshot-only mode.
    let ss_out: Value = serde_json::from_str(&audit_ux_visual(
        &[("phone", &png)],
        VisualAuditOptions {
            profile: Some("editorial-longform"),
            scope: Some("viewport"),
            matrix_preset: Some("editorial-craft"),
            json_output: true,
            ..Default::default()
        },
    )?)?;
    assert_eq!(ss_out["pixel_coverage_status"], "complete", "{ss_out}");
    assert!(ss_out["coverage"].is_null(), "{ss_out}");

    // Positive hybrid mode.
    let dom_scene = json!({
        "scene_version": 1, "profile": "editorial-longform", "scope": "viewport",
        "viewports": [{
            "tier": "phone", "source": "dom", "width": 320.0, "height": 240.0,
            "coverage": { "eligible_nodes": 1, "collected_nodes": 1, "truncated": false },
            "nodes": [{
                "id": "t1", "role": "text", "font_size_px": 16.0, "fg": "#18181b", "bg": "#f8fafc",
                "rect": { "x": 40.0, "y": 40.0, "w": 180.0, "h": 32.0 }
            }]
        }]
    })
    .to_string();
    let hyb_raw = audit_ux_visual(
        &[("phone", &png)],
        VisualAuditOptions {
            profile: Some("editorial-longform"),
            hybrid_scene_json: Some(&dom_scene),
            scope: Some("viewport"),
            matrix_preset: Some("editorial-craft"),
            json_output: true,
            ..Default::default()
        },
    )?;
    let hyb_out: Value = serde_json::from_str(&hyb_raw)?;
    assert_eq!(hyb_out["pixel_coverage_status"], "complete", "{hyb_out}");
    assert_eq!(hyb_out["coverage"][0]["has_pixels"], true, "{hyb_out}");

    // Genuine hybrid baseline rejects forged hybrid DOM scene.
    let hyb_base = baseline_from_report_json(&hyb_raw)?;
    let forged = dom_scene.replace("\"source\":\"dom\"", "\"source\":\"hybrid\"");
    let forged_raw = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:editorial-craft\n{forged}"
    ))?;
    let forged_cur = baseline_from_report_json(&forged_raw)?;
    let diff = compare_ux_baseline(&hyb_base, &forged_cur, 0.05)?;
    assert!(diff.regressed, "{diff:?}");

    // audit_ux_visual rejects pre-declared hybrid source or pre-stuffed pixel_stats.
    let pre_hyb = audit_ux_visual(
        &[("phone", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&forged),
            json_output: true,
            ..Default::default()
        },
    );
    assert_eq!(pre_hyb.err(), Some(VisionError::InvalidSceneJson));

    let mut stuffed: Value = serde_json::from_str(&dom_scene)?;
    stuffed["viewports"][0]["pixel_stats"] =
        json!({ "clutter_tile_ratio": 0.1, "centroid_x": 0.5, "centroid_y": 0.5 });
    let pre_stats = audit_ux_visual(
        &[("phone", &png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&stuffed.to_string()),
            json_output: true,
            ..Default::default()
        },
    );
    assert_eq!(pre_stats.err(), Some(VisionError::InvalidSceneJson));
    Ok(())
}

#[test]
fn p1_manifold_and_coverage_baseline_integrity() -> Res {
    let scene = std::fs::read_to_string(fixture_dir("ux_golden/milestones_viewport.json"))?;
    let raw_with = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:editorial-craft\ncurve:golden-30\n{scene}"
    ))?;
    let base = baseline_from_report_json(&raw_with)?;
    let encoded = render_ux_baseline_json(&base)?;
    let parsed = parse_ux_baseline(&encoded)?;
    let bm = parsed.manifold.as_ref().ok_or("missing manifold")?;
    assert_eq!(bm.config_digest.len(), 64);
    assert_eq!(bm.viewport_knots_px, VIEWPORT_KNOTS_PX);
    assert!(!bm.viewports.is_empty());
    assert!(bm.viewports.iter().all(|v| v.target.len() == 6));
    assert!(!compare_ux_baseline(&parsed, &parsed, 0.05)?.regressed);

    // Removed manifold (Some, None).
    let raw_no_curve = audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:editorial-craft\n{scene}"
    ))?;
    let cur_no_curve = baseline_from_report_json(&raw_no_curve)?;
    let d_rm = compare_ux_baseline(&parsed, &cur_no_curve, 0.05)?;
    assert!(
        d_rm.regressed
            && d_rm
                .mismatches
                .iter()
                .any(|m| m.contains("manifold mismatch")),
        "{d_rm:?}"
    );

    // Changed manifold id and tampered config_digest via curve-json.
    let mut m: UxManifold = builtin_ux_manifold("golden-30").ok_or("golden-30")?;
    m.id = "other-curve".into();
    m.config_digest = Some(manifold_config_digest(&m));
    let other_json = serde_json::to_string(&m)?;
    let cur_other = baseline_from_report_json(&audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:editorial-craft\ncurve-json:{other_json}\n{scene}"
    ))?)?;
    let d_id = compare_ux_baseline(&parsed, &cur_other, 0.05)?;
    assert!(
        d_id.regressed && d_id.mismatches.iter().any(|x| x.contains("id baseline=")),
        "{d_id:?}"
    );

    let mut m2: UxManifold = builtin_ux_manifold("golden-30").ok_or("golden-30")?;
    m2.trajectory_b[0][0] += 0.25;
    m2.config_digest = Some(manifold_config_digest(&m2));
    let m2_json = serde_json::to_string(&m2)?;
    let cur_dig = baseline_from_report_json(&audit_ux_matrix(&format!(
        "format:json\nscope:viewport\nmatrix:editorial-craft\ncurve-json:{m2_json}\n{scene}"
    ))?)?;
    let d_dig = compare_ux_baseline(&parsed, &cur_dig, 0.05)?;
    assert!(
        d_dig.regressed && d_dig.mismatches.iter().any(|x| x.contains("config_digest")),
        "{d_dig:?}"
    );

    // Tampered viewport_knots_px and viewport width.
    let mut cur_knots = parsed.clone();
    cur_knots.manifold.as_mut().ok_or("m")?.viewport_knots_px = [360.0, 768.0, 1440.0, 1920.0];
    let d_kn = compare_ux_baseline(&parsed, &cur_knots, 0.05)?;
    assert!(
        d_kn.regressed
            && d_kn
                .mismatches
                .iter()
                .any(|x| x.contains("viewport_knots_px")),
        "{d_kn:?}"
    );

    let mut cur_w = parsed.clone();
    cur_w.manifold.as_mut().ok_or("m")?.viewports[0].width += 20.0;
    let d_w = compare_ux_baseline(&parsed, &cur_w, 0.05)?;
    assert!(
        d_w.regressed && d_w.mismatches.iter().any(|x| x.contains("viewport width")),
        "{d_w:?}"
    );

    // Per-viewport score regression and normative failure.
    let mut cur_vp_reg = parsed.clone();
    cur_vp_reg.manifold.as_mut().ok_or("m")?.viewports[0].score -= 0.20;
    let d_vp = compare_ux_baseline(&parsed, &cur_vp_reg, 0.05)?;
    assert!(
        d_vp.regressed
            && d_vp
                .regressions
                .iter()
                .any(|r| r.kind.starts_with("manifold_viewport_")),
        "{d_vp:?}"
    );

    let mut cur_norm = parsed.clone();
    let cm = cur_norm.manifold.as_mut().ok_or("m")?;
    cm.hard_gate_passed = false;
    cm.normative_status = Some("fail".into());
    cur_norm.min_hard = Some(-0.20);
    let d_norm = compare_ux_baseline(&parsed, &cur_norm, 0.05)?;
    assert!(
        d_norm.regressed
            && d_norm
                .regressions
                .iter()
                .any(|r| r.kind == "manifold_hard_gate_failed"),
        "{d_norm:?}"
    );

    // Negative coverage invariant tampering in parse_ux_baseline.
    let mut t1: Value = serde_json::from_str(&encoded)?;
    t1["coverage"][0]["eligible_nodes"] = json!(200);
    t1["coverage"][0]["collected_nodes"] = json!(10);
    t1["coverage"][0]["truncated"] = json!(false);
    assert!(parse_ux_baseline(&t1.to_string()).is_err());

    let mut t2: Value = serde_json::from_str(&encoded)?;
    t2["truncated"] = json!(true);
    t2["coverage_status"] = json!("complete");
    assert!(parse_ux_baseline(&t2.to_string()).is_err());

    let mut t3: Value = serde_json::from_str(&encoded)?;
    let col = t3["coverage"][0]["collected_nodes"].as_u64().unwrap_or(1);
    t3["coverage"][0]["analyzed_nodes"] = json!(col + 1);
    assert!(parse_ux_baseline(&t3.to_string()).is_err());

    let mut t4: Value = serde_json::from_str(&encoded)?;
    t4["coverage"][0]["evidence_mode"] = json!("dom");
    t4["coverage"][0]["has_pixels"] = json!(true);
    assert!(parse_ux_baseline(&t4.to_string()).is_err());

    let mut t5: Value = serde_json::from_str(&encoded)?;
    t5["pixel_coverage_status"] = json!("complete");
    assert!(parse_ux_baseline(&t5.to_string()).is_err());
    Ok(())
}

#[test]
fn p1_golden_30_calibration_heldout_and_viewport_sensitivity() -> Res {
    let cohort = load_cohort("ux_golden_30")?;
    assert_eq!(cohort.len(), 30);
    let manifest = std::fs::read_to_string(fixture_dir("ux_golden_30/MANIFEST.tsv"))?;
    assert!(!manifest.to_ascii_lowercase().contains("milestones"));
    assert!(
        cohort
            .iter()
            .all(|(n, _)| !n.to_ascii_lowercase().contains("milestones"))
    );

    let refs: Vec<&str> = cohort.iter().map(|(_, s)| s.as_str()).collect();
    let cal = calibrate_matrix_spec("golden-30", &refs).map_err(|e| e.to_string())?;
    let preset = builtin_matrix_preset("golden-30").ok_or("golden-30 preset")?;
    assert_eq!(cal.contrast_floor, 4.5);
    assert_eq!(cal.touch_floor, 24.0);
    assert!(!cal.anti_halation);
    assert_eq!(cal.whitespace, preset.whitespace);
    assert_eq!(cal.align_pass, preset.align_pass);
    assert_eq!(cal.balance_pass, preset.balance_pass);
    assert_eq!(cal.statistical_conformity, preset.statistical_conformity);

    let distilled = distill_ux_manifold("golden-30", &refs).map_err(|e| e.to_string())?;
    let builtin = builtin_ux_manifold("golden-30").ok_or("golden-30 manifold")?;
    assert_eq!(distilled.config_digest, builtin.config_digest);

    // Evaluate all 30 reference sites: zero saturation at +1.00, clean sites Review/pass.
    let mmg_raw = std::fs::read_to_string(fixture_dir("ux_golden/milestones_viewport.json"))?;
    let mmg_score = report_json(
        "scope:viewport\nmatrix:golden-30\ncurve:golden-30\n",
        &mmg_raw,
    )?["curve"]["score"]
        .as_f64()
        .ok_or("mmg score")?;
    let (mut pass_count, mut high_count, mut above_mmg) = (0usize, 0usize, 0usize);
    for (name, body) in &cohort {
        let r = report_json("scope:viewport\nmatrix:golden-30\ncurve:golden-30\n", body)?;
        let s = r["curve"]["score"].as_f64().ok_or("score")?;
        assert!(s < 0.95, "saturated site {name}: {s}");
        if s > mmg_score {
            above_mmg += 1;
        }
        if r["verdict"] == "High" {
            high_count += 1;
            assert_eq!(r["curve"]["normative_status"], "fail", "{name}: {r}");
        } else {
            pass_count += 1;
            assert_eq!(r["curve"]["normative_status"], "pass", "{name}: {r}");
        }
    }
    assert!(
        pass_count >= 10 && high_count >= 10,
        "pass={pass_count} high={high_count}"
    );
    assert!(
        above_mmg >= 5,
        "expected >= 5 external sites above mmg ({mmg_score}), got {above_mmg}"
    );

    // Held-out 10 independent validation & controlled defect counterfactuals.
    let heldout = load_cohort("ux_heldout_10")?;
    assert_eq!(heldout.len(), 10);
    for (name, body) in &heldout {
        let r = report_json("scope:viewport\nmatrix:golden-30\ncurve:golden-30\n", body)?;
        let s = r["curve"]["score"].as_f64().ok_or("score")?;
        assert!(s < 0.95, "saturated heldout {name}: {s}");
    }
    let npm_raw = std::fs::read_to_string(fixture_dir("ux_heldout_10/10_npmjs.json"))?;
    let npm_ok = report_json(
        "scope:viewport\nmatrix:golden-30\ncurve:golden-30\n",
        &npm_raw,
    )?;
    assert_ne!(npm_ok["verdict"], "High", "{npm_ok}");
    assert_eq!(npm_ok["curve"]["normative_status"], "pass", "{npm_ok}");

    let inject_and_sync =
        |raw: &str, extra: Vec<Value>| -> Result<Value, Box<dyn std::error::Error>> {
            let mut doc: Value = serde_json::from_str(raw)?;
            let vp = &mut doc["viewports"][0];
            let arr = vp["nodes"].as_array_mut().ok_or("n")?;
            arr.extend(extra);
            let len = arr.len();
            vp["coverage"] =
                json!({ "eligible_nodes": len, "collected_nodes": len, "truncated": false });
            report_json(
                "scope:viewport\nmatrix:golden-30\ncurve:golden-30\n",
                &doc.to_string(),
            )
        };

    let rc = inject_and_sync(
        &npm_raw,
        vec![text_node("bad_c", 40.0, "#999999", "#ffffff", &[])],
    )?;
    assert_eq!(rc["verdict"], "High", "{rc}");
    assert_eq!(rc["curve"]["normative_status"], "fail", "{rc}");

    let ro = inject_and_sync(
        &npm_raw,
        vec![
            text_node("ov_a", 60.0, "#18181b", "#f8fafc", &[]),
            text_node("ov_b", 68.0, "#18181b", "#f8fafc", &[]),
        ],
    )?;
    assert_eq!(ro["verdict"], "High", "{ro}");
    assert_eq!(ro["curve"]["normative_status"], "fail", "{ro}");

    let rt = inject_and_sync(
        &npm_raw,
        vec![
            json!({"id":"bt1","role":"button","font_size_px":14.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":10.0,"y":600.0,"w":18.0,"h":18.0}}),
            json!({"id":"bt2","role":"button","font_size_px":14.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":30.0,"y":600.0,"w":18.0,"h":18.0}}),
        ],
    )?;
    assert_eq!(rt["verdict"], "High", "{rt}");
    assert_eq!(rt["curve"]["normative_status"], "fail", "{rt}");

    // Single-viewport failure sensitivity: corrupt only phone on 03_linear.json.
    let linear_raw = std::fs::read_to_string(fixture_dir("ux_golden_30/03_linear.json"))?;
    let lin_ok = report_json(
        "scope:viewport\nmatrix:golden-30\ncurve:golden-30\n",
        &linear_raw,
    )?;
    assert!(
        lin_ok["curve"]["score"].as_f64().is_some_and(|s| s > 0.4),
        "{lin_ok}"
    );
    let mut lin_bad: Value = serde_json::from_str(&linear_raw)?;
    lin_bad["viewports"][0]["nodes"] = json!([
        {"id":"p1","role":"text","font_size_px":11.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":13.0,"y":11.0,"w":140.0,"h":810.0}},
        {"id":"p2","role":"text","font_size_px":15.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":156.0,"y":17.0,"w":130.0,"h":800.0}},
        {"id":"p3","role":"text","font_size_px":21.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":289.0,"y":23.0,"w":98.0,"h":790.0}},
        {"id":"p4","role":"heading","level":2,"font_size_px":29.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":19.0,"y":31.0,"w":350.0,"h":90.0}},
        {"id":"p5","role":"heading","level":3,"font_size_px":37.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":27.0,"y":131.0,"w":340.0,"h":80.0}},
        {"id":"p6","role":"text","font_size_px":49.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":33.0,"y":221.0,"w":330.0,"h":80.0}},
        {"id":"p7","role":"text","font_size_px":61.0,"fg":"#18181b","bg":"#f8fafc","rect":{"x":41.0,"y":311.0,"w":320.0,"h":80.0}}
    ]);
    lin_bad["viewports"][0]["flows"] = json!([]);
    lin_bad["viewports"][0]["coverage"] =
        json!({"eligible_nodes": 7, "collected_nodes": 7, "truncated": false});
    let lin_bad_r = report_json(
        "scope:viewport\nmatrix:golden-30\ncurve:golden-30\n",
        &lin_bad.to_string(),
    )?;
    assert_eq!(lin_bad_r["curve"]["worst_viewport"], "phone", "{lin_bad_r}");
    assert!(
        lin_bad_r["curve"]["max_viewport_distance"]
            .as_f64()
            .is_some_and(|d| d > 3.0),
        "{lin_bad_r}"
    );
    assert!(
        lin_bad_r["curve"]["score"]
            .as_f64()
            .is_some_and(|s| s < 0.0),
        "{lin_bad_r}"
    );
    assert_eq!(
        lin_bad_r["curve"]["conformity_status"], "off_curve",
        "{lin_bad_r}"
    );
    Ok(())
}
