#![cfg(feature = "design")]

use nfrd_core::security::{MAX_SCAN_BYTES, audit_catalog};
use nfrd_core::skills::design::{
    MATRIX_SPEC_VERSION, audit_ux_matrix, builtin_matrix_preset, calibrate_matrix_spec,
    parse_matrix_spec,
};
use nfrd_core::{Error, Registry, builtin};
use serde_json::{Value, json};

const ALL_PROFILES: [&str; 13] = [
    "saas-dashboard",
    "developer-docs-cli",
    "editorial-longform",
    "fintech-terminal",
    "mobile-first-utility",
    "ecommerce-storefront",
    "creative-showcase",
    "clinical-health",
    "agentic-workbench",
    "enterprise-console",
    "diagram-architecture-explorer",
    "product-launch-landing",
    "universal-accessible",
];

const COL_NAMES: [&str; 5] = ["phone", "tablet", "desktop", "ultrawide", "cross"];

fn design_registry() -> Registry {
    Registry::new(builtin(), &["design".into()]).unwrap()
}

fn run_json(scene: &Value) -> (String, Value) {
    let payload = format!("format:json\n{scene}");
    let raw = audit_ux_matrix(&payload).unwrap();
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    (raw, parsed)
}

fn run_tsv(scene: &Value) -> String {
    audit_ux_matrix(&scene.to_string()).unwrap()
}

fn node(id: &str, role: &str, rect: [f64; 4]) -> Value {
    json!({
        "id": id,
        "role": role,
        "rect": { "x": rect[0], "y": rect[1], "w": rect[2], "h": rect[3] }
    })
}

fn styled_node(id: &str, role: &str, rect: [f64; 4], font_size_px: f64) -> Value {
    json!({
        "id": id,
        "role": role,
        "rect": { "x": rect[0], "y": rect[1], "w": rect[2], "h": rect[3] },
        "font_size_px": font_size_px,
        "fg": "#18181b",
        "bg": "#f8fafc"
    })
}

fn clean_viewport(
    tier: &str,
    width: f64,
    height: f64,
    x: f64,
    w: f64,
    y0: f64,
    h: [f64; 7],
) -> Value {
    let y1 = y0 + h[0] + 24.0;
    let y2 = y1 + h[1] + 8.0;
    let y3 = y2 + h[2] + 24.0;
    let y4 = y3 + h[3] + 24.0;
    let y5 = y4 + h[4] + 16.0;
    let y6 = y5 + h[5] + 24.0;

    let mut hdr = styled_node("hdr", "heading", [x, y1, w, h[1]], 32.0);
    hdr["level"] = json!(1);
    hdr["label_for"] = json!("copy");

    let mut media = node("hero-media", "media", [x, y3, w, h[3]]);
    media["natural_aspect"] = json!(3.0);

    let mut field = styled_node("field", "input", [x, y4, w, h[4]], 16.0);
    field["interactive"] = json!(true);

    let mut cta = styled_node("cta", "button", [x, y5, w, h[5]], 16.0);
    cta["interactive"] = json!(true);
    cta["primary_cta"] = json!(true);

    let mut del = styled_node("del", "button", [x, y6, w, h[6]], 16.0);
    del["interactive"] = json!(true);
    del["destructive"] = json!(true);

    let mut nav_home = styled_node("nav-home", "link", [x, y0, w, 48.0], 16.0);
    nav_home["parent_id"] = json!("nav");
    nav_home["interactive"] = json!(true);

    json!({
        "tier": tier,
        "source": "dom",
        "width": width,
        "height": height,
        "nodes": [
            styled_node("nav", "nav", [x, y0, w, h[0]], 14.0),
            hdr,
            styled_node("copy", "text", [x, y2, w, h[2]], 16.0),
            media,
            field,
            cta,
            del,
            nav_home
        ],
        "flows": [
            { "from": "field", "to": "cta", "kind": "primary" }
        ]
    })
}

fn clean_four_vp_scene(profile: &str) -> Value {
    json!({
        "scene_version": 1,
        "profile": profile,
        "viewports": [
            clean_viewport("phone", 390.0, 844.0, 40.0, 312.0, 96.0, [64.0, 96.0, 164.0, 104.0, 48.0, 48.0, 48.0]),
            clean_viewport("tablet", 768.0, 1024.0, 84.0, 600.0, 64.0, [64.0, 96.0, 220.0, 200.0, 60.0, 60.0, 60.0]),
            clean_viewport("desktop", 1440.0, 900.0, 240.0, 960.0, 48.0, [48.0, 72.0, 96.0, 320.0, 48.0, 48.0, 48.0]),
            clean_viewport("ultrawide", 1920.0, 1080.0, 360.0, 1200.0, 28.0, [72.0, 96.0, 168.0, 400.0, 56.0, 56.0, 56.0])
        ]
    })
}

fn clean_desktop_base(profile: &str) -> Value {
    json!({
        "scene_version": 1,
        "profile": profile,
        "viewports": [
            clean_viewport("desktop", 1440.0, 900.0, 240.0, 960.0, 48.0, [48.0, 72.0, 96.0, 320.0, 48.0, 48.0, 48.0])
        ]
    })
}

fn clean_phone_base(profile: &str) -> Value {
    json!({
        "scene_version": 1,
        "profile": profile,
        "viewports": [
            clean_viewport("phone", 390.0, 844.0, 40.0, 312.0, 96.0, [64.0, 96.0, 164.0, 104.0, 48.0, 48.0, 48.0])
        ]
    })
}

fn cell_of(parsed: &Value, rule: &str, col: &str) -> Value {
    parsed["matrix"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule"] == rule)
        .unwrap()["cells"][col]
        .clone()
}

fn assert_no_negative_zero(tsv: &str) {
    assert!(!tsv.contains("-0.00"), "found forbidden -0.00 in:\n{tsv}");
    let mut in_matrix = false;
    for line in tsv.lines() {
        if line.starts_with("rule\tcategory\t") {
            in_matrix = true;
            continue;
        }
        if line.starts_with("findings:") {
            in_matrix = false;
            continue;
        }
        if !in_matrix {
            continue;
        }
        for cell in line.split('\t').skip(2) {
            if let Some(mag) = cell.strip_prefix('-') {
                let val: f64 = mag.parse().unwrap();
                assert!(val >= 0.01, "negative cell below 0.01 floor: {cell}");
            }
        }
    }
}

fn assert_findings_match_negative_cells(parsed: &Value) {
    let mut neg_cells = Vec::new();
    for row in parsed["matrix"].as_array().unwrap() {
        let rule = row["rule"].as_str().unwrap();
        for col in COL_NAMES {
            if let Some(score) = row["cells"][col].as_f64()
                && score < 0.0
            {
                neg_cells.push((rule, col, score));
            }
        }
    }
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        neg_cells.len(),
        "findings must match negative cells exactly.\nneg={neg_cells:?}\nfindings={findings:?}"
    );
    for (rule, col, score) in neg_cells {
        let hit = findings.iter().find(|f| {
            f["rule"] == rule
                && f["viewport"] == col
                && (f["score"].as_f64().unwrap() - score).abs() < 1e-9
        });
        assert!(
            hit.is_some(),
            "missing finding for ({rule}, {col}, {score})"
        );
    }
}

fn assert_incomplete(raw: &str, expected_reason: &str) {
    let json_raw = audit_ux_matrix(&format!("format:json\n{raw}")).unwrap();
    let parsed: Value = serde_json::from_str(&json_raw).unwrap();
    assert_eq!(parsed["verdict"], "Incomplete", "{json_raw}");
    assert_eq!(parsed["incomplete_reason"], expected_reason, "{json_raw}");
    assert_eq!(parsed["bell_state"], "incomplete", "{json_raw}");
    assert!(parsed["min_hard"].is_null(), "{json_raw}");
    assert!(parsed["min_soft"].is_null(), "{json_raw}");
    assert!(parsed["min_cell"].is_null(), "{json_raw}");
    assert_eq!(
        parsed["findings"].as_array().unwrap().len(),
        0,
        "{json_raw}"
    );
    for row in parsed["matrix"].as_array().unwrap() {
        for col in COL_NAMES {
            assert!(row["cells"][col].is_null(), "{json_raw}");
        }
    }

    let tsv = audit_ux_matrix(raw).unwrap();
    assert!(tsv.contains("verdict: Incomplete"), "{tsv}");
    assert!(
        tsv.contains(&format!("incomplete_reason: {expected_reason}")),
        "{tsv}"
    );
    assert!(tsv.contains("bell_state: incomplete"), "{tsv}");
    assert!(tsv.contains("findings: 0"), "{tsv}");
    assert_no_negative_zero(&tsv);
}

#[test]
fn feature_isolation_aliases_and_catalog_audit() {
    audit_catalog(&builtin()).unwrap();

    let core = Registry::new(builtin(), &[]).unwrap();
    let sample = clean_phone_base("saas-dashboard").to_string();
    assert!(matches!(
        core.get("design.ux-matrix"),
        Err(Error::Disabled(_))
    ));
    assert!(matches!(
        core.run("design.ux-matrix", &sample),
        Err(Error::Disabled(_))
    ));

    let reg = design_registry();
    let canonical = reg.run("design.ux-matrix", &sample).unwrap();
    for alias in ["design.ux-matrix", "ux-matrix", "layout-audit", "ux-fit"] {
        assert_eq!(reg.get(alias).unwrap().id, "design.ux-matrix", "{alias}");
        assert_eq!(reg.run(alias, &sample).unwrap(), canonical, "{alias}");
    }
}

#[test]
fn all_design_profiles_accepted_and_unknown_fails_closed() {
    for profile in ALL_PROFILES {
        let scene = json!({
            "scene_version": 1,
            "profile": profile,
            "viewports": [{
                "tier": "phone",
                "width": 390.0,
                "height": 844.0,
                "nodes": [styled_node("h1", "heading", [24.0, 48.0, 340.0, 48.0], 28.0)]
            }]
        });
        let (raw, parsed) = run_json(&scene);
        assert_eq!(parsed["profile"], profile, "{raw}");
        assert_ne!(parsed["verdict"], "Incomplete", "{raw}");
    }

    let unknown = json!({
        "scene_version": 1,
        "profile": "nonexistent-profile",
        "viewports": [{
            "tier": "phone",
            "width": 390.0,
            "height": 844.0,
            "nodes": [node("n1", "text", [20.0, 20.0, 100.0, 40.0])]
        }]
    });
    assert_incomplete(&unknown.to_string(), "unknown_profile");
}

#[test]
fn benign_multi_viewport_profiles_are_clean_with_healthy_and_saturated_bells() {
    for profile in [
        "fintech-terminal",
        "saas-dashboard",
        "editorial-longform",
        "clinical-health",
    ] {
        let scene = clean_four_vp_scene(profile);
        let tsv = run_tsv(&scene);
        let (json_raw, parsed) = run_json(&scene);

        assert_eq!(parsed["verdict"], "Clean", "{profile}\n{json_raw}");
        assert_eq!(
            parsed["bell_state"], "healthy_bell",
            "{profile}\n{json_raw}"
        );
        assert_eq!(
            parsed["findings"].as_array().unwrap().len(),
            0,
            "{json_raw}"
        );
        assert!(
            cell_of(&parsed, "DSN-017", "desktop").is_null(),
            "{json_raw}"
        );
        assert!(
            cell_of(&parsed, "DSN-017", "ultrawide").is_null(),
            "{json_raw}"
        );
        for row in parsed["matrix"].as_array().unwrap() {
            for col in COL_NAMES {
                if let Some(score) = row["cells"][col].as_f64() {
                    assert!(score >= 0.0, "{profile} {} {col}: {score}", row["rule"]);
                }
            }
        }

        assert!(tsv.contains("verdict: Clean"), "{tsv}");
        assert!(tsv.contains("findings: 0"), "{tsv}");
        assert!(tsv.contains("bell_state: healthy_bell"), "{tsv}");
        assert_no_negative_zero(&tsv);
        assert_findings_match_negative_cells(&parsed);
    }

    // Saturated high: 2x3 aligned desktop grid puts DSN-018, DSN-020, DSN-021, DSN-023 >= +0.98.
    let mut hdr = styled_node("h", "heading", [192.0, 48.0, 520.0, 240.0], 32.0);
    hdr["level"] = json!(1);
    hdr["label_for"] = json!("c1");
    let saturated = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop",
            "width": 1440.0,
            "height": 900.0,
            "nodes": [
                hdr,
                styled_node("c1", "text", [728.0, 48.0, 520.0, 240.0], 16.0),
                styled_node("c2", "text", [192.0, 328.0, 520.0, 240.0], 16.0),
                styled_node("c3", "text", [728.0, 328.0, 520.0, 240.0], 16.0),
                styled_node("c4", "text", [192.0, 608.0, 520.0, 240.0], 16.0),
                styled_node("c5", "text", [728.0, 608.0, 520.0, 240.0], 16.0)
            ],
            "flows": [{ "from": "h", "to": "c1", "kind": "primary" }]
        }]
    });
    let (sat_raw, sat_json) = run_json(&saturated);
    assert_eq!(sat_json["verdict"], "Clean", "{sat_raw}");
    assert_eq!(sat_json["bell_state"], "saturated_high", "{sat_raw}");
    assert_eq!(
        sat_json["findings"].as_array().unwrap().len(),
        0,
        "{sat_raw}"
    );
    assert_findings_match_negative_cells(&sat_json);
}

#[test]
fn dsn015_fires_individually_and_ignores_decorative_overlap() {
    // Sibling overlap
    let mut overlap = clean_desktop_base("saas-dashboard");
    overlap["viewports"][0]["nodes"][2]["rect"] =
        json!({ "x": 240.0, "y": 120.0, "w": 960.0, "h": 96.0 });
    let (_, p) = run_json(&overlap);
    assert_eq!(cell_of(&p, "DSN-015", "desktop"), json!(-1.0));
    assert_findings_match_negative_cells(&p);

    // Horizontal viewport overflow
    let mut overflow = clean_desktop_base("saas-dashboard");
    overflow["viewports"][0]["nodes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "wide",
            "role": "text",
            "rect": { "x": 1400.0, "y": 64.0, "w": 120.0, "h": 32.0 }
        }));
    let (_, p) = run_json(&overflow);
    assert_eq!(cell_of(&p, "DSN-015", "desktop"), json!(-1.0));
    assert_findings_match_negative_cells(&p);

    // Non-scrollable clipping
    let mut clip = clean_desktop_base("saas-dashboard");
    clip["viewports"][0]["nodes"][2]["overflow_x"] = json!(true);
    let (_, p) = run_json(&clip);
    assert_eq!(cell_of(&p, "DSN-015", "desktop"), json!(-1.0));
    assert_findings_match_negative_cells(&p);

    // Below-fold H1 / primary CTA
    let mut below_fold = clean_desktop_base("saas-dashboard");
    below_fold["viewports"][0]["nodes"][5]["rect"] =
        json!({ "x": 240.0, "y": 920.0, "w": 960.0, "h": 48.0 });
    let (_, p) = run_json(&below_fold);
    assert_eq!(cell_of(&p, "DSN-015", "desktop"), json!(-1.0));
    assert_findings_match_negative_cells(&p);

    // decorative_overlap: true must NOT trigger DSN-015
    let mut deco = clean_desktop_base("saas-dashboard");
    deco["viewports"][0]["nodes"][1]["decorative_overlap"] = json!(true);
    deco["viewports"][0]["nodes"][2]["decorative_overlap"] = json!(true);
    deco["viewports"][0]["nodes"][2]["rect"] =
        json!({ "x": 240.0, "y": 120.0, "w": 960.0, "h": 96.0 });
    let (_, p) = run_json(&deco);
    assert_eq!(cell_of(&p, "DSN-015", "desktop"), json!(1.0));
}

#[test]
fn dsn017_and_dsn018_fire_individually() {
    // DSN-017: tiny 28px touch target
    let mut tiny = clean_phone_base("saas-dashboard");
    tiny["viewports"][0]["nodes"][4]["rect"] =
        json!({ "x": 40.0, "y": 604.0, "w": 28.0, "h": 28.0 });
    let (_, p) = run_json(&tiny);
    assert!(
        cell_of(&p, "DSN-017", "phone").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-017: 2px gap between sibling interactive nodes
    let mut tight_gap = clean_phone_base("saas-dashboard");
    tight_gap["viewports"][0]["nodes"][5]["rect"] =
        json!({ "x": 40.0, "y": 654.0, "w": 312.0, "h": 48.0 });
    let (_, p) = run_json(&tight_gap);
    assert!(
        cell_of(&p, "DSN-017", "phone").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-017: top-corner phone CTA (high thumb energy)
    let mut top_cta = clean_phone_base("saas-dashboard");
    top_cta["viewports"][0]["nodes"][5]["rect"] =
        json!({ "x": 8.0, "y": 8.0, "w": 88.0, "h": 48.0 });
    let (_, p) = run_json(&top_cta);
    assert!(
        cell_of(&p, "DSN-017", "phone").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-018: high Fitts ID
    let fitts = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop",
            "width": 1440.0,
            "height": 900.0,
            "nodes": [
                styled_node("start", "input", [40.0, 40.0, 120.0, 40.0], 16.0),
                {
                    "id": "go",
                    "role": "button",
                    "rect": { "x": 1300.0, "y": 780.0, "w": 40.0, "h": 32.0 },
                    "interactive": true,
                    "primary_cta": true,
                    "font_size_px": 16.0,
                    "fg": "#18181b",
                    "bg": "#f8fafc"
                }
            ],
            "flows": [{ "from": "start", "to": "go", "kind": "primary" }]
        }]
    });
    let (_, p) = run_json(&fitts);
    assert!(
        cell_of(&p, "DSN-018", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-018: destructive CTA 4px from primary
    let mut close_del = clean_desktop_base("saas-dashboard");
    close_del["viewports"][0]["nodes"][6]["rect"] =
        json!({ "x": 240.0, "y": 700.0, "w": 960.0, "h": 48.0 });
    let (_, p) = run_json(&close_del);
    assert!(
        cell_of(&p, "DSN-018", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);
}

#[test]
fn dsn020_dsn021_dsn023_dsn024_fire_individually() {
    // DSN-020: floating equidistant heading (rho ~ 1.0)
    let mut floating = clean_desktop_base("saas-dashboard");
    floating["viewports"][0]["nodes"][1]["rect"] =
        json!({ "x": 240.0, "y": 112.0, "w": 960.0, "h": 72.0 });
    floating["viewports"][0]["nodes"][2]["rect"] =
        json!({ "x": 240.0, "y": 200.0, "w": 960.0, "h": 96.0 });
    let (_, p) = run_json(&floating);
    assert!(
        cell_of(&p, "DSN-020", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-020: inverted H1 font size
    let mut inv_h1 = clean_desktop_base("saas-dashboard");
    inv_h1["viewports"][0]["nodes"][1]["font_size_px"] = json!(14.0);
    let (_, p) = run_json(&inv_h1);
    assert_eq!(cell_of(&p, "DSN-020", "desktop"), json!(-1.0), "{p}");
    assert_findings_match_negative_cells(&p);

    // DSN-020: size soup (>= 9 clusters)
    let mut soup_nodes = Vec::new();
    for i in 0..9 {
        soup_nodes.push(styled_node(
            &format!("t{i}"),
            "text",
            [120.0, 40.0 + (i as f64) * 64.0, 600.0, 40.0],
            10.0 + (i as f64) * 2.0,
        ));
    }
    let size_soup = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{ "tier": "desktop", "width": 1440.0, "height": 900.0, "nodes": soup_nodes }]
    });
    let (_, p) = run_json(&size_soup);
    assert!(
        cell_of(&p, "DSN-020", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-021: ragged off-grid tracks + 3px/7px/13px gaps
    let ragged = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop",
            "width": 1440.0,
            "height": 900.0,
            "nodes": [
                node("r1", "text", [101.0, 80.0, 213.0, 41.0]),
                node("r2", "text", [317.0, 127.0, 229.0, 43.0]),
                node("r3", "text", [553.0, 183.0, 241.0, 47.0]),
                node("r4", "text", [807.0, 241.0, 257.0, 51.0])
            ]
        }]
    });
    let (_, p) = run_json(&ragged);
    assert!(
        cell_of(&p, "DSN-021", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-023: claustrophobic wall
    let wall = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop",
            "width": 1440.0,
            "height": 900.0,
            "nodes": [node("w", "media", [16.0, 16.0, 1408.0, 868.0])]
        }]
    });
    let (_, p) = run_json(&wall);
    assert_eq!(cell_of(&p, "DSN-023", "desktop"), json!(-1.0), "{p}");
    assert_findings_match_negative_cells(&p);

    // DSN-023: off-center lopsided mass
    let mut lopsided = clean_desktop_base("saas-dashboard");
    for n in lopsided["viewports"][0]["nodes"].as_array_mut().unwrap() {
        n["rect"]["x"] = json!(24.0);
        n["rect"]["w"] = json!(280.0);
    }
    let (_, p) = run_json(&lopsided);
    assert!(
        cell_of(&p, "DSN-023", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // DSN-023: high pixel clutter
    let mut clutter = clean_desktop_base("saas-dashboard");
    clutter["viewports"][0]["pixel_stats"] = json!({ "clutter_tile_ratio": 0.90 });
    let (_, p) = run_json(&clutter);
    assert_eq!(cell_of(&p, "DSN-023", "desktop"), json!(-1.0), "{p}");
    assert_findings_match_negative_cells(&p);

    // DSN-024: low contrast (2.1:1)
    let mut low_c = clean_desktop_base("saas-dashboard");
    low_c["viewports"][0]["nodes"][2]["rendered_contrast"] = json!(2.1);
    let (_, p) = run_json(&low_c);
    assert!(
        cell_of(&p, "DSN-024", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_eq!(p["verdict"], "High", "{p}");
    assert_findings_match_negative_cells(&p);

    // DSN-024: noisy photo halo (sigma = 0.30)
    let mut halo = clean_desktop_base("saas-dashboard");
    halo["viewports"][0]["nodes"][2]["halo_luma_sigma"] = json!(0.30);
    let (_, p) = run_json(&halo);
    assert!(
        cell_of(&p, "DSN-024", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_eq!(p["verdict"], "High", "{p}");
    assert_findings_match_negative_cells(&p);
}

#[test]
fn dsn026_cross_viewport_continuity_rules_fire_individually() {
    // Scrambled Kendall's tau reading order
    let mut scrambled = clean_four_vp_scene("saas-dashboard");
    let desk_nodes = scrambled["viewports"][2]["nodes"].as_array_mut().unwrap();
    let y_nav = desk_nodes[0]["rect"]["y"].clone();
    let y_hdr = desk_nodes[1]["rect"]["y"].clone();
    let y_copy = desk_nodes[2]["rect"]["y"].clone();
    let y_field = desk_nodes[4]["rect"]["y"].clone();
    let y_cta = desk_nodes[5]["rect"]["y"].clone();
    desk_nodes[0]["rect"]["y"] = y_cta;
    desk_nodes[1]["rect"]["y"] = y_field;
    desk_nodes[4]["rect"]["y"] = y_hdr;
    desk_nodes[5]["rect"]["y"] = y_nav;
    desk_nodes[2]["rect"]["y"] = y_copy;
    let (_, p) = run_json(&scrambled);
    assert!(
        cell_of(&p, "DSN-026", "cross").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // Stretched media aspect drift
    let mut stretched = clean_four_vp_scene("saas-dashboard");
    stretched["viewports"][2]["nodes"][3]["natural_aspect"] = json!(1.5);
    let (_, p) = run_json(&stretched);
    assert!(
        cell_of(&p, "DSN-026", "cross").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);

    // Vanishing phone CTA (no primary_cta and no nav on phone)
    let mut vanishing = clean_four_vp_scene("saas-dashboard");
    vanishing["viewports"][0]["nodes"][0]["role"] = json!("text");
    vanishing["viewports"][0]["nodes"][5]["primary_cta"] = json!(false);
    let (_, p) = run_json(&vanishing);
    assert_eq!(cell_of(&p, "DSN-026", "cross"), json!(-1.0), "{p}");
    assert_findings_match_negative_cells(&p);

    // Tablet reflow cliff (ws_tab < pass_lo = 0.20, ws_desk - ws_tab > 0.18)
    let cliff = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [
            {
                "tier": "tablet",
                "width": 768.0,
                "height": 1024.0,
                "nodes": [node("dense-block", "media", [24.0, 24.0, 720.0, 960.0])]
            },
            {
                "tier": "desktop",
                "width": 1440.0,
                "height": 900.0,
                "nodes": [node("sparse-block", "media", [360.0, 200.0, 720.0, 500.0])]
            }
        ]
    });
    let (_, p) = run_json(&cliff);
    assert!(
        cell_of(&p, "DSN-026", "cross").as_f64().unwrap() < 0.0,
        "{p}"
    );
    assert_findings_match_negative_cells(&p);
}

#[test]
fn anti_gaming_adversarial_fixtures_fail_expected_rules() {
    // Giant 100%-width CTA button -> right-tail negative DSN-017
    let mut giant_cta = clean_phone_base("saas-dashboard");
    giant_cta["viewports"][0]["nodes"][5]["rect"] =
        json!({ "x": 0.0, "y": 600.0, "w": 390.0, "h": 220.0 });
    let (_, p) = run_json(&giant_cta);
    assert!(
        cell_of(&p, "DSN-017", "phone").as_f64().unwrap() < 0.0,
        "{p}"
    );

    // Pure #000000 / #ffffff contrast hack -> capped at -0.25 (soft Review override)
    let mut pure_bw = clean_desktop_base("saas-dashboard");
    pure_bw["viewports"][0]["nodes"][2]["fg"] = json!("#000000");
    pure_bw["viewports"][0]["nodes"][2]["bg"] = json!("#ffffff");
    let (_, p) = run_json(&pure_bw);
    assert_eq!(cell_of(&p, "DSN-024", "desktop"), json!(-0.25), "{p}");
    assert_eq!(p["verdict"], "Review", "{p}");

    // harsh_bw_ratio > 0.35 -> capped at -0.25 (soft Review override)
    let mut harsh_ratio = clean_desktop_base("saas-dashboard");
    harsh_ratio["viewports"][0]["pixel_stats"] = json!({ "harsh_bw_ratio": 0.50 });
    let (_, p) = run_json(&harsh_ratio);
    assert_eq!(cell_of(&p, "DSN-024", "desktop"), json!(-0.25), "{p}");
    assert_eq!(p["verdict"], "Review", "{p}");

    // clickable_div: true null-evasion hack -> DSN-017 -1.00
    let clickable = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "phone",
            "width": 390.0,
            "height": 844.0,
            "nodes": [{
                "id": "fake-btn",
                "role": "container",
                "rect": { "x": 40.0, "y": 400.0, "w": 120.0, "h": 48.0 },
                "clickable_div": true
            }]
        }]
    });
    let (_, p) = run_json(&clickable);
    assert_eq!(cell_of(&p, "DSN-017", "phone"), json!(-1.0), "{p}");

    // Barren empty screen -> right-tail negative DSN-023
    let barren = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop",
            "width": 1440.0,
            "height": 900.0,
            "nodes": [node("dot", "text", [700.0, 440.0, 40.0, 20.0])]
        }]
    });
    let (_, p) = run_json(&barren);
    assert_eq!(cell_of(&p, "DSN-023", "desktop"), json!(-1.0), "{p}");

    // 3+ equal primary CTAs ("button soup") -> negative DSN-018
    let mut soup = clean_desktop_base("saas-dashboard");
    let nodes = soup["viewports"][0]["nodes"].as_array_mut().unwrap();
    nodes[5]["rect"] = json!({ "x": 240.0, "y": 708.0, "w": 280.0, "h": 48.0 });
    nodes.push(json!({
        "id": "cta-2",
        "role": "button",
        "rect": { "x": 580.0, "y": 708.0, "w": 280.0, "h": 48.0 },
        "interactive": true,
        "primary_cta": true,
        "font_size_px": 16.0,
        "fg": "#18181b",
        "bg": "#f8fafc"
    }));
    nodes.push(json!({
        "id": "cta-3",
        "role": "button",
        "rect": { "x": 920.0, "y": 708.0, "w": 280.0, "h": 48.0 },
        "interactive": true,
        "primary_cta": true,
        "font_size_px": 16.0,
        "fg": "#18181b",
        "bg": "#f8fafc"
    }));
    let (_, p) = run_json(&soup);
    assert!(
        cell_of(&p, "DSN-018", "desktop").as_f64().unwrap() < 0.0,
        "{p}"
    );
}

#[test]
fn screenshot_only_mode_emits_literal_null_for_inapplicable_cells() {
    let scene = json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop",
            "source": "screenshot",
            "width": 1440.0,
            "height": 900.0,
            "nodes": [
                node("blk-1", "media", [200.0, 120.0, 1040.0, 300.0]),
                node("blk-2", "media", [200.0, 460.0, 1040.0, 300.0])
            ]
        }]
    });
    let tsv = run_tsv(&scene);
    let (json_raw, parsed) = run_json(&scene);

    for rule in ["DSN-017", "DSN-018", "DSN-020", "DSN-021", "DSN-024"] {
        assert!(
            cell_of(&parsed, rule, "desktop").is_null(),
            "{rule}\n{json_raw}"
        );
        let row = tsv.lines().find(|l| l.starts_with(rule)).unwrap();
        assert_eq!(row.split('\t').nth(4).unwrap(), "null", "{rule}\n{tsv}");
    }
    assert!(cell_of(&parsed, "DSN-026", "cross").is_null(), "{json_raw}");
    assert_eq!(
        cell_of(&parsed, "DSN-015", "desktop"),
        json!(1.0),
        "{json_raw}"
    );
    assert!(
        cell_of(&parsed, "DSN-023", "desktop").as_f64().unwrap() >= 0.0,
        "{json_raw}"
    );
}

#[test]
fn header_combinations_validation_limits_and_no_neg_zero() {
    let mut bad = clean_desktop_base("saas-dashboard");
    bad["viewports"][0]["nodes"][2]["rendered_contrast"] = json!(4.497);
    let body = bad.to_string();

    let t_then_f = audit_ux_matrix(&format!("tone:barbaric\nformat:json\n{body}")).unwrap();
    let f_then_t = audit_ux_matrix(&format!("format:json\ntone:barbaric\n{body}")).unwrap();
    assert_eq!(t_then_f, f_then_t);
    let parsed: Value = serde_json::from_str(&t_then_f).unwrap();
    assert_eq!(parsed["tone"], "barbaric");
    assert!(parsed["verdict_note"].is_string());
    assert!(
        parsed["findings"][0]["action"]
            .as_str()
            .unwrap()
            .contains("contrast")
    );

    // Boundary negative score (-1 bps) formats as -0.01, never -0.00.
    let tsv_edge = audit_ux_matrix(&body).unwrap();
    assert!(tsv_edge.contains("\t-0.01\t"), "{tsv_edge}");
    assert_no_negative_zero(&tsv_edge);

    // CRLF determinism
    let crlf = format!("tone:barbaric\r\nformat:json\r\n{body}\r\n");
    assert_eq!(audit_ux_matrix(&crlf).unwrap(), t_then_f);

    // Bad headers -> Err(Error::NotFound(_))
    for bad_hdr in [
        "tone:barbaric\ntone:standard\n{}",
        "format:json\nformat:tsv\n{}",
        "tone:snarky\n{}",
        "format:yaml\n{}",
    ] {
        assert!(
            matches!(audit_ux_matrix(bad_hdr), Err(Error::NotFound(_))),
            "{bad_hdr}"
        );
    }

    // Fail-closed validation cases
    let valid_vp = |nodes: Value, flows: Value, pixel_stats: Value| {
        json!({
            "scene_version": 1,
            "profile": "saas-dashboard",
            "viewports": [{
                "tier": "desktop",
                "width": 1440.0,
                "height": 900.0,
                "nodes": nodes,
                "flows": flows,
                "pixel_stats": pixel_stats
            }]
        })
    };

    assert_incomplete("{bad json", "invalid_json");
    assert_incomplete(
        r#"{"scene_version":1,"viewports":[],"extra":1}"#,
        "invalid_json",
    );
    assert_incomplete(
        r#"{"scene_version":1,"viewports":[{"tier":"desktop","width":NaN,"height":900}]}"#,
        "invalid_json",
    );
    assert_incomplete(
        r#"{"scene_version":2,"viewports":[{"tier":"desktop","width":1440,"height":900}]}"#,
        "unsupported_scene_version",
    );
    assert_incomplete(r#"{"scene_version":1,"viewports":[]}"#, "empty_viewports");
    assert_incomplete(
        r#"{"scene_version":1,"viewports":[{"tier":"desktop","width":1440,"height":900},{"tier":"desktop","width":1280,"height":720}]}"#,
        "duplicate_tier",
    );
    assert_incomplete(
        r#"{"scene_version":1,"viewports":[{"tier":"desktop","width":0,"height":900}]}"#,
        "invalid_viewport_dims",
    );
    assert_incomplete(
        r#"{"scene_version":1,"viewports":[{"tier":"desktop","width":20000,"height":900}]}"#,
        "invalid_viewport_dims",
    );
    assert_incomplete(
        &valid_vp(
            json!([node("n", "text", [0.0, 0.0, -1.0, 10.0])]),
            json!([]),
            Value::Null,
        )
        .to_string(),
        "invalid_rect",
    );
    let too_many_nodes: Vec<Value> = (0..257)
        .map(|i| node(&format!("n{i}"), "text", [0.0, 0.0, 10.0, 10.0]))
        .collect();
    assert_incomplete(
        &valid_vp(json!(too_many_nodes), json!([]), Value::Null).to_string(),
        "too_many_nodes",
    );
    let too_many_flows: Vec<Value> = (0..129).map(|_| json!({"from": "a", "to": "b"})).collect();
    assert_incomplete(
        &valid_vp(
            json!([
                node("a", "input", [0.0, 0.0, 10.0, 10.0]),
                node("b", "button", [20.0, 0.0, 10.0, 10.0])
            ]),
            json!(too_many_flows),
            Value::Null,
        )
        .to_string(),
        "too_many_flows",
    );
    assert_incomplete(
        &valid_vp(
            json!([
                node("dup", "text", [0.0, 0.0, 10.0, 10.0]),
                node("dup", "text", [20.0, 0.0, 10.0, 10.0])
            ]),
            json!([]),
            Value::Null,
        )
        .to_string(),
        "duplicate_node_id",
    );
    assert_incomplete(
        &valid_vp(
            json!([node("a", "input", [0.0, 0.0, 10.0, 10.0])]),
            json!([{"from": "a", "to": "missing"}]),
            Value::Null,
        )
        .to_string(),
        "invalid_flow_ref",
    );
    assert_incomplete(
        &valid_vp(
            json!([node(&"x".repeat(65), "text", [0.0, 0.0, 10.0, 10.0])]),
            json!([]),
            Value::Null,
        )
        .to_string(),
        "id_too_long",
    );
    let mut bad_lvl = node("h", "heading", [0.0, 0.0, 100.0, 40.0]);
    bad_lvl["level"] = json!(7);
    assert_incomplete(
        &valid_vp(json!([bad_lvl]), json!([]), Value::Null).to_string(),
        "invalid_heading_level",
    );
    assert_incomplete(
        &valid_vp(json!([]), json!([]), json!({ "clutter_tile_ratio": 1.2 })).to_string(),
        "invalid_pixel_stats",
    );
    assert_incomplete(
        &valid_vp(json!([]), json!([]), json!({ "harsh_bw_ratio": -0.1 })).to_string(),
        "invalid_pixel_stats",
    );

    // Schema/validator parity checks (#9 / #10)
    let mut bad_halo = node("h", "text", [0.0, 0.0, 100.0, 40.0]);
    bad_halo["halo_luma_sigma"] = json!(1.5);
    assert_incomplete(
        &valid_vp(json!([bad_halo]), json!([]), Value::Null).to_string(),
        "invalid_node_metric",
    );
    let mut empty_parent = node("p", "text", [0.0, 0.0, 100.0, 40.0]);
    empty_parent["parent_id"] = json!("");
    assert_incomplete(
        &valid_vp(json!([empty_parent]), json!([]), Value::Null).to_string(),
        "id_too_long",
    );
    let mut empty_label = node("l", "label", [0.0, 0.0, 100.0, 40.0]);
    empty_label["label_for"] = json!("");
    assert_incomplete(
        &valid_vp(json!([empty_label]), json!([]), Value::Null).to_string(),
        "id_too_long",
    );
    let mut long_fg = node("fg", "text", [0.0, 0.0, 100.0, 40.0]);
    long_fg["fg"] = json!("a".repeat(65));
    assert_incomplete(
        &valid_vp(json!([long_fg]), json!([]), Value::Null).to_string(),
        "invalid_node_metric",
    );
    let mut long_bg = node("bg", "text", [0.0, 0.0, 100.0, 40.0]);
    long_bg["bg"] = json!("a".repeat(65));
    assert_incomplete(
        &valid_vp(json!([long_bg]), json!([]), Value::Null).to_string(),
        "invalid_node_metric",
    );

    // Oversized input -> Err(Error::InputLimit)
    let oversized = " ".repeat(MAX_SCAN_BYTES + 1);
    assert_eq!(audit_ux_matrix(&oversized), Err(Error::InputLimit));
}

#[test]
fn canary_strings_never_reflect_in_tsv_json_or_incomplete() {
    let canaries = [
        "CANARY_NODE_ID_901",
        "CANARY_PARENT_ID_902",
        "CANARY_UNKNOWN_FIELD_903",
        "CANARY_PROFILE_904",
        "CANARY_MALFORMED_905",
    ];
    let payloads = [
        json!({
            "scene_version": 1,
            "profile": "saas-dashboard",
            "viewports": [{
                "tier": "desktop",
                "width": 1440.0,
                "height": 900.0,
                "nodes": [{
                    "id": canaries[0],
                    "parent_id": canaries[1],
                    "role": "text",
                    "rect": { "x": 16.0, "y": 16.0, "w": 1408.0, "h": 868.0 },
                    "rendered_contrast": 2.0
                }]
            }]
        })
        .to_string(),
        format!(
            r#"{{"scene_version":1,"{}":1,"viewports":[]}}"#,
            canaries[2]
        ),
        json!({
            "scene_version": 1,
            "profile": canaries[3],
            "viewports": [{ "tier": "desktop", "width": 1440.0, "height": 900.0 }]
        })
        .to_string(),
        format!("{{\"broken\": \"{}\"", canaries[4]),
    ];

    for payload in payloads {
        for prefix in [
            "",
            "tone:barbaric\n",
            "format:json\n",
            "tone:barbaric\nformat:json\n",
        ] {
            let out = audit_ux_matrix(&format!("{prefix}{payload}")).unwrap();
            for canary in canaries {
                assert!(!out.contains(canary), "canary {canary} leaked in:\n{out}");
            }
        }
    }
}

#[test]
fn builtin_matrix_presets_roundtrip_and_unknown_returns_none() {
    for (id, prefix) in [
        ("material-3", "M3"),
        ("apple-hig", "HIG"),
        ("wcag-2.2-aa", "WCAG-AA"),
        ("wcag-2.2-aaa", "WCAG-AAA"),
    ] {
        let preset = builtin_matrix_preset(id).unwrap();
        assert_eq!(preset.spec_version, MATRIX_SPEC_VERSION);
        assert_eq!(preset.id, id);
        assert_eq!(preset.clause_prefix, prefix);
        let serialized = serde_json::to_string(&preset).unwrap();
        assert_eq!(parse_matrix_spec(&serialized).unwrap(), preset);
    }
    assert!(builtin_matrix_preset("nonexistent-preset").is_none());
}

#[test]
fn parse_matrix_spec_rejects_invalid_specs_without_canary_reflection() {
    let base = builtin_matrix_preset("material-3").unwrap();
    let mut bad_ver = serde_json::to_value(&base).unwrap();
    bad_ver["spec_version"] = json!(2);
    assert_eq!(
        parse_matrix_spec(&bad_ver.to_string()),
        Err("unsupported_spec_version")
    );

    let mut extra = serde_json::to_value(&base).unwrap();
    extra["CANARY_EXTRA_KEY"] = json!(1);
    let err = parse_matrix_spec(&extra.to_string()).unwrap_err();
    assert_eq!(err, "invalid_json");
    assert!(!err.contains("CANARY_EXTRA_KEY"));

    for bad_id in ["CANARY_UPPER", "a", "-bad"] {
        let mut s = serde_json::to_value(&base).unwrap();
        s["id"] = json!(bad_id);
        let e = parse_matrix_spec(&s.to_string()).unwrap_err();
        assert_eq!(e, "invalid_spec_id", "{bad_id}");
        assert!(!e.contains("CANARY"));
    }

    let mut bad_prefix = serde_json::to_value(&base).unwrap();
    bad_prefix["clause_prefix"] = json!("lowercase_CANARY");
    let e = parse_matrix_spec(&bad_prefix.to_string()).unwrap_err();
    assert_eq!(e, "invalid_clause_prefix");
    assert!(!e.contains("CANARY"));

    let mut non_mono = serde_json::to_value(&base).unwrap();
    non_mono["whitespace"] = json!([0.1, 0.3, 0.2, 0.5, 0.7, 0.8]);
    assert_eq!(
        parse_matrix_spec(&non_mono.to_string()),
        Err("invalid_whitespace_band")
    );

    let mut bad_align = serde_json::to_value(&base).unwrap();
    bad_align["align_fail"] = json!(0.60);
    assert_eq!(
        parse_matrix_spec(&bad_align.to_string()),
        Err("invalid_alignment_band")
    );

    for bad_c in [0.9, 21.1] {
        let mut s = serde_json::to_value(&base).unwrap();
        s["contrast_floor"] = json!(bad_c);
        assert_eq!(
            parse_matrix_spec(&s.to_string()),
            Err("invalid_contrast_floor")
        );
    }
    for bad_t in [15.9, 96.1] {
        let mut s = serde_json::to_value(&base).unwrap();
        s["touch_floor"] = json!(bad_t);
        assert_eq!(
            parse_matrix_spec(&s.to_string()),
            Err("invalid_touch_floor")
        );
    }
    let mut bad_bal = serde_json::to_value(&base).unwrap();
    bad_bal["balance_pass"] = json!(0.51);
    assert_eq!(
        parse_matrix_spec(&bad_bal.to_string()),
        Err("invalid_balance_pass")
    );

    let oversized = " ".repeat(MAX_SCAN_BYTES + 1);
    assert_eq!(parse_matrix_spec(&oversized), Err("input_limit"));
}

#[test]
fn matrix_preset_directive_overrides_thresholds_and_validates_headers() {
    // 45px Phone button passes apple-hig / wcag-2.2-aa (<=44px) but fails material-3 (48px).
    let mut phone_45 = clean_phone_base("saas-dashboard");
    phone_45["viewports"][0]["nodes"][5]["rect"] =
        json!({ "x": 40.0, "y": 668.0, "w": 312.0, "h": 45.0 });
    let p45_str = phone_45.to_string();

    for ok_preset in ["apple-hig", "wcag-2.2-aa"] {
        let raw = audit_ux_matrix(&format!("format:json\nmatrix:{ok_preset}\n{p45_str}")).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["matrix_preset"], ok_preset, "{raw}");
        assert!(
            cell_of(&parsed, "DSN-017", "phone").as_f64().unwrap() >= 0.0,
            "{ok_preset}\n{raw}"
        );
    }

    let m3_a = audit_ux_matrix(&format!(
        "matrix:material-3\ntone:barbaric\nformat:json\n{p45_str}"
    ))
    .unwrap();
    let m3_b = audit_ux_matrix(&format!(
        "format:json\nmatrix:material-3\ntone:barbaric\n{p45_str}"
    ))
    .unwrap();
    assert_eq!(m3_a, m3_b);
    let m3: Value = serde_json::from_str(&m3_a).unwrap();
    assert_eq!(m3["matrix_preset"], "material-3");
    assert_eq!(m3["tone"], "barbaric");
    assert!(
        cell_of(&m3, "DSN-017", "phone").as_f64().unwrap() < 0.0,
        "{m3_a}"
    );

    // Without `matrix:`, `matrix_preset` is omitted from both TSV and JSON.
    assert!(!run_tsv(&phone_45).contains("matrix_preset:"));
    let (_, omitted_json) = run_json(&phone_45);
    assert!(omitted_json.get("matrix_preset").is_none());

    // 5.0:1 contrast passes wcag-2.2-aa (4.5:1) but fails wcag-2.2-aaa (7.0:1).
    let mut desk_5 = clean_desktop_base("saas-dashboard");
    desk_5["viewports"][0]["nodes"][2]["rendered_contrast"] = json!(5.0);
    let d5_str = desk_5.to_string();
    let aa_raw = audit_ux_matrix(&format!("format:json\nmatrix:wcag-2.2-aa\n{d5_str}")).unwrap();
    let aa: Value = serde_json::from_str(&aa_raw).unwrap();
    assert!(
        cell_of(&aa, "DSN-024", "desktop").as_f64().unwrap() >= 0.0,
        "{aa_raw}"
    );

    let aaa_raw = audit_ux_matrix(&format!("format:json\nmatrix:wcag-2.2-aaa\n{d5_str}")).unwrap();
    let aaa: Value = serde_json::from_str(&aaa_raw).unwrap();
    assert!(
        cell_of(&aaa, "DSN-024", "desktop").as_f64().unwrap() < 0.0,
        "{aaa_raw}"
    );

    // Duplicate or unknown matrix directive returns Err(Error::NotFound(_)).
    for bad in [
        "matrix:unknown-preset\n{}",
        "matrix:material-3\nmatrix:apple-hig\n{}",
    ] {
        assert!(
            matches!(audit_ux_matrix(bad), Err(Error::NotFound(_))),
            "{bad}"
        );
    }
}

#[test]
fn calibrate_matrix_spec_derives_valid_bands_and_rejects_bad_inputs() {
    let with_cov = |mut v: Value| -> String {
        for vp in v["viewports"].as_array_mut().unwrap() {
            let n = vp["nodes"].as_array().unwrap().len();
            vp["coverage"] = json!({"eligible_nodes": n, "collected_nodes": n, "truncated": false});
        }
        v.to_string()
    };
    let s2_uncovered = clean_desktop_base("editorial-longform").to_string();
    assert_eq!(
        calibrate_matrix_spec("brand-golden", &[&s2_uncovered]),
        Err("incomplete_evidence")
    );
    let s1 = with_cov(clean_four_vp_scene("saas-dashboard"));
    let s2 = with_cov(clean_desktop_base("editorial-longform"));
    let s3 = with_cov(clean_phone_base("mobile-first-utility"));
    let spec = calibrate_matrix_spec("brand-golden", &[&s1, &s2, &s3]).unwrap();
    assert_eq!(spec.spec_version, MATRIX_SPEC_VERSION);
    assert_eq!(spec.id, "brand-golden");
    let json_text = serde_json::to_string(&spec).unwrap();
    assert_eq!(parse_matrix_spec(&json_text).unwrap(), spec);
    // Clean reference fixtures sit around ~0.45-0.50 whitespace and >= 4.5 contrast / >= 48 touch.
    assert!(
        spec.whitespace[2] <= 0.45 && spec.whitespace[3] >= 0.50,
        "{spec:?}"
    );
    assert!(spec.contrast_floor >= 4.5, "{spec:?}");
    assert!(spec.touch_floor >= 44.0, "{spec:?}");

    assert_eq!(
        calibrate_matrix_spec("brand-golden", &[]),
        Err("invalid_bundle_count")
    );
    let too_many: Vec<&str> = vec![s2.as_str(); 65];
    assert_eq!(
        calibrate_matrix_spec("brand-golden", &too_many),
        Err("invalid_bundle_count")
    );
    let bad_id_err = calibrate_matrix_spec("CANARY_ID", &[&s2]).unwrap_err();
    assert_eq!(bad_id_err, "invalid_spec_id");
    assert!(!bad_id_err.contains("CANARY_ID"));

    let bad_json_err = calibrate_matrix_spec("brand-golden", &["{CANARY_BAD_SCENE"]).unwrap_err();
    assert_eq!(bad_json_err, "invalid_json");
    assert!(!bad_json_err.contains("CANARY_BAD_SCENE"));
}
