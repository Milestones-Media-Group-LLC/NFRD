#![cfg(feature = "design")]

use nfrd_core::skills::design::audit_ux_matrix;
use serde_json::{Value, json};
use std::error::Error;

type Res = Result<(), Box<dyn Error>>;
const TSV_FINDINGS_HEADER: &str =
    "rule\tseverity\tcategory\tviewport\tscore\tvalue\tthreshold\trelation\trefs\taction";

fn run_both(prefix: &str, scene: &Value) -> Result<(String, Value), Box<dyn Error>> {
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

fn is_opaque_ref(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|hex| hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn desktop_node(id: &str, role: &str, rect: [f64; 4], fg: &str, bg: &str) -> Value {
    json!({
        "id": id, "role": role,
        "rect": { "x": rect[0], "y": rect[1], "w": rect[2], "h": rect[3] },
        "font_size_px": 16.0, "fg": fg, "bg": bg
    })
}

fn desktop_scene(profile: &str, nodes: Value) -> Value {
    json!({
        "scene_version": 1, "profile": profile,
        "viewports": [{ "tier": "desktop", "width": 1440.0, "height": 900.0, "nodes": nodes }]
    })
}

#[test]
fn issue_133_anti_halation_text_and_presets() -> Res {
    let bw = desktop_scene(
        "product-launch-landing",
        json!([desktop_node(
            "hero-copy",
            "text",
            [220.0, 150.0, 1000.0, 600.0],
            "#000000",
            "#ffffff"
        )]),
    );
    let (_, land) = run_both("", &bw)?;
    assert_eq!(land["verdict"], "Review", "{land}");
    assert_eq!(land["min_soft"], json!(-0.25), "{land}");
    assert!(land["min_hard"].as_f64().is_some_and(|v| v >= 0.0));
    let f = finding(&land, "DSN-024").ok_or("missing DSN-024")?;
    assert_eq!(f["severity"], "Review", "{f}");
    assert_eq!(f["relation"], "anti_halation", "{f}");

    let a11y = desktop_scene(
        "universal-accessible",
        json!([desktop_node(
            "hero-copy",
            "text",
            [220.0, 150.0, 1000.0, 600.0],
            "#000000",
            "#ffffff"
        )]),
    );
    let (_, ua) = run_both("", &a11y)?;
    assert_eq!(ua["verdict"], "Clean", "{ua}");
    assert_eq!(cell(&ua, "DSN-024", "desktop"), json!(1.0));
    assert_eq!(ua["findings"].as_array().map(Vec::len), Some(0));

    for preset in ["wcag-2.2-aa", "wcag-2.2-aaa"] {
        let (_, p) = run_both(&format!("matrix:{preset}\n"), &bw)?;
        assert_eq!(p["verdict"], "Clean", "{preset}: {p}");
        assert_eq!(cell(&p, "DSN-024", "desktop"), json!(1.0));
    }
    Ok(())
}

#[test]
fn issue_133_non_text_and_custom_anti_halation_spec() -> Res {
    let bw = desktop_scene(
        "product-launch-landing",
        json!([desktop_node(
            "hero-copy",
            "text",
            [220.0, 150.0, 1000.0, 600.0],
            "#000000",
            "#ffffff"
        )]),
    );
    let spec = r#"{"spec_version":1,"id":"no-halo","anti_halation":false,"whitespace":[0.06,0.12,0.18,0.6,0.8,0.95],"align_pass":0.75,"align_fail":0.95,"contrast_floor":4.5,"touch_floor":24.0,"balance_pass":0.35}"#;
    let (_, custom) = run_both(&format!("matrix-json:{spec}\n"), &bw)?;
    assert_eq!(custom["verdict"], "Clean", "{custom}");
    assert_eq!(custom["matrix_preset"], "no-halo");

    let mut icon_bw = desktop_node(
        "icon-btn",
        "button",
        [220.0, 150.0, 1000.0, 600.0],
        "#000000",
        "#ffffff",
    );
    icon_bw["non_text"] = json!(true);
    let (_, ok_icon) = run_both(
        "",
        &desktop_scene("product-launch-landing", json!([icon_bw])),
    )?;
    assert_eq!(cell(&ok_icon, "DSN-024", "desktop"), json!(1.0));
    assert_eq!(ok_icon["verdict"], "Clean", "{ok_icon}");

    let low_icon = json!({
        "id": "low-icon", "role": "button", "non_text": true, "rendered_contrast": 2.2,
        "rect": { "x": 220.0, "y": 150.0, "w": 1000.0, "h": 600.0 }
    });
    let (_, bad_icon) = run_both("", &desktop_scene("saas-dashboard", json!([low_icon])))?;
    assert_eq!(bad_icon["verdict"], "High", "{bad_icon}");
    assert!(
        cell(&bad_icon, "DSN-024", "desktop")
            .as_f64()
            .is_some_and(|v| v < 0.0)
    );
    Ok(())
}

#[test]
fn issue_134_overlap_contrast_and_opaque_refs() -> Res {
    let canary = "CANARY_SECRET_NODE_99";
    let scene = desktop_scene(
        "saas-dashboard",
        json!([
            desktop_node(
                canary,
                "heading",
                [200.0, 100.0, 800.0, 120.0],
                "#9ca3af",
                "#ffffff"
            ),
            desktop_node(
                "sib-b",
                "text",
                [200.0, 150.0, 800.0, 120.0],
                "#18181b",
                "#f8fafc"
            )
        ]),
    );
    let (tsv, parsed) = run_both("", &scene)?;
    assert!(tsv.contains(TSV_FINDINGS_HEADER), "{tsv}");
    assert!(!tsv.contains(canary), "{tsv}");
    assert!(!parsed.to_string().contains(canary), "{parsed}");

    let ov = finding(&parsed, "DSN-015").ok_or("missing DSN-015")?;
    assert_eq!(ov["relation"], "overlap", "{ov}");
    let ov_ref = ov["refs"][0].as_str().ok_or("missing ref")?;
    assert!(is_opaque_ref(ov_ref, "#0:"), "{ov}");
    assert!(tsv.contains(ov_ref), "{tsv}");

    let ct = finding(&parsed, "DSN-024").ok_or("missing DSN-024")?;
    assert_eq!(ct["relation"], "contrast", "{ct}");
    assert!(is_opaque_ref(
        ct["refs"][0].as_str().ok_or("missing ref")?,
        "#0:"
    ));
    Ok(())
}

#[test]
fn issue_134_clip_overflow_target_proximity_and_order_refs() -> Res {
    let canary = "CANARY_SECRET_NODE_99";
    let clip = desktop_scene(
        "saas-dashboard",
        json!([{"id": canary, "role": "text", "overflow_x": true, "rect": {"x": 220.0, "y": 150.0, "w": 1000.0, "h": 600.0}}]),
    );
    assert_eq!(
        finding(&run_both("", &clip)?.1, "DSN-015").map(|v| &v["relation"]),
        Some(&json!("clip"))
    );

    let of = desktop_scene(
        "saas-dashboard",
        json!([desktop_node(
            canary,
            "text",
            [-400.0, 150.0, 2200.0, 600.0],
            "#18181b",
            "#f8fafc"
        )]),
    );
    assert_eq!(
        finding(&run_both("", &of)?.1, "DSN-015").map(|v| &v["relation"]),
        Some(&json!("overflow"))
    );

    let tiny = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [{"tier": "phone", "width": 390.0, "height": 844.0, "nodes": [
            desktop_node(canary, "button", [160.0, 680.0, 28.0, 28.0], "#18181b", "#f8fafc")
        ]}]
    });
    let ts = finding(&run_both("", &tiny)?.1, "DSN-017")
        .ok_or("missing DSN-017")?
        .clone();
    assert_eq!(ts["relation"], "target_size");
    assert!(is_opaque_ref(
        ts["refs"][0].as_str().ok_or("missing ref")?,
        "#0:"
    ));

    let prox = desktop_scene(
        "saas-dashboard",
        json!([
            {"id": canary, "role": "heading", "level": 1, "label_for": "t", "font_size_px": 32.0, "rect": {"x": 240.0, "y": 100.0, "w": 960.0, "h": 80.0}},
            desktop_node("t", "text", [240.0, 200.0, 960.0, 80.0], "#18181b", "#f8fafc"),
            desktop_node("ext", "text", [240.0, 4.0, 960.0, 76.0], "#18181b", "#f8fafc")
        ]),
    );
    let px = finding(&run_both("", &prox)?.1, "DSN-020")
        .ok_or("missing DSN-020")?
        .clone();
    assert_eq!(px["relation"], "proximity");
    assert!(is_opaque_ref(
        px["refs"][0].as_str().ok_or("missing ref")?,
        "#0:"
    ));
    Ok(())
}

#[test]
fn issue_134_reading_order_id_ref_and_screenshot_guard() -> Res {
    let canary = "CANARY_SECRET_NODE_99";
    let dom = json!({
        "scene_version": 1, "profile": "saas-dashboard",
        "viewports": [
            {"tier": "phone", "width": 390.0, "height": 844.0, "nodes": [
                desktop_node(canary, "heading", [40.0, 40.0, 310.0, 60.0], "#18181b", "#f8fafc"),
                desktop_node("b", "text", [40.0, 140.0, 310.0, 60.0], "#18181b", "#f8fafc"),
                desktop_node("c", "button", [40.0, 240.0, 310.0, 60.0], "#18181b", "#f8fafc")
            ]},
            {"tier": "desktop", "width": 1440.0, "height": 900.0, "nodes": [
                desktop_node("c", "button", [240.0, 40.0, 960.0, 80.0], "#18181b", "#f8fafc"),
                desktop_node("b", "text", [240.0, 160.0, 960.0, 80.0], "#18181b", "#f8fafc"),
                desktop_node(canary, "heading", [240.0, 280.0, 960.0, 80.0], "#18181b", "#f8fafc")
            ]}
        ]
    });
    let (_, ro) = run_both("", &dom)?;
    let rf = finding(&ro, "DSN-026").ok_or("missing DSN-026")?;
    assert_eq!(rf["relation"], "reading_order", "{rf}");
    assert!(is_opaque_ref(
        rf["refs"][0].as_str().ok_or("missing ref")?,
        "id:"
    ));
    assert!(!ro.to_string().contains(canary), "{ro}");

    let mut shot = dom;
    shot["viewports"][0]["source"] = json!("screenshot");
    shot["viewports"][1]["source"] = json!("screenshot");
    let (_, sm) = run_both("", &shot)?;
    assert!(cell(&sm, "DSN-026", "cross").is_null(), "{sm}");
    Ok(())
}

#[test]
fn issue_135_sr_only_and_clipped_by_ancestor() -> Res {
    let mut sr = desktop_node("sr", "heading", [0.0, 0.0, 1.0, 1.0], "#999999", "#999999");
    sr["overflow_x"] = json!(true);
    sr["sr_only"] = json!(true);
    let sr_scene = desktop_scene(
        "saas-dashboard",
        json!([
            sr,
            desktop_node(
                "ok",
                "text",
                [220.0, 150.0, 1000.0, 600.0],
                "#18181b",
                "#f8fafc"
            )
        ]),
    );
    let (_, s) = run_both("", &sr_scene)?;
    assert_eq!(s["verdict"], "Clean", "{s}");
    assert_eq!(cell(&s, "DSN-015", "desktop"), json!(1.0));

    let mut clipped = desktop_node(
        "hero",
        "media",
        [-400.0, 150.0, 2200.0, 600.0],
        "#18181b",
        "#f8fafc",
    );
    clipped["clipped_by_ancestor"] = json!(true);
    let (_, ok) = run_both(
        "",
        &desktop_scene("saas-dashboard", json!([clipped.clone()])),
    )?;
    assert_eq!(cell(&ok, "DSN-015", "desktop"), json!(1.0));

    clipped["clipped_by_ancestor"] = json!(false);
    let (_, bad) = run_both("", &desktop_scene("saas-dashboard", json!([clipped])))?;
    assert_eq!(bad["verdict"], "High", "{bad}");
    assert_eq!(
        finding(&bad, "DSN-015").map(|v| &v["relation"]),
        Some(&json!("overflow"))
    );
    Ok(())
}

#[test]
fn issue_135_overlay_link_preserves_contrast_check() -> Res {
    let overlay = desktop_scene(
        "saas-dashboard",
        json!([
            {"id": "card-link", "role": "link", "rect": {"x": 0.0, "y": 0.0, "w": 1440.0, "h": 900.0}},
            {"id": "h", "role": "heading", "level": 1, "font_size_px": 32.0, "fg": "#18181b", "bg": "#f8fafc", "rect": {"x": 240.0, "y": 80.0, "w": 960.0, "h": 160.0}},
            {"id": "hero", "role": "media", "rect": {"x": 240.0, "y": 280.0, "w": 960.0, "h": 200.0}},
            {"id": "cta", "role": "button", "fg": "#9ca3af", "bg": "#ffffff", "font_size_px": 16.0, "rect": {"x": 240.0, "y": 504.0, "w": 960.0, "h": 120.0}}
        ]),
    );
    let (_, ov) = run_both("", &overlay)?;
    assert!(
        cell(&ov, "DSN-023", "desktop")
            .as_f64()
            .is_some_and(|v| v >= 0.0),
        "{ov}"
    );
    assert!(
        cell(&ov, "DSN-020", "desktop")
            .as_f64()
            .is_some_and(|v| v >= 0.0),
        "{ov}"
    );
    assert_eq!(ov["verdict"], "High", "{ov}");
    assert_eq!(
        finding(&ov, "DSN-024").map(|v| &v["relation"]),
        Some(&json!("contrast"))
    );
    Ok(())
}
