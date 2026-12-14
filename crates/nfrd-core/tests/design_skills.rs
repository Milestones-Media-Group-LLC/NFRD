#![cfg(feature = "design")]

use nfrd_core::security::MAX_SCAN_BYTES;
use nfrd_core::skills::design::{audit_ui, recommend_ui_ux};
use nfrd_core::{Error, Query, Registry, Request, builtin};

fn design_registry() -> Registry {
    Registry::new(builtin(), &["design".into()]).unwrap()
}

fn first_recommended_profile(output: &str) -> &str {
    output
        .lines()
        .find_map(|line| line.strip_prefix("profile: "))
        .expect("missing profile line in recommend_ui_ux output")
}

#[test]
fn feature_isolation_and_design_architect_resolves_policy() {
    let core = Registry::new(builtin(), &[]).unwrap();
    assert!(matches!(
        core.get("design.architect"),
        Err(Error::Disabled(_))
    ));
    assert!(matches!(
        core.run("design.ui-ux.recommend", "fintech data table"),
        Err(Error::Disabled(_))
    ));
    assert!(matches!(
        core.run("design.ui-audit", ".card { padding: 1rem; }"),
        Err(Error::Disabled(_))
    ));

    let reg = design_registry();
    let resolved = reg
        .resolve(Request {
            ids: &["design.architect"],
        })
        .unwrap();
    let ids: Vec<&str> = resolved.nodes.iter().map(|n| n.id.as_ref()).collect();
    let policy_pos = ids
        .iter()
        .position(|&id| id == "design.policy")
        .expect("design.architect must resolve design.policy");
    let arch_pos = ids
        .iter()
        .position(|&id| id == "design.architect")
        .expect("missing design.architect");
    assert!(policy_pos < arch_pos, "dependency order violated: {ids:?}");
    assert!(!ids.contains(&"engineering.simplicity"));

    assert_eq!(
        reg.get("design.ui-ux.recommend").unwrap().id,
        "design.ui-ux.recommend"
    );
    assert_eq!(reg.get("design.ui-audit").unwrap().id, "design.ui-audit");
    assert!(
        !reg.search(Query {
            text: "design",
            limit: 5,
        })
        .unwrap()
        .is_empty()
    );
}

#[test]
fn recommend_ui_ux_ranks_distinct_domains_falls_back_safely_and_hides_canaries() {
    let reg = design_registry();
    let canary = "CANARY_DSN_SECRET";

    let fintech_query = format!("fintech data table {canary}");
    let fintech = reg.run("design.ui-ux.recommend", &fintech_query).unwrap();
    assert!(
        fintech.contains("skill: design.ui-ux.recommend"),
        "{fintech}"
    );
    assert!(fintech.contains("match_mode: bm25"), "{fintech}");
    assert_eq!(first_recommended_profile(&fintech), "fintech-terminal");
    assert!(!fintech.contains(canary), "canary leaked:\n{fintech}");
    assert_eq!(fintech, recommend_ui_ux(&fintech_query).unwrap());

    let diagram = reg
        .run("design.ui-ux.recommend", "architecture diagram svg")
        .unwrap();
    assert_eq!(
        first_recommended_profile(&diagram),
        "diagram-architecture-explorer"
    );

    let docs = reg
        .run("design.ui-ux.recommend", "developer cli documentation")
        .unwrap();
    assert_eq!(first_recommended_profile(&docs), "developer-docs-cli");

    for fallback_query in ["", "   \r\n\t ", "zxqv_unmatched_token_9981"] {
        let fb = recommend_ui_ux(fallback_query).unwrap();
        assert!(fb.contains("match_mode: fallback"), "{fb}");
        assert!(fb.contains("recommendations: 3"), "{fb}");
        assert!(fb.contains("profile: universal-accessible"), "{fb}");
        assert!(fb.contains("profile: saas-dashboard"), "{fb}");
        assert!(fb.contains("profile: developer-docs-cli"), "{fb}");
        assert!(!fb.contains("zxqv_unmatched_token_9981"), "{fb}");
    }

    let oversized = "a ".repeat((MAX_SCAN_BYTES / 2) + 1);
    assert_eq!(
        reg.run("design.ui-ux.recommend", &oversized),
        Err(Error::InputLimit)
    );
    assert_eq!(recommend_ui_ux(&oversized), Err(Error::InputLimit));
}

#[test]
fn recommended_profile_dtcg_templates_audit_clean() {
    for query in [
        "saas dashboard analytics",
        "developer cli documentation",
        "editorial longform article",
        "fintech data table",
        "mobile first utility thumb",
        "ecommerce storefront checkout",
        "creative showcase gallery",
        "clinical health patient",
        "agentic workbench mcp",
        "enterprise console rbac",
        "architecture diagram svg",
        "product launch landing",
        "universal accessible wcag",
    ] {
        let out = recommend_ui_ux(query).unwrap();
        let templates: Vec<&str> = out
            .lines()
            .filter_map(|l| l.strip_prefix("dtcg_token_template: "))
            .collect();
        assert!(!templates.is_empty(), "no dtcg template in:\n{out}");
        for tpl in templates {
            let audit = audit_ui(tpl).unwrap();
            assert!(audit.contains("lang: dtcg"), "{tpl}\n{audit}");
            assert!(audit.contains("verdict: Clean"), "{tpl}\n{audit}");
            assert!(audit.contains("findings: 0"), "{tpl}\n{audit}");
        }
    }
}

#[test]
fn audit_ui_clean_css_svg_dtcg_and_html_return_clean() {
    let reg = design_registry();

    let clean_css = r#"
:root {
  --surface: oklch(0.985 0.004 250);
  --ink: oklch(0.19 0.02 255);
  --accent: oklch(0.44 0.16 250);
}
.panel {
  color: var(--ink);
  background-color: var(--surface);
  font-family: "Interface Mono", "IBM Plex Sans", sans-serif;
  font-size: 16px;
  transition: opacity 150ms ease;
}
.panel:focus-visible {
  outline: 2px solid var(--accent);
}
@media (prefers-reduced-motion: reduce) {
  .panel {
    transition: none;
  }
}
"#;
    let css_out = reg.run("design.ui-audit", clean_css).unwrap();
    assert!(css_out.contains("lang: css"), "{css_out}");
    assert!(css_out.contains("verdict: Clean"), "{css_out}");
    assert!(css_out.contains("findings: 0"), "{css_out}");

    let clean_svg = r#"
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 120">
  <title>Service request flow diagram</title>
  <rect x="8" y="8" width="120" height="48" fill="oklch(0.985 0.004 250)" stroke="oklch(0.44 0.16 250)" />
  <text x="24" y="36" font-family="IBM Plex Sans, sans-serif" font-size="14">Gateway</text>
</svg>
"#;
    let svg_out = reg.run("design.ui-audit", clean_svg).unwrap();
    assert!(svg_out.contains("lang: svg"), "{svg_out}");
    assert!(svg_out.contains("verdict: Clean"), "{svg_out}");
    assert!(svg_out.contains("findings: 0"), "{svg_out}");

    let clean_dtcg = r#"{
  "color": {
    "$type": "color",
    "surface": { "$value": "oklch(0.985 0.004 250)" },
    "ink": { "$value": "oklch(0.19 0.02 255)" },
    "accent": { "$value": "oklch(0.44 0.16 250)" },
    "link": { "$value": "{color.accent}" }
  }
}"#;
    let dtcg_out = reg.run("design.ui-audit", clean_dtcg).unwrap();
    assert!(dtcg_out.contains("lang: dtcg"), "{dtcg_out}");
    assert!(dtcg_out.contains("verdict: Clean"), "{dtcg_out}");
    assert!(dtcg_out.contains("findings: 0"), "{dtcg_out}");

    let clean_html = r#"<!doctype html>
<html lang="en">
<body>
  <main>
    <img src="./diagram.png" alt="Component boundary diagram">
    <button type="button">Apply patch</button>
    <button type="button" aria-label="Close panel">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 4L20 20"/></svg>
    </button>
  </main>
</body>
</html>
"#;
    let html_out = audit_ui(clean_html).unwrap();
    assert!(html_out.contains("lang: html"), "{html_out}");
    assert!(html_out.contains("verdict: Clean"), "{html_out}");
    assert!(html_out.contains("findings: 0"), "{html_out}");
}

#[test]
fn audit_ui_triggers_all_css_and_html_rules_and_redacts_canaries() {
    let reg = design_registry();
    let canary_class = "CANARY_CLASS_99";

    let bad_css = format!(
        r#"
.{canary_class} {{
  color: #777777;
  background-color: #999999;
  font-family: "Inter", sans-serif;
  font-size: 8px;
  border-color: #6366f1;
  outline: none;
  animation: pulse 1s infinite;
  margin-top: 1px !important;
  margin-bottom: 1px !important;
  padding-top: 1px !important;
}}
.unbacked {{
  font-family: "Space Grotesk";
}}
.harsh {{
  color: #000000;
  background: #ffffff;
}}
"#
    );
    let css_out = reg.run("design.ui-audit", &bad_css).unwrap();
    assert!(css_out.contains("verdict: High"), "{css_out}");
    for rule in [
        "DSN-001", "DSN-002", "DSN-003", "DSN-005", "DSN-006", "DSN-007", "DSN-011",
    ] {
        assert!(css_out.contains(rule), "missing {rule} in:\n{css_out}");
    }
    assert!(
        css_out.contains("DSN-005\tHigh\twcag_contrast\t"),
        "expected High DSN-005 in:\n{css_out}"
    );
    assert!(!css_out.contains(canary_class), "canary leaked:\n{css_out}");

    let bad_html = format!(
        r#"<!doctype html>
<html>
<body>
  <div class="{canary_class}" style="color: red" onclick="handle()">Click</div>
  <img src="logo.png">
  <img src="empty.png" alt="">
  <button></button>
</body>
</html>
"#
    );
    let html_out = audit_ui(&bad_html).unwrap();
    assert!(html_out.contains("verdict: High"), "{html_out}");
    assert!(
        html_out.contains("DSN-004\tReview\tinline_style_attr"),
        "{html_out}"
    );
    assert!(
        html_out.contains("DSN-008\tHigh\tsemantic_a11y"),
        "{html_out}"
    );
    assert!(
        !html_out.contains(canary_class),
        "canary leaked:\n{html_out}"
    );
}

#[test]
fn audit_ui_triggers_svg_and_dtcg_rules_without_leaking_canaries() {
    let reg = design_registry();
    let canary_svg_title = "CANARY_SVG_TITLE";
    let canary_dtcg = "CANARY_DTCG_TOKEN_77";

    let bad_svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" onload="evil()" style="border: 1px solid red">
  <g><title>{canary_svg_title}</title></g>
  <script>alert(1)</script>
  <text x="10" y="20" font-size="8" fill="#8b5cf6">tiny</text>
</svg>
"##
    );
    let svg_out = reg.run("design.ui-audit", &bad_svg).unwrap();
    assert!(svg_out.contains("verdict: High"), "{svg_out}");
    for rule in ["DSN-004", "DSN-006", "DSN-009", "DSN-011", "DSN-012"] {
        assert!(svg_out.contains(rule), "missing {rule} in:\n{svg_out}");
    }
    assert!(
        svg_out.contains("DSN-012\tHigh\tsvg_active_script"),
        "{svg_out}"
    );
    assert!(
        !svg_out.contains(canary_svg_title),
        "canary leaked:\n{svg_out}"
    );

    let unlabelled_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\"/></svg>";
    let unlabelled_out = audit_ui(unlabelled_svg).unwrap();
    assert!(
        unlabelled_out.contains("DSN-010\tReview\tsvg_a11y"),
        "{unlabelled_out}"
    );

    let bad_dtcg = format!(
        r##"{{
  "{canary_dtcg}": {{
    "missing_type": {{ "$value": "16px" }}
  }},
  "color": {{
    "$type": "color",
    "foreground": {{ "$value": "#777777" }},
    "background": {{ "$value": "#999999" }},
    "primary": {{ "$value": "oklch(0.45 0.16 250)" }},
    "duplicate_primary": {{ "$value": "oklch(0.45 0.16 250)" }},
    "bad_alias": {{ "$value": "{{color.unclosed" }},
    "missing_ref": {{ "$value": "{{color.does_not_exist}}" }},
    "slop_violet": {{ "$value": "#6366f1" }}
  }}
}}"##
    );
    let dtcg_out = reg.run("design.ui-audit", &bad_dtcg).unwrap();
    assert!(dtcg_out.contains("verdict: High"), "{dtcg_out}");
    for rule in ["DSN-005", "DSN-006", "DSN-013", "DSN-014"] {
        assert!(dtcg_out.contains(rule), "missing {rule} in:\n{dtcg_out}");
    }
    assert!(
        !dtcg_out.contains(canary_dtcg),
        "canary leaked:\n{dtcg_out}"
    );
}

#[test]
fn audit_ui_fail_closed_incomplete_limits_directives_and_crlf_determinism() {
    let reg = design_registry();

    // Deeply nested HTML exceeds MAX_AST_DEPTH (256) and returns Incomplete without stack overflow.
    let deep_html = format!(
        "{}<span>x</span>{}",
        "<div>".repeat(300),
        "</div>".repeat(300)
    );
    let deep_out = reg.run("design.ui-audit", &deep_html).unwrap();
    assert!(deep_out.contains("verdict: Incomplete"), "{deep_out}");

    // Malformed DTCG JSON fails closed as Incomplete.
    let bad_json = "lang:dtcg\n{ \"color\": { \"$value\": ";
    let bad_json_out = audit_ui(bad_json).unwrap();
    assert!(bad_json_out.contains("lang: dtcg"), "{bad_json_out}");
    assert!(
        bad_json_out.contains("verdict: Incomplete"),
        "{bad_json_out}"
    );

    // Malformed CSS fails closed as Incomplete.
    let bad_css = "lang:css\n.broken {{{ color: ";
    let bad_css_out = audit_ui(bad_css).unwrap();
    assert!(bad_css_out.contains("verdict: Incomplete"), "{bad_css_out}");

    // Unsupported lang directive fails closed.
    assert!(matches!(
        audit_ui("lang:brainfuck\n+"),
        Err(Error::NotFound(_))
    ));

    // > MAX_SCAN_BYTES fails with Error::InputLimit.
    let huge = "a".repeat(MAX_SCAN_BYTES + 1);
    assert_eq!(reg.run("design.ui-audit", &huge), Err(Error::InputLimit));
    assert_eq!(audit_ui(&huge), Err(Error::InputLimit));

    // CRLF and LF inputs produce identical deterministic output.
    let lf = "lang:css\n.btn {\n  color: #777777;\n  background: #999999;\n}\n";
    let crlf = lf.replace('\n', "\r\n");
    assert_eq!(audit_ui(lf).unwrap(), audit_ui(&crlf).unwrap());
}
