use nfrd_core::ignore::{
    DEFAULT_NFRD_IGNORE, IgnoreError, IgnoreRules, MAX_IGNORE_BYTES, MAX_IGNORE_RULES,
    is_hardcoded_ignored_dir, is_sensitive_filename,
};
use std::fmt::Write as _;

#[test]
fn default_nfrd_ignore_parses_cleanly() {
    let rules = IgnoreRules::parse(DEFAULT_NFRD_IGNORE).expect("default ignore must parse");
    assert_ne!(rules, IgnoreRules::default());

    assert!(rules.is_ignored("debug.log", false));
    assert!(rules.is_ignored("logs/server.tmp", false));
    assert!(rules.is_ignored("swap.swp", false));
    assert!(rules.is_ignored(".DS_Store", false));
    assert!(rules.is_ignored("coverage", true));
    assert!(rules.is_ignored("coverage/lcov.info", false));
    assert!(rules.is_ignored(".scratch/notes.md", false));
    assert!(!rules.is_ignored("src/lib.rs", false));
    assert!(!rules.is_ignored("README.md", false));
}

#[test]
fn parses_comments_blank_lines_and_crlf() {
    let lf = "\n# header comment\n\n  # indented comment\n*.log\n   \ncoverage/\n";
    let crlf = "\r\n# header comment\r\n\r\n  # indented comment\r\n*.log\r\n   \r\ncoverage/\r\n";

    let parsed_lf = IgnoreRules::parse(lf).unwrap();
    let parsed_crlf = IgnoreRules::parse(crlf).unwrap();
    assert_eq!(parsed_lf, parsed_crlf);
    assert!(parsed_lf.is_ignored("app.log", false));
    assert!(parsed_lf.is_ignored("coverage/lcov.info", false));
    assert!(!parsed_lf.is_ignored("src/lib.rs", false));

    let empty = IgnoreRules::parse("  \n# only comments\r\n\n").unwrap();
    assert_eq!(empty, IgnoreRules::default());
}

#[test]
fn trailing_leading_globstar_and_wildcard_matching() {
    let raw = "\
*.secret
/root.only
coverage/
gen/*.rs
docs/internal/
**/nested/*.snap
**/deep/cache/
a*b*c*d*
";
    let rules = IgnoreRules::parse(raw).unwrap();

    // Unanchored wildcard
    assert!(rules.is_ignored("api.secret", false));
    assert!(rules.is_ignored("sub/dir/api.secret", false));
    assert!(!rules.is_ignored("api.secret.bak", false));

    // Leading '/' anchors to workspace root
    assert!(rules.is_ignored("root.only", false));
    assert!(!rules.is_ignored("sub/root.only", false));

    // Trailing '/' matches directories and descendants, never regular files
    assert!(rules.is_ignored("coverage", true));
    assert!(!rules.is_ignored("coverage", false));
    assert!(rules.is_ignored("coverage/index.html", false));
    assert!(rules.is_ignored("apps/web/coverage/lcov.info", false));

    // Anchored multi-segment wildcard (single-segment '*' does not cross '/')
    assert!(rules.is_ignored("gen/schema.rs", false));
    assert!(!rules.is_ignored("gen/sub/schema.rs", false));
    assert!(!rules.is_ignored("src/gen/schema.rs", false));

    // Anchored directory rule
    assert!(rules.is_ignored("docs/internal", true));
    assert!(!rules.is_ignored("docs/internal", false));
    assert!(rules.is_ignored("docs/internal/roadmap.md", false));
    assert!(rules.is_ignored("docs/internal/sub/roadmap.md", false));
    assert!(!rules.is_ignored("docs/internal_extra/roadmap.md", false));
    assert!(!rules.is_ignored("other/docs/internal/roadmap.md", false));

    // Leading '**/' unanchors multi-segment patterns
    assert!(rules.is_ignored("nested/ui.snap", false));
    assert!(rules.is_ignored("crates/nfrd/nested/ui.snap", false));
    assert!(!rules.is_ignored("crates/nfrd/nested/sub/ui.snap", false));

    // Leading '**/' + trailing '/' directory rule
    assert!(rules.is_ignored("deep/cache", true));
    assert!(!rules.is_ignored("deep/cache", false));
    assert!(rules.is_ignored("pkg/deep/cache/entry.bin", false));

    // Bounded 4-star wildcard
    assert!(rules.is_ignored("a1b2c3d4", false));
    assert!(!rules.is_ignored("a1b2c3", false));

    // Path normalization edge cases
    assert!(rules.is_ignored("./gen\\schema.rs", false));
    assert!(rules.is_ignored("/./docs/internal/", true));
    assert!(!rules.is_ignored("", false));
    assert!(!rules.is_ignored(".", true));
    assert!(!rules.is_ignored("./", true));
    assert!(!rules.is_ignored("/", true));
}

#[test]
fn non_overridable_sensitive_filenames_and_hardcoded_dirs() {
    let rules = IgnoreRules::default();

    for secret in [
        ".env",
        ".ENV",
        "sub/.env.local",
        "sub/.ENV.Production",
        "certs/server.pem",
        "certs/SERVER.PEM",
        "keys/prod.key",
        "certs/app.p12",
        "certs/app.PFX",
        "id_rsa",
        "ssh/ID_RSA",
        "id_ed25519",
        "ssh/ID_ED25519",
        "credentials.json",
        "gcp/Credentials.JSON",
        ".npmrc",
        "home/.NPMRC",
        ".pypirc",
    ] {
        assert!(rules.is_ignored(secret, false), "must ignore {secret}");
    }

    assert!(is_sensitive_filename(".env"));
    assert!(is_sensitive_filename(".env.staging"));
    assert!(is_sensitive_filename("TLS.PEM"));
    assert!(!is_sensitive_filename("id_ed25519.pub"));
    assert!(!is_sensitive_filename("env.example"));
    assert!(!rules.is_ignored("ssh/id_ed25519.pub", false));
    assert!(!rules.is_ignored("src/key_utils.rs", false));

    for ignored_path in [
        "target/debug/x.rs",
        ".git/config",
        ".hg/store/00manifest.i",
        ".svn/entries",
        ".nfrd/proposed.toml",
        ".agentkit/state.json",
        "node_modules/pkg/index.js",
        ".venv/bin/python",
        "venv/lib/site.py",
        "src/__pycache__/mod.pyc",
        "dist/bundle.js",
        "build/output.o",
        ".next/server/app.js",
    ] {
        assert!(
            rules.is_ignored(ignored_path, false),
            "must ignore {ignored_path}"
        );
    }

    for dir in [
        ".git",
        ".hg",
        ".svn",
        ".nfrd",
        ".agentkit",
        "target",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
    ] {
        assert!(is_hardcoded_ignored_dir(dir), "missing hardcoded dir {dir}");
        assert!(rules.is_ignored(dir, true), "must ignore dir {dir}");
        assert!(
            !rules.is_ignored(dir, false),
            "regular file named {dir} should not match dir rule"
        );
    }
    assert!(!is_hardcoded_ignored_dir("src"));
}

#[test]
fn rejects_negation_and_invalid_rules_with_exact_lines() {
    assert_eq!(
        IgnoreRules::parse("!secret.pem"),
        Err(IgnoreError::NegationUnsupported { line: 1 })
    );
    assert_eq!(
        IgnoreRules::parse("# ok\n\n  !secret.pem\n"),
        Err(IgnoreError::NegationUnsupported { line: 3 })
    );

    for bad in [
        "../escape",
        "a/../b",
        "..",
        "foo\\bar",
        "\\",
        "**",
        "/**",
        "/**/foo",
        "a/**/b",
        "a/**",
        "**/**",
        "***/foo",
        "**/",
        "/",
        "//",
        "a//b",
        "**//foo",
        "a*b*c*d*e*",
        "*a*b*c*d*e",
    ] {
        assert!(
            matches!(
                IgnoreRules::parse(bad),
                Err(IgnoreError::InvalidRule { line: 1, .. })
            ),
            "expected InvalidRule for {bad:?}"
        );
    }

    for poisoned in [
        "foo\0bar",
        "# comment\0null",
        "foo\u{202E}txt",
        "# comment \u{202A}bidi",
        "foo\u{2066}bar\u{2069}",
        "foo\x1Bbar",
        "foo\tbar",
        "foo\rbar\n",
    ] {
        assert!(
            matches!(
                IgnoreRules::parse(poisoned),
                Err(IgnoreError::InvalidRule { line: 1, .. })
            ),
            "expected InvalidRule for poisoned {poisoned:?}"
        );
    }
}

#[test]
fn enforces_byte_and_rule_limits_and_error_display() {
    let mut exact_bytes = "# ".to_string();
    exact_bytes.push_str(&"a".repeat(MAX_IGNORE_BYTES - exact_bytes.len()));
    assert_eq!(exact_bytes.len(), MAX_IGNORE_BYTES);
    assert!(IgnoreRules::parse(&exact_bytes).is_ok());

    let over_bytes = format!("{exact_bytes}b");
    assert_eq!(over_bytes.len(), MAX_IGNORE_BYTES + 1);
    assert_eq!(
        IgnoreRules::parse(&over_bytes),
        Err(IgnoreError::InputLimit)
    );

    let mut exact_rules = String::from("# header\n\n");
    for idx in 0..MAX_IGNORE_RULES {
        writeln!(exact_rules, "rule_{idx}.tmp").unwrap();
    }
    let parsed = IgnoreRules::parse(&exact_rules).expect("MAX_IGNORE_RULES must succeed");
    assert!(parsed.is_ignored("rule_0.tmp", false));
    assert!(parsed.is_ignored(&format!("rule_{}.tmp", MAX_IGNORE_RULES - 1), false));
    assert!(!parsed.is_ignored("rule_overflow.tmp", false));

    let mut over_rules = exact_rules;
    over_rules.push_str("rule_overflow.tmp\n");
    assert_eq!(
        IgnoreRules::parse(&over_rules),
        Err(IgnoreError::TooManyRules)
    );

    let err_msg = IgnoreError::NegationUnsupported { line: 4 }.to_string();
    assert!(err_msg.contains("line 4"));
    let _: &dyn std::error::Error = &IgnoreError::InputLimit;
}
