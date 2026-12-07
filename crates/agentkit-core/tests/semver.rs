#![cfg(feature = "package")]

use agentkit_core::semver::{
    ComparatorOp, MAX_COMPARATORS, MAX_REQ_LEN, MAX_VERSION_LEN, SemverError, Version, VersionReq,
};

#[test]
fn parses_valid_versions_and_compares_numerically() {
    let v0 = Version::parse("0.0.0").unwrap();
    assert_eq!((v0.major(), v0.minor(), v0.patch()), (0, 0, 0));
    assert_eq!(v0.to_string(), "0.0.0");

    let v12 = Version::parse("1.2.0").unwrap();
    let v110 = Version::parse("1.10.0").unwrap();
    assert!(v110 > v12);

    let big = Version::parse("99999999.99999999.99999999").unwrap();
    assert_eq!(
        (big.major(), big.minor(), big.patch()),
        (99_999_999, 99_999_999, 99_999_999)
    );
    assert_eq!(big.to_string(), "99999999.99999999.99999999");
}

#[test]
fn rejects_malformed_and_oversized_versions() {
    let oversized = "1.".repeat(MAX_VERSION_LEN);
    assert_eq!(Version::parse(&oversized), Err(SemverError::InputLimit));

    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        ".1.2",
        "1..2",
        "1.2.",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "00.0.0",
        "1.2.3-alpha.1",
        "1.2.3+build.5",
        " 1.2.3",
        "1.2.3 ",
        "1 .2.3",
        "123456789.0.0",
        "1.2.a",
        "1.2.٣",
    ] {
        assert!(
            matches!(Version::parse(bad), Err(SemverError::InvalidVersion(_))),
            "expected InvalidVersion for {bad:?}"
        );
    }
}

#[test]
fn comparator_semantics_and_overflow_safety() {
    let v = |s| Version::parse(s).unwrap();

    // Exact (bare and '='):
    let exact_bare = VersionReq::parse("1.2.3").unwrap();
    let exact_eq = VersionReq::parse("=1.2.3").unwrap();
    assert_eq!(exact_bare, exact_eq);
    assert_eq!(exact_bare.comparators()[0].op, ComparatorOp::Exact);
    assert_eq!(exact_bare.to_string(), "=1.2.3");
    assert!(exact_bare.matches(v("1.2.3")));
    assert!(!exact_bare.matches(v("1.2.4")));

    // Relational comparators:
    assert!(VersionReq::parse(">1.2.3").unwrap().matches(v("1.2.4")));
    assert!(!VersionReq::parse(">1.2.3").unwrap().matches(v("1.2.3")));
    assert!(VersionReq::parse(">=1.2.3").unwrap().matches(v("1.2.3")));
    assert!(VersionReq::parse("<1.2.3").unwrap().matches(v("1.2.2")));
    assert!(!VersionReq::parse("<1.2.3").unwrap().matches(v("1.2.3")));
    assert!(VersionReq::parse("<=1.2.3").unwrap().matches(v("1.2.3")));

    // Caret across 0.0.x, 0.x.y, x.y.z:
    let caret_major = VersionReq::parse("^1.2.3").unwrap();
    assert!(caret_major.matches(v("1.2.3")));
    assert!(caret_major.matches(v("1.9.99")));
    assert!(!caret_major.matches(v("1.2.2")));
    assert!(!caret_major.matches(v("2.0.0")));

    let caret_zero_major = VersionReq::parse("^0.2.3").unwrap();
    assert!(caret_zero_major.matches(v("0.2.3")));
    assert!(caret_zero_major.matches(v("0.2.9")));
    assert!(!caret_zero_major.matches(v("0.2.2")));
    assert!(!caret_zero_major.matches(v("0.3.0")));

    let caret_zero_minor = VersionReq::parse("^0.0.3").unwrap();
    assert!(caret_zero_minor.matches(v("0.0.3")));
    assert!(!caret_zero_minor.matches(v("0.0.2")));
    assert!(!caret_zero_minor.matches(v("0.0.4")));
    assert!(!caret_zero_minor.matches(v("0.1.0")));

    let caret_zero_all = VersionReq::parse("^0.0.0").unwrap();
    assert!(caret_zero_all.matches(v("0.0.0")));
    assert!(!caret_zero_all.matches(v("0.0.1")));

    // Tilde across 0.0.x, 0.x.y, x.y.z:
    let tilde_major = VersionReq::parse("~1.2.3").unwrap();
    assert!(tilde_major.matches(v("1.2.3")));
    assert!(tilde_major.matches(v("1.2.50")));
    assert!(!tilde_major.matches(v("1.2.2")));
    assert!(!tilde_major.matches(v("1.3.0")));

    let tilde_zero = VersionReq::parse("~0.0.3").unwrap();
    assert!(tilde_zero.matches(v("0.0.3")));
    assert!(tilde_zero.matches(v("0.0.99")));
    assert!(!tilde_zero.matches(v("0.0.2")));
    assert!(!tilde_zero.matches(v("0.1.0")));

    // Compound constraints & whitespace tolerance:
    let compound = VersionReq::parse(" >= 1.2.0 , < 2.0.0 ").unwrap();
    assert_eq!(compound.to_string(), ">=1.2.0, <2.0.0");
    assert!(compound.matches(v("1.2.0")));
    assert!(compound.matches(v("1.99.0")));
    assert!(!compound.matches(v("1.1.9")));
    assert!(!compound.matches(v("2.0.0")));

    // Overflow-free boundary near 99999999:
    let max_caret = VersionReq::parse("^99999999.0.0").unwrap();
    assert!(max_caret.matches(v("99999999.99999999.99999999")));
    assert!(!max_caret.matches(v("99999998.99999999.99999999")));

    let max_tilde = VersionReq::parse("~99999999.99999999.0").unwrap();
    assert!(max_tilde.matches(v("99999999.99999999.99999999")));
    assert!(!max_tilde.matches(v("99999999.99999998.0")));

    let max_zero_caret = VersionReq::parse("^0.99999999.0").unwrap();
    assert!(max_zero_caret.matches(v("0.99999999.99999999")));
    assert!(!max_zero_caret.matches(v("1.0.0")));
}

#[test]
fn rejects_adversarial_and_bounded_requirements() {
    let over_len = format!("^1.0.0{}", " ".repeat(MAX_REQ_LEN));
    assert_eq!(VersionReq::parse(&over_len), Err(SemverError::InputLimit));

    let max_ok = (0..MAX_COMPARATORS)
        .map(|i| format!(">=0.0.{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(
        VersionReq::parse(&max_ok).unwrap().comparators().len(),
        MAX_COMPARATORS
    );

    let too_many = (0..=MAX_COMPARATORS)
        .map(|i| format!(">=0.0.{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(VersionReq::parse(&too_many), Err(SemverError::InputLimit));

    for bad in [
        "",
        "   ",
        "1.0.0 || 2.0.0",
        "*",
        "1.*",
        "1.2.*",
        "1.x",
        "1.2.X",
        "1.0.0,",
        ",1.0.0",
        "1.0.0, , 2.0.0",
        "^1.0.0\n",
        "^1.0.0\t",
        "^1.0.0é",
        ">= 1.0.0 < 2.0.0",
        "> = 1.0.0",
    ] {
        assert!(
            matches!(
                VersionReq::parse(bad),
                Err(SemverError::InvalidRequirement(_) | SemverError::InvalidVersion(_))
            ),
            "expected requirement error for {bad:?}"
        );
    }

    assert!(matches!(
        VersionReq::parse("^01.0.0"),
        Err(SemverError::InvalidVersion(_))
    ));
    assert!(matches!(
        VersionReq::parse(">=1.0.0-alpha"),
        Err(SemverError::InvalidVersion(_))
    ));
}
