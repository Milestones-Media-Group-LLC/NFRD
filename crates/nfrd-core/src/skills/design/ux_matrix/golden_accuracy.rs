//! Pure defect-detection accuracy evaluation against independent controlled ground truth.
//! Strictly separate from baseline reproducibility (`ux-golden verify`).
#![forbid(unsafe_code)]

use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub const GROUND_TRUTH_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Deserialize)]
pub struct ExpectedGroundTruth {
    pub contrast: String,
    pub target: String,
    pub collision: String,
    #[serde(default)]
    pub semantic: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GroundTruthCase {
    pub slug: String,
    pub html_file: String,
    pub expected_ground_truth: ExpectedGroundTruth,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GroundTruthSuite {
    pub schema_version: u32,
    pub oracle: String,
    pub cases: Vec<GroundTruthCase>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConfusionMatrix {
    pub tp: usize,
    pub fp: usize,
    pub fn_count: usize,
    pub tn: usize,
}

impl ConfusionMatrix {
    fn record(&mut self, expected_fail: bool, observed_fail: bool) {
        match (expected_fail, observed_fail) {
            (true, true) => self.tp += 1,
            (false, true) => self.fp += 1,
            (true, false) => self.fn_count += 1,
            (false, false) => self.tn += 1,
        }
    }

    pub const fn positives(self) -> usize {
        self.tp + self.fn_count
    }

    /// Returns `None` when no positive predictions were made (`tp + fp == 0`).
    pub fn precision(self) -> Option<f64> {
        let denom = self.tp + self.fp;
        if denom == 0 {
            None
        } else {
            Some(self.tp as f64 / denom as f64)
        }
    }

    /// Returns `None` when zero ground-truth positive samples exist (`tp + fn == 0`).
    pub fn recall(self) -> Option<f64> {
        let denom = self.tp + self.fn_count;
        if denom == 0 {
            None
        } else {
            Some(self.tp as f64 / denom as f64)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccuracyCaseResult {
    pub slug: String,
    pub matched: bool,
    pub contrast_ok: bool,
    pub target_ok: bool,
    pub collision_ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroundTruthAccuracyReport {
    pub oracle: String,
    pub total_cases: usize,
    pub matched_cases: usize,
    pub contrast: ConfusionMatrix,
    pub target: ConfusionMatrix,
    pub collision: ConfusionMatrix,
    pub rows: Vec<AccuracyCaseResult>,
}

impl GroundTruthAccuracyReport {
    pub const fn has_positive_coverage(&self) -> bool {
        self.contrast.positives() > 0
            && self.target.positives() > 0
            && self.collision.positives() > 0
    }

    pub fn all_matched(&self) -> bool {
        self.total_cases > 0
            && self.matched_cases == self.total_cases
            && self.has_positive_coverage()
    }
}

fn valid_label(raw: &str) -> bool {
    matches!(raw, "pass" | "fail")
}

fn valid_gt_slug(raw: &str) -> bool {
    let b = raw.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

fn validate_ground_truth_case<'a>(
    c: &'a GroundTruthCase,
    seen: &mut BTreeSet<&'a str>,
) -> Result<(), Error> {
    if !valid_gt_slug(&c.slug) || !c.html_file.starts_with("controlled/") {
        return Err(Error::InvalidCatalog(
            "invalid controlled case slug or html_file in ground_truth.json".into(),
        ));
    }
    if !seen.insert(c.slug.as_str()) {
        return Err(Error::InvalidCatalog(format!(
            "duplicate ground_truth.json label for {}",
            c.slug
        )));
    }
    let e = &c.expected_ground_truth;
    if !valid_label(&e.contrast) || !valid_label(&e.target) || !valid_label(&e.collision) {
        return Err(Error::InvalidCatalog(
            "invalid expected_ground_truth label (expected pass|fail)".into(),
        ));
    }
    Ok(())
}

pub fn parse_ground_truth_suite(json: &str) -> Result<GroundTruthSuite, Error> {
    if json.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let suite: GroundTruthSuite = serde_json::from_str(json)
        .map_err(|_| Error::InvalidCatalog("invalid ground_truth.json".into()))?;
    if suite.schema_version != GROUND_TRUTH_SCHEMA_VERSION || suite.cases.is_empty() {
        return Err(Error::InvalidCatalog(
            "unsupported ground_truth.json schema or empty cases".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    for c in &suite.cases {
        validate_ground_truth_case(c, &mut seen)?;
    }
    Ok(suite)
}

fn validate_complete_report_evidence(v: &serde_json::Value, slug: &str) -> Result<(), Error> {
    let verdict = v.get("verdict").and_then(serde_json::Value::as_str);
    let cov_status = v.get("coverage_status").and_then(serde_json::Value::as_str);
    let truncated = v
        .get("truncated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let cov = v.get("coverage").and_then(serde_json::Value::as_array);
    let non_empty_vps = cov.is_some_and(|arr| {
        !arr.is_empty()
            && arr.iter().all(|e| {
                e.get("analyzed_nodes")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
                    > 0
                    && !e
                        .get("truncated")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true)
            })
    });
    if verdict == Some("Incomplete")
        || cov_status != Some("complete")
        || truncated
        || !non_empty_vps
    {
        return Err(Error::InvalidCatalog(format!(
            "incomplete controlled evidence in report for {slug}"
        )));
    }
    Ok(())
}

fn observed_high_rules(report_json: &str, slug: &str) -> Result<(bool, bool, bool), Error> {
    let v: serde_json::Value = serde_json::from_str(report_json)
        .map_err(|_| Error::InvalidCatalog("invalid ux-matrix report json".into()))?;
    validate_complete_report_evidence(&v, slug)?;
    let findings = v
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| Error::InvalidCatalog("missing findings array in report json".into()))?;
    let has = |rule: &str| {
        findings.iter().any(|f| {
            f.get("rule").and_then(serde_json::Value::as_str) == Some(rule)
                && f.get("severity").and_then(serde_json::Value::as_str) == Some("High")
        })
    };
    Ok((has("DSN-024"), has("DSN-017"), has("DSN-015")))
}

fn mismatch_detail(c_ok: bool, t_ok: bool, col_ok: bool) -> String {
    let mut parts = Vec::new();
    if !c_ok {
        parts.push("contrast(DSN-024)");
    }
    if !t_ok {
        parts.push("target(DSN-017)");
    }
    if !col_ok {
        parts.push("collision(DSN-015)");
    }
    if parts.is_empty() {
        "-".into()
    } else {
        format!("mismatch: {}", parts.join(","))
    }
}

fn verify_one_to_one_correspondence(
    suite: &GroundTruthSuite,
    reports_by_slug: &BTreeMap<String, String>,
) -> Result<(), Error> {
    let mut label_slugs = BTreeSet::new();
    for case in &suite.cases {
        if !label_slugs.insert(case.slug.as_str()) {
            return Err(Error::InvalidCatalog(format!(
                "duplicate ground_truth.json label for {}",
                case.slug
            )));
        }
        if !reports_by_slug.contains_key(&case.slug) {
            return Err(Error::InvalidCatalog(format!(
                "missing controlled scene report for {}",
                case.slug
            )));
        }
    }
    for slug in reports_by_slug.keys() {
        if !label_slugs.contains(slug.as_str()) {
            return Err(Error::InvalidCatalog(format!(
                "ground_truth.json missing label for controlled fixture {slug}"
            )));
        }
    }
    Ok(())
}

/// Evaluate controlled `design.ux-matrix` JSON reports against independent ground-truth labels.
/// Enforces strict 1-to-1 bijection between fixtures and labels and complete non-empty evidence.
pub fn evaluate_ground_truth_accuracy(
    suite: &GroundTruthSuite,
    reports_by_slug: &BTreeMap<String, String>,
) -> Result<GroundTruthAccuracyReport, Error> {
    verify_one_to_one_correspondence(suite, reports_by_slug)?;
    let (mut contrast, mut target, mut collision) = (
        ConfusionMatrix::default(),
        ConfusionMatrix::default(),
        ConfusionMatrix::default(),
    );
    let mut rows = Vec::with_capacity(suite.cases.len());
    let mut matched_cases = 0usize;
    for case in &suite.cases {
        let rep = &reports_by_slug[&case.slug];
        let (obs_c, obs_t, obs_col) = observed_high_rules(rep, &case.slug)?;
        let (exp_c, exp_t, exp_col) = (
            case.expected_ground_truth.contrast == "fail",
            case.expected_ground_truth.target == "fail",
            case.expected_ground_truth.collision == "fail",
        );
        contrast.record(exp_c, obs_c);
        target.record(exp_t, obs_t);
        collision.record(exp_col, obs_col);
        let (c_ok, t_ok, col_ok) = (exp_c == obs_c, exp_t == obs_t, exp_col == obs_col);
        let matched = c_ok && t_ok && col_ok;
        if matched {
            matched_cases += 1;
        }
        rows.push(AccuracyCaseResult {
            slug: case.slug.clone(),
            matched,
            contrast_ok: c_ok,
            target_ok: t_ok,
            collision_ok: col_ok,
            detail: mismatch_detail(c_ok, t_ok, col_ok),
        });
    }
    Ok(GroundTruthAccuracyReport {
        oracle: suite.oracle.clone(),
        total_cases: suite.cases.len(),
        matched_cases,
        contrast,
        target,
        collision,
        rows,
    })
}

fn fmt_opt_rate(v: Option<f64>) -> String {
    v.map_or_else(|| "n/a".into(), |r| format!("{r:.3}"))
}

fn fmt_dim(name: &str, m: ConfusionMatrix) -> String {
    format!(
        "{name}: tp={} fp={} fn={} tn={} precision={} recall={}",
        m.tp,
        m.fp,
        m.fn_count,
        m.tn,
        fmt_opt_rate(m.precision()),
        fmt_opt_rate(m.recall())
    )
}

pub fn render_ground_truth_accuracy_tsv(rep: &GroundTruthAccuracyReport, gt_label: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "skill: design.ux-golden-accuracy");
    let _ = writeln!(out, "check_kind: defect_detection_accuracy");
    let _ = writeln!(
        out,
        "scope_note: evaluates controlled scene High findings against independent ground-truth labels; separate from baseline reproducibility"
    );
    let _ = writeln!(out, "ground_truth: {gt_label}");
    let _ = writeln!(out, "oracle: {}", rep.oracle);
    let _ = writeln!(
        out,
        "unsupported_dimensions: semantic (defer to axe-core / DOM a11y)"
    );
    let _ = writeln!(
        out,
        "positive_coverage: {}",
        if rep.has_positive_coverage() {
            "complete"
        } else {
            "insufficient"
        }
    );
    let _ = writeln!(out, "matched: {}/{}", rep.matched_cases, rep.total_cases);
    let _ = writeln!(out, "{}", fmt_dim("contrast", rep.contrast));
    let _ = writeln!(out, "{}", fmt_dim("target", rep.target));
    let _ = writeln!(out, "{}", fmt_dim("collision", rep.collision));
    let _ = writeln!(out, "slug\tmatched\tcontrast\ttarget\tcollision\tdetail");
    for r in &rep.rows {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            r.slug, r.matched, r.contrast_ok, r.target_ok, r.collision_ok, r.detail
        );
    }
    out
}
