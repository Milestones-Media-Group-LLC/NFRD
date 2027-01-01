//! Pure defect-detection accuracy evaluation against independent controlled ground truth.
//! Strictly separate from baseline reproducibility (`ux-golden verify`).
#![forbid(unsafe_code)]

use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use serde::Deserialize;
use std::collections::BTreeMap;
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

    pub fn precision(self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    pub fn recall(self) -> f64 {
        let denom = self.tp + self.fn_count;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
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
    pub fn all_matched(&self) -> bool {
        self.total_cases > 0 && self.matched_cases == self.total_cases
    }
}

fn valid_label(raw: &str) -> bool {
    matches!(raw, "pass" | "fail")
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
    for c in &suite.cases {
        let e = &c.expected_ground_truth;
        if !valid_label(&e.contrast) || !valid_label(&e.target) || !valid_label(&e.collision) {
            return Err(Error::InvalidCatalog(
                "invalid expected_ground_truth label (expected pass|fail)".into(),
            ));
        }
    }
    Ok(suite)
}

fn observed_high_rules(report_json: &str) -> Result<(bool, bool, bool), Error> {
    let v: serde_json::Value = serde_json::from_str(report_json)
        .map_err(|_| Error::InvalidCatalog("invalid ux-matrix report json".into()))?;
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

/// Evaluate controlled `design.ux-matrix` JSON reports against independent ground-truth labels.
pub fn evaluate_ground_truth_accuracy(
    suite: &GroundTruthSuite,
    reports_by_slug: &BTreeMap<String, String>,
) -> Result<GroundTruthAccuracyReport, Error> {
    let mut contrast = ConfusionMatrix::default();
    let mut target = ConfusionMatrix::default();
    let mut collision = ConfusionMatrix::default();
    let mut rows = Vec::with_capacity(suite.cases.len());
    let mut matched_cases = 0usize;
    for case in &suite.cases {
        let rep = reports_by_slug.get(&case.slug).ok_or_else(|| {
            Error::InvalidCatalog(format!("missing controlled scene report for {}", case.slug))
        })?;
        let (obs_c, obs_t, obs_col) = observed_high_rules(rep)?;
        let exp_c = case.expected_ground_truth.contrast == "fail";
        let exp_t = case.expected_ground_truth.target == "fail";
        let exp_col = case.expected_ground_truth.collision == "fail";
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

fn fmt_dim(name: &str, m: ConfusionMatrix) -> String {
    format!(
        "{name}: tp={} fp={} fn={} tn={} precision={:.3} recall={:.3}",
        m.tp,
        m.fp,
        m.fn_count,
        m.tn,
        m.precision(),
        m.recall()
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
