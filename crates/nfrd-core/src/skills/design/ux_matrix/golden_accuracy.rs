//! Pure defect-detection accuracy evaluation against independent controlled ground truth.
//! Strictly separate from baseline reproducibility (`ux-golden verify`).
//! Never counts `NotApplicable` or `InsufficientEvidence` as true negatives.
#![forbid(unsafe_code)]

use super::golden_provenance::{
    ExpectedMeasurementStates, GROUND_TRUTH_SCHEMA_VERSION_V2, GroundTruthProvenance,
    expected_measurement_for_case, validate_v2_provenance,
};
use super::measurement::RuleMeasurementState;
use crate::Error;
use crate::security::MAX_SCAN_BYTES;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub const GROUND_TRUTH_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExpectedGroundTruth {
    pub contrast: String,
    pub target: String,
    pub collision: String,
    #[serde(default)]
    pub semantic: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroundTruthCase {
    pub slug: String,
    pub html_file: String,
    #[serde(default)]
    pub html_sha256: Option<String>,
    #[serde(default)]
    pub scene_file: Option<String>,
    #[serde(default)]
    pub scene_sha256: Option<String>,
    pub expected_ground_truth: ExpectedGroundTruth,
    #[serde(default)]
    pub expected_measurement: Option<ExpectedMeasurementStates>,
    #[serde(default)]
    pub independent_oracle_axe_4_14_1: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroundTruthSuite {
    pub schema_version: u32,
    pub oracle: String,
    #[serde(default)]
    pub provenance: Option<GroundTruthProvenance>,
    pub cases: Vec<GroundTruthCase>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConfusionMatrix {
    pub tp: usize,
    pub fp: usize,
    pub fn_count: usize,
    pub tn: usize,
    pub partial_measurement: usize,
    pub not_applicable: usize,
    pub insufficient_evidence: usize,
}

impl ConfusionMatrix {
    /// Record an evaluated `(expected, observed)` measurement state pair.
    /// Never counts `PartialMeasurement`, `NotApplicable`, or `InsufficientEvidence` as true negatives (`tn`).
    fn record_state(
        &mut self,
        expected: RuleMeasurementState,
        observed: RuleMeasurementState,
    ) -> bool {
        use RuleMeasurementState as S;
        match (expected, observed) {
            (S::MeasuredFail, S::MeasuredFail) => {
                self.tp += 1;
                true
            }
            (S::MeasuredPass, S::MeasuredFail) => {
                self.fp += 1;
                false
            }
            (S::MeasuredFail, S::MeasuredPass) => {
                self.fn_count += 1;
                false
            }
            (S::MeasuredPass, S::MeasuredPass) => {
                self.tn += 1;
                true
            }
            (S::NotApplicable, S::NotApplicable) => {
                self.not_applicable += 1;
                true
            }
            (_, S::PartialMeasurement) | (S::PartialMeasurement, _) => {
                self.partial_measurement += 1;
                false
            }
            (_, S::InsufficientEvidence)
            | (S::MeasuredPass | S::MeasuredFail, S::NotApplicable)
            | (S::InsufficientEvidence, _) => {
                self.insufficient_evidence += 1;
                false
            }
            (S::NotApplicable, S::MeasuredPass | S::MeasuredFail) => false,
        }
    }

    pub const fn positives(self) -> usize {
        self.tp + self.fn_count
    }

    /// Returns `None` when no positive predictions were made (`tp + fp == 0`).
    pub fn precision(self) -> Option<f64> {
        let denom = self.tp + self.fp;
        (denom != 0).then_some(self.tp as f64 / denom as f64)
    }

    /// Returns `None` when zero ground-truth positive samples exist (`tp + fn == 0`).
    pub fn recall(self) -> Option<f64> {
        let denom = self.tp + self.fn_count;
        (denom != 0).then_some(self.tp as f64 / denom as f64)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccuracyCaseResult {
    pub slug: String,
    pub matched: bool,
    pub contrast_ok: bool,
    pub target_ok: bool,
    pub collision_ok: bool,
    pub observed: ExpectedMeasurementStates,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroundTruthAccuracyReport {
    pub schema_version: u32,
    pub provenance_verified: bool,
    pub oracle: String,
    pub total_cases: usize,
    pub matched_cases: usize,
    pub incomplete_evidence_cases: usize,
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

    pub const fn total_partial_measurement(&self) -> usize {
        self.contrast.partial_measurement
            + self.target.partial_measurement
            + self.collision.partial_measurement
    }

    pub const fn total_insufficient_evidence(&self) -> usize {
        self.contrast.insufficient_evidence
            + self.target.insufficient_evidence
            + self.collision.insufficient_evidence
    }

    pub fn all_matched(&self) -> bool {
        self.total_cases > 0
            && self.matched_cases == self.total_cases
            && self.has_positive_coverage()
            && self.total_partial_measurement() == 0
            && self.total_insufficient_evidence() == 0
            && self.incomplete_evidence_cases == 0
    }
}

pub fn parse_ground_truth_suite(json: &str) -> Result<GroundTruthSuite, Error> {
    if json.len() > MAX_SCAN_BYTES {
        return Err(Error::InputLimit);
    }
    let suite: GroundTruthSuite = serde_json::from_str(json)
        .map_err(|_| Error::InvalidCatalog("invalid ground_truth.json".into()))?;
    let version_ok = matches!(
        suite.schema_version,
        GROUND_TRUTH_SCHEMA_VERSION | GROUND_TRUTH_SCHEMA_VERSION_V2
    );
    if !version_ok || suite.cases.is_empty() {
        return Err(Error::InvalidCatalog(
            "unsupported ground_truth.json schema or empty cases".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    for c in &suite.cases {
        super::golden_provenance::validate_ground_truth_case(c, &mut seen)?;
    }
    if suite.schema_version == GROUND_TRUTH_SCHEMA_VERSION_V2 {
        validate_v2_provenance(&suite)?;
    }
    Ok(suite)
}

fn parse_dim_state(
    meas: &serde_json::Value,
    dim: &str,
    slug: &str,
) -> Result<RuleMeasurementState, Error> {
    meas.get(dim)
        .and_then(|d| d.get("state"))
        .and_then(serde_json::Value::as_str)
        .and_then(RuleMeasurementState::parse)
        .ok_or_else(|| {
            Error::InvalidCatalog(format!(
                "missing measurements.{dim}.state in report for {slug}"
            ))
        })
}

fn observed_measurement_states(
    report_json: &str,
    slug: &str,
    prov: Option<&GroundTruthProvenance>,
) -> Result<(ExpectedMeasurementStates, bool), Error> {
    let v: serde_json::Value = serde_json::from_str(report_json)
        .map_err(|_| Error::InvalidCatalog("invalid ux-matrix report json".into()))?;
    super::golden_provenance::validate_complete_report_evidence(&v, slug)?;
    if let Some(p) = prov {
        super::golden_provenance::validate_report_capture_contract(&v, p, slug)?;
    }
    use super::report_contract::ReportValidationMode as Rm;
    let mode = if prov.is_some() {
        Rm::BenchmarkV2
    } else {
        Rm::BenchmarkV1
    };
    super::report_contract::validate_report_invariants(&v, slug, mode)?;
    let meas = v.get("measurements").ok_or_else(|| {
        Error::InvalidCatalog(format!("missing measurements object in report for {slug}"))
    })?;
    let complete = v
        .get("evidence_complete")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true)
        && v.get("measurement_status")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|s| s == "complete");
    let states = ExpectedMeasurementStates {
        contrast: parse_dim_state(meas, "contrast", slug)?,
        target: parse_dim_state(meas, "target", slug)?,
        collision: parse_dim_state(meas, "collision", slug)?,
    };
    Ok((states, complete))
}

fn mismatch_detail(ok: (bool, bool, bool), obs: ExpectedMeasurementStates) -> String {
    let mut parts = Vec::new();
    if !ok.0 {
        parts.push(format!("contrast(DSN-024={})", obs.contrast.as_str()));
    }
    if !ok.1 {
        parts.push(format!("target(DSN-017={})", obs.target.as_str()));
    }
    if !ok.2 {
        parts.push(format!("collision(DSN-015={})", obs.collision.as_str()));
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

fn score_accuracy_case(
    case: &GroundTruthCase,
    report_raw: &str,
    prov: Option<&GroundTruthProvenance>,
    mats: &mut [ConfusionMatrix; 3],
) -> Result<(AccuracyCaseResult, bool), Error> {
    let exp = expected_measurement_for_case(case)?;
    let (obs, complete) = observed_measurement_states(report_raw, &case.slug, prov)?;
    let c_ok = mats[0].record_state(exp.contrast, obs.contrast);
    let t_ok = mats[1].record_state(exp.target, obs.target);
    let col_ok = mats[2].record_state(exp.collision, obs.collision);
    let matched = c_ok && t_ok && col_ok && complete;
    let detail = if c_ok && t_ok && col_ok && !complete {
        "incomplete_evidence".into()
    } else {
        mismatch_detail((c_ok, t_ok, col_ok), obs)
    };
    let row = AccuracyCaseResult {
        slug: case.slug.clone(),
        matched,
        contrast_ok: c_ok,
        target_ok: t_ok,
        collision_ok: col_ok,
        observed: obs,
        detail,
    };
    Ok((row, complete))
}

/// Evaluate controlled `design.ux-matrix` JSON reports against independent ground-truth labels
/// using explicit discriminated `RuleMeasurementState` values (`MeasuredPass`, `MeasuredFail`,
/// `PartialMeasurement`, `NotApplicable`, `InsufficientEvidence`). Never credits unmeasured
/// or uncertain rules as true negatives, and enforces declared v2 capture provenance contracts.
pub fn evaluate_ground_truth_accuracy(
    suite: &GroundTruthSuite,
    reports_by_slug: &BTreeMap<String, String>,
) -> Result<GroundTruthAccuracyReport, Error> {
    verify_one_to_one_correspondence(suite, reports_by_slug)?;
    let prov = (suite.schema_version == GROUND_TRUTH_SCHEMA_VERSION_V2)
        .then_some(suite.provenance.as_ref())
        .flatten();
    let mut mats = [ConfusionMatrix::default(); 3];
    let mut rows = Vec::with_capacity(suite.cases.len());
    let (mut matched_cases, mut incomplete_evidence_cases) = (0usize, 0usize);
    for case in &suite.cases {
        let (row, complete) =
            score_accuracy_case(case, &reports_by_slug[&case.slug], prov, &mut mats)?;
        matched_cases += usize::from(row.matched);
        incomplete_evidence_cases += usize::from(!complete);
        rows.push(row);
    }
    Ok(GroundTruthAccuracyReport {
        schema_version: suite.schema_version,
        provenance_verified: prov.is_some(),
        oracle: suite.oracle.clone(),
        total_cases: suite.cases.len(),
        matched_cases,
        incomplete_evidence_cases,
        contrast: mats[0],
        target: mats[1],
        collision: mats[2],
        rows,
    })
}

fn fmt_opt_rate(v: Option<f64>) -> String {
    v.map_or_else(|| "n/a".into(), |r| format!("{r:.3}"))
}

fn fmt_dim(name: &str, m: ConfusionMatrix) -> String {
    format!(
        "{name}: tp={} fp={} fn={} tn={} partial={} na={} insuf={} precision={} recall={}",
        m.tp,
        m.fp,
        m.fn_count,
        m.tn,
        m.partial_measurement,
        m.not_applicable,
        m.insufficient_evidence,
        fmt_opt_rate(m.precision()),
        fmt_opt_rate(m.recall())
    )
}

pub fn render_ground_truth_accuracy_tsv(rep: &GroundTruthAccuracyReport, gt_label: &str) -> String {
    let mut out = String::new();
    let prov = if rep.provenance_verified {
        "verified"
    } else {
        "unverified"
    };
    let pos = if rep.has_positive_coverage() {
        "complete"
    } else {
        "insufficient"
    };
    let _ = write!(
        out,
        "skill: design.ux-golden-accuracy\n\
         check_kind: defect_detection_accuracy\n\
         scope_note: evaluates controlled scene discriminated RuleMeasurementState against independent ground-truth labels; separate from baseline reproducibility\n\
         ground_truth: {gt_label}\n\
         provenance: {prov} (schema v{})\n\
         oracle: {}\n\
         unsupported_dimensions: semantic (defer to axe-core / DOM a11y)\n\
         positive_coverage: {pos}\n\
         partial_measurement: {}\n\
         insufficient_evidence: {}\n\
         matched: {}/{}\n{}\n{}\n{}\nslug\tmatched\tcontrast\ttarget\tcollision\tdetail\n",
        rep.schema_version,
        rep.oracle,
        rep.total_partial_measurement(),
        rep.total_insufficient_evidence(),
        rep.matched_cases,
        rep.total_cases,
        fmt_dim("contrast", rep.contrast),
        fmt_dim("target", rep.target),
        fmt_dim("collision", rep.collision),
    );
    for r in &rep.rows {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            r.slug, r.matched, r.contrast_ok, r.target_ok, r.collision_ok, r.detail
        );
    }
    out
}
