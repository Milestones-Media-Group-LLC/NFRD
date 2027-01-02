//! Cryptographic benchmark provenance for controlled ground-truth suites (schema v2).
//! Binds canonical HTML fixtures, captured scenes, independent oracle labels, and
//! expected rule measurement applicability (`MeasuredPass` / `MeasuredFail` / `NotApplicable`).
#![forbid(unsafe_code)]

use super::golden_accuracy::{ExpectedGroundTruth, GroundTruthCase, GroundTruthSuite};
use super::measurement::RuleMeasurementState;
use crate::Error;
use crate::hash::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

pub const GROUND_TRUTH_SCHEMA_VERSION_V2: u32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedMeasurementStates {
    pub contrast: RuleMeasurementState,
    pub target: RuleMeasurementState,
    pub collision: RuleMeasurementState,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroundTruthProvenance {
    pub oracle: String,
    pub oracle_version: String,
    pub collector_version: String,
    pub captured_at: String,
    pub viewports: Vec<String>,
    pub preset: String,
    pub scope: String,
    pub labels_sha256: String,
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_rel_controlled(raw: &str) -> bool {
    raw.starts_with("controlled/")
        && raw.len() <= 160
        && !raw.contains('\\')
        && !raw.contains(':')
        && !raw
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn label_to_state(label: &str) -> Result<RuleMeasurementState, Error> {
    match label {
        "pass" => Ok(RuleMeasurementState::MeasuredPass),
        "fail" => Ok(RuleMeasurementState::MeasuredFail),
        "na" => Ok(RuleMeasurementState::NotApplicable),
        _ => Err(Error::InvalidCatalog(
            "invalid expected_ground_truth label (expected pass|fail|na)".into(),
        )),
    }
}

pub fn expected_measurement_for_case(
    case: &GroundTruthCase,
) -> Result<ExpectedMeasurementStates, Error> {
    let e: &ExpectedGroundTruth = &case.expected_ground_truth;
    let derived = ExpectedMeasurementStates {
        contrast: label_to_state(&e.contrast)?,
        target: label_to_state(&e.target)?,
        collision: label_to_state(&e.collision)?,
    };
    if let Some(explicit) = case.expected_measurement {
        if explicit != derived {
            return Err(Error::InvalidCatalog(format!(
                "expected_measurement disagrees with expected_ground_truth for {}",
                case.slug
            )));
        }
        return Ok(explicit);
    }
    Ok(derived)
}

/// Compute the deterministic SHA-256 provenance digest binding oracle metadata,
/// canonical HTML fixture hashes, captured scene hashes, expected measurement states,
/// and independent oracle labels.
pub fn compute_ground_truth_provenance_sha256(suite: &GroundTruthSuite) -> Result<String, Error> {
    let prov = suite.provenance.as_ref().ok_or_else(|| {
        Error::InvalidCatalog("ground_truth.json schema v2 requires provenance block".into())
    })?;
    let mut canonical = String::new();
    let _ = writeln!(canonical, "schema_version={}", suite.schema_version);
    let _ = writeln!(canonical, "oracle={}", prov.oracle);
    let _ = writeln!(canonical, "oracle_version={}", prov.oracle_version);
    let _ = writeln!(canonical, "collector_version={}", prov.collector_version);
    let _ = writeln!(canonical, "captured_at={}", prov.captured_at);
    let _ = writeln!(canonical, "viewports={}", prov.viewports.join(","));
    let _ = writeln!(canonical, "preset={}", prov.preset);
    let _ = writeln!(canonical, "scope={}", prov.scope);
    for c in &suite.cases {
        let em = expected_measurement_for_case(c)?;
        let html_sha = c.html_sha256.as_deref().unwrap_or("");
        let scene_file = c.scene_file.as_deref().unwrap_or("");
        let scene_sha = c.scene_sha256.as_deref().unwrap_or("");
        let mut axe = c.independent_oracle_axe_4_14_1.clone();
        axe.sort();
        let _ = writeln!(
            canonical,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            c.slug,
            c.html_file,
            html_sha,
            scene_file,
            scene_sha,
            em.contrast.as_str(),
            em.target.as_str(),
            em.collision.as_str(),
            c.expected_ground_truth.semantic,
            axe.join(",")
        );
    }
    Ok(sha256_hex(canonical.as_bytes()))
}

fn validate_v2_case(c: &GroundTruthCase) -> Result<(), Error> {
    if !valid_rel_controlled(&c.html_file) {
        return Err(Error::InvalidCatalog(format!(
            "invalid controlled html_file path for {}",
            c.slug
        )));
    }
    if !c.html_sha256.as_deref().is_some_and(valid_hex64) {
        return Err(Error::InvalidCatalog(format!(
            "missing or invalid html_sha256 for {}",
            c.slug
        )));
    }
    if !c.scene_file.as_deref().is_some_and(valid_rel_controlled) {
        return Err(Error::InvalidCatalog(format!(
            "missing or invalid scene_file for {}",
            c.slug
        )));
    }
    if !c.scene_sha256.as_deref().is_some_and(valid_hex64) {
        return Err(Error::InvalidCatalog(format!(
            "missing or invalid scene_sha256 for {}",
            c.slug
        )));
    }
    if c.expected_measurement.is_none() {
        return Err(Error::InvalidCatalog(format!(
            "missing expected_measurement for {}",
            c.slug
        )));
    }
    let _ = expected_measurement_for_case(c)?;
    Ok(())
}

fn valid_provenance_meta(prov: &GroundTruthProvenance, suite_oracle: &str) -> bool {
    let basic_ok = prov.oracle == suite_oracle
        && !prov.oracle_version.trim().is_empty()
        && !prov.collector_version.trim().is_empty()
        && prov.captured_at.len() >= 10;
    let scope_ok = matches!(prov.scope.as_str(), "viewport" | "full_document");
    basic_ok && scope_ok && !prov.viewports.is_empty() && super::spec::valid_spec_id(&prov.preset)
}

pub(super) fn validate_v2_provenance(suite: &GroundTruthSuite) -> Result<(), Error> {
    let prov = suite.provenance.as_ref().ok_or_else(|| {
        Error::InvalidCatalog("ground_truth.json schema v2 requires provenance block".into())
    })?;
    if !valid_provenance_meta(prov, &suite.oracle) {
        return Err(Error::InvalidCatalog(
            "invalid ground_truth.json v2 provenance metadata".into(),
        ));
    }
    if !valid_hex64(&prov.labels_sha256) {
        return Err(Error::InvalidCatalog(
            "invalid provenance.labels_sha256 digest format".into(),
        ));
    }
    for c in &suite.cases {
        validate_v2_case(c)?;
    }
    let expected = compute_ground_truth_provenance_sha256(suite)?;
    if expected != prov.labels_sha256 {
        return Err(Error::InvalidCatalog(
            "ground_truth.json provenance.labels_sha256 mismatch".into(),
        ));
    }
    Ok(())
}

fn valid_gt_slug(raw: &str) -> bool {
    let b = raw.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

pub(super) fn validate_ground_truth_case<'a>(
    c: &'a GroundTruthCase,
    seen: &mut std::collections::BTreeSet<&'a str>,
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
    let _ = expected_measurement_for_case(c)?;
    Ok(())
}
