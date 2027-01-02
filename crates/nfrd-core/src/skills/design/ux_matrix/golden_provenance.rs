//! Cryptographic benchmark provenance for controlled ground-truth suites (schema v2).
//! Binds canonical HTML fixtures, captured scenes, viewport specs, independent oracle labels,
//! and expected rule measurement applicability (`MeasuredPass` / `MeasuredFail` / `NotApplicable`).
#![forbid(unsafe_code)]

mod report;

pub(super) use report::{validate_complete_report_evidence, validate_report_capture_contract};

use super::evidence_model::{scene_has_canonical_tier_dims, tier_matches_dims};
use super::golden_accuracy::{ExpectedGroundTruth, GroundTruthCase, GroundTruthSuite};
use super::measurement::RuleMeasurementState;
use super::scene::{SceneSource, ViewportTier};
use crate::Error;
use crate::hash::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
pub struct ViewportCaptureSpec {
    pub width: u32,
    pub height: u32,
    pub source: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroundTruthProvenance {
    pub oracle: String,
    pub oracle_version: String,
    pub collector_version: String,
    pub captured_at: String,
    pub viewports: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub viewport_specs: BTreeMap<String, ViewportCaptureSpec>,
    pub preset: String,
    pub scope: String,
    pub labels_sha256: String,
}

pub(super) fn bad(msg: &str, slug: &str) -> Error {
    Error::InvalidCatalog(format!("{msg} for {slug}"))
}

fn cat_err(msg: &str) -> Error {
    Error::InvalidCatalog(msg.into())
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_rel_controlled(raw: &str) -> bool {
    raw.starts_with("controlled/")
        && raw.len() <= 160
        && !raw.contains(['\\', ':'])
        && !raw
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

pub(super) fn parse_vp_tier(s: &str) -> Option<ViewportTier> {
    match s {
        "phone" => Some(ViewportTier::Phone),
        "tablet" => Some(ViewportTier::Tablet),
        "desktop" => Some(ViewportTier::Desktop),
        "ultrawide" => Some(ViewportTier::Ultrawide),
        _ => None,
    }
}

fn vp_source_name(s: SceneSource) -> &'static str {
    match s {
        SceneSource::Dom => "dom",
        SceneSource::Flutter => "flutter",
        SceneSource::Screenshot => "screenshot",
        SceneSource::Hybrid => "hybrid",
    }
}

fn label_to_state(label: &str) -> Result<RuleMeasurementState, Error> {
    match label {
        "pass" => Ok(RuleMeasurementState::MeasuredPass),
        "fail" => Ok(RuleMeasurementState::MeasuredFail),
        "na" => Ok(RuleMeasurementState::NotApplicable),
        _ => Err(cat_err(
            "invalid expected_ground_truth label (expected pass|fail|na)",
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
    match case.expected_measurement {
        Some(exp) if exp != derived => Err(bad(
            "expected_measurement disagrees with expected_ground_truth",
            &case.slug,
        )),
        Some(exp) => Ok(exp),
        None => Ok(derived),
    }
}

/// Compute the deterministic SHA-256 provenance digest binding oracle metadata,
/// viewport specs, canonical HTML fixture hashes, captured scene hashes, expected
/// measurement states, and independent oracle labels.
pub fn compute_ground_truth_provenance_sha256(suite: &GroundTruthSuite) -> Result<String, Error> {
    let p = suite
        .provenance
        .as_ref()
        .ok_or_else(|| cat_err("ground_truth.json schema v2 requires provenance block"))?;
    let mut canonical = format!(
        "schema_version={}\noracle={}\noracle_version={}\ncollector_version={}\ncaptured_at={}\nviewports={}\npreset={}\nscope={}\n",
        suite.schema_version,
        p.oracle,
        p.oracle_version,
        p.collector_version,
        p.captured_at,
        p.viewports.join(","),
        p.preset,
        p.scope
    );
    for (tier, sp) in &p.viewport_specs {
        let _ = writeln!(
            canonical,
            "viewport_spec.{tier}={}x{}:{}",
            sp.width, sp.height, sp.source
        );
    }
    for c in &suite.cases {
        let em = expected_measurement_for_case(c)?;
        let mut axe = c.independent_oracle_axe_4_14_1.clone();
        axe.sort();
        let (hs, sf, ss) = (
            c.html_sha256.as_deref().unwrap_or(""),
            c.scene_file.as_deref().unwrap_or(""),
            c.scene_sha256.as_deref().unwrap_or(""),
        );
        let _ = writeln!(
            canonical,
            "{}\t{}\t{hs}\t{sf}\t{ss}\t{}\t{}\t{}\t{}\t{}",
            c.slug,
            c.html_file,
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
    let checks = [
        (
            valid_rel_controlled(&c.html_file),
            "invalid controlled html_file path",
        ),
        (
            c.html_sha256.as_deref().is_some_and(valid_hex64),
            "missing or invalid html_sha256",
        ),
        (
            c.scene_file.as_deref().is_some_and(valid_rel_controlled),
            "missing or invalid scene_file",
        ),
        (
            c.scene_sha256.as_deref().is_some_and(valid_hex64),
            "missing or invalid scene_sha256",
        ),
        (
            c.expected_measurement.is_some(),
            "missing expected_measurement",
        ),
    ];
    if let Some((_, msg)) = checks.into_iter().find(|(ok, _)| !ok) {
        return Err(bad(msg, &c.slug));
    }
    expected_measurement_for_case(c).map(|_| ())
}

fn valid_provenance_viewports(vps: &[String]) -> bool {
    let mut seen = BTreeSet::new();
    !vps.is_empty()
        && vps
            .iter()
            .all(|v| parse_vp_tier(v).is_some() && seen.insert(v.as_str()))
}

pub(super) fn has_exact_viewport_specs(p: &GroundTruthProvenance) -> bool {
    p.viewport_specs.len() == p.viewports.len()
        && p.viewports.iter().all(|v| p.viewport_specs.contains_key(v))
}

fn valid_provenance_meta(p: &GroundTruthProvenance, suite_oracle: &str) -> bool {
    let basic_ok = p.oracle == suite_oracle
        && !p.oracle_version.trim().is_empty()
        && !p.collector_version.trim().is_empty()
        && p.captured_at.len() >= 10
        && matches!(p.scope.as_str(), "viewport" | "full_document")
        && valid_provenance_viewports(&p.viewports)
        && has_exact_viewport_specs(p)
        && super::spec::valid_spec_id(&p.preset);
    basic_ok
        && p.viewport_specs.iter().all(|(k, sp)| {
            parse_vp_tier(k).is_some_and(|t| {
                matches!(
                    sp.source.as_str(),
                    "dom" | "hybrid" | "screenshot" | "flutter"
                ) && tier_matches_dims(t, f64::from(sp.width), f64::from(sp.height))
            })
        })
}

fn parse_capture_scene(
    scene_json: &str,
    declared_vps: &[String],
    declared_scope: &str,
) -> Result<super::scene::ValidatedScene, &'static str> {
    if scene_json.len() > crate::security::MAX_SCAN_BYTES {
        return Err("input_limit");
    }
    if !valid_provenance_viewports(declared_vps) {
        return Err("invalid_declared_viewports");
    }
    let sc = super::parse_scene_bundle(scene_json)
        .and_then(super::scene::validate_bundle)
        .map_err(|e| e.reason)?;
    if sc.scope.as_str() != declared_scope {
        return Err("declared_scope_mismatch");
    }
    let got: BTreeSet<&str> = sc
        .viewports
        .iter()
        .map(|v| super::measurement_vp::tier_name(v.tier))
        .collect();
    let exp: BTreeSet<&str> = declared_vps.iter().map(String::as_str).collect();
    if got != exp {
        return Err("declared_viewports_mismatch");
    }
    if !scene_has_canonical_tier_dims(&sc) {
        return Err("viewport_tier_dims_mismatch");
    }
    Ok(sc)
}

/// Verify raw scene JSON against declared viewport tier set, canonical dims, and scope.
pub fn validate_scene_capture_contract(
    scene_json: &str,
    declared_viewports: &[String],
    declared_scope: &str,
) -> Result<(), &'static str> {
    parse_capture_scene(scene_json, declared_viewports, declared_scope).map(|_| ())
}

/// Verify raw scene JSON against declared viewports, scope, tier bands, and exact `viewport_specs`.
pub fn validate_scene_provenance_contract(
    scene_json: &str,
    prov: &GroundTruthProvenance,
) -> Result<(), &'static str> {
    if !has_exact_viewport_specs(prov) {
        return Err("missing_viewport_spec");
    }
    let sc = parse_capture_scene(scene_json, &prov.viewports, &prov.scope)?;
    for vp in &sc.viewports {
        let Some(sp) = prov
            .viewport_specs
            .get(super::measurement_vp::tier_name(vp.tier))
        else {
            return Err("missing_viewport_spec");
        };
        if (vp.width - f64::from(sp.width)).abs() > 0.5
            || (vp.height - f64::from(sp.height)).abs() > 0.5
        {
            return Err("declared_viewport_dims_mismatch");
        }
        if vp_source_name(vp.source) != sp.source {
            return Err("declared_capture_source_mismatch");
        }
    }
    Ok(())
}

pub(super) fn validate_v2_provenance(suite: &GroundTruthSuite) -> Result<(), Error> {
    let prov = suite
        .provenance
        .as_ref()
        .ok_or_else(|| cat_err("ground_truth.json schema v2 requires provenance block"))?;
    if !valid_provenance_meta(prov, &suite.oracle) {
        return Err(cat_err("invalid ground_truth.json v2 provenance metadata"));
    }
    if !valid_hex64(&prov.labels_sha256) {
        return Err(cat_err("invalid provenance.labels_sha256 digest format"));
    }
    for c in &suite.cases {
        validate_v2_case(c)?;
    }
    if compute_ground_truth_provenance_sha256(suite)? != prov.labels_sha256 {
        return Err(cat_err(
            "ground_truth.json provenance.labels_sha256 mismatch",
        ));
    }
    Ok(())
}

pub(super) fn validate_ground_truth_case<'a>(
    c: &'a GroundTruthCase,
    seen: &mut BTreeSet<&'a str>,
) -> Result<(), Error> {
    let b = c.slug.as_bytes();
    let ok = (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&x| x.is_ascii_lowercase() || x.is_ascii_digit() || matches!(x, b'-' | b'_'));
    if !ok || !c.html_file.starts_with("controlled/") {
        return Err(cat_err(
            "invalid controlled case slug or html_file in ground_truth.json",
        ));
    }
    if !seen.insert(c.slug.as_str()) {
        return Err(bad("duplicate ground_truth.json label", &c.slug));
    }
    expected_measurement_for_case(c).map(|_| ())
}
