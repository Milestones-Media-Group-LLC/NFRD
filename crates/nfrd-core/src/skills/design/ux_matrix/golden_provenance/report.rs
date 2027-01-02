//! Report-level coverage and exact `viewport_specs` binding validators
//! for controlled ground-truth accuracy evaluation.
#![forbid(unsafe_code)]

use super::super::evidence_model::tier_matches_dims;
use super::{GroundTruthProvenance, bad, has_exact_viewport_specs, parse_vp_tier};
use crate::Error;
use serde_json::Value;
use std::collections::BTreeSet;

/// Verify that an evaluated `design.ux-matrix` JSON report has complete non-truncated
/// viewport coverage with positive analyzed node counts before accuracy scoring.
pub(in crate::skills::design::ux_matrix) fn validate_complete_report_evidence(
    v: &Value,
    slug: &str,
) -> Result<(), Error> {
    let ok = v.get("coverage_status").and_then(Value::as_str) == Some("complete")
        && !v.get("truncated").and_then(Value::as_bool).unwrap_or(true)
        && v.get("coverage")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                !arr.is_empty()
                    && arr.iter().all(|e| {
                        e.get("analyzed_nodes").and_then(Value::as_u64).unwrap_or(0) > 0
                            && !e.get("truncated").and_then(Value::as_bool).unwrap_or(true)
                    })
            });
    if !ok {
        return Err(bad("incomplete controlled evidence in report", slug));
    }
    Ok(())
}

fn validate_cov_entry(
    entry: &Value,
    prov: &GroundTruthProvenance,
    slug: &str,
) -> Result<(usize, f64), Error> {
    let vp_name = entry
        .get("viewport")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("declared provenance viewports mismatch", slug))?;
    let tier = parse_vp_tier(vp_name)
        .ok_or_else(|| bad("declared provenance viewports mismatch", slug))?;
    let spec = prov
        .viewport_specs
        .get(vp_name)
        .ok_or_else(|| bad("missing_viewport_spec", slug))?;
    let (Some(wv), Some(hv)) = (entry.get("width"), entry.get("height")) else {
        return Err(bad("missing_viewport_dims", slug));
    };
    let (Some(wf), Some(hf)) = (wv.as_f64(), hv.as_f64()) else {
        return Err(bad("viewport_tier_dims_mismatch", slug));
    };
    if !tier_matches_dims(tier, wf, hf) {
        return Err(bad("viewport_tier_dims_mismatch", slug));
    }
    if (wf - f64::from(spec.width)).abs() > 0.5 || (hf - f64::from(spec.height)).abs() > 0.5 {
        return Err(bad("declared_viewport_dims_mismatch", slug));
    }
    if matches!(spec.source.as_str(), "dom" | "hybrid")
        && entry.get("evidence_mode").and_then(Value::as_str) != Some(spec.source.as_str())
    {
        return Err(bad("declared_capture_source_mismatch", slug));
    }
    Ok((tier.column_idx(), wf))
}

/// Verify that an evaluated `design.ux-matrix` JSON report matches the declared
/// benchmark provenance contract (`viewports`, `scope`, `preset`, and exact `viewport_specs`).
pub(in crate::skills::design::ux_matrix) fn validate_report_capture_contract(
    v: &Value,
    prov: &GroundTruthProvenance,
    slug: &str,
) -> Result<(), Error> {
    if !has_exact_viewport_specs(prov) {
        return Err(bad("missing_viewport_spec", slug));
    }
    if v.get("scope").and_then(Value::as_str) != Some(prov.scope.as_str()) {
        return Err(bad("declared provenance scope mismatch", slug));
    }
    if v.get("matrix_preset")
        .and_then(Value::as_str)
        .is_some_and(|p| p != prov.preset)
    {
        return Err(bad("declared provenance preset mismatch", slug));
    }
    let expected: BTreeSet<&str> = prov.viewports.iter().map(String::as_str).collect();
    let cov = v
        .get("coverage")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("declared provenance viewports mismatch", slug))?;
    let mut dims = Vec::new();
    let mut got_vps = BTreeSet::new();
    for entry in cov {
        let (idx, wf) = validate_cov_entry(entry, prov, slug)?;
        if let Some(name) = entry.get("viewport").and_then(Value::as_str) {
            got_vps.insert(name);
        }
        dims.push((idx, wf));
    }
    if cov.len() != expected.len() || got_vps != expected {
        return Err(bad("declared provenance viewports mismatch", slug));
    }
    dims.sort_by_key(|p| p.0);
    if !dims.windows(2).all(|p| p[0].1 < p[1].1) {
        return Err(bad("viewport_tier_dims_mismatch", slug));
    }
    let meas_vps = v
        .get("measurements")
        .and_then(|m| m.get("viewports"))
        .and_then(Value::as_array);
    if let Some(arr) = meas_vps
        && arr
            .iter()
            .filter_map(|e| e.get("viewport").and_then(Value::as_str))
            .collect::<BTreeSet<_>>()
            != expected
    {
        return Err(bad(
            "declared provenance measurement viewports mismatch",
            slug,
        ));
    }
    Ok(())
}
