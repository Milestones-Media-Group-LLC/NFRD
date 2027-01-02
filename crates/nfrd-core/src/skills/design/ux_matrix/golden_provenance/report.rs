//! Report-level coverage, viewport-spec binding, and measurement-state consistency
//! validators for controlled ground-truth accuracy evaluation.
#![forbid(unsafe_code)]

use super::super::evidence_model::tier_matches_dims;
use super::{GroundTruthProvenance, bad, parse_vp_tier};
use crate::Error;
use serde_json::Value;
use std::collections::BTreeSet;

const RULE_DIMS: [(&str, &str); 3] = [
    ("contrast", "DSN-024"),
    ("target", "DSN-017"),
    ("collision", "DSN-015"),
];

const CONTRADICTION_MSG: &str = "contradictory finding and measurement state in report";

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
) -> Result<(usize, Option<f64>), Error> {
    let vp_name = entry
        .get("viewport")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("declared provenance viewports mismatch", slug))?;
    let tier = parse_vp_tier(vp_name)
        .ok_or_else(|| bad("declared provenance viewports mismatch", slug))?;
    let spec = prov.viewport_specs.get(vp_name);
    let width = match (entry.get("width"), entry.get("height")) {
        (None, None) => None,
        (Some(wv), Some(hv)) => {
            let (Some(wf), Some(hf)) = (wv.as_f64(), hv.as_f64()) else {
                return Err(bad("viewport_tier_dims_mismatch", slug));
            };
            if !tier_matches_dims(tier, wf, hf) {
                return Err(bad("viewport_tier_dims_mismatch", slug));
            }
            if let Some(s) = spec
                && ((wf - f64::from(s.width)).abs() > 0.5 || (hf - f64::from(s.height)).abs() > 0.5)
            {
                return Err(bad("declared_viewport_dims_mismatch", slug));
            }
            Some(wf)
        }
        _ => return Err(bad("viewport_tier_dims_mismatch", slug)),
    };
    if let Some(s) = spec
        && matches!(s.source.as_str(), "dom" | "hybrid")
        && entry.get("evidence_mode").and_then(Value::as_str) != Some(s.source.as_str())
    {
        return Err(bad("declared_capture_source_mismatch", slug));
    }
    Ok((tier.column_idx(), width))
}

/// Verify that an evaluated `design.ux-matrix` JSON report matches the declared
/// benchmark provenance contract (`viewports`, `scope`, `preset`, and `viewport_specs`).
pub(in crate::skills::design::ux_matrix) fn validate_report_capture_contract(
    v: &Value,
    prov: &GroundTruthProvenance,
    slug: &str,
) -> Result<(), Error> {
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
        let (idx, w) = validate_cov_entry(entry, prov, slug)?;
        if let Some(name) = entry.get("viewport").and_then(Value::as_str) {
            got_vps.insert(name);
        }
        if let Some(wf) = w {
            dims.push((idx, wf));
        }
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

struct StateCheck<'a> {
    findings: Option<&'a Vec<Value>>,
    req_strict: bool,
    slug: &'a str,
}

fn counts_and_state_ok(
    counts: (Option<u64>, Option<u64>, Option<u64>),
    unc: u64,
    state: Option<&str>,
    req_strict: bool,
) -> bool {
    let (Some(a), Some(m), Some(un)) = counts else {
        return counts == (None, None, None) && !req_strict;
    };
    if m.checked_add(un) != Some(a) || unc > un {
        return false;
    }
    match state {
        Some("MeasuredPass") => m > 0 && un == 0 && unc == 0,
        Some("MeasuredFail") => m > 0,
        _ => true,
    }
}

fn has_high_finding(findings: Option<&Vec<Value>>, rule: &str, vp: Option<&str>) -> bool {
    findings.is_some_and(|arr| {
        arr.iter().any(|f| {
            f.get("rule").and_then(Value::as_str) == Some(rule)
                && f.get("severity").and_then(Value::as_str) == Some("High")
                && vp.is_none_or(|n| f.get("viewport").and_then(Value::as_str) == Some(n))
        })
    })
}

fn check_dim_consistency(
    ctx: &StateCheck<'_>,
    obj: &Value,
    (dim, rule): (&str, &str),
    vp: Option<&str>,
) -> Result<(), Error> {
    let Some(d) = obj.get(dim) else {
        return Ok(());
    };
    let u = |k: &str| d.get(k).and_then(Value::as_u64);
    let counts = (
        u("applicable_items"),
        u("measured_items"),
        u("unmeasured_items"),
    );
    let state = d.get("state").and_then(Value::as_str);
    if !counts_and_state_ok(
        counts,
        u("uncertain_items").unwrap_or(0),
        state,
        ctx.req_strict,
    ) {
        return Err(bad(CONTRADICTION_MSG, ctx.slug));
    }
    let has_high = has_high_finding(ctx.findings, rule, vp);
    let bad_state = (has_high && state != Some("MeasuredFail"))
        || (ctx.req_strict && state == Some("MeasuredFail") && !has_high);
    if bad_state {
        return Err(bad(CONTRADICTION_MSG, ctx.slug));
    }
    Ok(())
}

/// Verify item-count arithmetic and finding/measurement-state consistency in a report.
/// `High` findings on `DSN-024`/`DSN-017`/`DSN-015` must always match `MeasuredFail`;
/// when `require_strict` is true (schema v2), `MeasuredFail` also requires a `High` finding.
pub(in crate::skills::design::ux_matrix) fn validate_report_state_consistency(
    v: &Value,
    slug: &str,
    require_strict: bool,
) -> Result<(), Error> {
    let meas = v
        .get("measurements")
        .ok_or_else(|| bad("missing measurements object in report", slug))?;
    let findings = v.get("findings").and_then(Value::as_array);
    if require_strict && findings.is_none() {
        return Err(bad(CONTRADICTION_MSG, slug));
    }
    let ctx = StateCheck {
        findings,
        req_strict: require_strict,
        slug,
    };
    for pair in RULE_DIMS {
        check_dim_consistency(&ctx, meas, pair, None)?;
    }
    for vp in meas
        .get("viewports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = vp.get("viewport").and_then(Value::as_str);
        for pair in RULE_DIMS {
            check_dim_consistency(&ctx, vp, pair, name)?;
        }
    }
    Ok(())
}
