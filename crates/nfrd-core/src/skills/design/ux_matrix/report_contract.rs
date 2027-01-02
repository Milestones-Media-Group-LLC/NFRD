//! Centralized report-wide invariant validator shared by audit self-check,
//! baseline ingestion (`ux-baseline record`/`diff`), and controlled benchmark evaluation.
#![forbid(unsafe_code)]

use super::evidence_model::tier_matches_dims;
use super::measurement::RuleMeasurementState;
use super::measurement_vp::{lattice_rank, state_from_rank};
use super::scene::ViewportTier;
use crate::Error;
use serde_json::Value;
use std::collections::BTreeSet;

const RULE_DIMS: [(&str, &str); 3] = [
    ("contrast", "DSN-024"),
    ("target", "DSN-017"),
    ("collision", "DSN-015"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReportValidationMode {
    AuditSelfCheck,
    BaselineIngestion,
    BenchmarkV1,
    BenchmarkV2,
}

#[derive(Clone, Copy)]
struct ParsedDim {
    state: RuleMeasurementState,
    app: u64,
    meas: u64,
    unm: u64,
    unc: u64,
    ex: Option<u64>,
    has_counts: bool,
}

#[derive(Default)]
struct RollupSum {
    app: u64,
    meas: u64,
    unm: u64,
    unc: u64,
    ex: u64,
    max_rank: u8,
    has_insuf: bool,
    has_partial: bool,
    all_counts: bool,
}

struct Ctx<'a> {
    mode: ReportValidationMode,
    strict: bool,
    verdict: Option<&'a str>,
    findings: Option<&'a Vec<Value>>,
    slug: &'a str,
}

struct CovMeta<'a> {
    vps: BTreeSet<&'a str>,
    complete: bool,
    dims_ok: bool,
}

fn err(slug: &str, detail: &str) -> Error {
    Error::InvalidCatalog(format!("contradictory {detail} in report for {slug}"))
}

fn parse_tier(s: &str) -> Option<ViewportTier> {
    match s {
        "phone" => Some(ViewportTier::Phone),
        "tablet" => Some(ViewportTier::Tablet),
        "desktop" => Some(ViewportTier::Desktop),
        "ultrawide" => Some(ViewportTier::Ultrawide),
        _ => None,
    }
}

fn is_insuf(d: &ParsedDim) -> bool {
    d.state == RuleMeasurementState::InsufficientEvidence
        || (d.has_counts && d.app > 0 && d.meas == 0)
}

fn is_partial(d: &ParsedDim) -> bool {
    d.state == RuleMeasurementState::PartialMeasurement
        || (d.has_counts && (d.unm > 0 || d.unc > 0))
}

fn parse_dim(obj: &Value, dim: &str, strict: bool, slug: &str) -> Result<ParsedDim, Error> {
    let d = obj
        .get(dim)
        .ok_or_else(|| err(slug, "missing measurement dim"))?;
    let state = d
        .get("state")
        .and_then(Value::as_str)
        .and_then(RuleMeasurementState::parse)
        .ok_or_else(|| err(slug, "invalid measurement state"))?;
    let u = |k: &str| d.get(k).and_then(Value::as_u64);
    let counts = (
        u("applicable_items"),
        u("measured_items"),
        u("unmeasured_items"),
    );
    let (app, meas, unm, has_counts) = match counts {
        (Some(a), Some(m), Some(un)) => (a, m, un, true),
        (None, None, None) if !strict => (0, 0, 0, false),
        _ => return Err(err(slug, "missing or partial item counts")),
    };
    let unc = u("uncertain_items").unwrap_or(0);
    if has_counts && (meas.checked_add(unm) != Some(app) || unc > unm) {
        return Err(err(slug, "item count arithmetic"));
    }
    Ok(ParsedDim {
        state,
        app,
        meas,
        unm,
        unc,
        ex: u("exempt_items"),
        has_counts,
    })
}

fn insuf_counts_ok(d: &ParsedDim, verdict: Option<&str>, allow_agg_insuf: bool) -> bool {
    if d.app > 0 {
        d.meas == 0 || allow_agg_insuf
    } else {
        d.meas == 0 && d.unm == 0 && verdict == Some("Incomplete")
    }
}

fn state_counts_ok(d: &ParsedDim, verdict: Option<&str>, allow_agg_insuf: bool) -> bool {
    if !d.has_counts {
        return true;
    }
    use RuleMeasurementState as S;
    let flags = (d.app > 0, d.meas > 0, d.unm == 0 && d.unc == 0);
    match (d.state, flags) {
        (S::MeasuredPass, (true, _, true)) => d.meas == d.app,
        (S::MeasuredFail, (true, true, _)) | (S::PartialMeasurement, (true, true, false)) => true,
        (S::InsufficientEvidence, _) => insuf_counts_ok(d, verdict, allow_agg_insuf),
        (S::NotApplicable, (false, false, true)) => true,
        _ => false,
    }
}

fn has_high_finding(findings: Option<&Vec<Value>>, rule: Option<&str>, vp: Option<&str>) -> bool {
    findings.is_some_and(|arr| {
        arr.iter().any(|f| {
            f.get("severity").and_then(Value::as_str) == Some("High")
                && rule.is_none_or(|r| f.get("rule").and_then(Value::as_str) == Some(r))
                && vp.is_none_or(|n| f.get("viewport").and_then(Value::as_str) == Some(n))
        })
    })
}

fn check_dim_findings(
    ctx: &Ctx<'_>,
    d: &ParsedDim,
    rule: &str,
    vp: Option<&str>,
) -> Result<(), Error> {
    let high = has_high_finding(ctx.findings, Some(rule), vp);
    let fail = d.state == RuleMeasurementState::MeasuredFail;
    if (high && !fail) || (ctx.strict && fail && !high) {
        return Err(err(ctx.slug, "finding and measurement state"));
    }
    Ok(())
}

fn check_coverage_meta(v: &Value) -> CovMeta<'_> {
    let complete = !v.get("truncated").and_then(Value::as_bool).unwrap_or(false)
        && v.get("coverage_status").and_then(Value::as_str) == Some("complete");
    let mut vps = BTreeSet::new();
    let mut dims = Vec::new();
    let mut dims_ok = true;
    for e in v
        .get("coverage")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = e.get("viewport").and_then(Value::as_str) else {
            continue;
        };
        vps.insert(name);
        let (wr, hr) = (e.get("width"), e.get("height"));
        if wr.is_none() && hr.is_none() {
            continue;
        }
        let (Some(wf), Some(hf), Some(tier)) = (
            wr.and_then(Value::as_f64),
            hr.and_then(Value::as_f64),
            parse_tier(name),
        ) else {
            dims_ok = false;
            continue;
        };
        if !tier_matches_dims(tier, wf, hf) {
            dims_ok = false;
        }
        dims.push((tier.column_idx(), wf));
    }
    dims.sort_by_key(|p| p.0);
    if !dims.windows(2).all(|p| p[0].1 < p[1].1) {
        dims_ok = false;
    }
    CovMeta {
        vps,
        complete,
        dims_ok,
    }
}

fn fold_rollup(sum: &mut RollupSum, d: &ParsedDim) {
    sum.app = sum.app.saturating_add(d.app);
    sum.meas = sum.meas.saturating_add(d.meas);
    sum.unm = sum.unm.saturating_add(d.unm);
    sum.unc = sum.unc.saturating_add(d.unc);
    sum.ex = sum.ex.saturating_add(d.ex.unwrap_or(0));
    sum.max_rank = sum.max_rank.max(lattice_rank(d.state));
    sum.has_insuf |= is_insuf(d);
    sum.has_partial |= is_partial(d);
    sum.all_counts &= d.has_counts;
}

fn verify_rollup_match(slug: &str, agg: &ParsedDim, sum: &RollupSum) -> Result<(), Error> {
    if agg.state != state_from_rank(sum.max_rank) {
        return Err(err(slug, "viewport rollup state"));
    }
    if sum.all_counts && agg.has_counts {
        let ex_ok = agg.ex.is_none_or(|e| e == sum.ex);
        if sum.app != agg.app
            || sum.meas != agg.meas
            || sum.unm != agg.unm
            || sum.unc != agg.unc
            || !ex_ok
        {
            return Err(err(slug, "viewport rollup item counts"));
        }
    }
    Ok(())
}

fn check_vp_set_match(ctx: &Ctx<'_>, cov: &CovMeta<'_>, got: &BTreeSet<&str>) -> Result<(), Error> {
    if cov.vps.is_empty() {
        return Ok(());
    }
    let exact = cov.complete || ctx.mode == ReportValidationMode::BenchmarkV2;
    let ok = if exact {
        got == &cov.vps
    } else {
        cov.vps.is_subset(got)
    };
    if !ok {
        return Err(err(ctx.slug, "measurement and coverage viewport set"));
    }
    Ok(())
}

fn check_vp_rollup(
    ctx: &Ctx<'_>,
    meas: &Value,
    agg: &[ParsedDim; 3],
    cov: &CovMeta<'_>,
) -> Result<[RollupSum; 3], Error> {
    let mut sums = [
        RollupSum::default(),
        RollupSum::default(),
        RollupSum::default(),
    ];
    for s in &mut sums {
        s.all_counts = true;
    }
    let arr = meas.get("viewports").and_then(Value::as_array);
    let Some(vps) = arr.filter(|a| !a.is_empty()) else {
        if ctx.strict && !cov.vps.is_empty() && ctx.verdict != Some("Incomplete") {
            return Err(err(ctx.slug, "missing per-viewport measurements"));
        }
        return Ok(sums);
    };
    let mut got = BTreeSet::new();
    for vp in vps {
        let name = vp
            .get("viewport")
            .and_then(Value::as_str)
            .filter(|n| parse_tier(n).is_some() && got.insert(*n))
            .ok_or_else(|| err(ctx.slug, "invalid or duplicate measurement viewport"))?;
        for (i, (dim, rule)) in RULE_DIMS.iter().enumerate() {
            let d = parse_dim(vp, dim, ctx.strict, ctx.slug)?;
            if !state_counts_ok(&d, ctx.verdict, false) {
                return Err(err(ctx.slug, "viewport measurement counts"));
            }
            check_dim_findings(ctx, &d, rule, Some(name))?;
            fold_rollup(&mut sums[i], &d);
        }
    }
    check_vp_set_match(ctx, cov, &got)?;
    for (i, a) in agg.iter().enumerate() {
        verify_rollup_match(ctx.slug, a, &sums[i])?;
    }
    Ok(sums)
}

fn check_rules_map(v: &Value, agg: &[ParsedDim; 3], slug: &str) -> Result<(), Error> {
    let Some(rules) = v
        .get("measurements")
        .and_then(|m| m.get("rules"))
        .and_then(Value::as_object)
    else {
        return Ok(());
    };
    for (i, (_, rule)) in RULE_DIMS.iter().enumerate() {
        if let Some(raw) = rules.get(*rule).and_then(Value::as_str)
            && RuleMeasurementState::parse(raw) != Some(agg[i].state)
        {
            return Err(err(slug, "measurements.rules state"));
        }
    }
    Ok(())
}

fn check_verdict(ctx: &Ctx<'_>, exp_ms: &str) -> Result<(), Error> {
    let high_any = has_high_finding(ctx.findings, None, None);
    let has_findings = ctx.findings.is_some_and(|a| !a.is_empty());
    let clean_bad = ctx.verdict == Some("Clean") && (exp_ms != "complete" || has_findings);
    let insuf_bad = exp_ms == "insufficient" && !matches!(ctx.verdict, Some("High" | "Incomplete"));
    if (high_any && ctx.verdict != Some("High")) || clean_bad || insuf_bad {
        return Err(err(ctx.slug, "verdict and measurement state"));
    }
    Ok(())
}

fn check_rules_and_status(
    v: &Value,
    ctx: &Ctx<'_>,
    agg: &[ParsedDim; 3],
    cov: &CovMeta<'_>,
    sums: &[RollupSum; 3],
) -> Result<(), Error> {
    check_rules_map(v, agg, ctx.slug)?;
    let insuf = sums.iter().any(|s| s.has_insuf) || agg.iter().any(is_insuf);
    let partial = sums.iter().any(|s| s.has_partial) || agg.iter().any(is_partial);
    let exp_ms = if insuf {
        "insufficient"
    } else if partial {
        "partial"
    } else {
        "complete"
    };
    if v.get("measurement_status")
        .and_then(Value::as_str)
        .is_some_and(|ms| ms != exp_ms)
    {
        return Err(err(ctx.slug, "measurement_status"));
    }
    let exp_ec = cov.complete && exp_ms == "complete" && cov.dims_ok;
    if v.get("evidence_complete")
        .and_then(Value::as_bool)
        .is_some_and(|ec| ec != exp_ec)
    {
        return Err(err(ctx.slug, "evidence_complete"));
    }
    check_verdict(ctx, exp_ms)
}

/// Validate count arithmetic, 5-state invariants, per-viewport rollup, `measurement_status`,
/// `evidence_complete`, `measurements.rules`, findings, and verdict consistency in a report.
pub(super) fn validate_report_invariants(
    v: &Value,
    slug: &str,
    mode: ReportValidationMode,
) -> Result<(), Error> {
    let strict = mode != ReportValidationMode::BenchmarkV1;
    let meas = v.get("measurements").ok_or_else(|| {
        Error::InvalidCatalog(format!("missing measurements object in report for {slug}"))
    })?;
    let findings = v.get("findings").and_then(Value::as_array);
    if strict && findings.is_none() {
        return Err(err(slug, "missing findings array"));
    }
    let ctx = Ctx {
        mode,
        strict,
        verdict: v.get("verdict").and_then(Value::as_str),
        findings,
        slug,
    };
    let cov = check_coverage_meta(v);
    let agg = [
        parse_dim(meas, "contrast", strict, slug)?,
        parse_dim(meas, "target", strict, slug)?,
        parse_dim(meas, "collision", strict, slug)?,
    ];
    let sums = check_vp_rollup(&ctx, meas, &agg, &cov)?;
    for (i, (_, rule)) in RULE_DIMS.iter().enumerate() {
        if !state_counts_ok(&agg[i], ctx.verdict, sums[i].has_insuf) {
            return Err(err(slug, "aggregate measurement counts"));
        }
        check_dim_findings(&ctx, &agg[i], rule, None)?;
    }
    check_rules_and_status(v, &ctx, &agg, &cov, &sums)
}
