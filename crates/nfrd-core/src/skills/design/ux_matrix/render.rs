//! Deterministic TSV and JSON renderers for `design.ux-matrix` reports.

#![forbid(unsafe_code)]

use super::fit::{RULES, bps_json, format_bps, format_metric, metric_json};
use super::{UxReport, UxTone, UxVerdict};
use crate::Error;
use serde_json::{Map, Value, json};
use std::fmt::Write as _;

const COL_NAMES: [&str; 5] = ["phone", "tablet", "desktop", "ultrawide", "cross"];

fn barbaric_note(verdict: UxVerdict) -> &'static str {
    match verdict {
        UxVerdict::Clean => "Metrics hold up. Keep the grid tight and do not regress.",
        UxVerdict::Review => "Sloppy layout. Fix every negative cell before shipping.",
        UxVerdict::High => {
            "Broken layout. Collisions, contrast, or targets fail hard floors. Fix now."
        }
        UxVerdict::Incomplete => "Unusable scene payload. Fix the validation error and re-run.",
    }
}

fn write_tsv_tables(out: &mut String, r: &UxReport) {
    let _ = writeln!(
        out,
        "rule\tcategory\tphone\ttablet\tdesktop\tultrawide\tcross"
    );
    for (idx, row) in r.cells.iter().enumerate() {
        let cells: Vec<String> = row.iter().copied().map(format_bps).collect();
        let _ = writeln!(
            out,
            "{}\t{}\t{}",
            RULES[idx].rule,
            RULES[idx].category,
            cells.join("\t")
        );
    }
    let _ = writeln!(
        out,
        "findings: {}\nrule\tseverity\tcategory\tviewport\tscore\tvalue\tthreshold\trelation\trefs\taction",
        r.findings.len()
    );
    for f in &r.findings {
        let sev = if f.is_high { "High" } else { "Review" };
        let refs = if f.refs.is_empty() {
            "-".to_string()
        } else {
            f.refs.join(",")
        };
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            f.rule,
            sev,
            f.category,
            COL_NAMES[f.col_idx],
            format_bps(Some(f.score_bps)),
            format_metric(f.value),
            format_metric(f.threshold),
            f.relation,
            refs,
            f.action
        );
    }
}

pub(super) fn render_tsv(r: &UxReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "skill: design.ux-matrix\nprofile: {}\nverdict: {}",
        r.profile,
        r.verdict.as_str()
    );
    if let Some(preset) = r.matrix_preset.as_deref() {
        let _ = writeln!(out, "matrix_preset: {preset}");
    }
    if r.scope == super::scene::AnalysisScope::Viewport {
        let _ = writeln!(out, "scope: viewport");
    }
    if r.truncated {
        let _ = writeln!(out, "truncated: true");
    }
    if let Some(warn) = r.coverage_warning.as_deref() {
        let _ = writeln!(out, "coverage_warning: {warn}");
    } else if !r.coverage.is_empty() {
        let col: u32 = r.coverage.iter().map(|c| c.collected_nodes).sum();
        let elig: u32 = r.coverage.iter().map(|c| c.eligible_nodes).sum();
        let _ = writeln!(
            out,
            "coverage: complete ({col}/{elig} nodes across {} viewports)",
            r.coverage.len()
        );
    }
    if r.tone == UxTone::Barbaric {
        let _ = writeln!(
            out,
            "tone: barbaric\nverdict_note: {}",
            barbaric_note(r.verdict)
        );
    }
    if let Some(reason) = r.incomplete_reason {
        let _ = writeln!(out, "incomplete_reason: {reason}");
    }
    let _ = writeln!(
        out,
        "min_hard: {}\nmin_soft: {}\nmin_cell: {}\nbell_state: {}",
        format_bps(r.min_hard),
        format_bps(r.min_soft),
        format_bps(r.min_cell),
        r.bell_state
    );
    write_tsv_tables(&mut out, r);
    out
}

fn json_matrix(r: &UxReport) -> Value {
    let rows = r
        .cells
        .iter()
        .enumerate()
        .map(|(i, row)| {
            json!({
                "rule": RULES[i].rule,
                "category": RULES[i].category,
                "cells": {
                    "phone": bps_json(row[0]), "tablet": bps_json(row[1]),
                    "desktop": bps_json(row[2]), "ultrawide": bps_json(row[3]),
                    "cross": bps_json(row[4]),
                }
            })
        })
        .collect();
    Value::Array(rows)
}

fn json_findings(r: &UxReport) -> Value {
    let rows = r
        .findings
        .iter()
        .map(|f| {
            json!({
                "rule": f.rule,
                "severity": if f.is_high { "High" } else { "Review" },
                "category": f.category,
                "viewport": COL_NAMES[f.col_idx],
                "score": bps_json(Some(f.score_bps)),
                "value": metric_json(f.value),
                "threshold": metric_json(f.threshold),
                "relation": f.relation,
                "refs": f.refs,
                "scope": f.scope,
                "confidence": f.confidence,
                "evidence": f.evidence,
                "action": f.action,
            })
        })
        .collect();
    Value::Array(rows)
}

pub(super) fn render_json(r: &UxReport) -> Result<String, Error> {
    let mut obj = Map::new();
    obj.insert("skill".into(), json!("design.ux-matrix"));
    obj.insert("profile".into(), json!(r.profile));
    if let Some(preset) = r.matrix_preset.as_deref() {
        obj.insert("matrix_preset".into(), json!(preset));
    }
    obj.insert("scope".into(), json!(r.scope.as_str()));
    obj.insert("truncated".into(), json!(r.truncated));
    obj.insert("coverage_status".into(), json!(r.coverage_status));
    if let Some(warn) = r.coverage_warning.as_deref() {
        obj.insert("coverage_warning".into(), json!(warn));
    }
    if !r.coverage.is_empty() {
        let cov: Vec<Value> = r
            .coverage
            .iter()
            .map(|c| {
                json!({
                    "viewport": COL_NAMES[c.tier.column_idx()],
                    "eligible_nodes": c.eligible_nodes,
                    "collected_nodes": c.collected_nodes,
                    "analyzed_nodes": c.analyzed_nodes,
                    "truncated": c.truncated,
                })
            })
            .collect();
        obj.insert("coverage".into(), Value::Array(cov));
    }
    obj.insert("verdict".into(), json!(r.verdict.as_str()));
    if r.tone == UxTone::Barbaric {
        obj.insert("tone".into(), json!("barbaric"));
        obj.insert("verdict_note".into(), json!(barbaric_note(r.verdict)));
    }
    if let Some(reason) = r.incomplete_reason {
        obj.insert("incomplete_reason".into(), json!(reason));
    }
    obj.insert("min_hard".into(), bps_json(r.min_hard));
    obj.insert("min_soft".into(), bps_json(r.min_soft));
    obj.insert("min_cell".into(), bps_json(r.min_cell));
    obj.insert("bell_state".into(), json!(r.bell_state));
    obj.insert("matrix".into(), json_matrix(r));
    obj.insert("findings".into(), json_findings(r));
    serde_json::to_string_pretty(&Value::Object(obj))
        .map_err(|_| Error::InvalidCatalog("ux matrix serialization failed".into()))
}
