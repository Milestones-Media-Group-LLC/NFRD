//! Ergonomics rules: DSN-017 (touch ergonomics) and DSN-018 (Fitts flow and Hick competition).

#![forbid(unsafe_code)]

use super::fit::{
    CellOutcome, ProfileBands, band, cell, center_distance, edge_gap, min_outcome, node_ref,
    score_ramp_down, score_ramp_up, score_trapezoid,
};
use super::scene::{
    FlowEdge, FlowKind, NodeRole, SceneNode, SceneSource, ViewportSnapshot, ViewportTier,
};
use std::collections::BTreeMap;

fn interactive_gap_outcome(interactive: &[(usize, &SceneNode)]) -> Option<CellOutcome> {
    let mut best: Option<(f64, Vec<String>)> = None;
    for (pos, &(i, a)) in interactive.iter().enumerate() {
        for &(j, b) in &interactive[pos + 1..] {
            if a.parent_id == b.parent_id && a.z_index == b.z_index {
                let g = edge_gap(a.rect, b.rect);
                if best.as_ref().is_none_or(|(cur, _)| g < *cur) {
                    best = Some((g, vec![node_ref(i, &a.id), node_ref(j, &b.id)]));
                }
            }
        }
    }
    let (gap, refs) = best?;
    Some(
        cell(
            score_ramp_up(gap, 0.0, 8.0, 16.0),
            gap,
            8.0,
            "target_gap",
            "Increase spacing between adjacent interactive targets to at least 8px.",
        )
        .with_refs(refs),
    )
}

fn thumb_energy_outcome(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    if vp.tier != ViewportTier::Phone {
        return None;
    }
    let diag = vp.width.hypot(vp.height);
    let mut acc = None;
    for (idx, n) in vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && n.primary_cta)
    {
        let e = (n.rect.cx() - 0.5 * vp.width).hypot(n.rect.cy() - 0.82 * vp.height) / diag;
        acc = min_outcome(
            acc,
            Some(
                cell(
                    score_ramp_down(e, 0.35, 0.58, 0.78),
                    e,
                    0.58,
                    "thumb_zone",
                    "Move the primary CTA closer to the lower-center phone thumb zone.",
                )
                .with_refs(vec![node_ref(idx, &n.id)]),
            ),
        );
    }
    acc
}

fn target_bounds_outcome(
    idx: usize,
    n: &SceneNode,
    bands: ProfileBands,
    vp_area: f64,
) -> Option<CellOutcome> {
    let fail_lo = (bands.touch_floor - 20.0).clamp(12.0, 24.0);
    let sweet_lo = bands.touch_floor.max(48.0);
    let sweet_hi = sweet_lo.max(72.0);
    let hit_band = band([fail_lo, bands.touch_floor, sweet_lo, sweet_hi, 120.0, 220.0]);
    let dim = n.rect.w.min(n.rect.h);
    let thr = if dim < bands.touch_floor {
        bands.touch_floor
    } else {
        120.0
    };
    let nref = node_ref(idx, &n.id);
    let size = cell(
        score_trapezoid(dim, hit_band),
        dim,
        thr,
        "target_size",
        "Size touch targets within the comfortable mobile hit-target range.",
    )
    .with_refs(vec![nref.clone()]);
    let ratio = (n.rect.w * n.rect.h) / vp_area;
    let area = cell(
        score_ramp_down(ratio, 0.06, 0.20, 0.40),
        ratio,
        0.20,
        "target_area",
        "Resize oversized interactive targets so controls stay proportional to the viewport.",
    )
    .with_refs(vec![nref]);
    min_outcome(Some(size), Some(area))
}

pub(super) fn eval_dsn017(vp: &ViewportSnapshot, bands: ProfileBands) -> Option<CellOutcome> {
    if !vp.tier.is_mobile() {
        return None;
    }
    let clickable_refs: Vec<String> = vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && n.clickable_div)
        .take(4)
        .map(|(i, n)| node_ref(i, &n.id))
        .collect();
    if !clickable_refs.is_empty() {
        return Some(
            cell(
                -1000,
                1.0,
                0.0,
                "clickable_div",
                "Replace clickable non-semantic container elements with native button or link controls.",
            )
            .with_refs(clickable_refs),
        );
    }
    let interactive: Vec<(usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && (n.interactive || n.role.is_interactive_role()))
        .collect();
    if interactive.is_empty() {
        return None;
    }
    let vp_area = vp.width * vp.height;
    let mut acc = min_outcome(
        interactive_gap_outcome(&interactive),
        thumb_energy_outcome(vp),
    );
    for &(idx, n) in &interactive {
        acc = min_outcome(acc, target_bounds_outcome(idx, n, bands, vp_area));
    }
    acc
}

fn hick_cta_outcome(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    let ctas: Vec<(usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| {
            !n.is_sr_only() && n.primary_cta && n.rect.y < vp.height && n.rect.y + n.rect.h > 0.0
        })
        .collect();
    if ctas.len() < 3 {
        return None;
    }
    let area_sum: f64 = ctas
        .iter()
        .map(|(_, n)| (n.rect.w * n.rect.h).max(0.0))
        .sum();
    let h_norm = if area_sum <= 0.0 {
        1.0
    } else {
        let h: f64 = ctas
            .iter()
            .map(|(_, n)| {
                let p = (n.rect.w * n.rect.h).max(0.0) / area_sum;
                if p > 0.0 { -p * p.ln() } else { 0.0 }
            })
            .sum();
        (h / (ctas.len() as f64).ln()).clamp(0.0, 1.0)
    };
    let refs: Vec<String> = ctas
        .iter()
        .take(4)
        .map(|(i, n)| node_ref(*i, &n.id))
        .collect();
    Some(
        cell(
            score_ramp_down(h_norm, 0.70, 0.92, 0.99),
            h_norm,
            0.92,
            "hick_competition",
            "Consolidate competing above-the-fold primary CTAs to reduce decision entropy.",
        )
        .with_refs(refs),
    )
}

fn destructive_gap_outcome(nodes: &[SceneNode]) -> Option<CellOutcome> {
    let mut best: Option<(f64, Vec<String>)> = None;
    for (pi, p) in nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && n.primary_cta)
    {
        for (di, d) in nodes.iter().enumerate().filter(|(_, n)| {
            !n.is_sr_only() && n.destructive && p.id != n.id && p.z_index == n.z_index
        }) {
            let g = edge_gap(p.rect, d.rect);
            if best.as_ref().is_none_or(|(cur, _)| g < *cur) {
                best = Some((g, vec![node_ref(pi, &p.id), node_ref(di, &d.id)]));
            }
        }
    }
    let (gap, refs) = best?;
    Some(
        cell(
            score_ramp_up(gap, 0.0, 12.0, 24.0),
            gap,
            12.0,
            "destructive_gap",
            "Separate destructive actions from primary CTAs by at least 12px.",
        )
        .with_refs(refs),
    )
}

fn infer_primary_flow(vp: &ViewportSnapshot) -> Vec<FlowEdge> {
    if !vp.flows.is_empty() || vp.source == SceneSource::Screenshot {
        return Vec::new();
    }
    let last_input = vp
        .nodes
        .iter()
        .rev()
        .find(|n| !n.is_sr_only() && n.role == NodeRole::Input);
    let first_cta = vp.nodes.iter().find(|n| !n.is_sr_only() && n.primary_cta);
    match (last_input, first_cta) {
        (Some(inp), Some(cta)) if inp.id != cta.id => vec![FlowEdge {
            from: inp.id.clone(),
            to: cta.id.clone(),
            kind: FlowKind::Primary,
        }],
        _ => Vec::new(),
    }
}

pub(super) fn eval_dsn018(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    let by_id: BTreeMap<&str, (usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only())
        .map(|(i, n)| (n.id.as_str(), (i, n)))
        .collect();
    let inferred = infer_primary_flow(vp);
    let flows = if vp.flows.is_empty() {
        inferred.as_slice()
    } else {
        vp.flows.as_slice()
    };
    let fitts_band = if vp.tier.is_mobile() {
        band([0.0, 0.4, 1.2, 3.2, 4.2, 6.2])
    } else {
        band([0.0, 0.4, 1.2, 3.8, 5.0, 7.0])
    };
    let mut acc = min_outcome(destructive_gap_outcome(&vp.nodes), hick_cta_outcome(vp));
    for edge in flows.iter().filter(|e| e.kind != FlowKind::Destructive) {
        if let (Some(&(fi, from)), Some(&(ti, to))) =
            (by_id.get(edge.from.as_str()), by_id.get(edge.to.as_str()))
        {
            let w_eff = to.rect.w.min(to.rect.h).max(1.0);
            let id_bits = (center_distance(from.rect, to.rect) / w_eff + 1.0).log2();
            let thr = if id_bits < fitts_band.pass_lo {
                fitts_band.pass_lo
            } else {
                fitts_band.pass_hi
            };
            acc = min_outcome(
                acc,
                Some(
                    cell(
                        score_trapezoid(id_bits, fitts_band),
                        id_bits,
                        thr,
                        "fitts_id",
                        "Shorten travel distance or enlarge the destination control along the user flow.",
                    )
                    .with_refs(vec![node_ref(fi, &from.id), node_ref(ti, &to.id)]),
                ),
            );
        }
    }
    acc
}
