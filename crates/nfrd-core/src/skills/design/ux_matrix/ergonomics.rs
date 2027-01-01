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

fn pair_less(a: &str, b: &str, cur: &[String]) -> bool {
    let (ra, rb) = (super::fit::id_ref(a), super::fit::id_ref(b));
    let next = if ra <= rb {
        (super::fit::ref_digest(&ra), super::fit::ref_digest(&rb))
    } else {
        (super::fit::ref_digest(&rb), super::fit::ref_digest(&ra))
    };
    let prev = if cur.len() == 2 {
        let (ca, cb) = (
            super::fit::ref_digest(&cur[0]),
            super::fit::ref_digest(&cur[1]),
        );
        if ca <= cb { (ca, cb) } else { (cb, ca) }
    } else {
        ("", "")
    };
    next < prev
}

fn record_min_gap_pair(
    best: &mut Option<(f64, Vec<String>, bool)>,
    a: (usize, &SceneNode),
    b: (usize, &SceneNode),
    both_sized: bool,
) {
    let g = edge_gap(a.1.rect, b.1.rect);
    let replace = best.as_ref().is_none_or(|(cur, refs, _)| {
        g < *cur || ((g - *cur).abs() <= f64::EPSILON && pair_less(&a.1.id, &b.1.id, refs))
    });
    if !replace {
        return;
    }
    let (ra, rb) = (node_ref(a.0, &a.1.id), node_ref(b.0, &b.1.id));
    let ordered = if super::fit::ref_digest(&ra) <= super::fit::ref_digest(&rb) {
        vec![ra, rb]
    } else {
        vec![rb, ra]
    };
    *best = Some((g, ordered, both_sized));
}

fn interactive_gap_outcome(
    interactive: &[(usize, &SceneNode)],
    touch_floor: f64,
) -> Option<CellOutcome> {
    let mut best: Option<(f64, Vec<String>, bool)> = None;
    for (pos, &a) in interactive.iter().enumerate() {
        for &b in &interactive[pos + 1..] {
            if a.1.parent_id != b.1.parent_id || a.1.z_index != b.1.z_index {
                continue;
            }
            let both_sized = a.1.rect.w.min(a.1.rect.h) >= touch_floor
                && b.1.rect.w.min(b.1.rect.h) >= touch_floor;
            record_min_gap_pair(&mut best, a, b, both_sized);
        }
    }
    let (gap, refs, both_sized) = best?;
    let out = cell(
        score_ramp_up(gap, 0.0, 8.0, 16.0),
        gap,
        8.0,
        "target_gap",
        "Increase spacing between adjacent interactive targets to at least 8px.",
    )
    .with_refs(refs);
    Some(if both_sized { out.mark_soft() } else { out })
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

fn violates_wcag_258(
    interactive: &[(usize, &SceneNode)],
    node: &SceneNode,
    touch_floor: f64,
) -> bool {
    let dim = node.rect.w.min(node.rect.h);
    if dim >= touch_floor {
        return false;
    }
    if dim < 12.0 {
        return true;
    }
    let (cx, cy) = (node.rect.cx(), node.rect.cy());
    interactive.iter().any(|(_, o)| {
        if o.id == node.id || o.z_index != node.z_index {
            return false;
        }
        let nx = cx.clamp(o.rect.x, o.rect.x + o.rect.w);
        let ny = cy.clamp(o.rect.y, o.rect.y + o.rect.h);
        let odim = o.rect.w.min(o.rect.h);
        (cx - nx).hypot(cy - ny) < 12.0
            || (odim < touch_floor && center_distance(node.rect, o.rect) < 24.0)
    })
}

fn push_target_bounds(
    out: &mut super::fit::DualOutcome,
    target: (usize, &SceneNode),
    interactive: &[(usize, &SceneNode)],
    bands: ProfileBands,
    vp_area: f64,
) {
    let (idx, n) = target;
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
    let mut size = cell(
        score_trapezoid(dim, hit_band),
        dim,
        thr,
        "target_size",
        "Size touch targets within the comfortable mobile hit-target range.",
    )
    .with_refs(vec![nref.clone()]);
    if bands.statistical_conformity {
        let strict_size = dim < bands.touch_floor
            && (bands.touch_floor >= 44.0 || violates_wcag_258(interactive, n, bands.touch_floor));
        if strict_size {
            size.score = size.score.min(-500);
        } else {
            size = size.mark_soft();
        }
    }
    out.push(Some(size));
    let ratio = (n.rect.w * n.rect.h) / vp_area;
    let area = cell(
        score_ramp_down(ratio, 0.06, 0.20, 0.40),
        ratio,
        0.20,
        "target_area",
        "Resize oversized interactive targets so controls stay proportional to the viewport.",
    )
    .with_refs(vec![nref]);
    out.push(Some(if bands.statistical_conformity {
        area.mark_soft()
    } else {
        area
    }));
}

fn soft_if_stat(o: Option<CellOutcome>, stat: bool) -> Option<CellOutcome> {
    o.map(|c| if stat { c.mark_soft() } else { c })
}

pub(super) fn eval_dsn017(vp: &ViewportSnapshot, bands: ProfileBands) -> super::fit::DualOutcome {
    let mut out = super::fit::DualOutcome::default();
    if !vp.tier.is_mobile() {
        return out;
    }
    let mut clickables: Vec<(usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && n.clickable_div)
        .collect();
    clickables.sort_by(|(_, a), (_, b)| super::continuity::node_order_cmp(a, b));
    let clickable_refs: Vec<String> = clickables
        .into_iter()
        .take(4)
        .map(|(i, n)| node_ref(i, &n.id))
        .collect();
    if !clickable_refs.is_empty() {
        out.push(Some(
            cell(
                -1000,
                1.0,
                0.0,
                "clickable_div",
                "Replace clickable non-semantic container elements with native button or link controls.",
            )
            .with_refs(clickable_refs),
        ));
        return out;
    }
    let interactive: Vec<(usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| {
            !n.is_sr_only() && !n.inline_prose && (n.interactive || n.role.is_interactive_role())
        })
        .collect();
    if interactive.is_empty() {
        return out;
    }
    let vp_area = vp.width * vp.height;
    let stat = bands.statistical_conformity;
    out.push(soft_if_stat(
        interactive_gap_outcome(&interactive, bands.touch_floor),
        stat,
    ));
    out.push(soft_if_stat(thumb_energy_outcome(vp), stat));
    for &target in &interactive {
        push_target_bounds(&mut out, target, &interactive, bands, vp_area);
    }
    out
}

fn hick_cta_outcome(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    let mut ctas: Vec<(usize, &SceneNode)> = vp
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
    ctas.sort_by(|(_, a), (_, b)| super::continuity::node_order_cmp(a, b));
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
    let mut best: Option<(f64, Vec<String>, bool)> = None;
    for (pi, p) in nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && n.primary_cta)
    {
        for (di, d) in nodes.iter().enumerate().filter(|(_, n)| {
            !n.is_sr_only() && n.destructive && p.id != n.id && p.z_index == n.z_index
        }) {
            record_min_gap_pair(&mut best, (pi, p), (di, d), false);
        }
    }
    let (gap, refs, _) = best?;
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
        .filter(|n| !n.is_sr_only() && n.role == NodeRole::Input)
        .max_by(|a, b| super::continuity::node_order_cmp(a, b));
    let first_cta = vp
        .nodes
        .iter()
        .filter(|n| !n.is_sr_only() && n.primary_cta)
        .min_by(|a, b| super::continuity::node_order_cmp(a, b));
    match (last_input, first_cta) {
        (Some(inp), Some(cta)) if inp.id != cta.id => vec![FlowEdge {
            from: inp.id.clone(),
            to: cta.id.clone(),
            kind: FlowKind::Primary,
        }],
        _ => Vec::new(),
    }
}

pub(super) fn eval_dsn018(vp: &ViewportSnapshot, bands: ProfileBands) -> super::fit::DualOutcome {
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
    let mut out = super::fit::DualOutcome::default();
    out.push(destructive_gap_outcome(&vp.nodes));
    out.push(soft_if_stat(
        hick_cta_outcome(vp),
        bands.statistical_conformity,
    ));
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
            let o = cell(
                score_trapezoid(id_bits, fitts_band),
                id_bits,
                thr,
                "fitts_id",
                "Shorten travel distance or enlarge the destination control along the user flow.",
            )
            .with_refs(vec![node_ref(fi, &from.id), node_ref(ti, &to.id)]);
            out.push(soft_if_stat(Some(o), bands.statistical_conformity));
        }
    }
    out
}
