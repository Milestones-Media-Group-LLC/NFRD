//! Ergonomics, perception, and contrast rules: DSN-017 (touch ergonomics),
//! DSN-018 (Fitts flow and Hick competition), DSN-020 (gestalt proximity and type scale),
//! and DSN-024 (rendered contrast and halo noise).

#![forbid(unsafe_code)]

use super::super::color::{is_pure_black, is_pure_white, parse_color_expr, wcag_contrast_ratio};
use super::fit::{
    CellOutcome, ProfileBands, band, cell, center_distance, cluster_count, edge_gap, median_sorted,
    min_outcome, score_ramp_down, score_ramp_up, score_trapezoid,
};
use super::scene::{
    FlowEdge, FlowKind, NodeRole, SceneNode, SceneSource, ViewportSnapshot, ViewportTier,
};
use std::collections::BTreeMap;

fn interactive_gap_outcome(interactive: &[&SceneNode]) -> Option<CellOutcome> {
    let mut min_gap: Option<f64> = None;
    for (i, a) in interactive.iter().enumerate() {
        for b in &interactive[i + 1..] {
            if a.parent_id == b.parent_id && a.z_index == b.z_index {
                let g = edge_gap(a.rect, b.rect);
                min_gap = Some(min_gap.map_or(g, |cur| cur.min(g)));
            }
        }
    }
    let gap = min_gap?;
    Some(cell(
        score_ramp_up(gap, 0.0, 8.0, 16.0),
        gap,
        8.0,
        "Increase spacing between adjacent interactive targets to at least 8px.",
    ))
}

fn thumb_energy_outcome(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    if vp.tier != ViewportTier::Phone {
        return None;
    }
    let diag = vp.width.hypot(vp.height);
    let mut acc = None;
    for n in vp.nodes.iter().filter(|n| n.primary_cta) {
        let e = (n.rect.cx() - 0.5 * vp.width).hypot(n.rect.cy() - 0.82 * vp.height) / diag;
        acc = min_outcome(
            acc,
            Some(cell(
                score_ramp_down(e, 0.35, 0.58, 0.78),
                e,
                0.58,
                "Move the primary CTA closer to the lower-center phone thumb zone.",
            )),
        );
    }
    acc
}

pub(super) fn eval_dsn017(vp: &ViewportSnapshot, bands: ProfileBands) -> Option<CellOutcome> {
    if !vp.tier.is_mobile() {
        return None;
    }
    if vp.nodes.iter().any(|n| n.clickable_div) {
        return Some(cell(
            -1000,
            1.0,
            0.0,
            "Replace clickable non-semantic container elements with native button or link controls.",
        ));
    }
    let interactive: Vec<&SceneNode> = vp
        .nodes
        .iter()
        .filter(|n| n.interactive || n.role.is_interactive_role())
        .collect();
    if interactive.is_empty() {
        return None;
    }
    let hit_band = band([24.0, bands.touch_floor, 48.0, 72.0, 120.0, 220.0]);
    let vp_area = vp.width * vp.height;
    let mut acc = min_outcome(
        interactive_gap_outcome(&interactive),
        thumb_energy_outcome(vp),
    );
    for n in &interactive {
        let dim = n.rect.w.min(n.rect.h);
        let thr = if dim < bands.touch_floor {
            bands.touch_floor
        } else {
            120.0
        };
        acc = min_outcome(
            acc,
            Some(cell(
                score_trapezoid(dim, hit_band),
                dim,
                thr,
                "Size touch targets within the comfortable mobile hit-target range.",
            )),
        );
        let ratio = (n.rect.w * n.rect.h) / vp_area;
        acc = min_outcome(
            acc,
            Some(cell(
                score_ramp_down(ratio, 0.06, 0.20, 0.40),
                ratio,
                0.20,
                "Resize oversized interactive targets so controls stay proportional to the viewport.",
            )),
        );
    }
    acc
}

fn hick_cta_outcome(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    let ctas: Vec<&SceneNode> = vp
        .nodes
        .iter()
        .filter(|n| n.primary_cta && n.rect.y < vp.height && n.rect.y + n.rect.h > 0.0)
        .collect();
    if ctas.len() < 3 {
        return None;
    }
    let area_sum: f64 = ctas.iter().map(|n| (n.rect.w * n.rect.h).max(0.0)).sum();
    let h_norm = if area_sum <= 0.0 {
        1.0
    } else {
        let h: f64 = ctas
            .iter()
            .map(|n| {
                let p = (n.rect.w * n.rect.h).max(0.0) / area_sum;
                if p > 0.0 { -p * p.ln() } else { 0.0 }
            })
            .sum();
        (h / (ctas.len() as f64).ln()).clamp(0.0, 1.0)
    };
    Some(cell(
        score_ramp_down(h_norm, 0.70, 0.92, 0.99),
        h_norm,
        0.92,
        "Consolidate competing above-the-fold primary CTAs to reduce decision entropy.",
    ))
}

fn destructive_gap_outcome(nodes: &[SceneNode]) -> Option<CellOutcome> {
    let mut min_gap: Option<f64> = None;
    for p in nodes.iter().filter(|n| n.primary_cta) {
        for d in nodes
            .iter()
            .filter(|n| n.destructive && p.id != n.id && p.z_index == n.z_index)
        {
            let g = edge_gap(p.rect, d.rect);
            min_gap = Some(min_gap.map_or(g, |cur| cur.min(g)));
        }
    }
    let gap = min_gap?;
    Some(cell(
        score_ramp_up(gap, 0.0, 12.0, 24.0),
        gap,
        12.0,
        "Separate destructive actions from primary CTAs by at least 12px.",
    ))
}

fn infer_primary_flow(vp: &ViewportSnapshot) -> Vec<FlowEdge> {
    if !vp.flows.is_empty() || vp.source == SceneSource::Screenshot {
        return Vec::new();
    }
    let last_input = vp.nodes.iter().rev().find(|n| n.role == NodeRole::Input);
    let first_cta = vp.nodes.iter().find(|n| n.primary_cta);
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
    let by_id: BTreeMap<&str, &SceneNode> = vp.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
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
        if let (Some(from), Some(to)) = (by_id.get(edge.from.as_str()), by_id.get(edge.to.as_str()))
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
                Some(cell(
                    score_trapezoid(id_bits, fitts_band),
                    id_bits,
                    thr,
                    "Shorten travel distance or enlarge the destination control along the user flow.",
                )),
            );
        }
    }
    acc
}

fn find_anchor_target<'a>(
    anchor: &SceneNode,
    nodes: &'a [SceneNode],
    by_id: &BTreeMap<&str, &'a SceneNode>,
) -> Option<&'a SceneNode> {
    if let Some(lid) = anchor.label_for.as_deref()
        && let Some(target) = by_id.get(lid)
        && target.id != anchor.id
    {
        return Some(*target);
    }
    if !matches!(anchor.role, NodeRole::Heading | NodeRole::Label) {
        return None;
    }
    nodes
        .iter()
        .filter(|t| {
            t.id != anchor.id
                && t.parent_id == anchor.parent_id
                && !matches!(t.role, NodeRole::Heading | NodeRole::Label)
                && !t.role.is_container()
                && t.rect.cy() >= anchor.rect.cy() - 2.0
        })
        .min_by(|a, b| {
            edge_gap(anchor.rect, a.rect)
                .total_cmp(&edge_gap(anchor.rect, b.rect))
                .then_with(|| {
                    center_distance(anchor.rect, a.rect)
                        .total_cmp(&center_distance(anchor.rect, b.rect))
                })
                .then_with(|| a.id.cmp(&b.id))
        })
}

fn typography_scale_outcome(nodes: &[SceneNode]) -> Option<CellOutcome> {
    let (mut all_sizes, mut body_sizes, mut h1_min) = (Vec::new(), Vec::new(), None::<f64>);
    for n in nodes
        .iter()
        .filter(|n| matches!(n.role, NodeRole::Text | NodeRole::Heading))
    {
        let Some(sz) = n.font_size_px.filter(|s| *s > 0.0) else {
            continue;
        };
        all_sizes.push(sz);
        if n.role == NodeRole::Text {
            body_sizes.push(sz);
        }
        if n.role == NodeRole::Heading && n.level == Some(1) {
            h1_min = Some(h1_min.map_or(sz, |cur| cur.min(sz)));
        }
    }
    if all_sizes.len() < 2 {
        return None;
    }
    let clusters = cluster_count(&mut all_sizes, 0.5);
    let body_median = if body_sizes.is_empty() {
        median_sorted(&mut all_sizes)
    } else {
        median_sorted(&mut body_sizes)
    };
    if let Some(h1) = h1_min
        && h1 <= body_median
    {
        return Some(cell(
            -1000,
            h1,
            body_median,
            "Increase H1 heading size above body text size to restore typographic hierarchy.",
        ));
    }
    let raw = score_ramp_down(clusters as f64, 5.0, 7.0, 10.0);
    Some(cell(
        if clusters >= 9 { raw } else { raw.max(0) },
        clusters as f64,
        8.0,
        "Consolidate typography sizes onto a restrained type scale with fewer than 9 steps.",
    ))
}

pub(super) fn eval_dsn020(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    let by_id: BTreeMap<&str, &SceneNode> = vp.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let rho_band = band([1.0, 1.45, 1.618, 4.5, 8.0, 14.0]);
    let mut acc = typography_scale_outcome(&vp.nodes);
    for anchor in &vp.nodes {
        let Some(target) = find_anchor_target(anchor, &vp.nodes, &by_id) else {
            continue;
        };
        let d_intra = edge_gap(anchor.rect, target.rect);
        let d_inter = vp
            .nodes
            .iter()
            .filter(|ext| {
                ext.id != anchor.id
                    && ext.id != target.id
                    && ext.parent_id.as_deref() != Some(target.id.as_str())
                    && ext.rect.is_visible()
                    && !ext.role.is_container()
            })
            .map(|ext| edge_gap(anchor.rect, ext.rect))
            .min_by(f64::total_cmp);
        if let Some(di) = d_inter {
            let rho = di / d_intra.max(1.0);
            let thr = if rho < rho_band.pass_lo {
                rho_band.pass_lo
            } else {
                rho_band.pass_hi
            };
            acc = min_outcome(
                acc,
                Some(cell(
                    score_trapezoid(rho, rho_band),
                    rho,
                    thr,
                    "Tighten label/heading proximity to its target relative to neighboring elements.",
                )),
            );
        }
    }
    acc
}

fn node_contrast_outcome(node: &SceneNode, bands: ProfileBands) -> Option<CellOutcome> {
    let parsed_pair = match (node.fg.as_deref(), node.bg.as_deref()) {
        (Some(fg_s), Some(bg_s)) => parse_color_expr(fg_s).zip(parse_color_expr(bg_s)),
        _ => None,
    };
    let harsh = parsed_pair.is_some_and(|(fg, bg)| {
        (is_pure_black(&fg) && is_pure_white(&bg)) || (is_pure_white(&fg) && is_pure_black(&bg))
    });
    let ratio = node
        .rendered_contrast
        .or_else(|| parsed_pair.and_then(|(fg, bg)| wcag_contrast_ratio(fg, bg)))?;
    let is_large = node.font_size_px.is_some_and(|s| s >= 24.0);
    let floor = if is_large {
        if bands.contrast_floor >= 7.0 {
            4.5
        } else {
            3.0
        }
    } else {
        bands.contrast_floor
    };
    let raw_score = score_ramp_up(ratio, 1.5, floor, (floor + 2.5).max(7.0));
    if harsh && raw_score > -250 {
        return Some(cell(
            -250,
            ratio,
            floor,
            "Soften harsh #000000/#ffffff pairs with tinted charcoal ink and off-white surfaces.",
        ));
    }
    Some(cell(
        raw_score,
        ratio,
        floor,
        "Raise foreground-to-background contrast to meet the active profile WCAG floor.",
    ))
}

pub(super) fn eval_dsn024(vp: &ViewportSnapshot, bands: ProfileBands) -> Option<CellOutcome> {
    let halo = |sigma: f64| {
        cell(
            score_ramp_down(sigma, 0.08, 0.18, 0.35),
            sigma,
            0.18,
            "Add a solid surface or scrim behind text over noisy backgrounds.",
        )
    };
    let mut acc = None;
    for node in &vp.nodes {
        acc = min_outcome(acc, node_contrast_outcome(node, bands));
        acc = min_outcome(acc, node.halo_luma_sigma.map(halo));
    }
    acc = min_outcome(
        acc,
        vp.pixel_stats.and_then(|p| p.halo_luma_sigma_max).map(halo),
    );
    if let Some(harsh_ratio) = vp.pixel_stats.and_then(|p| p.harsh_bw_ratio)
        && harsh_ratio > 0.35
        && acc.is_none_or(|o| o.score > -250)
    {
        acc = Some(cell(
            -250,
            harsh_ratio,
            0.35,
            "Reduce harsh pure black/white pixel dominance with softer surface and ink tokens.",
        ));
    }
    acc
}
