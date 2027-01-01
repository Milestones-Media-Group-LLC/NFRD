//! Perception and contrast rules: DSN-020 (gestalt proximity and typography scale)
//! and DSN-024 (rendered contrast, anti-halation aesthetic override, and halo noise).

#![forbid(unsafe_code)]

use super::super::color::{is_pure_black, is_pure_white, parse_color_expr, wcag_contrast_ratio};
use super::fit::{
    CellOutcome, ProfileBands, band, cell, center_distance, cluster_count, edge_gap, median_sorted,
    min_outcome, node_ref, score_ramp_down, score_ramp_up, score_trapezoid,
};
use super::geometry::is_overlay_link;
use super::scene::{NodeRole, SceneNode, ViewportSnapshot};
use std::collections::BTreeMap;

fn find_anchor_target<'a>(
    anchor: &SceneNode,
    vp: &'a ViewportSnapshot,
    by_id: &BTreeMap<&str, (usize, &'a SceneNode)>,
) -> Option<(usize, &'a SceneNode)> {
    if let Some(lid) = anchor.label_for.as_deref()
        && let Some(&(idx, target)) = by_id.get(lid)
        && target.id != anchor.id
        && !target.is_sr_only()
    {
        return Some((idx, target));
    }
    if !matches!(anchor.role, NodeRole::Heading | NodeRole::Label) {
        return None;
    }
    vp.nodes
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            t.id != anchor.id
                && !t.is_sr_only()
                && !is_overlay_link(t, vp)
                && t.parent_id == anchor.parent_id
                && !matches!(t.role, NodeRole::Heading | NodeRole::Label)
                && !t.role.is_container()
                && t.rect.cy() >= anchor.rect.cy() - 2.0
        })
        .min_by(|(_, a), (_, b)| {
            edge_gap(anchor.rect, a.rect)
                .total_cmp(&edge_gap(anchor.rect, b.rect))
                .then_with(|| {
                    center_distance(anchor.rect, a.rect)
                        .total_cmp(&center_distance(anchor.rect, b.rect))
                })
                .then_with(|| a.id.cmp(&b.id))
        })
}

fn collect_type_sizes(nodes: &[SceneNode]) -> (Vec<f64>, Vec<f64>, Option<(f64, String)>) {
    let (mut all_sizes, mut body_sizes) = (Vec::new(), Vec::new());
    let mut h1_min: Option<(f64, String)> = None;
    for (idx, n) in nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && matches!(n.role, NodeRole::Text | NodeRole::Heading))
    {
        let Some(sz) = n.font_size_px.filter(|s| *s > 0.0) else {
            continue;
        };
        all_sizes.push(sz);
        if n.role == NodeRole::Text {
            body_sizes.push(sz);
        }
        if n.role == NodeRole::Heading
            && n.level == Some(1)
            && h1_min.as_ref().is_none_or(|(cur, _)| sz < *cur)
        {
            h1_min = Some((sz, node_ref(idx, &n.id)));
        }
    }
    (all_sizes, body_sizes, h1_min)
}

fn typography_scale_outcome(nodes: &[SceneNode]) -> Option<CellOutcome> {
    let (mut all_sizes, mut body_sizes, h1_min) = collect_type_sizes(nodes);
    if all_sizes.len() < 2 {
        return None;
    }
    let clusters = cluster_count(&mut all_sizes, 0.5);
    let body_median = if body_sizes.is_empty() {
        median_sorted(&mut all_sizes)
    } else {
        median_sorted(&mut body_sizes)
    };
    if let Some((h1, href)) = h1_min
        && h1 <= body_median
    {
        return Some(
            cell(
                -1000,
                h1,
                body_median,
                "type_hierarchy",
                "Increase H1 heading size above body text size to restore typographic hierarchy.",
            )
            .with_refs(vec![href]),
        );
    }
    let raw = score_ramp_down(clusters as f64, 5.0, 7.0, 10.0);
    Some(cell(
        if clusters >= 9 { raw } else { raw.max(0) },
        clusters as f64,
        8.0,
        "type_scale",
        "Consolidate typography sizes onto a restrained type scale with fewer than 9 steps.",
    ))
}

fn nearest_external(
    anchor: &SceneNode,
    target: &SceneNode,
    vp: &ViewportSnapshot,
) -> Option<(usize, String, f64)> {
    vp.nodes
        .iter()
        .enumerate()
        .filter(|(_, ext)| {
            ext.id != anchor.id
                && ext.id != target.id
                && !ext.is_sr_only()
                && !is_overlay_link(ext, vp)
                && ext.parent_id.as_deref() != Some(target.id.as_str())
                && ext.rect.is_visible()
                && !ext.role.is_container()
        })
        .map(|(i, ext)| (i, node_ref(i, &ext.id), edge_gap(anchor.rect, ext.rect)))
        .min_by(|a, b| a.2.total_cmp(&b.2))
}

pub(super) fn eval_dsn020(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    let by_id: BTreeMap<&str, (usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), (i, n)))
        .collect();
    let rho_band = band([1.0, 1.45, 1.618, 4.5, 8.0, 14.0]);
    let mut acc = typography_scale_outcome(&vp.nodes);
    for (a_idx, anchor) in vp.nodes.iter().enumerate().filter(|(_, n)| !n.is_sr_only()) {
        let Some((t_idx, target)) = find_anchor_target(anchor, vp, &by_id) else {
            continue;
        };
        let d_intra = edge_gap(anchor.rect, target.rect);
        if let Some((_, ext_ref, di)) = nearest_external(anchor, target, vp) {
            let rho = di / d_intra.max(1.0);
            let thr = if rho < rho_band.pass_lo {
                rho_band.pass_lo
            } else {
                rho_band.pass_hi
            };
            let refs = vec![
                node_ref(a_idx, &anchor.id),
                node_ref(t_idx, &target.id),
                ext_ref,
            ];
            acc = min_outcome(
                acc,
                Some(
                    cell(
                        score_trapezoid(rho, rho_band),
                        rho,
                        thr,
                        "proximity",
                        "Tighten label/heading proximity to its target relative to neighboring elements.",
                    )
                    .with_refs(refs),
                ),
            );
        }
    }
    acc
}

fn node_contrast_floor(node: &SceneNode, bands: ProfileBands) -> f64 {
    if node.non_text {
        return if bands.contrast_floor >= 7.0 {
            4.5
        } else {
            3.0
        };
    }
    let is_large = node.font_size_px.is_some_and(|s| s >= 24.0);
    if is_large {
        if bands.contrast_floor >= 7.0 {
            4.5
        } else {
            3.0
        }
    } else {
        bands.contrast_floor
    }
}

fn node_contrast_outcome(idx: usize, node: &SceneNode, bands: ProfileBands) -> Option<CellOutcome> {
    let parsed_pair = match (node.fg.as_deref(), node.bg.as_deref()) {
        (Some(fg_s), Some(bg_s)) => parse_color_expr(fg_s).zip(parse_color_expr(bg_s)),
        _ => None,
    };
    let harsh = !node.non_text
        && bands.anti_halation
        && parsed_pair.is_some_and(|(fg, bg)| {
            (is_pure_black(&fg) && is_pure_white(&bg)) || (is_pure_white(&fg) && is_pure_black(&bg))
        });
    let ratio = node
        .rendered_contrast
        .or_else(|| parsed_pair.and_then(|(fg, bg)| wcag_contrast_ratio(fg, bg)))?;
    let floor = node_contrast_floor(node, bands);
    let raw_score = score_ramp_up(ratio, 1.5, floor, (floor + 2.5).max(7.0));
    let nref = vec![node_ref(idx, &node.id)];
    if harsh && raw_score > -250 {
        return Some(
            cell(
                -250,
                ratio,
                floor,
                "anti_halation",
                "Soften harsh #000000/#ffffff pairs with tinted charcoal ink and off-white surfaces.",
            )
            .with_refs(nref)
            .mark_soft(),
        );
    }
    Some(
        cell(
            raw_score,
            ratio,
            floor,
            "contrast",
            "Raise foreground-to-background contrast to meet the active profile WCAG floor.",
        )
        .with_refs(nref),
    )
}

pub(super) fn eval_dsn024(vp: &ViewportSnapshot, bands: ProfileBands) -> Option<CellOutcome> {
    let halo = |sigma: f64, refs: Vec<String>| {
        cell(
            score_ramp_down(sigma, 0.08, 0.18, 0.35),
            sigma,
            0.18,
            "halo_noise",
            "Add a solid surface or scrim behind text over noisy backgrounds.",
        )
        .with_refs(refs)
    };
    let mut acc = None;
    for (idx, node) in vp.nodes.iter().enumerate() {
        if node.is_sr_only() || node.role.is_container() || node.role == NodeRole::Media {
            continue;
        }
        acc = min_outcome(acc, node_contrast_outcome(idx, node, bands));
        if let Some(sigma) = node.halo_luma_sigma {
            acc = min_outcome(acc, Some(halo(sigma, vec![node_ref(idx, &node.id)])));
        }
    }
    acc = min_outcome(
        acc,
        vp.pixel_stats
            .and_then(|p| p.halo_luma_sigma_max)
            .map(|s| halo(s, Vec::new())),
    );
    if bands.anti_halation
        && let Some(harsh_ratio) = vp.pixel_stats.and_then(|p| p.harsh_bw_ratio)
        && harsh_ratio > 0.35
        && acc.as_ref().is_none_or(|o| o.score > -250)
    {
        acc = Some(
            cell(
                -250,
                harsh_ratio,
                0.35,
                "anti_halation",
                "Reduce harsh pure black/white pixel dominance with softer surface and ink tokens.",
            )
            .mark_soft(),
        );
    }
    acc
}
