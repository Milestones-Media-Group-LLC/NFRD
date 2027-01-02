//! Perception and contrast rules: DSN-020 (one-sided gestalt proximity, detached-anchor
//! guard, and role-aware typography scale) and DSN-024 (rendered contrast, anti-halation
//! aesthetic override, and halo noise).

#![forbid(unsafe_code)]

use super::super::color::{is_pure_black, is_pure_white, parse_color_expr, wcag_contrast_ratio};
use super::fit::{
    CellOutcome, ProfileBands, cell, center_distance, edge_gap, median_sorted, node_ref,
    score_ramp_down, score_ramp_up,
};
use super::geometry::{backdrop_contains, is_overlay_link};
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

fn cluster_reps(entries: &mut [(f64, String)], tol: f64) -> (usize, Vec<String>) {
    if entries.is_empty() {
        return (0, Vec::new());
    }
    entries.sort_by(|a, b| {
        a.0.total_cmp(&b.0)
            .then_with(|| super::fit::ref_digest(&a.1).cmp(super::fit::ref_digest(&b.1)))
    });
    let mut count = 1usize;
    let mut anchor = entries[0].0;
    let mut reps = vec![entries[0].1.clone()];
    for (sz, nref) in &entries[1..] {
        if *sz - anchor > tol {
            count += 1;
            anchor = *sz;
            if reps.len() < 4 {
                reps.push(nref.clone());
            }
        }
    }
    (count, reps)
}

#[derive(Default)]
struct TypeBuckets {
    headings: Vec<(f64, String)>,
    body_text: Vec<(f64, String)>,
    body_only: Vec<f64>,
    h1_min: Option<(f64, String)>,
    sized_ht: usize,
}

fn collect_type_buckets(nodes: &[SceneNode]) -> TypeBuckets {
    let mut b = TypeBuckets::default();
    for (idx, n) in nodes.iter().enumerate().filter(|(_, n)| !n.is_sr_only()) {
        let Some(sz) = n.font_size_px.filter(|s| *s > 0.0) else {
            continue;
        };
        let nref = node_ref(idx, &n.id);
        match n.role {
            NodeRole::Heading => {
                b.sized_ht += 1;
                let better_h1 = b.h1_min.as_ref().is_none_or(|(c, cr)| {
                    sz < *c
                        || ((sz - *c).abs() <= f64::EPSILON
                            && super::fit::ref_digest(&nref) < super::fit::ref_digest(cr))
                });
                if n.level == Some(1) && better_h1 {
                    b.h1_min = Some((sz, nref.clone()));
                }
                b.headings.push((sz, nref));
            }
            NodeRole::Text => {
                b.sized_ht += 1;
                b.body_only.push(sz);
                b.body_text.push((sz, nref));
            }
            NodeRole::Label => b.body_text.push((sz, nref)),
            _ => {}
        }
    }
    b
}

pub(super) fn max_type_clusters(nodes: &[SceneNode]) -> Option<f64> {
    let mut b = collect_type_buckets(nodes);
    if b.sized_ht < 2 {
        return None;
    }
    let (h_cnt, _) = cluster_reps(&mut b.headings, 1.0);
    let (t_cnt, _) = cluster_reps(&mut b.body_text, 1.0);
    Some(h_cnt.max(t_cnt) as f64)
}

fn typography_scale_outcome(nodes: &[SceneNode], type_scale_max: u8) -> Option<CellOutcome> {
    let mut b = collect_type_buckets(nodes);
    if b.sized_ht < 2 {
        return None;
    }
    let body_median = if b.body_only.is_empty() {
        let mut all: Vec<f64> = b
            .headings
            .iter()
            .chain(&b.body_text)
            .map(|(sz, _)| *sz)
            .collect();
        median_sorted(&mut all)
    } else {
        median_sorted(&mut b.body_only)
    };
    if let Some((h1, href)) = b.h1_min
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
    let (h_cnt, h_refs) = cluster_reps(&mut b.headings, 1.0);
    let (t_cnt, t_refs) = cluster_reps(&mut b.body_text, 1.0);
    let (worst_clusters, worst_refs) = if h_cnt > t_cnt {
        (h_cnt, h_refs)
    } else {
        (t_cnt, t_refs)
    };
    let cap = type_scale_max.max(2);
    let max_steps = f64::from(cap);
    let ideal = (max_steps - 2.0).max(2.0);
    let raw = score_ramp_down(worst_clusters as f64, ideal, max_steps, max_steps + 3.0);
    Some(
        cell(
            if worst_clusters > usize::from(cap) {
                raw
            } else {
                raw.max(0)
            },
            worst_clusters as f64,
            max_steps,
            "type_scale",
            "Consolidate typography sizes within each role onto a restrained type scale.",
        )
        .with_refs(worst_refs)
        .mark_soft(),
    )
}

fn is_external_candidate(ext: &SceneNode, anchor: &SceneNode, target: &SceneNode) -> bool {
    ext.id != anchor.id
        && ext.id != target.id
        && !ext.is_sr_only()
        && !ext.decorative_overlap
        && !ext.role.is_container()
        && ext.rect.is_visible()
}

fn is_local_external(
    anchor: &SceneNode,
    target: &SceneNode,
    ext: &SceneNode,
    vp: &ViewportSnapshot,
) -> bool {
    is_external_candidate(ext, anchor, target)
        && !is_overlay_link(ext, vp)
        && !(ext.role == NodeRole::Media && backdrop_contains(ext, anchor))
        && ext.parent_id.as_deref() != Some(target.id.as_str())
        && (ext.rect.cy() - anchor.rect.cy()).abs() <= vp.height
}

fn nearest_external(
    anchor: &SceneNode,
    target: &SceneNode,
    vp: &ViewportSnapshot,
) -> Option<(usize, String, f64)> {
    vp.nodes
        .iter()
        .enumerate()
        .filter(|(_, ext)| is_local_external(anchor, target, ext, vp))
        .map(|(i, ext)| (i, node_ref(i, &ext.id), edge_gap(anchor.rect, ext.rect)))
        .min_by(|a, b| {
            a.2.total_cmp(&b.2)
                .then_with(|| super::fit::ref_digest(&a.1).cmp(super::fit::ref_digest(&b.1)))
        })
}

pub(super) fn eval_dsn020(vp: &ViewportSnapshot, bands: ProfileBands) -> super::fit::DualOutcome {
    let by_id: BTreeMap<&str, (usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), (i, n)))
        .collect();
    let mut out = super::fit::DualOutcome::default();
    out.push(typography_scale_outcome(&vp.nodes, bands.type_scale_max));
    for (a_idx, anchor) in vp.nodes.iter().enumerate().filter(|(_, n)| !n.is_sr_only()) {
        let Some((t_idx, target)) = find_anchor_target(anchor, vp, &by_id) else {
            continue;
        };
        let (a_ref, t_ref) = (node_ref(a_idx, &anchor.id), node_ref(t_idx, &target.id));
        let d_intra = edge_gap(anchor.rect, target.rect);
        if d_intra > 56.0 {
            let o = cell(
                score_ramp_down(d_intra, 32.0, 56.0, 96.0),
                d_intra,
                56.0,
                "anchor_detached",
                "Move detached label or heading closer to its target element.",
            )
            .with_refs(vec![a_ref.clone(), t_ref.clone()]);
            out.push(Some(if bands.statistical_conformity {
                o.mark_soft()
            } else {
                o
            }));
        }
        if let Some((_, ext_ref, di)) = nearest_external(anchor, target, vp) {
            let rho = di / d_intra.max(1.0);
            let o = cell(
                score_ramp_up(rho, 1.0, 1.45, 2.2),
                rho,
                1.45,
                "proximity",
                "Tighten label/heading proximity to its target relative to neighboring elements.",
            )
            .with_refs(vec![a_ref, t_ref, ext_ref]);
            out.push(Some(if bands.statistical_conformity {
                o.mark_soft()
            } else {
                o
            }));
        }
    }
    out
}

fn node_contrast_floor(node: &SceneNode, bands: ProfileBands) -> f64 {
    let large = node.non_text || node.font_size_px.is_some_and(|s| s >= 24.0);
    match (large, bands.contrast_floor >= 7.0) {
        (true, true) => 4.5,
        (true, false) => 3.0,
        (false, _) => bands.contrast_floor,
    }
}

fn is_harsh_pair(
    node: &SceneNode,
    bands: ProfileBands,
    pair: Option<(
        super::super::color::ColorRepr,
        super::super::color::ColorRepr,
    )>,
) -> bool {
    !node.non_text
        && bands.anti_halation
        && pair.is_some_and(|(f, b)| {
            (is_pure_black(&f) && is_pure_white(&b)) || (is_pure_white(&f) && is_pure_black(&b))
        })
}

fn is_translucent_bg(node: &SceneNode, b: &super::super::color::ColorRepr) -> bool {
    b.alpha < 0.95 || (node.bg_kind == Some(super::scene::BgKind::Translucent) && b.alpha < 0.999)
}

fn node_contrast_outcome(
    idx: usize,
    node: &SceneNode,
    bands: ProfileBands,
    src: super::scene::SceneSource,
) -> Option<CellOutcome> {
    use super::confidence::{
        ContrastCtx, eval_css_with_pixel, eval_pixel_only, eval_rendered, eval_translucent,
    };
    let pair = node
        .fg
        .as_deref()
        .zip(node.bg.as_deref())
        .and_then(|(f, b)| parse_color_expr(f).zip(parse_color_expr(b)));
    let ctx = ContrastCtx {
        floor: node_contrast_floor(node, bands),
        harsh: is_harsh_pair(node, bands, pair),
        src,
        halo: node.halo_luma_sigma.unwrap_or(0.0),
        refs: vec![node_ref(idx, &node.id)],
    };
    if let Some(r) = node.rendered_contrast {
        return Some(eval_rendered(
            r,
            pair.and_then(|(f, b)| wcag_contrast_ratio(f, b)),
            node,
            ctx,
        ));
    }
    if let Some((f, b)) = pair {
        return if is_translucent_bg(node, &b) {
            eval_translucent(f, b, node, ctx)
        } else {
            eval_css_with_pixel((f, b), node, ctx)
        };
    }
    node.pixel_contrast.map(|pr| eval_pixel_only(node, pr, ctx))
}

fn push_harsh_ratio(out: &mut super::fit::DualOutcome, vp: &ViewportSnapshot, bands: ProfileBands) {
    if bands.anti_halation
        && let Some(harsh_ratio) = vp.pixel_stats.and_then(|p| p.harsh_bw_ratio)
        && harsh_ratio > 0.35
    {
        out.push(Some(
            cell(
                -250,
                harsh_ratio,
                0.35,
                "anti_halation",
                "Reduce harsh pure black/white pixel dominance with softer surface and ink tokens.",
            )
            .mark_soft(),
        ));
    }
}

fn record_node_halo(
    idx: usize,
    node: &SceneNode,
    node_uncertain: bool,
    out: &mut super::fit::DualOutcome,
    tally: &mut super::measurement_vp::ContrastTally,
) -> bool {
    let Some(sigma) = node.halo_luma_sigma else {
        return false;
    };
    let raw_h = score_ramp_down(sigma, 0.08, 0.18, 0.35);
    let soft = node.animated || (node_uncertain && raw_h > -500);
    tally.record_halo(false, !soft && raw_h < 0);
    out.push(Some(super::confidence::halo_outcome(
        sigma,
        vec![node_ref(idx, &node.id)],
        soft,
    )));
    true
}

pub(super) fn eval_dsn024_with_evidence(
    vp: &ViewportSnapshot,
    bands: ProfileBands,
) -> (super::fit::DualOutcome, super::measurement::RuleMeasurement) {
    let (mut out, mut tally, mut any_node_halo) = (
        super::fit::DualOutcome::default(),
        super::measurement_vp::ContrastTally::default(),
        false,
    );
    let eff_src = if super::pixel_gate::has_verified_pixels(vp) {
        vp.source
    } else {
        super::scene::SceneSource::Dom
    };
    for (idx, node) in vp.nodes.iter().enumerate() {
        if node.is_sr_only() || !node.role.is_contrast_role() {
            continue;
        }
        let co = node_contrast_outcome(idx, node, bands, eff_src);
        tally.record_node(vp, node, co.as_ref());
        let node_uncertain = co.as_ref().is_some_and(|o| o.soft_override && o.score < 0);
        out.push(co);
        any_node_halo |= record_node_halo(idx, node, node_uncertain, &mut out, &mut tally);
    }
    if !any_node_halo && let Some(s) = vp.pixel_stats.and_then(|p| p.halo_luma_sigma_max) {
        let h = super::confidence::halo_outcome(s, Vec::new(), false);
        tally.record_halo(true, h.score < 0);
        out.push(Some(h));
    }
    push_harsh_ratio(&mut out, vp, bands);
    (out, tally.finalize())
}
