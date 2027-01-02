//! Geometry rules: DSN-015 (layout collision), DSN-021 (grid alignment),
//! DSN-023 (whitespace balance via X sweep-line), plus shared overlay-link helper.

#![forbid(unsafe_code)]

use super::fit::{
    CellOutcome, ClippedRect, ProfileBands, cell, cluster_count, edge_gap, intersection_area,
    node_ref, score_binary, score_ramp_down, score_trapezoid, union_area,
};
use super::scene::{NodeRole, SceneNode, ViewportSnapshot};
use std::collections::BTreeMap;

pub(super) fn is_overlay_link(node: &SceneNode, vp: &ViewportSnapshot) -> bool {
    if node.role != NodeRole::Link || node.is_sr_only() {
        return false;
    }
    if node.rect.w * node.rect.h <= 0.25 * (vp.width * vp.height) {
        return false;
    }
    let (nx0, ny0) = (node.rect.x - 1.0, node.rect.y - 1.0);
    let (nx1, ny1) = (
        node.rect.x + node.rect.w + 1.0,
        node.rect.y + node.rect.h + 1.0,
    );
    vp.nodes.iter().any(|o| {
        o.id != node.id
            && !o.is_sr_only()
            && !o.role.is_container()
            && o.rect.x >= nx0
            && o.rect.y >= ny0
            && o.rect.x + o.rect.w <= nx1
            && o.rect.y + o.rect.h <= ny1
    })
}

fn clipped_leaf_rects(vp: &ViewportSnapshot) -> Vec<ClippedRect> {
    vp.nodes
        .iter()
        .filter(|n| {
            !n.is_sr_only()
                && !is_overlay_link(n, vp)
                && n.rect.is_visible()
                && !n.role.is_container()
        })
        .filter_map(|n| {
            let x0 = n.rect.x.clamp(0.0, vp.width);
            let x1 = (n.rect.x + n.rect.w).clamp(0.0, vp.width);
            let y0 = n.rect.y.clamp(0.0, vp.height);
            let y1 = (n.rect.y + n.rect.h).clamp(0.0, vp.height);
            (x1 > x0 && y1 > y0).then_some(ClippedRect { x0, y0, x1, y1 })
        })
        .collect()
}

pub(super) fn above_the_fold_whitespace(vp: &ViewportSnapshot) -> Option<f64> {
    let rects = clipped_leaf_rects(vp);
    (!rects.is_empty()).then(|| (1.0 - union_area(&rects) / (vp.width * vp.height)).clamp(0.0, 1.0))
}

fn has_scrollable_x_ancestor(
    node: &SceneNode,
    by_id: &BTreeMap<&str, &SceneNode>,
    max_steps: usize,
) -> bool {
    let mut cur = node.parent_id.as_deref();
    for _ in 0..max_steps {
        let Some(pid) = cur else { return false };
        let Some(parent) = by_id.get(pid) else {
            return false;
        };
        if parent.scrollable_x {
            return true;
        }
        cur = parent.parent_id.as_deref();
    }
    false
}

fn push_ref(refs: &mut Vec<String>, r: String) {
    if refs.len() < 4 && !refs.contains(&r) {
        refs.push(r);
    }
}

fn overlap_eligible(n: &SceneNode, vp: &ViewportSnapshot) -> bool {
    !n.is_sr_only() && !n.decorative_overlap && !n.role.is_container() && !is_overlay_link(n, vp)
}

pub(super) fn backdrop_contains(media: &SceneNode, fg: &SceneNode) -> bool {
    let m_area = media.rect.w * media.rect.h;
    let fg_area = fg.rect.w * fg.rect.h;
    fg_area > 0.0
        && m_area >= 3.0 * fg_area
        && intersection_area(media.rect, fg.rect) >= 0.80 * fg_area
}

fn is_intentional_media_layer(a: &SceneNode, b: &SceneNode) -> bool {
    match (a.role == NodeRole::Media, b.role == NodeRole::Media) {
        (true, true) => backdrop_contains(a, b) || backdrop_contains(b, a),
        (true, false) => backdrop_contains(a, b),
        (false, true) => backdrop_contains(b, a),
        (false, false) => false,
    }
}

fn is_sibling_overlap(
    a: &SceneNode,
    b: &SceneNode,
    vp: &ViewportSnapshot,
    by_id: &BTreeMap<&str, &SceneNode>,
) -> bool {
    use super::evidence_model::is_valid_inline_prose;
    overlap_eligible(b, vp)
        && !(is_valid_inline_prose(a, by_id) && is_valid_inline_prose(b, by_id))
        && !is_intentional_media_layer(a, b)
        && a.parent_id == b.parent_id
        && a.z_index == b.z_index
        && intersection_area(a.rect, b.rect) > 1.0
}

fn find_sibling_overlaps(
    vp: &ViewportSnapshot,
    by_id: &BTreeMap<&str, &SceneNode>,
) -> (usize, Vec<String>) {
    let (mut count, mut refs) = (0usize, Vec::new());
    for (i, a) in vp.nodes.iter().enumerate() {
        if !overlap_eligible(a, vp) {
            continue;
        }
        for (j, b) in vp.nodes.iter().enumerate().skip(i + 1) {
            if is_sibling_overlap(a, b, vp, by_id) {
                count += 1;
                push_ref(&mut refs, node_ref(i, &a.id));
                push_ref(&mut refs, node_ref(j, &b.id));
            }
        }
    }
    (count, refs)
}

fn is_clipped(n: &SceneNode) -> bool {
    n.role.is_clip_role()
        && ((n.overflow_x && !n.scrollable_x) || (n.overflow_y && !n.scrollable_y))
}

fn collect_refs(nodes: &[SceneNode], pred: impl Fn(&SceneNode) -> bool) -> (usize, Vec<String>) {
    let (mut count, mut refs) = (0usize, Vec::new());
    for (idx, n) in nodes.iter().enumerate() {
        if !n.is_sr_only() && pred(n) {
            count += 1;
            push_ref(&mut refs, node_ref(idx, &n.id));
        }
    }
    (count, refs)
}

fn dsn015_summary(
    ov: (usize, Vec<String>),
    of: (usize, Vec<String>),
    cl: (usize, Vec<String>),
    fl: (usize, Vec<String>),
) -> (&'static str, Vec<String>, &'static str) {
    if ov.0 > 0 {
        return (
            "overlap",
            ov.1,
            "Eliminate unintended sibling overlap or adjust container layout and z-index layering.",
        );
    }
    if of.0 > 0 {
        return (
            "overflow",
            of.1,
            "Constrain horizontally overflowing elements within viewport width or wrap in a scrollable container.",
        );
    }
    if cl.0 > 0 {
        return (
            "clip",
            cl.1,
            "Allow text and button content to wrap or expand bounds to remove non-scrollable clipping.",
        );
    }
    if fl.0 > 0 {
        return (
            "below_fold",
            fl.1,
            "Move the primary H1 heading and primary CTA above the initial viewport fold.",
        );
    }
    ("layout_collision", Vec::new(), "Keep layout bounds clean.")
}

pub(super) fn eval_dsn015(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    if !vp.nodes.iter().any(|n| !n.is_sr_only()) {
        return None;
    }
    let by_id: BTreeMap<&str, &SceneNode> = vp.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let ov = find_sibling_overlaps(vp, &by_id);
    let of = collect_refs(&vp.nodes, |n| {
        n.rect.is_visible()
            && !n.clipped_by_ancestor
            && !has_scrollable_x_ancestor(n, &by_id, vp.nodes.len())
            && (n.rect.x < -1.0 || n.rect.x + n.rect.w > vp.width + 1.0)
    });
    let cl = collect_refs(&vp.nodes, is_clipped);
    let fl = collect_refs(&vp.nodes, |n| {
        ((n.role == NodeRole::Heading && n.level == Some(1)) || n.primary_cta)
            && n.rect.y >= vp.height
    });
    let defects = ov.0 + of.0 + cl.0 + fl.0;
    let (relation, refs, action) = dsn015_summary(ov, of, cl, fl);
    Some(cell(score_binary(defects), defects as f64, 0.0, relation, action).with_refs(refs))
}

pub(super) fn mean_rhythm_residual(vp: &ViewportSnapshot) -> Option<f64> {
    rhythm_residual_stats(vp).map(|(mean_res, _)| mean_res)
}

fn update_worst_rhythm(
    worst: &mut Option<(f64, Vec<String>)>,
    res: f64,
    a: (usize, &SceneNode),
    b: (usize, &SceneNode),
) {
    let (ra, rb) = (super::fit::id_ref(&a.1.id), super::fit::id_ref(&b.1.id));
    let (da, db) = (super::fit::ref_digest(&ra), super::fit::ref_digest(&rb));
    let pair = if da <= db { (da, db) } else { (db, da) };
    let replace = worst.as_ref().is_none_or(|(cur, refs)| {
        if res > *cur {
            return true;
        }
        if (res - *cur).abs() > f64::EPSILON || refs.len() != 2 {
            return false;
        }
        let (ca, cb) = (
            super::fit::ref_digest(&refs[0]),
            super::fit::ref_digest(&refs[1]),
        );
        pair < if ca <= cb { (ca, cb) } else { (cb, ca) }
    });
    if replace {
        *worst = Some((res, vec![node_ref(a.0, &a.1.id), node_ref(b.0, &b.1.id)]));
    }
}

fn rhythm_residual_stats(vp: &ViewportSnapshot) -> Option<(f64, Vec<String>)> {
    let visible: Vec<(usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_sr_only() && !is_overlay_link(n, vp) && n.rect.is_visible())
        .collect();
    let (mut sum, mut count) = (0.0, 0usize);
    let mut worst: Option<(f64, Vec<String>)> = None;
    for (pos, &(i, a)) in visible.iter().enumerate() {
        for &(j, b) in &visible[pos + 1..] {
            if a.parent_id != b.parent_id {
                continue;
            }
            let gap = edge_gap(a.rect, b.rect);
            if (1.0..=96.0).contains(&gap) {
                let res = (gap - (gap / 4.0).round() * 4.0).abs();
                sum += res;
                count += 1;
                update_worst_rhythm(&mut worst, res, (i, a), (j, b));
            }
        }
    }
    (count > 0).then(|| {
        (
            sum / count as f64,
            worst.map(|(_, r)| r).unwrap_or_default(),
        )
    })
}

fn rhythm_residual_outcome(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    let (mean_res, refs) = rhythm_residual_stats(vp)?;
    Some(
        cell(
            score_ramp_down(mean_res, 0.4, 1.2, 2.0),
            mean_res,
            1.2,
            "grid_rhythm",
            "Quantize sibling gaps to a consistent 4px spatial rhythm.",
        )
        .with_refs(refs),
    )
}

pub(super) fn alignment_complexity(vp: &ViewportSnapshot) -> Option<f64> {
    let leaves: Vec<&SceneNode> = vp
        .nodes
        .iter()
        .filter(|n| {
            !n.is_sr_only()
                && !is_overlay_link(n, vp)
                && n.rect.is_visible()
                && !n.role.is_container()
        })
        .collect();
    if leaves.len() < 3 {
        return None;
    }
    let mut xs: Vec<f64> = leaves
        .iter()
        .flat_map(|n| [n.rect.x, n.rect.x + n.rect.w])
        .collect();
    let mut ys: Vec<f64> = leaves
        .iter()
        .flat_map(|n| [n.rect.y, n.rect.y + n.rect.h])
        .collect();
    Some(
        (cluster_count(&mut xs, 2.0) + cluster_count(&mut ys, 2.0)) as f64
            / (4 * leaves.len()) as f64,
    )
}

pub(super) fn eval_dsn021(vp: &ViewportSnapshot, bands: ProfileBands) -> super::fit::DualOutcome {
    let mut out = super::fit::DualOutcome::default();
    let Some(c_align) = alignment_complexity(vp) else {
        return out;
    };
    let track = cell(
        score_ramp_down(c_align, 0.45, bands.align_pass, bands.align_fail),
        c_align,
        bands.align_pass,
        "track_alignment",
        "Snap sibling edges onto fewer shared vertical and horizontal alignment tracks.",
    );
    let wrap = |o: CellOutcome| {
        if bands.statistical_conformity {
            o.mark_soft()
        } else {
            o
        }
    };
    out.push(Some(wrap(track)));
    out.push(rhythm_residual_outcome(vp).map(wrap));
    out
}

fn optical_centroid_x(vp: &ViewportSnapshot, rects: &[ClippedRect]) -> Option<f64> {
    if let Some(cx) = vp.pixel_stats.and_then(|p| p.centroid_x) {
        return Some(cx);
    }
    let (mut weight_sum, mut moment_x) = (0.0, 0.0);
    for r in rects {
        let a = (r.x1 - r.x0) * (r.y1 - r.y0);
        weight_sum += a;
        moment_x += a * (r.x0 + r.x1) * 0.5;
    }
    (weight_sum > 0.0).then_some((moment_x / weight_sum) / vp.width)
}

pub(super) fn centroid_drift_x(vp: &ViewportSnapshot) -> Option<f64> {
    let rects = clipped_leaf_rects(vp);
    optical_centroid_x(vp, &rects).map(|cx| (cx - 0.5).abs())
}

pub(super) fn eval_dsn023(vp: &ViewportSnapshot, bands: ProfileBands) -> super::fit::DualOutcome {
    let mut out = super::fit::DualOutcome::default();
    let rects = clipped_leaf_rects(vp);
    if rects.is_empty() && vp.pixel_stats.is_none() {
        return out;
    }
    let wrap = |o: CellOutcome| {
        if bands.statistical_conformity {
            o.mark_soft()
        } else {
            o
        }
    };
    if !rects.is_empty() {
        let ws = (1.0 - union_area(&rects) / (vp.width * vp.height)).clamp(0.0, 1.0);
        let thr = if ws < bands.whitespace.pass_lo {
            bands.whitespace.pass_lo
        } else {
            bands.whitespace.pass_hi
        };
        out.push(Some(wrap(cell(
            score_trapezoid(ws, bands.whitespace),
            ws,
            thr,
            "whitespace",
            "Rebalance above-the-fold element density to match the target profile whitespace band.",
        ))));
    }
    if let Some(cx) = optical_centroid_x(vp, &rects) {
        let drift = (cx - 0.5).abs();
        out.push(Some(wrap(cell(
            score_ramp_down(drift, 0.08, bands.balance_pass, 0.35),
            drift,
            bands.balance_pass,
            "centroid_drift",
            "Rebalance left and right visual weight to keep the optical centroid centered.",
        ))));
    }
    if let Some(clutter) = vp.pixel_stats.and_then(|p| p.clutter_tile_ratio) {
        out.push(Some(wrap(cell(
            score_ramp_down(clutter, 0.45, 0.65, 0.85),
            clutter,
            0.65,
            "pixel_clutter",
            "Reduce visual clutter density across high-energy screen tiles.",
        ))));
    }
    out
}
