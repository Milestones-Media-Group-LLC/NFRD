//! Geometry and cross-viewport rules: DSN-015 (layout collision), DSN-021 (grid alignment),
//! DSN-023 (whitespace balance via X sweep-line), and DSN-026 (viewport continuity).

#![forbid(unsafe_code)]

use super::fit::{
    CellOutcome, ClippedRect, ProfileBands, cell, cluster_count, edge_gap, intersection_area,
    min_outcome, score_binary, score_ramp_down, score_ramp_up, score_trapezoid, union_area,
};
use super::scene::{NodeRole, SceneNode, ViewportSnapshot, ViewportTier};
use std::collections::BTreeMap;

fn clipped_leaf_rects(vp: &ViewportSnapshot) -> Vec<ClippedRect> {
    vp.nodes
        .iter()
        .filter(|n| n.rect.is_visible() && !n.role.is_container())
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

fn count_sibling_overlaps(nodes: &[SceneNode]) -> usize {
    let mut overlaps = 0usize;
    for (i, a) in nodes.iter().enumerate() {
        if a.decorative_overlap || a.role.is_container() {
            continue;
        }
        for b in &nodes[i + 1..] {
            let valid = !b.decorative_overlap && !b.role.is_container();
            if valid
                && a.parent_id == b.parent_id
                && a.z_index == b.z_index
                && intersection_area(a.rect, b.rect) > 1.0
            {
                overlaps += 1;
            }
        }
    }
    overlaps
}

fn is_clipped(n: &SceneNode) -> bool {
    n.role.is_clip_role()
        && ((n.overflow_x && !n.scrollable_x) || (n.overflow_y && !n.scrollable_y))
}

fn dsn015_action(overlaps: usize, overflows: usize, clips: usize) -> &'static str {
    match (overlaps > 0, overflows > 0, clips > 0) {
        (true, _, _) => {
            "Eliminate unintended sibling overlap or adjust container layout and z-index layering."
        }
        (_, true, _) => {
            "Constrain horizontally overflowing elements within viewport width or wrap in a scrollable container."
        }
        (_, _, true) => {
            "Allow text and button content to wrap or expand bounds to remove non-scrollable clipping."
        }
        _ => "Move the primary H1 heading and primary CTA above the initial viewport fold.",
    }
}

pub(super) fn eval_dsn015(vp: &ViewportSnapshot) -> Option<CellOutcome> {
    if vp.nodes.is_empty() {
        return None;
    }
    let by_id: BTreeMap<&str, &SceneNode> = vp.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let overlaps = count_sibling_overlaps(&vp.nodes);
    let overflows = vp
        .nodes
        .iter()
        .filter(|n| {
            n.rect.is_visible()
                && !has_scrollable_x_ancestor(n, &by_id, vp.nodes.len())
                && (n.rect.x < -1.0 || n.rect.x + n.rect.w > vp.width + 1.0)
        })
        .count();
    let clips = vp.nodes.iter().filter(|n| is_clipped(n)).count();
    let fold = vp
        .nodes
        .iter()
        .filter(|n| {
            ((n.role == NodeRole::Heading && n.level == Some(1)) || n.primary_cta)
                && n.rect.y >= vp.height
        })
        .count();
    let defects = overlaps + overflows + clips + fold;
    let action = dsn015_action(overlaps, overflows, clips);
    Some(cell(score_binary(defects), defects as f64, 0.0, action))
}

fn rhythm_residual_outcome(nodes: &[SceneNode]) -> Option<CellOutcome> {
    let visible: Vec<&SceneNode> = nodes.iter().filter(|n| n.rect.is_visible()).collect();
    let (mut sum, mut count) = (0.0, 0usize);
    for (i, a) in visible.iter().enumerate() {
        for b in &visible[i + 1..] {
            if a.parent_id != b.parent_id {
                continue;
            }
            let gap = edge_gap(a.rect, b.rect);
            if (1.0..=96.0).contains(&gap) {
                sum += (gap - (gap / 4.0).round() * 4.0).abs();
                count += 1;
            }
        }
    }
    if count == 0 {
        return None;
    }
    let mean_res = sum / count as f64;
    Some(cell(
        score_ramp_down(mean_res, 0.4, 1.2, 2.0),
        mean_res,
        1.2,
        "Quantize sibling gaps to a consistent 4px spatial rhythm.",
    ))
}

pub(super) fn alignment_complexity(vp: &ViewportSnapshot) -> Option<f64> {
    let leaves: Vec<&SceneNode> = vp
        .nodes
        .iter()
        .filter(|n| n.rect.is_visible() && !n.role.is_container())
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

pub(super) fn eval_dsn021(vp: &ViewportSnapshot, bands: ProfileBands) -> Option<CellOutcome> {
    let c_align = alignment_complexity(vp)?;
    let track = cell(
        score_ramp_down(c_align, 0.45, bands.align_pass, bands.align_fail),
        c_align,
        bands.align_pass,
        "Snap sibling edges onto fewer shared vertical and horizontal alignment tracks.",
    );
    min_outcome(Some(track), rhythm_residual_outcome(&vp.nodes))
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

pub(super) fn eval_dsn023(vp: &ViewportSnapshot, bands: ProfileBands) -> Option<CellOutcome> {
    let rects = clipped_leaf_rects(vp);
    if rects.is_empty() && vp.pixel_stats.is_none() {
        return None;
    }
    let mut acc = None;
    if !rects.is_empty() {
        let ws = (1.0 - union_area(&rects) / (vp.width * vp.height)).clamp(0.0, 1.0);
        let thr = if ws < bands.whitespace.pass_lo {
            bands.whitespace.pass_lo
        } else {
            bands.whitespace.pass_hi
        };
        acc = min_outcome(
            acc,
            Some(cell(
                score_trapezoid(ws, bands.whitespace),
                ws,
                thr,
                "Rebalance above-the-fold element density to match the target profile whitespace band.",
            )),
        );
    }
    if let Some(cx) = optical_centroid_x(vp, &rects) {
        let drift = (cx - 0.5).abs();
        acc = min_outcome(
            acc,
            Some(cell(
                score_ramp_down(drift, 0.08, bands.balance_pass, 0.35),
                drift,
                bands.balance_pass,
                "Rebalance left and right visual weight to keep the optical centroid centered.",
            )),
        );
    }
    if let Some(clutter) = vp.pixel_stats.and_then(|p| p.clutter_tile_ratio) {
        acc = min_outcome(
            acc,
            Some(cell(
                score_ramp_down(clutter, 0.45, 0.65, 0.85),
                clutter,
                0.65,
                "Reduce visual clutter density across high-energy screen tiles.",
            )),
        );
    }
    acc
}

fn node_order_cmp(a: &SceneNode, b: &SceneNode) -> std::cmp::Ordering {
    let (ry_a, ry_b) = (
        (a.rect.y / 8.0).round() as i64,
        (b.rect.y / 8.0).round() as i64,
    );
    ry_a.cmp(&ry_b)
        .then_with(|| a.rect.x.total_cmp(&b.rect.x))
        .then_with(|| a.id.cmp(&b.id))
}

fn kendall_tau_pair(va: &ViewportSnapshot, vb: &ViewportSnapshot) -> Option<f64> {
    let map_b: BTreeMap<&str, &SceneNode> = vb
        .nodes
        .iter()
        .filter(|n| n.role.is_flow_order_role())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let mut matched: Vec<(&SceneNode, &SceneNode)> = va
        .nodes
        .iter()
        .filter(|n| n.role.is_flow_order_role())
        .filter_map(|a| map_b.get(a.id.as_str()).map(|b| (a, *b)))
        .collect();
    if matched.len() < 3 {
        return None;
    }
    matched.sort_by(|(a1, _), (a2, _)| node_order_cmp(a1, a2));
    let mut ranked: Vec<(usize, &SceneNode)> = matched
        .iter()
        .enumerate()
        .map(|(r, (_, b))| (r, *b))
        .collect();
    ranked.sort_by(|(_, b1), (_, b2)| node_order_cmp(b1, b2));
    let (mut conc, mut disc) = (0i64, 0i64);
    for (i, (ra, _)) in ranked.iter().enumerate() {
        for (rb, _) in &ranked[i + 1..] {
            if ra < rb {
                conc += 1;
            } else if ra > rb {
                disc += 1;
            }
        }
    }
    Some((conc - disc) as f64 / (ranked.len() * (ranked.len() - 1) / 2) as f64)
}

fn visible_media(vp: &ViewportSnapshot) -> impl Iterator<Item = &SceneNode> {
    vp.nodes
        .iter()
        .filter(|n| n.role == NodeRole::Media && n.rect.is_visible())
}

fn push_drift(max_drift: &mut Option<f64>, d: f64) {
    if d.is_finite() {
        *max_drift = Some(max_drift.map_or(d, |cur| cur.max(d)));
    }
}

fn pair_media_drift(va: &ViewportSnapshot, vb: &ViewportSnapshot, out: &mut Option<f64>) {
    let map_b: BTreeMap<&str, &SceneNode> = visible_media(vb).map(|n| (n.id.as_str(), n)).collect();
    for a in visible_media(va) {
        if let Some(b) = map_b.get(a.id.as_str()) {
            push_drift(
                out,
                ((b.rect.w / b.rect.h) / (a.rect.w / a.rect.h)).ln().abs(),
            );
        }
    }
}

fn max_media_aspect_drift(viewports: &[ViewportSnapshot]) -> Option<f64> {
    let mut max_drift = None;
    for vp in viewports {
        for n in visible_media(vp) {
            if let Some(nat) = n.natural_aspect {
                push_drift(&mut max_drift, ((n.rect.w / n.rect.h) / nat).ln().abs());
            }
        }
    }
    for pair in viewports.windows(2) {
        pair_media_drift(&pair[0], &pair[1], &mut max_drift);
    }
    max_drift
}

fn eval_cta_and_tablet(viewports: &[ViewportSnapshot], bands: ProfileBands) -> Option<CellOutcome> {
    let mut acc = None;
    let widest_has_cta = viewports
        .last()
        .is_some_and(|v| v.nodes.iter().any(|n| n.primary_cta));
    if widest_has_cta && let Some(phone) = viewports.iter().find(|v| v.tier == ViewportTier::Phone)
    {
        let ok = phone
            .nodes
            .iter()
            .any(|n| n.primary_cta || n.role == NodeRole::Nav);
        acc = min_outcome(
            acc,
            Some(cell(
                if ok { 1000 } else { -1000 },
                f64::from(u8::from(ok)),
                1.0,
                "Preserve a primary CTA or navigation affordance on the phone viewport.",
            )),
        );
    }
    if let (Some(tab), Some(desk)) = (
        viewports.iter().find(|v| v.tier == ViewportTier::Tablet),
        viewports.iter().find(|v| v.tier == ViewportTier::Desktop),
    ) && let (Some(ws_tab), Some(ws_desk)) = (
        above_the_fold_whitespace(tab),
        above_the_fold_whitespace(desk),
    ) {
        let diff = ws_desk - ws_tab;
        if diff > 0.18 && ws_tab < bands.whitespace.pass_lo {
            acc = min_outcome(
                acc,
                Some(cell(
                    score_ramp_down(diff, 0.10, 0.18, 0.35),
                    diff,
                    0.18,
                    "Add an intermediate tablet reflow breakpoint to prevent crowding relative to desktop.",
                )),
            );
        }
    }
    acc
}

pub(super) fn eval_dsn026(
    viewports: &[ViewportSnapshot],
    bands: ProfileBands,
) -> Option<CellOutcome> {
    if viewports.len() < 2 {
        return None;
    }
    let mut acc = None;
    for pair in viewports.windows(2) {
        if let Some(tau) = kendall_tau_pair(&pair[0], &pair[1]) {
            acc = min_outcome(
                acc,
                Some(cell(
                    score_ramp_up(tau, 0.40, 0.75, 0.95),
                    tau,
                    0.75,
                    "Keep reading and DOM flow order consistent across adjacent viewport breakpoints.",
                )),
            );
        }
    }
    if let Some(drift) = max_media_aspect_drift(viewports) {
        acc = min_outcome(
            acc,
            Some(cell(
                score_ramp_down(drift, 0.02, 0.06, 0.25),
                drift,
                0.06,
                "Preserve intrinsic media aspect ratio across viewports to prevent distortion.",
            )),
        );
    }
    min_outcome(acc, eval_cta_and_tablet(viewports, bands))
}
