//! Perception and contrast rules: DSN-020 (one-sided gestalt proximity, detached-anchor
//! guard, and role-aware typography scale) and DSN-024 (rendered contrast, anti-halation
//! aesthetic override, and halo noise).

#![forbid(unsafe_code)]

use super::super::color::{is_pure_black, is_pure_white, parse_color_expr, wcag_contrast_ratio};
use super::fit::{
    CellOutcome, ProfileBands, cell, center_distance, edge_gap, median_sorted, min_outcome,
    node_ref, score_ramp_down, score_ramp_up,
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
    entries.sort_by(|a, b| a.0.total_cmp(&b.0));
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
                if n.level == Some(1) && b.h1_min.as_ref().is_none_or(|(c, _)| sz < *c) {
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
        .min_by(|a, b| a.2.total_cmp(&b.2))
}

pub(super) fn eval_dsn020(vp: &ViewportSnapshot, bands: ProfileBands) -> Option<CellOutcome> {
    let by_id: BTreeMap<&str, (usize, &SceneNode)> = vp
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), (i, n)))
        .collect();
    let mut acc = typography_scale_outcome(&vp.nodes, bands.type_scale_max);
    for (a_idx, anchor) in vp.nodes.iter().enumerate().filter(|(_, n)| !n.is_sr_only()) {
        let Some((t_idx, target)) = find_anchor_target(anchor, vp, &by_id) else {
            continue;
        };
        let (a_ref, t_ref) = (node_ref(a_idx, &anchor.id), node_ref(t_idx, &target.id));
        let d_intra = edge_gap(anchor.rect, target.rect);
        if d_intra > 56.0 {
            acc = min_outcome(
                acc,
                Some(
                    cell(
                        score_ramp_down(d_intra, 32.0, 56.0, 96.0),
                        d_intra,
                        56.0,
                        "anchor_detached",
                        "Move detached label or heading closer to its target element.",
                    )
                    .with_refs(vec![a_ref.clone(), t_ref.clone()]),
                ),
            );
        }
        if let Some((_, ext_ref, di)) = nearest_external(anchor, target, vp) {
            let rho = di / d_intra.max(1.0);
            acc = min_outcome(
                acc,
                Some(
                    cell(
                        score_ramp_up(rho, 1.0, 1.45, 2.2),
                        rho,
                        1.45,
                        "proximity",
                        "Tighten label/heading proximity to its target relative to neighboring elements.",
                    )
                    .with_refs(vec![a_ref, t_ref, ext_ref]),
                ),
            );
        }
    }
    acc
}

fn node_contrast_floor(node: &SceneNode, bands: ProfileBands) -> f64 {
    let large = node.non_text || node.font_size_px.is_some_and(|s| s >= 24.0);
    match (large, bands.contrast_floor >= 7.0) {
        (true, true) => 4.5,
        (true, false) => 3.0,
        (false, _) => bands.contrast_floor,
    }
}

fn with_meta(mut o: CellOutcome, dec: Option<f64>, meas: Option<f64>, conf: f64) -> CellOutcome {
    o.declared_value = dec;
    o.measured_value = meas;
    o.confidence_override = Some(conf);
    o
}

fn ccell(score: i16, value: f64, floor: f64, nref: Vec<String>, harsh: bool) -> CellOutcome {
    let (s, rel, act) = if harsh && score > -250 {
        (
            -250,
            "anti_halation",
            "Soften harsh #000000/#ffffff pairs with tinted charcoal ink and off-white surfaces.",
        )
    } else {
        (
            score,
            "contrast",
            "Raise foreground-to-background contrast to meet the active profile WCAG floor.",
        )
    };
    let o = cell(s, value, floor, rel, act).with_refs(nref);
    if harsh && score > -250 {
        o.mark_soft()
    } else {
        o
    }
}

fn css_contrast_outcome(
    cr: f64,
    px: Option<f64>,
    halo: f64,
    floor: f64,
    flags: (bool, Vec<String>),
) -> CellOutcome {
    let (harsh, nref) = flags;
    let ramp = |r: f64| score_ramp_up(r, 1.5, floor, (floor + 2.5).max(7.0));
    if let Some(pr) = px
        && halo > 0.18
        && pr < floor
    {
        if cr >= floor {
            let mut o = with_meta(
                ccell(ramp(pr).max(-499), pr, floor, nref, false),
                Some(cr),
                Some(pr),
                0.55,
            )
            .mark_soft();
            o.evidence_override = Some("conflicting_evidence");
            o.conflicting_evidence = true;
            return o;
        }
        let val = pr.min(cr);
        return with_meta(
            ccell(ramp(val), val, floor, nref, false),
            Some(cr),
            Some(pr),
            0.90,
        );
    }
    with_meta(ccell(ramp(cr), cr, floor, nref, harsh), Some(cr), px, 0.95)
}

fn pixel_contrast_outcome(pr: f64, halo: f64, floor: f64, nref: Vec<String>) -> CellOutcome {
    let raw = score_ramp_up(pr, 1.5, floor, (floor + 2.5).max(7.0));
    let (score, conf, ev, soft) = if halo <= 0.12 {
        (raw, 0.85, "pixel", false)
    } else {
        (raw.max(-499), 0.60, "pixel_uncertain", true)
    };
    let mut o = with_meta(ccell(score, pr, floor, nref, false), None, Some(pr), conf);
    o.evidence_override = Some(ev);
    if soft { o.mark_soft() } else { o }
}

fn node_contrast_outcome(idx: usize, node: &SceneNode, bands: ProfileBands) -> Option<CellOutcome> {
    let pair = node
        .fg
        .as_deref()
        .zip(node.bg.as_deref())
        .and_then(|(f, b)| parse_color_expr(f).zip(parse_color_expr(b)));
    let harsh = !node.non_text
        && bands.anti_halation
        && pair.is_some_and(|(f, b)| {
            (is_pure_black(&f) && is_pure_white(&b)) || (is_pure_white(&f) && is_pure_black(&b))
        });
    let css_ratio = pair.and_then(|(f, b)| wcag_contrast_ratio(f, b));
    let halo = node.halo_luma_sigma.unwrap_or(0.0);
    let floor = node_contrast_floor(node, bands);
    let nref = vec![node_ref(idx, &node.id)];
    if let Some(r) = node.rendered_contrast {
        let raw = score_ramp_up(r, 1.5, floor, (floor + 2.5).max(7.0));
        return Some(with_meta(
            ccell(raw, r, floor, nref, harsh),
            css_ratio,
            Some(r),
            0.95,
        ));
    }
    if let Some(cr) = css_ratio {
        return Some(css_contrast_outcome(
            cr,
            node.pixel_contrast,
            halo,
            floor,
            (harsh, nref),
        ));
    }
    node.pixel_contrast
        .map(|pr| pixel_contrast_outcome(pr, halo, floor, nref))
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
        if node.is_sr_only() || !node.role.is_contrast_role() {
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
