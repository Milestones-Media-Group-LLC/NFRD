//! Cross-viewport continuity rule: DSN-026 (Kendall's tau reading order, media
//! aspect stability, mobile CTA parity, and tablet reflow cliff).

#![forbid(unsafe_code)]

use super::fit::{
    CellOutcome, ProfileBands, cell, id_ref, min_outcome, score_ramp_down, score_ramp_up,
};
use super::geometry::above_the_fold_whitespace;
use super::scene::{NodeRole, SceneNode, SceneSource, ViewportSnapshot, ViewportTier};
use std::collections::BTreeMap;

pub(super) fn node_order_cmp(a: &SceneNode, b: &SceneNode) -> std::cmp::Ordering {
    let (ry_a, ry_b) = (
        (a.rect.y / 8.0).round() as i64,
        (b.rect.y / 8.0).round() as i64,
    );
    ry_a.cmp(&ry_b)
        .then_with(|| a.rect.x.total_cmp(&b.rect.x))
        .then_with(|| a.id.cmp(&b.id))
}

fn count_concordance(ranked: &[(usize, &SceneNode)]) -> (i64, i64, Vec<String>) {
    let (mut conc, mut disc) = (0i64, 0i64);
    let mut first_disc = Vec::new();
    for (i, (ra, na)) in ranked.iter().enumerate() {
        for (rb, nb) in &ranked[i + 1..] {
            if ra < rb {
                conc += 1;
            } else if ra > rb {
                disc += 1;
                if first_disc.is_empty() {
                    first_disc = vec![id_ref(&na.id), id_ref(&nb.id)];
                }
            }
        }
    }
    (conc, disc, first_disc)
}

fn kendall_tau_pair(va: &ViewportSnapshot, vb: &ViewportSnapshot) -> Option<(f64, Vec<String>)> {
    if va.source == SceneSource::Screenshot || vb.source == SceneSource::Screenshot {
        return None;
    }
    let map_b: BTreeMap<&str, &SceneNode> = vb
        .nodes
        .iter()
        .filter(|n| !n.is_sr_only() && n.role.is_flow_order_role())
        .map(|n| (n.id.as_str(), n))
        .collect();
    let mut matched: Vec<(&SceneNode, &SceneNode)> = va
        .nodes
        .iter()
        .filter(|n| !n.is_sr_only() && n.role.is_flow_order_role())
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
    let (conc, disc, first_disc) = count_concordance(&ranked);
    let tau = (conc - disc) as f64 / (ranked.len() * (ranked.len() - 1) / 2) as f64;
    Some((tau, first_disc))
}

fn visible_media(vp: &ViewportSnapshot) -> impl Iterator<Item = &SceneNode> {
    vp.nodes
        .iter()
        .filter(|n| !n.is_sr_only() && n.role == NodeRole::Media && n.rect.is_visible())
}

fn push_drift(best: &mut Option<(f64, String)>, d: f64, id: &str) {
    let nref = id_ref(id);
    if d.is_finite()
        && best
            .as_ref()
            .is_none_or(|(cur, cr)| d > *cur || ((d - *cur).abs() <= f64::EPSILON && nref < *cr))
    {
        *best = Some((d, nref));
    }
}

fn pair_media_drift(va: &ViewportSnapshot, vb: &ViewportSnapshot, out: &mut Option<(f64, String)>) {
    if va.source == SceneSource::Screenshot || vb.source == SceneSource::Screenshot {
        return;
    }
    let map_b: BTreeMap<&str, &SceneNode> = visible_media(vb).map(|n| (n.id.as_str(), n)).collect();
    for a in visible_media(va) {
        if let Some(b) = map_b.get(a.id.as_str()) {
            if a.responsive_crop || b.responsive_crop {
                continue;
            }
            let drift = ((b.rect.w / b.rect.h) / (a.rect.w / a.rect.h)).ln().abs();
            push_drift(out, drift, &a.id);
        }
    }
}

type DriftEntry = Option<(f64, Vec<String>)>;

fn aspect_drift_split(viewports: &[ViewportSnapshot], stat: bool) -> (DriftEntry, DriftEntry) {
    let (mut intrinsic, mut cross_vp) = (None, None);
    for vp in viewports {
        for n in visible_media(vp) {
            if let Some(nat) = n.natural_aspect {
                push_drift(
                    &mut intrinsic,
                    ((n.rect.w / n.rect.h) / nat).ln().abs(),
                    &n.id,
                );
            }
        }
    }
    for pair in viewports.windows(2) {
        pair_media_drift(
            &pair[0],
            &pair[1],
            if stat { &mut cross_vp } else { &mut intrinsic },
        );
    }
    (
        intrinsic.map(|(d, r)| (d, vec![r])),
        cross_vp.map(|(d, r)| (d, vec![r])),
    )
}

fn push_aspect_outcome(
    out: &mut super::fit::DualOutcome,
    res: Option<(f64, Vec<String>)>,
    soft: bool,
) {
    let Some((drift, refs)) = res else { return };
    let o = cell(
        score_ramp_down(drift, 0.02, 0.06, 0.25),
        drift,
        0.06,
        "aspect_drift",
        "Preserve intrinsic media aspect ratio across viewports to prevent distortion.",
    )
    .with_refs(refs);
    out.push(Some(if soft { o.mark_soft() } else { o }));
}

fn eval_cta_and_tablet(viewports: &[ViewportSnapshot], bands: ProfileBands) -> Option<CellOutcome> {
    let mut acc = None;
    let widest_ctas: Vec<String> = viewports
        .last()
        .map(|v| {
            let mut ctas: Vec<&SceneNode> = v
                .nodes
                .iter()
                .filter(|n| !n.is_sr_only() && n.primary_cta)
                .collect();
            ctas.sort_by(|a, b| node_order_cmp(a, b));
            ctas.into_iter().take(2).map(|n| id_ref(&n.id)).collect()
        })
        .unwrap_or_default();
    if !widest_ctas.is_empty()
        && let Some(phone) = viewports.iter().find(|v| v.tier == ViewportTier::Phone)
    {
        let ok = phone
            .nodes
            .iter()
            .any(|n| !n.is_sr_only() && (n.primary_cta || n.role == NodeRole::Nav));
        let o = cell(
            if ok { 1000 } else { -1000 },
            f64::from(u8::from(ok)),
            1.0,
            "cta_parity",
            "Preserve a primary CTA or navigation affordance on the phone viewport.",
        )
        .with_refs(widest_ctas);
        acc = min_outcome(acc, Some(o));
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
                    "tablet_reflow",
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
) -> super::fit::DualOutcome {
    let mut out = super::fit::DualOutcome::default();
    if viewports.len() < 2 {
        return out;
    }
    let stat = bands.statistical_conformity;
    for pair in viewports.windows(2) {
        if let Some((tau, refs)) = kendall_tau_pair(&pair[0], &pair[1]) {
            let o = cell(
                score_ramp_up(tau, 0.40, 0.75, 0.95),
                tau,
                0.75,
                "reading_order",
                "Keep reading and DOM flow order consistent across adjacent viewport breakpoints.",
            )
            .with_refs(refs);
            out.push(Some(if stat { o.mark_soft() } else { o }));
        }
    }
    let (intrinsic, cross_vp) = aspect_drift_split(viewports, stat);
    push_aspect_outcome(&mut out, intrinsic, false);
    push_aspect_outcome(&mut out, cross_vp, true);
    out.push(eval_cta_and_tablet(viewports, bands).map(|o| if stat { o.mark_soft() } else { o }));
    out
}
