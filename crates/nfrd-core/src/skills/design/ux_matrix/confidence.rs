//! Measurement-derived confidence and uncertainty classification for DSN-024 contrast.

#![forbid(unsafe_code)]

use super::super::color::{
    ColorRepr, is_pure_black, is_pure_white, parse_color_expr, wcag_contrast_bounds,
    wcag_contrast_ratio,
};
use super::evidence_model::UnmeasuredReason;
use super::fit::{CellOutcome, ProfileBands, cell, node_ref, score_ramp_up};
use super::scene::{BgKind, SceneNode, SceneSource};

pub(super) struct ContrastCtx {
    pub floor: f64,
    pub harsh: bool,
    pub src: SceneSource,
    pub halo: f64,
    pub refs: Vec<String>,
}

/// Map a resolved `DSN-024` outcome to its unmeasured reason when uncertain/unverified.
pub(super) fn uncertain_reason(o: &CellOutcome) -> Option<UnmeasuredReason> {
    if o.conflicting_evidence {
        return Some(UnmeasuredReason::ConflictingEvidence);
    }
    match o.evidence_override {
        Some("animated_uncertain") => Some(UnmeasuredReason::AnimatedUncertain),
        Some("translucent_uncertain") => Some(UnmeasuredReason::TranslucentUncertain),
        Some("gradient_uncertain") => Some(UnmeasuredReason::GradientBg),
        Some("pixel_uncertain") => Some(UnmeasuredReason::PixelUncertain),
        Some("conflicting_evidence") => Some(UnmeasuredReason::ConflictingEvidence),
        _ => None,
    }
}

pub(super) fn ccell(
    score: i16,
    value: f64,
    floor: f64,
    nref: Vec<String>,
    harsh: bool,
) -> CellOutcome {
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

pub(super) fn with_meta(
    mut o: CellOutcome,
    dec: Option<f64>,
    meas: Option<f64>,
    conf: f64,
    ev: Option<&'static str>,
) -> CellOutcome {
    o.declared_value = dec;
    o.measured_value = meas;
    o.confidence_override = Some(conf);
    if let Some(e) = ev {
        o.evidence_override = Some(e);
    }
    o
}

fn cap_uncertain(o: CellOutcome, conf: f64, ev: &'static str) -> CellOutcome {
    if o.score < 0 {
        let mut s = o.mark_soft();
        s.score = s.score.max(-499);
        s.confidence_override = Some(conf);
        s.evidence_override = Some(ev);
        s
    } else {
        o
    }
}

fn ramp(r: f64, floor: f64) -> i16 {
    score_ramp_up(r, 1.5, floor, (floor + 2.5).max(7.0))
}

pub(super) fn eval_translucent(
    fg: ColorRepr,
    bg: ColorRepr,
    node: &SceneNode,
    ctx: ContrastCtx,
) -> Option<CellOutcome> {
    let (lo, hi) = wcag_contrast_bounds(fg, bg)?;
    if hi < ctx.floor {
        let out = with_meta(
            ccell(ramp(hi, ctx.floor), hi, ctx.floor, ctx.refs, false),
            Some(hi),
            node.pixel_contrast,
            0.85,
            None,
        );
        return Some(if node.animated {
            cap_uncertain(out, 0.50, "animated_uncertain")
        } else {
            out
        });
    }
    if lo < ctx.floor {
        let out = with_meta(
            ccell(ramp(lo, ctx.floor), lo, ctx.floor, ctx.refs, false),
            Some(lo),
            node.pixel_contrast,
            0.55,
            Some("translucent_uncertain"),
        );
        let ev = if node.animated {
            "animated_uncertain"
        } else {
            "translucent_uncertain"
        };
        let conf = if node.animated { 0.50 } else { 0.55 };
        return Some(cap_uncertain(out, conf, ev));
    }
    Some(with_meta(
        ccell(ramp(lo, ctx.floor), lo, ctx.floor, ctx.refs, ctx.harsh),
        Some(lo),
        node.pixel_contrast,
        0.90,
        None,
    ))
}

pub(super) fn eval_pixel_only(node: &SceneNode, pr: f64, ctx: ContrastCtx) -> CellOutcome {
    let raw = ramp(pr, ctx.floor);
    let uncertain_bg = matches!(
        node.bg_kind,
        Some(BgKind::Gradient | BgKind::Media | BgKind::Unknown)
    );
    let is_grad = node.bg_kind == Some(BgKind::Gradient) || node.pixel_spread_uncertain;
    let is_shot = ctx.src == SceneSource::Screenshot;
    if node.animated && raw < 0 {
        return with_meta(
            ccell(raw.max(-499), pr, ctx.floor, ctx.refs, false).mark_soft(),
            None,
            Some(pr),
            0.50,
            Some("animated_uncertain"),
        );
    }
    if (is_grad || uncertain_bg || ctx.halo > 0.12) && raw < 0 {
        let ev = if is_grad {
            "gradient_uncertain"
        } else {
            "pixel_uncertain"
        };
        return with_meta(
            ccell(raw.max(-499), pr, ctx.floor, ctx.refs, false).mark_soft(),
            None,
            Some(pr),
            0.60,
            Some(ev),
        );
    }
    let conf = if is_shot { 0.75 } else { 0.85 };
    with_meta(
        ccell(raw, pr, ctx.floor, ctx.refs, false),
        None,
        Some(pr),
        conf,
        Some("pixel"),
    )
}

pub(super) fn eval_css_with_pixel(
    pair: (ColorRepr, ColorRepr),
    node: &SceneNode,
    ctx: ContrastCtx,
) -> Option<CellOutcome> {
    let cr = wcag_contrast_ratio(pair.0, pair.1)?;
    if let Some(pr) = node.pixel_contrast
        && ctx.halo > 0.18
        && pr < ctx.floor
    {
        if cr >= ctx.floor {
            let mut o = with_meta(
                ccell(
                    ramp(pr, ctx.floor).max(-499),
                    pr,
                    ctx.floor,
                    ctx.refs,
                    false,
                ),
                Some(cr),
                Some(pr),
                0.55,
                Some("conflicting_evidence"),
            )
            .mark_soft();
            o.conflicting_evidence = true;
            return Some(o);
        }
        let val = pr.min(cr);
        let out = with_meta(
            ccell(ramp(val, ctx.floor), val, ctx.floor, ctx.refs, false),
            Some(cr),
            Some(pr),
            0.90,
            None,
        );
        return Some(if node.animated {
            cap_uncertain(out, 0.50, "animated_uncertain")
        } else {
            out
        });
    }
    let out = with_meta(
        ccell(ramp(cr, ctx.floor), cr, ctx.floor, ctx.refs, ctx.harsh),
        Some(cr),
        node.pixel_contrast,
        0.95,
        None,
    );
    Some(if node.animated {
        cap_uncertain(out, 0.50, "animated_uncertain")
    } else {
        out
    })
}

pub(super) fn eval_rendered(
    r: f64,
    css_ratio: Option<f64>,
    node: &SceneNode,
    ctx: ContrastCtx,
) -> CellOutcome {
    let raw = ramp(r, ctx.floor);
    let is_shot = ctx.src == SceneSource::Screenshot;
    if node.animated && raw < 0 {
        return with_meta(
            ccell(raw.max(-499), r, ctx.floor, ctx.refs, false).mark_soft(),
            css_ratio,
            Some(r),
            0.50,
            Some("animated_uncertain"),
        );
    }
    if is_shot && (node.pixel_spread_uncertain || ctx.halo > 0.12) && raw < 0 {
        let ev = if node.pixel_spread_uncertain {
            "gradient_uncertain"
        } else {
            "pixel_uncertain"
        };
        return with_meta(
            ccell(raw.max(-499), r, ctx.floor, ctx.refs, false).mark_soft(),
            css_ratio,
            Some(r),
            0.60,
            Some(ev),
        );
    }
    let (conf, ev) = if is_shot {
        (0.75, Some("pixel"))
    } else {
        (0.95, None)
    };
    with_meta(
        ccell(raw, r, ctx.floor, ctx.refs, ctx.harsh),
        css_ratio,
        Some(r),
        conf,
        ev,
    )
}

pub(super) fn halo_outcome(sigma: f64, refs: Vec<String>, soft: bool) -> CellOutcome {
    let mut o = cell(
        super::fit::score_ramp_down(sigma, 0.08, 0.18, 0.35),
        sigma,
        0.18,
        "halo_noise",
        "Add a solid surface or scrim behind text over noisy backgrounds.",
    )
    .with_refs(refs);
    if soft {
        o = o.mark_soft();
        o.score = o.score.max(-499);
    }
    o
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
    pair: Option<(ColorRepr, ColorRepr)>,
) -> bool {
    !node.non_text
        && bands.anti_halation
        && pair.is_some_and(|(f, b)| {
            (is_pure_black(&f) && is_pure_white(&b)) || (is_pure_white(&f) && is_pure_black(&b))
        })
}

fn is_translucent_bg(node: &SceneNode, b: &ColorRepr) -> bool {
    b.alpha < 0.95 || (node.bg_kind == Some(BgKind::Translucent) && b.alpha < 0.999)
}

pub(super) fn node_contrast_outcome(
    idx: usize,
    node: &SceneNode,
    bands: ProfileBands,
    src: SceneSource,
) -> Option<CellOutcome> {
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
