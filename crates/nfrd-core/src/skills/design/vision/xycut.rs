//! Recursive XY-Cut whitespace-valley segmentation producing synthetic `SceneNode`s
//! from raw rendered screenshots.

#![forbid(unsafe_code)]

use super::super::ux_matrix::scene::{MAX_NODES_PER_VIEWPORT, NodeRole, Rect, SceneNode};
use super::pixel::{
    box_has_contrast_detail, luma_ratio, region_bg_oklab_and_luma, sample_box_metrics, sample_step,
    srgb_u8_luminance, srgb_u8_to_oklab,
};
use super::png::RgbaImage;

const MAX_DEPTH: usize = 6;
const MIN_VALLEY_CELLS: usize = 3;
const MIN_LEAF_PX: u32 = 6;
const VALLEY_DENSITY: f64 = 0.02;

#[derive(Clone, Copy)]
struct GridBox {
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
}

struct Mask<'a> {
    fg: &'a [bool],
    sw: usize,
    step: u32,
}

impl Mask<'_> {
    fn at(&self, x: usize, y: usize) -> bool {
        self.fg[y * self.sw + x]
    }

    fn trim(&self, b: GridBox) -> Option<GridBox> {
        let (mut min_x, mut min_y, mut max_x, mut max_y) = (b.x1, b.y1, 0usize, 0usize);
        let mut found = false;
        for y in b.y0..b.y1 {
            for x in b.x0..b.x1 {
                if self.at(x, y) {
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);
                    found = true;
                }
            }
        }
        found.then_some(GridBox {
            x0: min_x,
            y0: min_y,
            x1: max_x + 1,
            y1: max_y + 1,
        })
    }

    fn slice_is_empty(&self, b: GridBox, off: usize, horizontal: bool) -> bool {
        let orth = if horizontal { b.x1 - b.x0 } else { b.y1 - b.y0 };
        let mut active = 0usize;
        for j in 0..orth {
            let is_fg = if horizontal {
                self.at(b.x0 + j, b.y0 + off)
            } else {
                self.at(b.x0 + off, b.y0 + j)
            };
            active += usize::from(is_fg);
        }
        (active as f64 / orth as f64) < VALLEY_DENSITY
    }

    fn widest_valley(&self, b: GridBox, horizontal: bool) -> Option<(usize, usize)> {
        let (len, orth) = if horizontal {
            (b.y1 - b.y0, b.x1 - b.x0)
        } else {
            (b.x1 - b.x0, b.y1 - b.y0)
        };
        if len < MIN_VALLEY_CELLS + 2 || orth == 0 {
            return None;
        }
        let mut best: Option<(usize, usize)> = None;
        let mut run_start: Option<usize> = None;
        for off in 0..len {
            if self.slice_is_empty(b, off, horizontal) {
                run_start = run_start.or(Some(off));
            } else if let Some(s) = run_start.take() {
                update_best_valley(&mut best, s, off);
            }
        }
        if let Some(s) = run_start {
            update_best_valley(&mut best, s, len);
        }
        let base = if horizontal { b.y0 } else { b.x0 };
        best.map(|(s, e)| (base + s, base + e))
    }

    fn split_recursive(&self, raw: GridBox, depth: usize, out: &mut Vec<GridBox>) {
        if out.len() >= MAX_NODES_PER_VIEWPORT {
            return;
        }
        let Some(b) = self.trim(raw) else { return };
        let lw = (b.x1 - b.x0) as u32 * self.step;
        let lh = (b.y1 - b.y0) as u32 * self.step;
        if lw < MIN_LEAF_PX || lh < MIN_LEAF_PX {
            return;
        }
        if depth >= MAX_DEPTH || out.len() + 1 >= MAX_NODES_PER_VIEWPORT {
            out.push(b);
            return;
        }
        let vy = self.widest_valley(b, true);
        let vx = self.widest_valley(b, false);
        match choose_split(vy, vx) {
            Some((true, s, e)) => {
                self.split_recursive(GridBox { y1: s, ..b }, depth + 1, out);
                self.split_recursive(GridBox { y0: e, ..b }, depth + 1, out);
            }
            Some((false, s, e)) => {
                self.split_recursive(GridBox { x1: s, ..b }, depth + 1, out);
                self.split_recursive(GridBox { x0: e, ..b }, depth + 1, out);
            }
            None => out.push(b),
        }
    }
}

fn update_best_valley(best: &mut Option<(usize, usize)>, start: usize, end: usize) {
    let span = end - start;
    if span >= MIN_VALLEY_CELLS && best.is_none_or(|(bs, be)| span > be - bs) {
        *best = Some((start, end));
    }
}

fn choose_split(
    vy: Option<(usize, usize)>,
    vx: Option<(usize, usize)>,
) -> Option<(bool, usize, usize)> {
    match (vy, vx) {
        (Some((ys, ye)), Some((xs, xe))) if ye - ys >= xe - xs => Some((true, ys, ye)),
        (_, Some((xs, xe))) => Some((false, xs, xe)),
        (Some((ys, ye)), None) => Some((true, ys, ye)),
        (None, None) => None,
    }
}

fn leaf_stats(img: &RgbaImage, mask: &Mask<'_>, b: GridBox) -> (f64, f64) {
    let (mut fg_cnt, mut total, mut chroma_sum) = (0usize, 0usize, 0.0);
    for sy in b.y0..b.y1 {
        let y = (sy as u32 * mask.step).min(img.height - 1);
        for sx in b.x0..b.x1 {
            let x = (sx as u32 * mask.step).min(img.width - 1);
            let (_, a, bl) = srgb_u8_to_oklab(img.pixel(x, y));
            chroma_sum += a.hypot(bl);
            fg_cnt += usize::from(mask.at(sx, sy));
            total += 1;
        }
    }
    let denom = total.max(1) as f64;
    (chroma_sum / denom, fg_cnt as f64 / denom)
}

fn make_scene_node(id: String, role: NodeRole, rect: Rect) -> SceneNode {
    SceneNode {
        id,
        role,
        rect,
        level: None,
        z_index: 0,
        parent_id: None,
        label_for: None,
        interactive: role == NodeRole::Button,
        primary_cta: false,
        destructive: false,
        decorative_overlap: false,
        scrollable_x: false,
        scrollable_y: false,
        overflow_x: false,
        overflow_y: false,
        font_size_px: None,
        line_height_px: None,
        fg: None,
        bg: None,
        rendered_contrast: None,
        halo_luma_sigma: None,
        natural_aspect: None,
        clickable_div: false,
        sr_only: false,
        clipped_by_ancestor: false,
        non_text: false,
        responsive_crop: false,
        bg_kind: None,
        animated: false,
        inline_prose: false,
        pixel_contrast: None,
        pixel_spread_uncertain: false,
    }
}

fn is_button_leaf(rect: Rect, aspect: f64, mean_chroma: f64, fg_density: f64) -> bool {
    (24.0..=96.0).contains(&rect.h)
        && (1.2..=8.0).contains(&aspect)
        && (mean_chroma > 0.06 || fg_density > 0.85)
}

fn classify_leaf(
    img: &RgbaImage,
    rect: Rect,
    mean_chroma: f64,
    fg_density: f64,
    seen_h1: &mut bool,
) -> (NodeRole, Option<u8>, bool) {
    let aspect = rect.w / rect.h.max(1.0);
    if is_button_leaf(rect, aspect, mean_chroma, fg_density) {
        return (NodeRole::Button, None, true);
    }
    if rect.y < f64::from(img.height) * 0.35 && (20.0..=72.0).contains(&rect.h) && aspect >= 2.0 {
        let lvl = if *seen_h1 {
            Some(2)
        } else {
            *seen_h1 = true;
            Some(1)
        };
        return (NodeRole::Heading, lvl, false);
    }
    if (10.0..=120.0).contains(&rect.h) && aspect >= 2.0 {
        (NodeRole::Text, None, false)
    } else {
        (NodeRole::Media, None, false)
    }
}

fn promote_primary_cta(nodes: &mut [SceneNode], scored_btns: &[(usize, f64)], img_h: f64) {
    let eligible: Vec<(usize, f64)> = scored_btns
        .iter()
        .copied()
        .filter(|(idx, _)| nodes[*idx].rect.y <= img_h * 0.85)
        .collect();
    let Some(&(best_idx, best_score)) = eligible.iter().max_by(|a, b| a.1.total_cmp(&b.1)) else {
        return;
    };
    let second = eligible
        .iter()
        .filter(|(i, _)| *i != best_idx)
        .map(|(_, s)| *s)
        .max_by(f64::total_cmp)
        .unwrap_or(0.0);
    if eligible.len() == 1 || best_score > second * 1.2 {
        nodes[best_idx].primary_cta = true;
    }
}

fn build_fg_mask(
    img: &RgbaImage,
    step: u32,
    b: GridBox,
    bg: (f64, f64, f64),
    bg_y: f64,
) -> (Vec<bool>, usize, usize) {
    let (sw, sh) = (b.x1 - b.x0, b.y1 - b.y0);
    let mut fg = Vec::with_capacity(sw * sh);
    for sy in b.y0..b.y1 {
        let y = (sy as u32 * step).min(img.height - 1);
        for sx in b.x0..b.x1 {
            let x = (sx as u32 * step).min(img.width - 1);
            let px = img.pixel(x, y);
            let (_, a, bl) = srgb_u8_to_oklab(px);
            let y_px = srgb_u8_luminance(px);
            fg.push(luma_ratio(y_px, bg_y) > 1.22 || (a - bg.1).hypot(bl - bg.2) > 0.045);
        }
    }
    (fg, sw, sh)
}

fn box_rect(b: GridBox, step: u32, img: &RgbaImage) -> Rect {
    let rx = b.x0 as u32 * step;
    let ry = b.y0 as u32 * step;
    Rect {
        x: f64::from(rx),
        y: f64::from(ry),
        w: f64::from(((b.x1 - b.x0) as u32 * step).min(img.width.saturating_sub(rx))),
        h: f64::from(((b.y1 - b.y0) as u32 * step).min(img.height.saturating_sub(ry))),
    }
}

fn try_resegment_surface(img: &RgbaImage, step: u32, b: GridBox) -> Option<Vec<GridBox>> {
    let rect = box_rect(b, step, img);
    let vp_area = f64::from(img.width) * f64::from(img.height);
    if rect.w < 0.80 * f64::from(img.width) && rect.w * rect.h < 0.18 * vp_area {
        return None;
    }
    let rx = rect.x as u32;
    let ry = rect.y as u32;
    let (local_bg, local_y) = region_bg_oklab_and_luma(
        img,
        step,
        (rx, (rx + rect.w as u32).min(img.width)),
        (ry, (ry + rect.h as u32).min(img.height)),
    );
    let (mut flat, mut tot) = (0usize, 0usize);
    for sy in b.y0..b.y1 {
        let y = (sy as u32 * step).min(img.height - 1);
        for sx in b.x0..b.x1 {
            let x = (sx as u32 * step).min(img.width - 1);
            flat += usize::from(luma_ratio(srgb_u8_luminance(img.pixel(x, y)), local_y) <= 1.18);
            tot += 1;
        }
    }
    if tot == 0 || (flat as f64 / tot as f64) < 0.60 {
        return None;
    }
    let (sub_fg, sub_w, sub_h) = build_fg_mask(img, step, b, local_bg, local_y);
    let sub_mask = Mask {
        fg: &sub_fg,
        sw: sub_w,
        step,
    };
    let mut sub_boxes = Vec::new();
    let local_root = GridBox {
        x0: 0,
        y0: 0,
        x1: sub_w,
        y1: sub_h,
    };
    sub_mask.split_recursive(local_root, 1, &mut sub_boxes);
    let sub_area: usize = sub_boxes
        .iter()
        .map(|s| (s.x1 - s.x0) * (s.y1 - s.y0))
        .sum();
    let full_area = (b.x1 - b.x0) * (b.y1 - b.y0);
    if sub_boxes.is_empty() || (sub_area as f64) >= 0.75 * (full_area as f64) {
        return None;
    }
    Some(
        sub_boxes
            .into_iter()
            .map(|s| GridBox {
                x0: b.x0 + s.x0,
                y0: b.y0 + s.y0,
                x1: b.x0 + s.x1,
                y1: b.y0 + s.y1,
            })
            .collect(),
    )
}

fn refine_boxes(img: &RgbaImage, step: u32, raw: Vec<GridBox>) -> Vec<GridBox> {
    let mut out = Vec::with_capacity(raw.len());
    for b in raw {
        if out.len() >= MAX_NODES_PER_VIEWPORT {
            break;
        }
        match try_resegment_surface(img, step, b) {
            Some(subs) => out.extend(subs.into_iter().take(MAX_NODES_PER_VIEWPORT - out.len())),
            None => out.push(b),
        }
    }
    out
}

pub(super) fn segment_screenshot(img: &RgbaImage) -> Vec<SceneNode> {
    let step = sample_step(img);
    let (bg, bg_y) = region_bg_oklab_and_luma(img, step, (0, img.width), (0, img.height));
    let root = GridBox {
        x0: 0,
        y0: 0,
        x1: img.width.div_ceil(step) as usize,
        y1: img.height.div_ceil(step) as usize,
    };
    let (fg, sw, _) = build_fg_mask(img, step, root, bg, bg_y);
    let mask = Mask { fg: &fg, sw, step };
    let mut raw_boxes = Vec::new();
    mask.split_recursive(root, 0, &mut raw_boxes);
    let boxes = refine_boxes(img, step, raw_boxes);
    let (vp_w, vp_h) = (f64::from(img.width), f64::from(img.height));
    let (mut nodes, mut btns, mut seen_h1) = (Vec::with_capacity(boxes.len()), Vec::new(), false);
    for (idx, b) in boxes.into_iter().enumerate() {
        let rect = box_rect(b, step, img);
        let (chroma, density) = leaf_stats(img, &mask, b);
        let is_bg_strip = rect.w >= 0.85 * vp_w
            && rect.w * rect.h >= 0.25 * (vp_w * vp_h)
            && !box_has_contrast_detail(img, &rect, (vp_w, vp_h));
        let (role, level, is_btn) = if is_bg_strip {
            (NodeRole::Surface, None, false)
        } else {
            classify_leaf(img, rect, chroma, density, &mut seen_h1)
        };
        let mut node = make_scene_node(format!("seg_{idx}"), role, rect);
        node.level = level;
        if !matches!(role, NodeRole::Media | NodeRole::Surface) {
            let s = sample_box_metrics(img, &rect, (vp_w, vp_h), 1.0);
            node.rendered_contrast = s.contrast;
            node.halo_luma_sigma = s.halo;
            node.pixel_spread_uncertain = s.spread_uncertain;
        }
        if is_btn {
            btns.push((nodes.len(), (chroma + 0.01) * rect.w * rect.h));
        }
        nodes.push(node);
    }
    promote_primary_cta(&mut nodes, &btns, vp_h);
    nodes
}
