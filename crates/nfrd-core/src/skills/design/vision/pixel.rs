//! Pure-Rust perceptual OKLab pixel analyzer, Sobel clutter tiles, optical saliency
//! centroid, harsh `#000`/`#fff` detection, and box contrast/halo sampling.

#![forbid(unsafe_code)]

use super::super::ux_matrix::scene::{PixelStats, Rect, SceneNode};
use super::png::RgbaImage;

const CLUTTER_GRID: usize = 16;
const CLUTTER_GRAD_THRESHOLD: f64 = 0.08;
const MAX_BOX_SAMPLES: f64 = 1024.0;
const HALO_RADIUS_PX: u32 = 4;

fn srgb_u8_to_lin(c: u8) -> f64 {
    let s = f64::from(c) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

pub(super) fn srgb_u8_luminance(rgb: [u8; 4]) -> f64 {
    0.2126 * srgb_u8_to_lin(rgb[0])
        + 0.7152 * srgb_u8_to_lin(rgb[1])
        + 0.0722 * srgb_u8_to_lin(rgb[2])
}

pub(super) fn srgb_u8_to_oklab(rgb: [u8; 4]) -> (f64, f64, f64) {
    let (r, g, b) = (
        srgb_u8_to_lin(rgb[0]),
        srgb_u8_to_lin(rgb[1]),
        srgb_u8_to_lin(rgb[2]),
    );
    let l_ = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
    let m_ = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
    let s_ = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
    (
        0.210_454_255_3 * l_ + 0.793_617_785_0 * m_ - 0.004_072_046_8 * s_,
        1.977_998_495_1 * l_ - 2.428_592_205_0 * m_ + 0.450_593_709_9 * s_,
        0.025_904_037_1 * l_ + 0.782_771_766_2 * m_ - 0.808_675_766_0 * s_,
    )
}

pub(super) fn sample_step(img: &RgbaImage) -> u32 {
    (img.width.max(img.height) / 480).max(1)
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) * 0.5
    }
}

pub(super) fn luma_ratio(a: f64, b: f64) -> f64 {
    let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
    (hi + 0.05) / (lo + 0.05)
}

fn flat_neighbor(img: &RgbaImage, x: u32, y: u32, step: u32, l0: f64) -> bool {
    let offsets = [
        (x.saturating_sub(step), y),
        ((x + step).min(img.width - 1), y),
        (x, y.saturating_sub(step)),
        (x, (y + step).min(img.height - 1)),
    ];
    offsets
        .into_iter()
        .all(|(nx, ny)| (srgb_u8_to_oklab(img.pixel(nx, ny)).0 - l0).abs() <= 0.025)
}

type BgBinMap = std::collections::BTreeMap<(u8, u8, u8), (u32, f64, f64, f64, f64)>;

fn push_bg_bin(bins: &mut BgBinMap, px: [u8; 4], oklab: (f64, f64, f64), wt: u32) {
    let (l, a, b) = oklab;
    let key = (
        (l.clamp(0.0, 1.0) * 23.0).round() as u8,
        ((a + 0.4).clamp(0.0, 0.8) / 0.8 * 15.0).round() as u8,
        ((b + 0.4).clamp(0.0, 0.8) / 0.8 * 15.0).round() as u8,
    );
    let lum = srgb_u8_luminance(px);
    let fw = f64::from(wt);
    let e = bins.entry(key).or_insert((0, 0.0, 0.0, 0.0, 0.0));
    e.0 += wt;
    e.1 += l * fw;
    e.2 += a * fw;
    e.3 += b * fw;
    e.4 += lum * fw;
}

pub(super) fn region_bg_oklab_and_luma(
    img: &RgbaImage,
    step: u32,
    xr: (u32, u32),
    yr: (u32, u32),
) -> ((f64, f64, f64), f64) {
    let mut bins = BgBinMap::new();
    let st = step.max(1);
    let mx = (xr.1.saturating_sub(xr.0) / 10).max(st);
    let my = (yr.1.saturating_sub(yr.0) / 10).max(st);
    for y in (yr.0..yr.1).step_by(st as usize) {
        let by = y < yr.0 + my || y + my >= yr.1;
        for x in (xr.0..xr.1).step_by(st as usize) {
            let px = img.pixel(x, y);
            let oklab = srgb_u8_to_oklab(px);
            if !flat_neighbor(img, x, y, st, oklab.0) {
                continue;
            }
            let border = by || x < xr.0 + mx || x + mx >= xr.1;
            push_bg_bin(&mut bins, px, oklab, if border { 3 } else { 2 });
        }
    }
    if let Some((_, &(w, sl, sa, sb, sy))) = bins.iter().max_by_key(|&(_, v)| v.0) {
        let d = f64::from(w.max(1));
        return ((sl / d, sa / d, sb / d), sy / d);
    }
    let px = img.pixel(xr.0.min(img.width - 1), yr.0.min(img.height - 1));
    (srgb_u8_to_oklab(px), srgb_u8_luminance(px))
}

fn sobel_clutter_ratio(luma: &[f64], sw: usize, sh: usize) -> f64 {
    if sw < 3 || sh < 3 {
        return 0.0;
    }
    let mut sums = [0.0f64; CLUTTER_GRID * CLUTTER_GRID];
    let mut cnts = [0usize; CLUTTER_GRID * CLUTTER_GRID];
    for gy in 1..(sh - 1) {
        let ty = (gy * CLUTTER_GRID / sh).min(CLUTTER_GRID - 1);
        for gx in 1..(sw - 1) {
            let at = |x: usize, y: usize| luma[y * sw + x];
            let dx = -at(gx - 1, gy - 1) + at(gx + 1, gy - 1) - 2.0 * at(gx - 1, gy)
                + 2.0 * at(gx + 1, gy)
                - at(gx - 1, gy + 1)
                + at(gx + 1, gy + 1);
            let dy = -at(gx - 1, gy - 1) - 2.0 * at(gx, gy - 1) - at(gx + 1, gy - 1)
                + at(gx - 1, gy + 1)
                + 2.0 * at(gx, gy + 1)
                + at(gx + 1, gy + 1);
            let idx = ty * CLUTTER_GRID + (gx * CLUTTER_GRID / sw).min(CLUTTER_GRID - 1);
            sums[idx] += dx.hypot(dy) * 0.25;
            cnts[idx] += 1;
        }
    }
    let (mut cluttered, mut total) = (0usize, 0usize);
    for (sum, cnt) in sums.into_iter().zip(cnts) {
        if cnt > 0 {
            total += 1;
            cluttered += usize::from(sum / cnt as f64 > CLUTTER_GRAD_THRESHOLD);
        }
    }
    if total == 0 {
        0.0
    } else {
        (cluttered as f64 / total as f64).clamp(0.0, 1.0)
    }
}

fn is_harsh_pixel(px: [u8; 4]) -> (bool, bool) {
    let b = px[0] <= 2 && px[1] <= 2 && px[2] <= 2;
    let w = px[0] >= 253 && px[1] >= 253 && px[2] >= 253;
    (b, w)
}

fn harsh_bw_ratio(black: usize, white: usize, total: usize) -> f64 {
    if total > 0 && black * 50 >= total && white * 50 >= total {
        ((black + white) as f64 / total as f64).clamp(0.0, 1.0)
    } else {
        0.0
    }
}

pub(super) fn analyze_pixel_field(img: &RgbaImage) -> PixelStats {
    let step = sample_step(img);
    let (bg, bg_y) = region_bg_oklab_and_luma(img, step, (0, img.width), (0, img.height));
    let (sw, sh) = (
        img.width.div_ceil(step) as usize,
        img.height.div_ceil(step) as usize,
    );
    let mut luma = Vec::with_capacity(sw * sh);
    let (mut sum_w, mut sum_wx, mut sum_wy) = (0.0, 0.0, 0.0);
    let (mut black, mut white, mut total) = (0usize, 0usize, 0usize);
    let (w_f, h_f) = (img.width as f64, img.height as f64);
    for sy in 0..sh {
        let y = (sy as u32 * step).min(img.height - 1);
        let ny = (f64::from(y) + 0.5) / h_f;
        for sx in 0..sw {
            let x = (sx as u32 * step).min(img.width - 1);
            let px = img.pixel(x, y);
            let (l, a, b) = srgb_u8_to_oklab(px);
            luma.push(l);
            let l_wt = (luma_ratio(srgb_u8_luminance(px), bg_y) - 1.0).min(1.5) * 0.5;
            let wt = l_wt + 0.5 * (a - bg.1).hypot(b - bg.2);
            sum_w += wt;
            sum_wx += wt * ((f64::from(x) + 0.5) / w_f);
            sum_wy += wt * ny;
            let (is_b, is_w) = is_harsh_pixel(px);
            black += usize::from(is_b);
            white += usize::from(is_w);
            total += 1;
        }
    }
    let norm = |acc: f64| {
        if sum_w > 1e-9 {
            (acc / sum_w).clamp(0.0, 1.0)
        } else {
            0.5
        }
    };
    PixelStats {
        clutter_tile_ratio: Some(sobel_clutter_ratio(&luma, sw, sh)),
        centroid_x: Some(norm(sum_wx)),
        centroid_y: Some(norm(sum_wy)),
        halo_luma_sigma_max: None,
        harsh_bw_ratio: Some(harsh_bw_ratio(black, white, total)),
    }
}

fn map_rect_to_px(rect: &Rect, img: &RgbaImage, vp_w: f64, css_h: f64) -> Option<[u32; 4]> {
    if !rect.is_visible() || vp_w <= 0.0 || css_h <= 0.0 {
        return None;
    }
    let (sx, sy) = (f64::from(img.width) / vp_w, f64::from(img.height) / css_h);
    if (sx - sy).abs() / sx.max(sy) > 0.05 {
        return None;
    }
    let (fw, fh) = (f64::from(img.width), f64::from(img.height));
    let (fx0, fy0) = (rect.x * sx, rect.y * sy);
    let (fx1, fy1) = ((rect.x + rect.w) * sx, (rect.y + rect.h) * sy);
    let tol = 1.5 * sx.max(sy);
    if fx0 < -tol || fy0 < -tol || fx1 > fw + tol || fy1 > fh + tol {
        return None;
    }
    let x0 = fx0.floor().clamp(0.0, fw) as u32;
    let y0 = fy0.floor().clamp(0.0, fh) as u32;
    let x1 = fx1.ceil().clamp(0.0, fw) as u32;
    let y1 = fy1.ceil().clamp(0.0, fh) as u32;
    (x1.saturating_sub(x0) >= 2 && y1.saturating_sub(y0) >= 2).then_some([x0, y0, x1, y1])
}

pub(super) struct BoxSample {
    pub contrast: Option<f64>,
    pub halo: Option<f64>,
    pub spread_uncertain: bool,
}

fn is_gradient_spread(lums: &[f64], lo: f64, hi: f64) -> bool {
    let span = hi - lo;
    if span <= 0.05 {
        return false;
    }
    let mut mid_count = 0usize;
    let mut mid_mask = 0u16;
    for &y in lums {
        let bin = (((y - lo) / span) * 16.0).floor().clamp(0.0, 15.0) as usize;
        if (3..=12).contains(&bin) {
            mid_count += 1;
            mid_mask |= 1u16 << bin;
        }
    }
    (mid_count as f64 / lums.len() as f64) >= 0.28 && mid_mask.count_ones() >= 6
}

fn sample_box_contrast(img: &RgbaImage, b: [u32; 4]) -> (Option<f64>, bool) {
    let area = f64::from(b[2] - b[0]) * f64::from(b[3] - b[1]);
    let stride = ((area / MAX_BOX_SAMPLES).sqrt().ceil() as usize).max(1);
    let mut lums = Vec::new();
    for y in (b[1]..b[3]).step_by(stride) {
        for x in (b[0]..b[2]).step_by(stride) {
            lums.push(srgb_u8_luminance(img.pixel(x, y)));
        }
    }
    if lums.len() < 8 {
        return (None, false);
    }
    lums.sort_by(f64::total_cmp);
    let n = lums.len();
    let (lo, bg_lum, hi) = (lums[n / 50], lums[n / 2], lums[(n * 49 / 50).min(n - 1)]);
    if hi - lo <= 0.015 {
        return (None, false);
    }
    let spread_uncertain = is_gradient_spread(&lums, lo, hi);
    let fg_lum = if (bg_lum - lo) >= (hi - bg_lum) {
        lo
    } else {
        hi
    };
    (Some(luma_ratio(bg_lum, fg_lum)), spread_uncertain)
}

fn strip_sigma(img: &RgbaImage, xr: (u32, u32), yr: (u32, u32)) -> Option<f64> {
    if xr.1 <= xr.0 || yr.1 <= yr.0 {
        return None;
    }
    let stride = ((xr.1 - xr.0).max(yr.1 - yr.0) / 128).max(1) as usize;
    let mut ls = Vec::new();
    for y in (yr.0..yr.1).step_by(stride) {
        for x in (xr.0..xr.1).step_by(stride) {
            ls.push(srgb_u8_to_oklab(img.pixel(x, y)).0);
        }
    }
    if ls.len() < 2 {
        return None;
    }
    let mean = ls.iter().sum::<f64>() / ls.len() as f64;
    let var = ls.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / ls.len() as f64;
    Some(var.sqrt().clamp(0.0, 1.0))
}

fn sample_box_halo(img: &RgbaImage, b: [u32; 4], radius: u32) -> Option<f64> {
    let (ox0, oy0) = (b[0].saturating_sub(radius), b[1].saturating_sub(radius));
    let ox1 = b[2].saturating_add(radius).min(img.width);
    let oy1 = b[3].saturating_add(radius).min(img.height);
    let mut sigmas: Vec<f64> = [
        strip_sigma(img, (ox0, ox1), (oy0, b[1])),
        strip_sigma(img, (ox0, ox1), (b[3], oy1)),
        strip_sigma(img, (ox0, b[0]), (b[1], b[3])),
        strip_sigma(img, (b[2], ox1), (b[1], b[3])),
    ]
    .into_iter()
    .flatten()
    .collect();
    Some(if sigmas.is_empty() {
        0.0
    } else {
        median(&mut sigmas).clamp(0.0, 1.0)
    })
}

pub(super) fn sample_box_metrics(
    img: &RgbaImage,
    rect: &Rect,
    dims: (f64, f64),
    dpr: f64,
) -> BoxSample {
    let Some(b) = map_rect_to_px(rect, img, dims.0, dims.1) else {
        return BoxSample {
            contrast: None,
            halo: None,
            spread_uncertain: false,
        };
    };
    let radius = (f64::from(HALO_RADIUS_PX) * dpr).round().clamp(2.0, 16.0) as u32;
    let (contrast, spread_uncertain) = sample_box_contrast(img, b);
    BoxSample {
        contrast,
        halo: sample_box_halo(img, b, radius),
        spread_uncertain,
    }
}

pub(super) fn box_has_contrast_detail(img: &RgbaImage, rect: &Rect, dims: (f64, f64)) -> bool {
    map_rect_to_px(rect, img, dims.0, dims.1)
        .is_some_and(|b| sample_box_contrast(img, b).0.is_some())
}

pub(super) fn enrich_nodes_from_pixels(
    nodes: &mut [SceneNode],
    img: &RgbaImage,
    dims: (f64, f64),
    dpr: f64,
) -> Option<f64> {
    let mut max_halo: Option<f64> = None;
    for node in nodes.iter_mut().filter(|n| {
        !n.is_sr_only() && n.role.is_contrast_role() && !n.non_text && n.rect.is_visible()
    }) {
        let s = sample_box_metrics(img, &node.rect, dims, dpr);
        if s.contrast.is_some() {
            node.pixel_contrast = s.contrast;
            node.pixel_spread_uncertain = s.spread_uncertain;
        }
        if let Some(h) = s.halo {
            node.halo_luma_sigma = Some(h);
            max_halo = Some(max_halo.map_or(h, |cur| cur.max(h)));
        }
    }
    max_halo
}
