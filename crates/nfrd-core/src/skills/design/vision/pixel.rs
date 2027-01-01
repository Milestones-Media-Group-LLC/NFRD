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

pub(super) fn border_bg_oklab(img: &RgbaImage, step: u32) -> (f64, f64, f64) {
    let (mut ls, mut a_s, mut bs) = (Vec::new(), Vec::new(), Vec::new());
    let mut push = |x: u32, y: u32| {
        let (l, a, b) = srgb_u8_to_oklab(img.pixel(x, y));
        ls.push(l);
        a_s.push(a);
        bs.push(b);
    };
    let s = step as usize;
    for x in (0..img.width).step_by(s) {
        push(x, 0);
        if img.height > 1 {
            push(x, img.height - 1);
        }
    }
    for y in (step..img.height.saturating_sub(1)).step_by(s) {
        push(0, y);
        if img.width > 1 {
            push(img.width - 1, y);
        }
    }
    (median(&mut ls), median(&mut a_s), median(&mut bs))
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
            let tx = (gx * CLUTTER_GRID / sw).min(CLUTTER_GRID - 1);
            let idx = ty * CLUTTER_GRID + tx;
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

fn is_near_black(rgb: [u8; 4]) -> bool {
    rgb[0] <= 2 && rgb[1] <= 2 && rgb[2] <= 2
}

fn is_near_white(rgb: [u8; 4]) -> bool {
    rgb[0] >= 253 && rgb[1] >= 253 && rgb[2] >= 253
}

pub(super) fn analyze_pixel_field(img: &RgbaImage) -> PixelStats {
    let step = sample_step(img);
    let bg = border_bg_oklab(img, step);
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
            let wt = (l - bg.0).abs() + 0.5 * a.hypot(b);
            sum_w += wt;
            sum_wx += wt * ((f64::from(x) + 0.5) / w_f);
            sum_wy += wt * ny;
            black += usize::from(is_near_black(px));
            white += usize::from(is_near_white(px));
            total += 1;
        }
    }
    let harsh = if total > 0 && black * 50 >= total && white * 50 >= total {
        ((black + white) as f64 / total as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    PixelStats {
        clutter_tile_ratio: Some(sobel_clutter_ratio(&luma, sw, sh)),
        centroid_x: Some(if sum_w > 1e-9 {
            (sum_wx / sum_w).clamp(0.0, 1.0)
        } else {
            0.5
        }),
        centroid_y: Some(if sum_w > 1e-9 {
            (sum_wy / sum_w).clamp(0.0, 1.0)
        } else {
            0.5
        }),
        halo_luma_sigma_max: None,
        harsh_bw_ratio: Some(harsh),
    }
}

fn map_rect_to_px(rect: &Rect, img: &RgbaImage, vp_w: f64, vp_h: f64) -> Option<[u32; 4]> {
    if !rect.is_visible() || vp_w <= 0.0 || vp_h <= 0.0 {
        return None;
    }
    let (sx, sy) = (f64::from(img.width) / vp_w, f64::from(img.height) / vp_h);
    if (sx - sy).abs() / sx.max(sy) > 0.05 {
        return None;
    }
    let (fw, fh) = (f64::from(img.width), f64::from(img.height));
    let (fx0, fy0) = (rect.x * sx, rect.y * sy);
    let (fx1, fy1) = ((rect.x + rect.w) * sx, (rect.y + rect.h) * sy);
    if fx0 < -1.5 || fy0 < -1.5 || fx1 > fw + 1.5 || fy1 > fh + 1.5 {
        return None;
    }
    let x0 = fx0.floor().clamp(0.0, fw) as u32;
    let y0 = fy0.floor().clamp(0.0, fh) as u32;
    let x1 = fx1.ceil().clamp(0.0, fw) as u32;
    let y1 = fy1.ceil().clamp(0.0, fh) as u32;
    (x1.saturating_sub(x0) >= 2 && y1.saturating_sub(y0) >= 2).then_some([x0, y0, x1, y1])
}

fn sample_box_contrast(img: &RgbaImage, b: [u32; 4]) -> Option<f64> {
    let area = f64::from(b[2] - b[0]) * f64::from(b[3] - b[1]);
    let stride = ((area / MAX_BOX_SAMPLES).sqrt().ceil() as usize).max(1);
    let mut lums = Vec::new();
    for y in (b[1]..b[3]).step_by(stride) {
        for x in (b[0]..b[2]).step_by(stride) {
            lums.push(srgb_u8_luminance(img.pixel(x, y)));
        }
    }
    if lums.len() < 8 {
        return None;
    }
    lums.sort_by(f64::total_cmp);
    let bg_lum = lums[lums.len() / 2];
    let lo = lums[lums.len() / 50];
    let hi = lums[(lums.len() * 49 / 50).min(lums.len() - 1)];
    if hi - lo <= 0.015 {
        return None;
    }
    let fg_lum = if (bg_lum - lo) >= (hi - bg_lum) {
        lo
    } else {
        hi
    };
    let (bright, dark) = if bg_lum >= fg_lum {
        (bg_lum, fg_lum)
    } else {
        (fg_lum, bg_lum)
    };
    Some((bright + 0.05) / (dark + 0.05))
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

fn sample_box_halo(img: &RgbaImage, b: [u32; 4]) -> Option<f64> {
    let (ox0, oy0) = (
        b[0].saturating_sub(HALO_RADIUS_PX),
        b[1].saturating_sub(HALO_RADIUS_PX),
    );
    let ox1 = b[2].saturating_add(HALO_RADIUS_PX).min(img.width);
    let oy1 = b[3].saturating_add(HALO_RADIUS_PX).min(img.height);
    let strips = [
        strip_sigma(img, (ox0, ox1), (oy0, b[1])),
        strip_sigma(img, (ox0, ox1), (b[3], oy1)),
        strip_sigma(img, (ox0, b[0]), (b[1], b[3])),
        strip_sigma(img, (b[2], ox1), (b[1], b[3])),
    ];
    let mut sigmas: Vec<f64> = strips.into_iter().flatten().collect();
    if sigmas.is_empty() {
        return None;
    }
    Some(median(&mut sigmas).clamp(0.0, 1.0))
}

pub(super) fn sample_box_contrast_and_halo(
    img: &RgbaImage,
    rect: &Rect,
    vp_w: f64,
    vp_h: f64,
) -> (Option<f64>, Option<f64>) {
    let Some(b) = map_rect_to_px(rect, img, vp_w, vp_h) else {
        return (None, None);
    };
    (sample_box_contrast(img, b), sample_box_halo(img, b))
}

fn is_enrichable(n: &SceneNode) -> bool {
    use super::super::ux_matrix::scene::NodeRole;
    !n.is_sr_only()
        && !n.role.is_container()
        && n.role != NodeRole::Media
        && !n.non_text
        && n.rect.is_visible()
}

pub(super) fn enrich_nodes_from_pixels(
    nodes: &mut [SceneNode],
    img: &RgbaImage,
    vp_w: f64,
    vp_h: f64,
) -> Option<f64> {
    let mut max_halo: Option<f64> = None;
    for node in nodes.iter_mut().filter(|n| is_enrichable(n)) {
        let (contrast, halo) = sample_box_contrast_and_halo(img, &node.rect, vp_w, vp_h);
        let needs_px = node.fg.is_none() || node.bg.is_none() || halo.is_some_and(|h| h > 0.18);
        if contrast.is_some() && node.rendered_contrast.is_none() && needs_px {
            node.rendered_contrast = contrast;
        }
        if let Some(h) = halo {
            node.halo_luma_sigma = Some(h);
            max_halo = Some(max_halo.map_or(h, |cur| cur.max(h)));
        }
    }
    max_halo
}
