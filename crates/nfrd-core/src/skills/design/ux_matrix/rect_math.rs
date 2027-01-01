//! Pure 2D rectangle geometry, clustering, and sweep-line union-area helpers.

#![forbid(unsafe_code)]

use super::scene::Rect;

pub(super) fn edge_gap(a: Rect, b: Rect) -> f64 {
    let dx = (a.x - (b.x + b.w)).max(b.x - (a.x + a.w)).max(0.0);
    let dy = (a.y - (b.y + b.h)).max(b.y - (a.y + a.h)).max(0.0);
    dx.max(dy)
}

pub(super) fn intersection_area(a: Rect, b: Rect) -> f64 {
    let ix = (a.x + a.w).min(b.x + b.w) - a.x.max(b.x);
    let iy = (a.y + a.h).min(b.y + b.h) - a.y.max(b.y);
    if ix > 0.0 && iy > 0.0 { ix * iy } else { 0.0 }
}

pub(super) fn center_distance(a: Rect, b: Rect) -> f64 {
    (a.cx() - b.cx()).hypot(a.cy() - b.cy())
}

pub(super) fn cluster_count(values: &mut [f64], tol: f64) -> usize {
    if values.is_empty() {
        return 0;
    }
    values.sort_by(f64::total_cmp);
    let (mut count, mut anchor) = (1usize, values[0]);
    for &v in &values[1..] {
        if v - anchor > tol {
            count += 1;
            anchor = v;
        }
    }
    count
}

#[derive(Clone, Copy)]
pub(super) struct ClippedRect {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

fn merged_y_coverage(spans: &mut [(f64, f64)]) -> f64 {
    if spans.is_empty() {
        return 0.0;
    }
    spans.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    let (mut lo, mut hi) = spans[0];
    let mut total = 0.0;
    for &(y0, y1) in &spans[1..] {
        if y0 <= hi {
            hi = hi.max(y1);
        } else {
            total += hi - lo;
            lo = y0;
            hi = y1;
        }
    }
    total + (hi - lo)
}

pub(super) fn union_area(rects: &[ClippedRect]) -> f64 {
    let mut xs: Vec<f64> = rects.iter().flat_map(|r| [r.x0, r.x1]).collect();
    xs.sort_by(f64::total_cmp);
    let (mut area, mut spans) = (0.0, Vec::new());
    for pair in xs.windows(2) {
        let dx = pair[1] - pair[0];
        if dx <= f64::EPSILON {
            continue;
        }
        spans.clear();
        spans.extend(
            rects
                .iter()
                .filter(|r| r.x0 <= pair[0] && r.x1 >= pair[1])
                .map(|r| (r.y0, r.y1)),
        );
        area += dx * merged_y_coverage(&mut spans);
    }
    area
}

pub(super) fn median_sorted(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) * 0.5
    }
}
