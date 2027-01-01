#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug)]
pub(super) struct ColorRepr {
    pub r_srgb: f64,
    pub g_srgb: f64,
    pub b_srgb: f64,
    pub alpha: f64,
    pub srgb8: Option<(u8, u8, u8)>,
    pub is_raw_hex_or_rgb: bool,
    pub quantized_key: (i32, i32, i32, i32),
}

fn srgb_channel_to_linear(c: f64) -> f64 {
    let clamped = c.clamp(0.0, 1.0);
    if clamped <= 0.04045 {
        clamped / 12.92
    } else {
        ((clamped + 0.055) / 1.055).powf(2.4)
    }
}

fn linear_channel_to_srgb(lin: f64) -> f64 {
    let c = lin.clamp(0.0, 1.0);
    if c <= 0.003_130_8 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
    .clamp(0.0, 1.0)
}

fn linear_to_srgb_u8(lin: f64) -> u8 {
    (linear_channel_to_srgb(lin) * 255.0).round() as u8
}

pub(super) fn make_srgb_color(r: f64, g: f64, b: f64, alpha: f64, is_raw: bool) -> ColorRepr {
    let rc = r.clamp(0.0, 1.0);
    let gc = g.clamp(0.0, 1.0);
    let bc = b.clamp(0.0, 1.0);
    let ac = alpha.clamp(0.0, 1.0);
    let r_lin = srgb_channel_to_linear(rc);
    let g_lin = srgb_channel_to_linear(gc);
    let b_lin = srgb_channel_to_linear(bc);
    ColorRepr {
        r_srgb: rc,
        g_srgb: gc,
        b_srgb: bc,
        alpha: ac,
        srgb8: Some((
            (rc * 255.0).round() as u8,
            (gc * 255.0).round() as u8,
            (bc * 255.0).round() as u8,
        )),
        is_raw_hex_or_rgb: is_raw,
        quantized_key: (
            (r_lin * 10_000.0).round() as i32,
            (g_lin * 10_000.0).round() as i32,
            (b_lin * 10_000.0).round() as i32,
            (ac * 1_000.0).round() as i32,
        ),
    }
}

fn oklch_to_linear_srgb(l: f64, c: f64, h_deg: f64) -> (f64, f64, f64) {
    let h_rad = h_deg.to_radians();
    let a = c * h_rad.cos();
    let b = c * h_rad.sin();

    let l_ = l + 0.396_337_777_4 * a + 0.215_803_757_3 * b;
    let m_ = l - 0.105_561_345_8 * a - 0.063_854_172_8 * b;
    let s_ = l - 0.089_484_177_5 * a - 1.291_485_548_0 * b;

    let l3 = l_ * l_ * l_;
    let m3 = m_ * m_ * m_;
    let s3 = s_ * s_ * s_;

    let r_lin = 4.076_741_662_1 * l3 - 3.307_711_591_3 * m3 + 0.230_969_929_2 * s3;
    let g_lin = -1.268_438_004_6 * l3 + 2.609_757_401_1 * m3 - 0.341_319_396_5 * s3;
    let b_lin = -0.004_196_086_3 * l3 - 0.703_418_614_7 * m3 + 1.707_614_701_0 * s3;

    (
        r_lin.clamp(0.0, 1.0),
        g_lin.clamp(0.0, 1.0),
        b_lin.clamp(0.0, 1.0),
    )
}

pub(super) fn make_oklch_color(l: f64, c: f64, h: f64, alpha: f64) -> ColorRepr {
    let l_clamped = l.clamp(0.0, 1.0);
    let c_pos = c.max(0.0);
    let a_clamped = alpha.clamp(0.0, 1.0);
    let (r_lin, g_lin, b_lin) = oklch_to_linear_srgb(l_clamped, c_pos, h);
    ColorRepr {
        r_srgb: linear_channel_to_srgb(r_lin),
        g_srgb: linear_channel_to_srgb(g_lin),
        b_srgb: linear_channel_to_srgb(b_lin),
        alpha: a_clamped,
        srgb8: Some((
            linear_to_srgb_u8(r_lin),
            linear_to_srgb_u8(g_lin),
            linear_to_srgb_u8(b_lin),
        )),
        is_raw_hex_or_rgb: false,
        quantized_key: (
            (l_clamped * 10_000.0).round() as i32,
            (c_pos * 10_000.0).round() as i32,
            (h.rem_euclid(360.0) * 100.0).round() as i32,
            (a_clamped * 1_000.0).round() as i32,
        ),
    }
}

fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((parse_hex_nibble(hi)? << 4) | parse_hex_nibble(lo)?)
}

fn parse_hex_color(raw: &str) -> Option<ColorRepr> {
    let b = raw.trim().strip_prefix('#')?.as_bytes();
    let (r, g, bl, a) = match b.len() {
        3 | 4 => {
            let r = parse_hex_nibble(b[0])?;
            let g = parse_hex_nibble(b[1])?;
            let bl = parse_hex_nibble(b[2])?;
            let a = if b.len() == 4 {
                let n = parse_hex_nibble(b[3])?;
                (n << 4) | n
            } else {
                255
            };
            ((r << 4) | r, (g << 4) | g, (bl << 4) | bl, a)
        }
        6 | 8 => (
            parse_hex_byte(b[0], b[1])?,
            parse_hex_byte(b[2], b[3])?,
            parse_hex_byte(b[4], b[5])?,
            if b.len() == 8 {
                parse_hex_byte(b[6], b[7])?
            } else {
                255
            },
        ),
        _ => return None,
    };
    Some(make_srgb_color(
        f64::from(r) / 255.0,
        f64::from(g) / 255.0,
        f64::from(bl) / 255.0,
        f64::from(a) / 255.0,
        true,
    ))
}

fn parse_alpha_token(tok: &str) -> Option<f64> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f64 = pct.trim().parse().ok()?;
        v.is_finite().then_some((v / 100.0).clamp(0.0, 1.0))
    } else {
        let v: f64 = t.parse().ok()?;
        v.is_finite().then_some(v.clamp(0.0, 1.0))
    }
}

fn parse_rgb_channel(tok: &str) -> Option<f64> {
    let t = tok.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f64 = pct.trim().parse().ok()?;
        v.is_finite().then_some((v / 100.0).clamp(0.0, 1.0))
    } else {
        let v: f64 = t.parse().ok()?;
        v.is_finite().then_some((v / 255.0).clamp(0.0, 1.0))
    }
}

pub(super) fn extract_fn_args<'a>(raw: &'a str, names: &[&str]) -> Option<&'a str> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    for name in names {
        if let Some(after_name) = lower.strip_prefix(name)
            && after_name.starts_with('(')
            && trimmed.ends_with(')')
        {
            let start = name.len() + 1;
            let end = trimmed.len() - 1;
            return Some(trimmed[start..end].trim());
        }
    }
    None
}

fn parse_rgb_alpha(parts: &[&str], slash_alpha: Option<f64>) -> Option<f64> {
    if let Some(a) = slash_alpha {
        return (parts.len() == 3).then_some(a);
    }
    if parts.len() == 4 {
        return parse_alpha_token(parts[3]);
    }
    (parts.len() == 3).then_some(1.0)
}

pub(super) fn parse_rgb_color(raw: &str) -> Option<ColorRepr> {
    let inner = extract_fn_args(raw, &["rgba", "rgb"])?;
    let (channels_part, slash_alpha) = match inner.split_once('/') {
        Some((lhs, rhs)) => (lhs.trim(), Some(parse_alpha_token(rhs)?)),
        None => (inner, None),
    };
    let parts: Vec<&str> = if channels_part.contains(',') {
        channels_part.split(',').map(str::trim).collect()
    } else {
        channels_part.split_whitespace().collect()
    };
    let alpha = parse_rgb_alpha(&parts, slash_alpha)?;
    Some(make_srgb_color(
        parse_rgb_channel(parts[0])?,
        parse_rgb_channel(parts[1])?,
        parse_rgb_channel(parts[2])?,
        alpha,
        true,
    ))
}

fn parse_hue_deg(tok: &str) -> Option<f64> {
    let lower = tok.trim().to_ascii_lowercase();
    let val = if let Some(n) = lower.strip_suffix("deg") {
        n.trim().parse::<f64>().ok()?
    } else if let Some(n) = lower.strip_suffix("rad") {
        n.trim().parse::<f64>().ok()?.to_degrees()
    } else if let Some(n) = lower.strip_suffix("turn") {
        n.trim().parse::<f64>().ok()? * 360.0
    } else if let Some(n) = lower.strip_suffix("grad") {
        n.trim().parse::<f64>().ok()? * 0.9
    } else {
        lower.parse::<f64>().ok()?
    };
    val.is_finite().then_some(val)
}

pub(super) fn parse_oklch_color(raw: &str) -> Option<ColorRepr> {
    let inner = extract_fn_args(raw, &["oklch"])?;
    let (lch_part, alpha) = match inner.split_once('/') {
        Some((lhs, rhs)) => (lhs.trim(), parse_alpha_token(rhs)?),
        None => (inner, 1.0),
    };
    let parts: Vec<&str> = lch_part.split_whitespace().collect();
    if parts.len() != 3 {
        return None;
    }
    let l = if let Some(pct) = parts[0].strip_suffix('%') {
        pct.trim().parse::<f64>().ok()? / 100.0
    } else {
        parts[0].parse::<f64>().ok()?
    };
    let c = if let Some(pct) = parts[1].strip_suffix('%') {
        (pct.trim().parse::<f64>().ok()? / 100.0) * 0.4
    } else {
        parts[1].parse::<f64>().ok()?
    };
    let h = parse_hue_deg(parts[2])?;
    if !l.is_finite() || !c.is_finite() || l < 0.0 || c < 0.0 {
        return None;
    }
    Some(make_oklch_color(l, c, h, alpha))
}

pub(super) fn parse_color_expr(raw: &str) -> Option<ColorRepr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('#') {
        return parse_hex_color(trimmed);
    }
    if trimmed.eq_ignore_ascii_case("black") {
        return Some(make_srgb_color(0.0, 0.0, 0.0, 1.0, false));
    }
    if trimmed.eq_ignore_ascii_case("white") {
        return Some(make_srgb_color(1.0, 1.0, 1.0, 1.0, false));
    }
    if trimmed.eq_ignore_ascii_case("transparent") {
        return Some(make_srgb_color(0.0, 0.0, 0.0, 0.0, false));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("rgb(") || lower.starts_with("rgba(") {
        return parse_rgb_color(trimmed);
    }
    if lower.starts_with("oklch(") {
        return parse_oklch_color(trimmed);
    }
    None
}

fn relative_luminance(r_lin: f64, g_lin: f64, b_lin: f64) -> f64 {
    0.2126 * r_lin + 0.7152 * g_lin + 0.0722 * b_lin
}

fn composite_srgb_over_opaque(
    fg: (f64, f64, f64),
    alpha: f64,
    bg: (f64, f64, f64),
) -> (f64, f64, f64) {
    let a = alpha.clamp(0.0, 1.0);
    (
        a * fg.0 + (1.0 - a) * bg.0,
        a * fg.1 + (1.0 - a) * bg.1,
        a * fg.2 + (1.0 - a) * bg.2,
    )
}

fn ratio_from_opaque_srgb(fg: (f64, f64, f64), bg: (f64, f64, f64)) -> f64 {
    let l_fg = relative_luminance(
        srgb_channel_to_linear(fg.0),
        srgb_channel_to_linear(fg.1),
        srgb_channel_to_linear(fg.2),
    );
    let l_bg = relative_luminance(
        srgb_channel_to_linear(bg.0),
        srgb_channel_to_linear(bg.1),
        srgb_channel_to_linear(bg.2),
    );
    let (hi, lo) = if l_fg >= l_bg {
        (l_fg, l_bg)
    } else {
        (l_bg, l_fg)
    };
    (hi + 0.05) / (lo + 0.05)
}

pub(in crate::skills::design) fn wcag_contrast_bounds(
    fg: ColorRepr,
    bg: ColorRepr,
) -> Option<(f64, f64)> {
    if fg.alpha <= 0.0 || bg.alpha <= 0.0 {
        return None;
    }
    let fg_srgb = (fg.r_srgb, fg.g_srgb, fg.b_srgb);
    let bg_srgb = (bg.r_srgb, bg.g_srgb, bg.b_srgb);
    if bg.alpha >= 0.999 {
        let comp_fg = composite_srgb_over_opaque(fg_srgb, fg.alpha, bg_srgb);
        let r = ratio_from_opaque_srgb(comp_fg, bg_srgb);
        return Some((r, r));
    }
    let poles = [(0.0, 0.0, 0.0), (0.5, 0.5, 0.5), (1.0, 1.0, 1.0), fg_srgb];
    let (mut lo, mut hi) = (f64::INFINITY, f64::NEG_INFINITY);
    for backdrop in poles {
        let eff_bg = composite_srgb_over_opaque(bg_srgb, bg.alpha, backdrop);
        let eff_fg = composite_srgb_over_opaque(fg_srgb, fg.alpha, eff_bg);
        let r = ratio_from_opaque_srgb(eff_fg, eff_bg);
        lo = lo.min(r);
        hi = hi.max(r);
    }
    Some((lo, hi))
}

pub(super) fn wcag_contrast_ratio(fg: ColorRepr, bg: ColorRepr) -> Option<f64> {
    if bg.alpha < 0.5 || fg.alpha <= 0.0 {
        return None;
    }
    let fg_srgb = (fg.r_srgb, fg.g_srgb, fg.b_srgb);
    let raw_bg = (bg.r_srgb, bg.g_srgb, bg.b_srgb);
    let eff_bg = if bg.alpha < 0.999 {
        composite_srgb_over_opaque(raw_bg, bg.alpha, (1.0, 1.0, 1.0))
    } else {
        raw_bg
    };
    let eff_fg = if fg.alpha < 0.999 {
        composite_srgb_over_opaque(fg_srgb, fg.alpha, eff_bg)
    } else {
        fg_srgb
    };
    Some(ratio_from_opaque_srgb(eff_fg, eff_bg))
}

pub(super) fn is_pure_black(c: &ColorRepr) -> bool {
    c.alpha > 0.99 && c.srgb8 == Some((0, 0, 0))
}

pub(super) fn is_pure_white(c: &ColorRepr) -> bool {
    c.alpha > 0.99 && c.srgb8 == Some((255, 255, 255))
}

pub(super) fn is_ai_slop_purple(c: &ColorRepr) -> bool {
    matches!(
        c.srgb8,
        Some((99, 102, 241) | (139, 92, 246) | (168, 85, 247))
    )
}
