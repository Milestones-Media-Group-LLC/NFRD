#![cfg(feature = "design-vision")]

use nfrd_core::skills::design::vision::{
    MAX_PNG_BYTES, RgbaImage, VisionError, VisualAuditOptions, audit_ux_visual, decode_png,
    encode_png_rgba,
};
use serde_json::{Value, json};

const COL_NAMES: [&str; 5] = ["phone", "tablet", "desktop", "ultrawide", "cross"];

const PNG_FIXED_RGBA_2X2: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 2, 0, 0, 0, 2, 8, 6, 0,
    0, 0, 114, 182, 13, 36, 0, 0, 0, 20, 73, 68, 65, 84, 120, 1, 99, 224, 18, 145, 251, 15, 194,
    12, 26, 70, 54, 96, 6, 0, 41, 2, 5, 71, 79, 150, 10, 220, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66,
    96, 130,
];

const PNG_DYNAMIC_RGB_16X8: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 16, 0, 0, 0, 8, 8, 2, 0,
    0, 0, 127, 20, 232, 192, 0, 0, 0, 243, 73, 68, 65, 84, 120, 1, 5, 193, 33, 22, 0, 65, 4, 0, 80,
    113, 194, 188, 39, 216, 107, 184, 144, 162, 56, 162, 162, 200, 178, 67, 200, 147, 165, 253, 31,
    154, 235, 14, 221, 161, 59, 4, 184, 162, 214, 92, 128, 251, 190, 35, 106, 162, 214, 92, 239,
    59, 30, 249, 190, 211, 92, 224, 145, 162, 214, 92, 239, 59, 30, 217, 92, 239, 59, 205, 117,
    135, 238, 16, 224, 190, 239, 220, 161, 230, 186, 67, 162, 6, 162, 214, 92, 128, 235, 145, 205,
    245, 190, 227, 145, 205, 213, 92, 119, 232, 14, 1, 46, 224, 190, 239, 0, 238, 251, 14, 136,
    154, 71, 54, 151, 71, 138, 26, 224, 222, 161, 230, 242, 72, 192, 245, 72, 143, 188, 67, 128,
    123, 135, 68, 13, 0, 215, 35, 61, 210, 35, 1, 23, 112, 61, 242, 14, 137, 26, 224, 54, 215, 29,
    2, 92, 81, 243, 200, 59, 4, 30, 233, 145, 128, 11, 184, 162, 6, 184, 205, 37, 106, 30, 249,
    190, 243, 190, 3, 184, 205, 5, 184, 162, 38, 106, 240, 190, 211, 92, 128, 123, 135, 222, 119,
    0, 23, 112, 155, 75, 212, 222, 119, 238, 80, 115, 1, 110, 115, 221, 33, 81, 131, 247, 29, 192,
    5, 92, 81, 123, 223, 185, 67, 205, 37, 106, 205, 37, 106, 30, 233, 145, 239, 59, 128, 123, 135,
    154, 235, 7, 236, 79, 174, 108, 125, 61, 97, 10, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_GRAY_TRNS: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 2, 0, 0, 0, 1, 8, 0, 0,
    0, 0, 209, 73, 32, 86, 0, 0, 0, 2, 116, 82, 78, 83, 0, 100, 60, 76, 104, 121, 0, 0, 0, 11, 73,
    68, 65, 84, 120, 156, 99, 72, 57, 1, 0, 1, 147, 1, 45, 129, 67, 190, 118, 0, 0, 0, 0, 73, 69,
    78, 68, 174, 66, 96, 130,
];

const PNG_RGB_TRNS: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 2, 0, 0, 0, 1, 8, 2, 0,
    0, 0, 123, 64, 232, 221, 0, 0, 0, 6, 116, 82, 78, 83, 0, 1, 0, 2, 0, 3, 201, 75, 171, 245, 0,
    0, 0, 15, 73, 68, 65, 84, 120, 156, 99, 96, 100, 98, 230, 18, 145, 3, 0, 0, 135, 0, 67, 37, 77,
    86, 113, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_INDEXED_TRNS: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 3, 0, 0, 0, 1, 8, 3, 0,
    0, 0, 44, 62, 228, 134, 0, 0, 0, 9, 80, 76, 84, 69, 255, 0, 0, 0, 255, 0, 0, 0, 255, 45, 74,
    205, 138, 0, 0, 0, 2, 116, 82, 78, 83, 128, 255, 96, 18, 186, 254, 0, 0, 0, 12, 73, 68, 65, 84,
    120, 156, 99, 96, 96, 100, 2, 0, 0, 8, 0, 4, 54, 224, 176, 166, 0, 0, 0, 0, 73, 69, 78, 68,
    174, 66, 96, 130,
];

const PNG_GRAY_ALPHA: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 2, 0, 0, 0, 1, 8, 4, 0,
    0, 0, 94, 43, 183, 1, 0, 0, 0, 13, 73, 68, 65, 84, 120, 156, 99, 8, 104, 184, 243, 31, 0, 5,
    124, 2, 172, 211, 233, 12, 160, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_ALL_FILTERS_SPLIT_IDAT: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 3, 0, 0, 0, 5, 8, 6, 0,
    0, 0, 128, 113, 86, 162, 0, 0, 0, 5, 73, 68, 65, 84, 120, 156, 1, 65, 0, 154, 24, 184, 168, 0,
    0, 0, 5, 73, 68, 65, 84, 190, 255, 0, 10, 20, 221, 75, 213, 186, 0, 0, 0, 5, 73, 68, 65, 84,
    30, 255, 40, 50, 60, 185, 24, 73, 117, 0, 0, 0, 5, 73, 68, 65, 84, 255, 70, 80, 90, 255, 57,
    125, 237, 71, 0, 0, 0, 5, 73, 68, 65, 84, 1, 15, 25, 35, 255, 169, 211, 96, 60, 0, 0, 0, 5, 73,
    68, 65, 84, 40, 20, 40, 201, 40, 123, 149, 46, 97, 0, 0, 0, 5, 73, 68, 65, 84, 40, 30, 55, 2,
    185, 172, 84, 135, 31, 0, 0, 0, 5, 73, 68, 65, 84, 241, 226, 0, 45, 155, 2, 89, 185, 180, 0, 0,
    0, 5, 73, 68, 65, 84, 211, 55, 211, 15, 145, 96, 122, 168, 44, 0, 0, 0, 5, 73, 68, 65, 84, 0,
    3, 161, 0, 3, 31, 138, 144, 202, 0, 0, 0, 5, 73, 68, 65, 84, 128, 198, 148, 233, 0, 219, 234,
    0, 8, 0, 0, 0, 5, 73, 68, 65, 84, 234, 145, 38, 0, 4, 16, 185, 254, 61, 0, 0, 0, 5, 73, 68, 65,
    84, 28, 61, 94, 0, 105, 185, 145, 217, 112, 0, 0, 0, 5, 73, 68, 65, 84, 39, 72, 0, 223, 66,
    255, 191, 35, 99, 0, 0, 0, 5, 73, 68, 65, 84, 1, 181, 214, 216, 22, 111, 113, 125, 21, 0, 0, 0,
    1, 73, 68, 65, 84, 37, 99, 60, 169, 175, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_ZIP_BOMB_1X1: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0,
    0, 0, 31, 21, 196, 137, 0, 0, 0, 14, 73, 68, 65, 84, 120, 218, 99, 96, 24, 5, 35, 13, 0, 0, 1,
    244, 0, 1, 223, 15, 254, 235, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_16BIT_1X1: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 16, 6, 0,
    0, 0, 79, 133, 24, 202, 0, 0, 0, 11, 73, 68, 65, 84, 120, 156, 99, 96, 128, 2, 0, 0, 9, 0, 1,
    251, 82, 184, 169, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_INTERLACED_1X1: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0,
    0, 1, 104, 18, 244, 31, 0, 0, 0, 11, 73, 68, 65, 84, 120, 156, 99, 96, 0, 2, 0, 0, 5, 0, 1,
    122, 94, 171, 63, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_ZERO_WIDTH: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 0, 0, 0, 0, 1, 8, 6, 0,
    0, 0, 240, 215, 175, 183, 0, 0, 0, 8, 73, 68, 65, 84, 120, 156, 3, 0, 0, 0, 0, 1, 72, 6, 137,
    210, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_OVER_DIM: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 16, 1, 0, 0, 0, 1, 8, 6, 0,
    0, 0, 177, 227, 0, 66, 0, 0, 0, 8, 73, 68, 65, 84, 120, 156, 3, 0, 0, 0, 0, 1, 72, 6, 137, 210,
    0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

const PNG_OVER_PIXELS: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 16, 0, 0, 0, 4, 1, 8, 6, 0,
    0, 0, 170, 110, 79, 111, 0, 0, 0, 8, 73, 68, 65, 84, 120, 156, 3, 0, 0, 0, 0, 1, 72, 6, 137,
    210, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn fill_rect(img: &mut RgbaImage, x0: u32, y0: u32, w: u32, h: u32, rgba: [u8; 4]) {
    let x1 = (x0 + w).min(img.width);
    let y1 = (y0 + h).min(img.height);
    for y in y0..y1 {
        for x in x0..x1 {
            let off = ((y * img.width + x) * 4) as usize;
            img.pixels[off..off + 4].copy_from_slice(&rgba);
        }
    }
}

fn solid_image(width: u32, height: u32, bg: [u8; 4]) -> RgbaImage {
    let mut pixels = Vec::with_capacity((width * height * 4) as usize);
    for _ in 0..(width * height) {
        pixels.extend_from_slice(&bg);
    }
    RgbaImage {
        width,
        height,
        pixels,
    }
}

fn cell_of(parsed: &Value, rule: &str, col: &str) -> Value {
    parsed["matrix"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule"] == rule)
        .unwrap()["cells"][col]
        .clone()
}

fn make_clean_layout_png(width: u32, height: u32) -> Vec<u8> {
    let bg = [244, 246, 248, 255]; // muted off-white (#f4f6f8)
    let ink = [31, 36, 48, 255]; // dark charcoal (#1f2430)
    let accent = [44, 76, 126, 255]; // calm slate-blue (#2c4c7e)
    let mut img = solid_image(width, height, bg);
    let mx = width / 10;
    let cw = width - mx * 2;
    let h_y = height / 10;
    let h_h = (height / 8).clamp(28, 48);
    // Heading band with dark outer bars separated by 2px (stays one XY-Cut leaf, crisp contrast)
    fill_rect(&mut img, mx, h_y, cw, h_h, ink);
    fill_rect(&mut img, mx + 8, h_y + 8, cw - 16, h_h - 16, bg);
    // Body band with calm high-contrast charcoal block
    let b_y = h_y + h_h + 24;
    let b_h = (height / 3).clamp(64, 120);
    fill_rect(&mut img, mx, b_y, cw, b_h, ink);
    fill_rect(&mut img, mx + 12, b_y + 12, cw - 24, b_h - 24, bg);
    // Calm accent primary button centered in lower zone
    let btn_w = (width / 2).clamp(120, 220);
    let btn_h = 48.min(height / 5);
    let btn_x = (width - btn_w) / 2;
    let btn_y = (b_y + b_h + 24).min(height - btn_h - 16);
    fill_rect(&mut img, btn_x, btn_y, btn_w, btn_h, accent);
    fill_rect(&mut img, btn_x + 24, btn_y + 18, btn_w - 48, 12, bg);
    encode_png_rgba(&img).unwrap()
}

fn hybrid_grid_scene() -> String {
    json!({
        "scene_version": 1,
        "profile": "saas-dashboard",
        "viewports": [{
            "tier": "desktop",
            "width": 480.0,
            "height": 320.0,
            "nodes": [
                { "id": "h", "role": "heading", "level": 1, "label_for": "c1", "font_size_px": 32.0, "rect": { "x": 64.0, "y": 16.0, "w": 172.0, "h": 84.0 } },
                { "id": "c1", "role": "text", "font_size_px": 16.0, "rect": { "x": 244.0, "y": 16.0, "w": 172.0, "h": 84.0 } },
                { "id": "c2", "role": "text", "font_size_px": 16.0, "rect": { "x": 64.0, "y": 120.0, "w": 172.0, "h": 84.0 } },
                { "id": "c3", "role": "text", "font_size_px": 16.0, "rect": { "x": 244.0, "y": 120.0, "w": 172.0, "h": 84.0 } },
                { "id": "c4", "role": "text", "font_size_px": 16.0, "rect": { "x": 64.0, "y": 224.0, "w": 172.0, "h": 84.0 } },
                { "id": "c5", "role": "text", "font_size_px": 16.0, "rect": { "x": 244.0, "y": 224.0, "w": 172.0, "h": 84.0 } }
            ],
            "flows": [{ "from": "h", "to": "c1", "kind": "primary" }]
        }]
    })
    .to_string()
}

fn make_hybrid_png(c2_ink: [u8; 4], noisy_c2_halo: bool) -> Vec<u8> {
    let bg = [244, 246, 248, 255];
    let crisp = [31, 36, 48, 255];
    let mut img = solid_image(480, 320, bg);
    let boxes = [
        (64, 16, crisp),
        (244, 16, crisp),
        (64, 120, c2_ink),
        (244, 120, crisp),
        (64, 224, crisp),
        (244, 224, crisp),
    ];
    for (x, y, ink) in boxes {
        // Fill interior top half with ink so 10th/90th percentile yields crisp contrast.
        fill_rect(&mut img, x + 8, y + 8, 156, 34, ink);
    }
    if noisy_c2_halo {
        let dark = [24, 24, 27, 255];
        for y in 116..208 {
            for x in 60..240 {
                let in_box = (64..236).contains(&x) && (120..204).contains(&y);
                if !in_box && (x + y) % 2 == 0 {
                    fill_rect(&mut img, x, y, 1, 1, dark);
                }
            }
        }
    }
    encode_png_rgba(&img).unwrap()
}

#[test]
fn png_roundtrip_stored_fixed_dynamic_all_color_types_and_filters() {
    // Stored-block round-trip
    let mut img = solid_image(7, 5, [0, 0, 0, 255]);
    for y in 0..img.height {
        for x in 0..img.width {
            let off = ((y * img.width + x) * 4) as usize;
            img.pixels[off..off + 4].copy_from_slice(&[
                (x * 35) as u8,
                (y * 50) as u8,
                ((x + y) * 20) as u8,
                if (x + y) % 2 == 0 { 255 } else { 180 },
            ]);
        }
    }
    let encoded = encode_png_rgba(&img).unwrap();
    assert_eq!(decode_png(&encoded).unwrap(), img);

    // Fixed Huffman (BTYPE=1)
    let fixed = decode_png(PNG_FIXED_RGBA_2X2).unwrap();
    assert_eq!((fixed.width, fixed.height), (2, 2));
    assert_eq!(fixed.pixel(0, 0), [10, 20, 30, 255]);
    assert_eq!(fixed.pixel(1, 0), [10, 20, 30, 255]);
    assert_eq!(fixed.pixel(0, 1), [40, 50, 60, 255]);
    assert_eq!(fixed.pixel(1, 1), [10, 20, 30, 255]);

    // Dynamic Huffman (BTYPE=2)
    let pal = [
        [0, 15, 250],
        [240, 20, 8],
        [12, 230, 19],
        [180, 185, 190],
        [90, 95, 100],
        [210, 45, 200],
    ];
    let dyn_img = decode_png(PNG_DYNAMIC_RGB_16X8).unwrap();
    assert_eq!((dyn_img.width, dyn_img.height), (16, 8));
    let mut seed: u64 = 1337;
    for y in 0..8 {
        for x in 0..16 {
            seed = (seed * 1_103_515_245 + 12_345) & 0x7FFF_FFFF;
            let [r, g, b] = pal[((seed >> 16) as usize) % pal.len()];
            assert_eq!(dyn_img.pixel(x, y), [r, g, b, 255]);
        }
    }

    // Color types 0, 2, 3, 4
    let gray = decode_png(PNG_GRAY_TRNS).unwrap();
    assert_eq!(gray.pixel(0, 0), [100, 100, 100, 0]);
    assert_eq!(gray.pixel(1, 0), [200, 200, 200, 255]);

    let rgb = decode_png(PNG_RGB_TRNS).unwrap();
    assert_eq!(rgb.pixel(0, 0), [1, 2, 3, 0]);
    assert_eq!(rgb.pixel(1, 0), [10, 20, 30, 255]);

    let idx = decode_png(PNG_INDEXED_TRNS).unwrap();
    assert_eq!(idx.pixel(0, 0), [255, 0, 0, 128]);
    assert_eq!(idx.pixel(1, 0), [0, 255, 0, 255]);
    assert_eq!(idx.pixel(2, 0), [0, 0, 255, 255]);

    let ga = decode_png(PNG_GRAY_ALPHA).unwrap();
    assert_eq!(ga.pixel(0, 0), [80, 80, 80, 128]);
    assert_eq!(ga.pixel(1, 0), [220, 220, 220, 255]);

    // All 5 PNG filters + split IDAT chunks
    let filtered = decode_png(PNG_ALL_FILTERS_SPLIT_IDAT).unwrap();
    assert_eq!((filtered.width, filtered.height), (3, 5));
    let expected_rows: [[[u8; 4]; 3]; 5] = [
        [[10, 20, 30, 255], [40, 50, 60, 255], [70, 80, 90, 255]],
        [[15, 25, 35, 255], [55, 45, 75, 200], [95, 85, 105, 255]],
        [[200, 10, 5, 255], [100, 200, 30, 255], [50, 100, 250, 255]],
        [[5, 5, 5, 255], [250, 250, 250, 255], [128, 64, 32, 255]],
        [[33, 66, 99, 255], [99, 33, 66, 255], [66, 99, 33, 180]],
    ];
    for (y, row) in expected_rows.iter().enumerate() {
        for (x, &px) in row.iter().enumerate() {
            assert_eq!(filtered.pixel(x as u32, y as u32), px, "({x},{y})");
        }
    }
}

#[test]
fn png_adversarial_failures_fail_closed() {
    assert_eq!(
        decode_png(b"not a png file"),
        Err(VisionError::InvalidSignature)
    );
    assert_eq!(
        decode_png(&PNG_FIXED_RGBA_2X2[..20]),
        Err(VisionError::Truncated)
    );

    let mut bad_crc = PNG_FIXED_RGBA_2X2.to_vec();
    bad_crc[29] ^= 0xFF;
    assert_eq!(decode_png(&bad_crc), Err(VisionError::InvalidCrc));

    // Corrupt Adler-32 trailer inside IDAT while keeping valid chunk CRC-32.
    let mut bad_zlib = PNG_FIXED_RGBA_2X2.to_vec();
    bad_zlib[59] ^= 0x01; // last byte of IDAT zlib payload (before 4-byte IDAT CRC at 61..65)
    let new_crc = crc32(&bad_zlib[37..61]).to_be_bytes();
    bad_zlib[61..65].copy_from_slice(&new_crc);
    assert_eq!(decode_png(&bad_zlib), Err(VisionError::InvalidZlib));

    assert_eq!(decode_png(PNG_ZIP_BOMB_1X1), Err(VisionError::InflateLimit));
    assert_eq!(decode_png(PNG_16BIT_1X1), Err(VisionError::UnsupportedPng));
    assert_eq!(
        decode_png(PNG_INTERLACED_1X1),
        Err(VisionError::UnsupportedPng)
    );
    assert_eq!(decode_png(PNG_ZERO_WIDTH), Err(VisionError::InvalidHeader));
    assert_eq!(decode_png(PNG_OVER_DIM), Err(VisionError::DimensionLimit));
    assert_eq!(
        decode_png(PNG_OVER_PIXELS),
        Err(VisionError::DimensionLimit)
    );

    let oversized = vec![0u8; MAX_PNG_BYTES + 1];
    assert_eq!(decode_png(&oversized), Err(VisionError::InputLimit));
}

#[test]
fn screenshot_only_clean_layout_and_multi_viewport_null_honesty() {
    let desk_png = make_clean_layout_png(480, 320);
    let phone_png = make_clean_layout_png(320, 480);

    let tsv = audit_ux_visual(
        &[("desktop", &desk_png)],
        VisualAuditOptions {
            profile: Some("saas-dashboard"),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(tsv.contains("skill: design.ux-matrix"), "{tsv}");
    for rule in ["DSN-015", "DSN-023", "DSN-024"] {
        let row = tsv.lines().find(|l| l.starts_with(rule)).unwrap();
        let cols: Vec<&str> = row.split('\t').collect();
        assert_ne!(cols[4], "null", "{rule}\n{tsv}");
        assert_eq!(cols[3], "null", "tablet must be null: {tsv}");
        assert_eq!(cols[5], "null", "ultrawide must be null: {tsv}");
        assert_eq!(cols[6], "null", "cross must be null: {tsv}");
    }

    let json_raw = audit_ux_visual(
        &[("desktop", &desk_png)],
        VisualAuditOptions {
            profile: Some("saas-dashboard"),
            json_output: true,
            ..Default::default()
        },
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&json_raw).unwrap();
    for rule in ["DSN-015", "DSN-023", "DSN-024"] {
        assert!(cell_of(&parsed, rule, "desktop").is_number(), "{json_raw}");
        assert!(cell_of(&parsed, rule, "tablet").is_null(), "{json_raw}");
        assert!(cell_of(&parsed, rule, "ultrawide").is_null(), "{json_raw}");
        assert!(cell_of(&parsed, rule, "cross").is_null(), "{json_raw}");
    }

    // Multi-viewport screenshot audit populates phone and desktop while keeping tablet/ultrawide null.
    let multi_raw = audit_ux_visual(
        &[("phone", &phone_png), ("desktop", &desk_png)],
        VisualAuditOptions {
            profile: Some("saas-dashboard"),
            json_output: true,
            ..Default::default()
        },
    )
    .unwrap();
    let multi: Value = serde_json::from_str(&multi_raw).unwrap();
    assert!(cell_of(&multi, "DSN-015", "phone").is_number(), "{multi}");
    assert!(cell_of(&multi, "DSN-015", "desktop").is_number(), "{multi}");
    assert!(cell_of(&multi, "DSN-023", "phone").is_number(), "{multi}");
    assert!(cell_of(&multi, "DSN-023", "desktop").is_number(), "{multi}");
    assert!(cell_of(&multi, "DSN-015", "tablet").is_null(), "{multi}");
    assert!(cell_of(&multi, "DSN-015", "ultrawide").is_null(), "{multi}");
    assert!(cell_of(&multi, "DSN-026", "cross").is_number(), "{multi}");
}

#[test]
fn screenshot_only_detects_clutter_lopsided_harsh_bw_and_low_contrast() {
    let run = |png: &[u8]| -> Value {
        let raw = audit_ux_visual(
            &[("desktop", png)],
            VisualAuditOptions {
                profile: Some("saas-dashboard"),
                json_output: true,
                ..Default::default()
            },
        )
        .unwrap();
        serde_json::from_str(&raw).unwrap()
    };

    // High-frequency 2x2 block checkerboard produces strong Sobel clutter across all tiles.
    let mut clutter = solid_image(160, 160, [244, 246, 248, 255]);
    for y in 0..160u32 {
        for x in 0..160u32 {
            if ((x / 2) + (y / 2)) % 2 == 0 {
                fill_rect(&mut clutter, x, y, 1, 1, [24, 24, 27, 255]);
            }
        }
    }
    let p_clutter = run(&encode_png_rgba(&clutter).unwrap());
    assert!(
        cell_of(&p_clutter, "DSN-023", "desktop").as_f64().unwrap() < 0.0,
        "{p_clutter}"
    );

    // Lopsided left-mass image keeps whitespace valid while triggering optical centroid drift.
    let mut lopsided = solid_image(480, 320, [244, 246, 248, 255]);
    fill_rect(&mut lopsided, 8, 16, 200, 288, [31, 36, 48, 255]);
    let p_lop = run(&encode_png_rgba(&lopsided).unwrap());
    assert!(
        cell_of(&p_lop, "DSN-023", "desktop").as_f64().unwrap() < 0.0,
        "{p_lop}"
    );
    assert!(
        p_lop["findings"][0]["action"]
            .as_str()
            .unwrap()
            .contains("centroid"),
        "{p_lop}"
    );

    // Stark pure #000000 / #ffffff stacked blocks (60% total on #e5e7eb margin) keep centroid_x=0.50 and isolate Review.
    let mut harsh = solid_image(200, 200, [229, 231, 235, 255]);
    fill_rect(&mut harsh, 20, 25, 160, 75, [0, 0, 0, 255]);
    fill_rect(&mut harsh, 20, 100, 160, 75, [255, 255, 255, 255]);
    let p_harsh = run(&encode_png_rgba(&harsh).unwrap());
    assert_eq!(
        cell_of(&p_harsh, "DSN-024", "desktop"),
        json!(-0.25),
        "{p_harsh}"
    );
    assert_eq!(p_harsh["verdict"], "Review", "{p_harsh}");

    // Low-contrast mid-gray-on-gray text band (h=80, aspect=4.5 -> Text, not Media) triggers negative DSN-024.
    let mut low_c = solid_image(480, 320, [176, 176, 176, 255]);
    fill_rect(&mut low_c, 60, 120, 360, 80, [132, 132, 132, 255]);
    fill_rect(&mut low_c, 84, 136, 312, 48, [176, 176, 176, 255]);
    let p_low = run(&encode_png_rgba(&low_c).unwrap());
    assert!(
        cell_of(&p_low, "DSN-024", "desktop").as_f64().unwrap() < 0.0,
        "{p_low}"
    );
    assert_eq!(p_low["verdict"], "High", "{p_low}");
}

#[test]
fn hybrid_mode_enriches_pixels_catches_defects_and_fails_closed() {
    let scene = hybrid_grid_scene();
    let clean_png = make_hybrid_png([31, 36, 48, 255], false);
    let clean_raw = audit_ux_visual(
        &[("desktop", &clean_png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )
    .unwrap();
    let clean: Value = serde_json::from_str(&clean_raw).unwrap();
    assert_eq!(clean["verdict"], "Clean", "{clean_raw}");
    assert_eq!(
        clean["findings"].as_array().unwrap().len(),
        0,
        "{clean_raw}"
    );

    // Low-contrast pixels inside node c2 override DOM absence and fail DSN-024.
    let low_png = make_hybrid_png([184, 188, 194, 255], false);
    let low_raw = audit_ux_visual(
        &[("desktop", &low_png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )
    .unwrap();
    let low: Value = serde_json::from_str(&low_raw).unwrap();
    assert_eq!(low["verdict"], "High", "{low_raw}");
    assert!(
        cell_of(&low, "DSN-024", "desktop").as_f64().unwrap() < 0.0,
        "{low_raw}"
    );

    // Noisy checkerboard in the 4px halo outside node c2 triggers DSN-024.
    let halo_png = make_hybrid_png([31, 36, 48, 255], true);
    let halo_raw = audit_ux_visual(
        &[("desktop", &halo_png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )
    .unwrap();
    let halo: Value = serde_json::from_str(&halo_raw).unwrap();
    assert_eq!(halo["verdict"], "High", "{halo_raw}");
    assert!(
        cell_of(&halo, "DSN-024", "desktop").as_f64().unwrap() < 0.0,
        "{halo_raw}"
    );

    // Barbaric JSON mode + zero canary reflection.
    let canary_scene = scene.replace("\"c2\"", "\"CANARY_VISION_NODE_88\"");
    let barb_raw = audit_ux_visual(
        &[("desktop", &low_png)],
        VisualAuditOptions {
            hybrid_scene_json: Some(&canary_scene),
            barbaric: true,
            json_output: true,
            ..Default::default()
        },
    )
    .unwrap();
    let barb: Value = serde_json::from_str(&barb_raw).unwrap();
    assert_eq!(barb["tone"], "barbaric", "{barb_raw}");
    assert!(barb["verdict_note"].is_string(), "{barb_raw}");
    assert!(!barb_raw.contains("CANARY_VISION_NODE_88"), "{barb_raw}");

    // Unknown profile -> verdict: Incomplete without reflecting canary.
    let bad_prof = audit_ux_visual(
        &[("desktop", &clean_png)],
        VisualAuditOptions {
            profile: Some("CANARY_PROFILE_99"),
            hybrid_scene_json: Some(&scene),
            json_output: true,
            ..Default::default()
        },
    )
    .unwrap();
    let bp: Value = serde_json::from_str(&bad_prof).unwrap();
    assert_eq!(bp["verdict"], "Incomplete", "{bad_prof}");
    assert_eq!(bp["incomplete_reason"], "unknown_profile", "{bad_prof}");
    assert!(!bad_prof.contains("CANARY_PROFILE_99"), "{bad_prof}");

    // Error & fail-closed checks (zero canary reflection in Display messages too)
    assert_eq!(
        audit_ux_visual(&[], VisualAuditOptions::default()),
        Err(VisionError::InvalidViewportTier)
    );
    let bad_tier = audit_ux_visual(
        &[("CANARY_TIER", &clean_png)],
        VisualAuditOptions::default(),
    );
    assert_eq!(bad_tier, Err(VisionError::InvalidViewportTier));
    assert!(!bad_tier.unwrap_err().to_string().contains("CANARY_TIER"));

    assert_eq!(
        audit_ux_visual(
            &[("desktop", &clean_png), ("desktop", &clean_png)],
            VisualAuditOptions::default(),
        ),
        Err(VisionError::DuplicateViewportTier)
    );
    assert_eq!(
        audit_ux_visual(
            &[("phone", &clean_png)],
            VisualAuditOptions {
                hybrid_scene_json: Some(&scene),
                ..Default::default()
            },
        ),
        Err(VisionError::MissingHybridViewport)
    );
    let bad_json = audit_ux_visual(
        &[("desktop", &clean_png)],
        VisualAuditOptions {
            hybrid_scene_json: Some("{CANARY_BAD_JSON"),
            ..Default::default()
        },
    );
    assert_eq!(bad_json, Err(VisionError::InvalidSceneJson));
    assert!(
        !bad_json
            .unwrap_err()
            .to_string()
            .contains("CANARY_BAD_JSON")
    );
    for row in parsed_matrix_null_check(&bp) {
        assert!(row, "{bad_prof}");
    }
}

fn parsed_matrix_null_check(parsed: &Value) -> Vec<bool> {
    parsed["matrix"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|row| COL_NAMES.iter().map(move |c| row["cells"][c].is_null()))
        .collect()
}
