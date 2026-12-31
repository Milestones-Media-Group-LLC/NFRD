#![forbid(unsafe_code)]

use std::fmt;

use super::inflate::{inflate_zlib, zlib_wrap_stored};

pub const MAX_PNG_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMAGE_DIM: u32 = 4096;
pub const MAX_IMAGE_PIXELS: usize = 4_194_304;

const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const CRC_TABLE: [u32; 256] = make_crc_table();

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RgbaImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl RgbaImage {
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        if x >= self.width || y >= self.height {
            return [0; 4];
        }
        let off = u64::from(y) * u64::from(self.width) + u64::from(x);
        let px = off
            .checked_mul(4)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.pixels.get(i..)?.get(..4));
        px.map_or([0; 4], |p| [p[0], p[1], p[2], p[3]])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisionError {
    InputLimit,
    InvalidSignature,
    Truncated,
    InvalidCrc,
    InvalidHeader,
    UnsupportedPng,
    InvalidZlib,
    InflateLimit,
    DimensionLimit,
    InvalidViewportTier,
    DuplicateViewportTier,
    MissingHybridViewport,
    InvalidSceneJson,
    ProfileInvalid,
    SerializeFailed,
}

impl fmt::Display for VisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MESSAGES: [&str; 15] = [
            "vision input exceeds maximum byte limit",
            "invalid PNG file signature",
            "truncated PNG data stream",
            "PNG chunk CRC-32 verification failed",
            "invalid PNG header or ancillary metadata",
            "unsupported PNG color type, bit depth, or interlacing",
            "invalid zlib or DEFLATE compressed stream",
            "decompressed image payload exceeded safety limit",
            "image dimensions exceed maximum pixel limit",
            "invalid or missing viewport tier specification",
            "duplicate viewport tier supplied",
            "hybrid scene JSON is missing requested viewport tier",
            "invalid hybrid UX scene JSON payload",
            "invalid design profile specification",
            "failed to serialize visual audit output",
        ];
        f.write_str(MESSAGES[*self as usize])
    }
}

impl std::error::Error for VisionError {}

enum PixelFormat {
    Gray(Option<u16>),
    Rgb(Option<(u16, u16, u16)>),
    Indexed { pal: Vec<[u8; 3]>, alphas: Vec<u8> },
    GrayAlpha,
    Rgba,
}

impl PixelFormat {
    fn bpp(&self) -> usize {
        match self {
            Self::Gray(_) | Self::Indexed { .. } => 1,
            Self::GrayAlpha => 2,
            Self::Rgb(_) => 3,
            Self::Rgba => 4,
        }
    }
}

struct ChunkState {
    width: u32,
    height: u32,
    color_type: u8,
    palette: Option<Vec<[u8; 3]>>,
    trns: Option<Vec<u8>>,
    idat: Vec<u8>,
    seen_idat: bool,
}

fn chunk_crc(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc = (crc >> 8) ^ CRC_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    !crc
}

fn read_be_u32(slice: &[u8]) -> Result<u32, VisionError> {
    let arr: [u8; 4] = slice.try_into().map_err(|_| VisionError::Truncated)?;
    Ok(u32::from_be_bytes(arr))
}

fn validate_dimensions(width: u32, height: u32) -> Result<usize, VisionError> {
    if width == 0 || height == 0 {
        return Err(VisionError::InvalidHeader);
    }
    if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(VisionError::DimensionLimit);
    }
    let pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or(VisionError::DimensionLimit)?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err(VisionError::DimensionLimit);
    }
    Ok(pixels)
}

fn parse_ihdr(data: &[u8]) -> Result<(u32, u32, u8), VisionError> {
    if data.len() != 13 {
        return Err(VisionError::InvalidHeader);
    }
    let width = read_be_u32(&data[0..4])?;
    let height = read_be_u32(&data[4..8])?;
    validate_dimensions(width, height)?;
    if (data[8], data[10], data[11], data[12]) != (8, 0, 0, 0) {
        return Err(VisionError::UnsupportedPng);
    }
    if !matches!(data[9], 0 | 2 | 3 | 4 | 6) {
        return Err(VisionError::UnsupportedPng);
    }
    Ok((width, height, data[9]))
}

fn read_chunk<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<([u8; 4], &'a [u8]), VisionError> {
    let head = bytes
        .get(*pos..pos.saturating_add(8))
        .ok_or(VisionError::Truncated)?;
    let len_u32 = read_be_u32(&head[0..4])?;
    if len_u32 > i32::MAX as u32 {
        return Err(VisionError::Truncated);
    }
    let ctype: [u8; 4] = head[4..8].try_into().map_err(|_| VisionError::Truncated)?;
    let start = *pos + 8;
    let end = start
        .checked_add(len_u32 as usize)
        .ok_or(VisionError::Truncated)?;
    let crc_end = end.checked_add(4).ok_or(VisionError::Truncated)?;
    let data = bytes.get(start..end).ok_or(VisionError::Truncated)?;
    let crc_bytes = bytes.get(end..crc_end).ok_or(VisionError::Truncated)?;
    if chunk_crc(&ctype, data) != read_be_u32(crc_bytes)? {
        return Err(VisionError::InvalidCrc);
    }
    *pos = crc_end;
    Ok((ctype, data))
}

fn set_palette(state: &mut ChunkState, data: &[u8]) -> Result<(), VisionError> {
    let invalid = state.palette.is_some() || state.seen_idat || data.is_empty() || data.len() > 768;
    if invalid || !data.len().is_multiple_of(3) {
        return Err(VisionError::InvalidHeader);
    }
    state.palette = Some(data.as_chunks::<3>().0.to_vec());
    Ok(())
}

fn set_trns(state: &mut ChunkState, data: &[u8]) -> Result<(), VisionError> {
    if state.trns.is_some() || state.seen_idat {
        return Err(VisionError::InvalidHeader);
    }
    state.trns = Some(data.to_vec());
    Ok(())
}

fn push_idat(state: &mut ChunkState, data: &[u8]) -> Result<(), VisionError> {
    if data.len() > MAX_PNG_BYTES.saturating_sub(state.idat.len()) {
        return Err(VisionError::InputLimit);
    }
    state.idat.extend_from_slice(data);
    state.seen_idat = true;
    Ok(())
}

fn apply_chunk(state: &mut ChunkState, ctype: [u8; 4], data: &[u8]) -> Result<bool, VisionError> {
    match &ctype {
        b"PLTE" => set_palette(state, data)?,
        b"tRNS" => set_trns(state, data)?,
        b"IDAT" => push_idat(state, data)?,
        b"IEND" if data.is_empty() && state.seen_idat => return Ok(true),
        b"IHDR" | b"IEND" => return Err(VisionError::InvalidHeader),
        _ if (ctype[0] & 0x20) == 0 => return Err(VisionError::UnsupportedPng),
        _ => {}
    }
    Ok(false)
}

fn parse_chunks(bytes: &[u8]) -> Result<ChunkState, VisionError> {
    let mut pos = PNG_SIG.len();
    let (first_type, first_data) = read_chunk(bytes, &mut pos)?;
    if &first_type != b"IHDR" {
        return Err(VisionError::InvalidHeader);
    }
    let (width, height, color_type) = parse_ihdr(first_data)?;
    let mut state = ChunkState {
        width,
        height,
        color_type,
        palette: None,
        trns: None,
        idat: Vec::new(),
        seen_idat: false,
    };
    while pos < bytes.len() {
        let (ctype, data) = read_chunk(bytes, &mut pos)?;
        if apply_chunk(&mut state, ctype, data)? {
            return Ok(state);
        }
    }
    Err(VisionError::Truncated)
}

fn build_pixel_format(
    color_type: u8,
    palette: Option<Vec<[u8; 3]>>,
    trns: Option<Vec<u8>>,
) -> Result<PixelFormat, VisionError> {
    match (color_type, trns) {
        (0, None) => Ok(PixelFormat::Gray(None)),
        (0, Some(t)) if t.len() == 2 => {
            Ok(PixelFormat::Gray(Some(u16::from_be_bytes([t[0], t[1]]))))
        }
        (2, None) => Ok(PixelFormat::Rgb(None)),
        (2, Some(t)) if t.len() == 6 => Ok(PixelFormat::Rgb(Some((
            u16::from_be_bytes([t[0], t[1]]),
            u16::from_be_bytes([t[2], t[3]]),
            u16::from_be_bytes([t[4], t[5]]),
        )))),
        (3, trns) => {
            let pal = palette.ok_or(VisionError::InvalidHeader)?;
            let alphas = trns.unwrap_or_default();
            if alphas.len() > pal.len() {
                return Err(VisionError::InvalidHeader);
            }
            Ok(PixelFormat::Indexed { pal, alphas })
        }
        (4, None) => Ok(PixelFormat::GrayAlpha),
        (6, None) => Ok(PixelFormat::Rgba),
        _ => Err(VisionError::InvalidHeader),
    }
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (ai, bi, ci) = (i32::from(a), i32::from(b), i32::from(c));
    let p = ai + bi - ci;
    let (pa, pb, pc) = ((p - ai).abs(), (p - bi).abs(), (p - ci).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn unfilter_row(
    filter: u8,
    src: &[u8],
    prev: &[u8],
    curr: &mut [u8],
    bpp: usize,
) -> Result<(), VisionError> {
    if filter > 4 {
        return Err(VisionError::UnsupportedPng);
    }
    for i in 0..src.len() {
        let a = if i >= bpp { curr[i - bpp] } else { 0 };
        let b = prev[i];
        let c = if i >= bpp { prev[i - bpp] } else { 0 };
        let pred = match filter {
            0 => 0,
            1 => a,
            2 => b,
            3 => ((u16::from(a) + u16::from(b)) >> 1) as u8,
            _ => paeth(a, b, c),
        };
        curr[i] = src[i].wrapping_add(pred);
    }
    Ok(())
}

fn expand_indexed(
    row: &[u8],
    pal: &[[u8; 3]],
    alphas: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), VisionError> {
    for &idx in row {
        let rgb = pal
            .get(usize::from(idx))
            .ok_or(VisionError::InvalidHeader)?;
        let a = alphas.get(usize::from(idx)).copied().unwrap_or(255);
        out.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
    }
    Ok(())
}

fn expand_row(row: &[u8], fmt: &PixelFormat, out: &mut Vec<u8>) -> Result<(), VisionError> {
    match fmt {
        PixelFormat::Gray(key) => {
            for &g in row {
                let a = u8::from(*key != Some(u16::from(g))) * 255;
                out.extend_from_slice(&[g, g, g, a]);
            }
        }
        PixelFormat::Rgb(key) => {
            for &[r, g, b] in row.as_chunks::<3>().0 {
                let rgb = (u16::from(r), u16::from(g), u16::from(b));
                let a = u8::from(*key != Some(rgb)) * 255;
                out.extend_from_slice(&[r, g, b, a]);
            }
        }
        PixelFormat::Indexed { pal, alphas } => expand_indexed(row, pal, alphas, out)?,
        PixelFormat::GrayAlpha => {
            for &[g, a] in row.as_chunks::<2>().0 {
                out.extend_from_slice(&[g, g, g, a]);
            }
        }
        PixelFormat::Rgba => out.extend_from_slice(row),
    }
    Ok(())
}

pub fn decode_png(bytes: &[u8]) -> Result<RgbaImage, VisionError> {
    if bytes.len() > MAX_PNG_BYTES {
        return Err(VisionError::InputLimit);
    }
    if !bytes.starts_with(&PNG_SIG) {
        return Err(VisionError::InvalidSignature);
    }
    let state = parse_chunks(bytes)?;
    let fmt = build_pixel_format(state.color_type, state.palette, state.trns)?;
    let bpp = fmt.bpp();
    let row_bytes = (state.width as usize) * bpp;
    let stride = row_bytes + 1;
    let expected_raw = (state.height as usize) * stride;
    let raw = inflate_zlib(&state.idat, expected_raw)?;
    if raw.len() != expected_raw {
        return Err(VisionError::Truncated);
    }
    let (mut prev, mut curr) = (vec![0u8; row_bytes], vec![0u8; row_bytes]);
    let mut pixels = Vec::with_capacity((state.width as usize) * (state.height as usize) * 4);
    for line in raw.chunks_exact(stride) {
        unfilter_row(line[0], &line[1..], &prev, &mut curr, bpp)?;
        expand_row(&curr, &fmt, &mut pixels)?;
        std::mem::swap(&mut prev, &mut curr);
    }
    Ok(RgbaImage {
        width: state.width,
        height: state.height,
        pixels,
    })
}

fn write_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) -> Result<(), VisionError> {
    let len = u32::try_from(data.len()).map_err(|_| VisionError::SerializeFailed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    out.extend_from_slice(&chunk_crc(chunk_type, data).to_be_bytes());
    Ok(())
}

pub fn encode_png_rgba(img: &RgbaImage) -> Result<Vec<u8>, VisionError> {
    let pixel_count = validate_dimensions(img.width, img.height)?;
    if img.pixels.len() != pixel_count * 4 {
        return Err(VisionError::InvalidHeader);
    }
    let row_bytes = (img.width as usize) * 4;
    let mut raw = Vec::with_capacity((img.height as usize) * (row_bytes + 1));
    for row in img.pixels.chunks_exact(row_bytes) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let zlib = zlib_wrap_stored(&raw);
    let mut png = Vec::with_capacity(PNG_SIG.len() + 49 + zlib.len());
    png.extend_from_slice(&PNG_SIG);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&img.width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&img.height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    write_chunk(&mut png, b"IHDR", &ihdr)?;
    write_chunk(&mut png, b"IDAT", &zlib)?;
    write_chunk(&mut png, b"IEND", &[])?;
    Ok(png)
}
