#![forbid(unsafe_code)]

use super::png::VisionError;

const MAX_BITS: usize = 15;
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn refill(&mut self) {
        while self.bits <= 56 && self.pos < self.data.len() {
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.bits += 8;
            self.pos += 1;
        }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, VisionError> {
        if self.bits < n {
            self.refill();
        }
        if self.bits < n {
            return Err(VisionError::InvalidZlib);
        }
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }

    fn align_and_rewind(&mut self) {
        let drop = self.bits & 7;
        self.buf >>= drop;
        self.bits -= drop;
        let rewind = (self.bits / 8) as usize;
        self.pos = self.pos.saturating_sub(rewind);
        self.buf = 0;
        self.bits = 0;
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], VisionError> {
        let end = self.pos.checked_add(len).ok_or(VisionError::InvalidZlib)?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(VisionError::InvalidZlib)?;
        self.pos = end;
        Ok(slice)
    }
}

struct HuffmanTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, VisionError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_BITS {
                return Err(VisionError::InvalidZlib);
            }
            counts[l] = counts[l].checked_add(1).ok_or(VisionError::InvalidZlib)?;
        }
        let mut left: i32 = 1;
        for &c in &counts[1..=MAX_BITS] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(VisionError::InvalidZlib);
            }
        }
        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for l in 1..=MAX_BITS {
            offsets[l] = total;
            total += usize::from(counts[l]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l != 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, VisionError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for &c in &self.counts[1..=MAX_BITS] {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(c);
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or(VisionError::InvalidZlib);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(VisionError::InvalidZlib)
    }
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

pub(super) fn zlib_wrap_stored(raw: &[u8]) -> Vec<u8> {
    const MAX_STORED: usize = 65_535;
    let blocks = raw.len().div_ceil(MAX_STORED).max(1);
    let mut out = Vec::with_capacity(6 + raw.len() + blocks * 5);
    out.extend_from_slice(&[0x78, 0x01]);
    if raw.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    }
    for (idx, chunk) in raw.chunks(MAX_STORED).enumerate() {
        let len = chunk.len() as u16;
        out.push(u8::from(idx + 1 == blocks));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

fn validate_zlib_header(cmf: u8, flg: u8) -> Result<(), VisionError> {
    let cm = cmf & 0x0F;
    let cinfo = cmf >> 4;
    let header = (u16::from(cmf) << 8) | u16::from(flg);
    if cm != 8 || cinfo > 7 || header % 31 != 0 || (flg & 0x20) != 0 {
        return Err(VisionError::InvalidZlib);
    }
    Ok(())
}

fn fixed_tables() -> Result<(HuffmanTable, HuffmanTable), VisionError> {
    let mut lit = [8u8; 288];
    for len in &mut lit[144..256] {
        *len = 9;
    }
    for len in &mut lit[256..280] {
        *len = 7;
    }
    let dist = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&lit)?,
        HuffmanTable::from_lengths(&dist)?,
    ))
}

fn push_repeat(
    lengths: &mut Vec<u8>,
    val: u8,
    count: usize,
    total: usize,
) -> Result<(), VisionError> {
    if count > total.saturating_sub(lengths.len()) {
        return Err(VisionError::InvalidZlib);
    }
    lengths.resize(lengths.len() + count, val);
    Ok(())
}

fn read_dynamic_lengths(
    reader: &mut BitReader<'_>,
    cl_table: &HuffmanTable,
    total: usize,
) -> Result<Vec<u8>, VisionError> {
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        match cl_table.decode(reader)? {
            sym @ 0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or(VisionError::InvalidZlib)?;
                let count = reader.read_bits(2)? as usize + 3;
                push_repeat(&mut lengths, prev, count, total)?;
            }
            17 => {
                let count = reader.read_bits(3)? as usize + 3;
                push_repeat(&mut lengths, 0, count, total)?;
            }
            18 => {
                let count = reader.read_bits(7)? as usize + 11;
                push_repeat(&mut lengths, 0, count, total)?;
            }
            _ => return Err(VisionError::InvalidZlib),
        }
    }
    Ok(lengths)
}

fn read_dynamic_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), VisionError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err(VisionError::InvalidZlib);
    }
    let mut cl_lens = [0u8; 19];
    for &idx in &CODE_LEN_ORDER[..hclen] {
        cl_lens[idx] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lens)?;
    let lengths = read_dynamic_lengths(reader, &cl_table, hlit + hdist)?;
    if lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(VisionError::InvalidZlib);
    }
    let lit = HuffmanTable::from_lengths(&lengths[..hlit])?;
    let dist = HuffmanTable::from_lengths(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn decode_stored_block(
    reader: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), VisionError> {
    reader.align_and_rewind();
    let hdr = reader.read_bytes(4)?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]);
    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
    if (len ^ nlen) != 0xFFFF {
        return Err(VisionError::InvalidZlib);
    }
    let count = usize::from(len);
    if count > max_out.saturating_sub(out.len()) {
        return Err(VisionError::InflateLimit);
    }
    let data = reader.read_bytes(count)?;
    out.extend_from_slice(data);
    Ok(())
}

fn decode_backref(
    reader: &mut BitReader<'_>,
    dist_table: &HuffmanTable,
    sym: u16,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), VisionError> {
    let idx = usize::from(sym - 257);
    let copy_len =
        usize::from(LEN_BASE[idx]) + reader.read_bits(u32::from(LEN_EXTRA[idx]))? as usize;
    let dist_sym = usize::from(dist_table.decode(reader)?);
    if dist_sym >= DIST_BASE.len() {
        return Err(VisionError::InvalidZlib);
    }
    let dist = usize::from(DIST_BASE[dist_sym])
        + reader.read_bits(u32::from(DIST_EXTRA[dist_sym]))? as usize;
    if dist == 0 || dist > out.len() {
        return Err(VisionError::InvalidZlib);
    }
    if copy_len > max_out.saturating_sub(out.len()) {
        return Err(VisionError::InflateLimit);
    }
    for _ in 0..copy_len {
        let byte = out[out.len() - dist];
        out.push(byte);
    }
    Ok(())
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    lit_table: &HuffmanTable,
    dist_table: &HuffmanTable,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), VisionError> {
    loop {
        match lit_table.decode(reader)? {
            sym @ 0..=255 => {
                if out.len() >= max_out {
                    return Err(VisionError::InflateLimit);
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            sym @ 257..=285 => decode_backref(reader, dist_table, sym, out, max_out)?,
            _ => return Err(VisionError::InvalidZlib),
        }
    }
}

pub(super) fn inflate_zlib(bytes: &[u8], max_out: usize) -> Result<Vec<u8>, VisionError> {
    if bytes.len() < 6 {
        return Err(VisionError::InvalidZlib);
    }
    validate_zlib_header(bytes[0], bytes[1])?;
    let deflate = &bytes[2..bytes.len() - 4];
    let trailer = &bytes[bytes.len() - 4..];
    let mut reader = BitReader::new(deflate);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        match reader.read_bits(2)? {
            0 => decode_stored_block(&mut reader, &mut out, max_out)?,
            1 => {
                let (lit, dist) = fixed_tables()?;
                decode_huffman_block(&mut reader, &lit, &dist, &mut out, max_out)?;
            }
            2 => {
                let (lit, dist) = read_dynamic_tables(&mut reader)?;
                decode_huffman_block(&mut reader, &lit, &dist, &mut out, max_out)?;
            }
            _ => return Err(VisionError::InvalidZlib),
        }
        if bfinal == 1 {
            break;
        }
    }
    reader.align_and_rewind();
    if reader.pos != deflate.len() {
        return Err(VisionError::InvalidZlib);
    }
    let expected = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if adler32(&out) != expected {
        return Err(VisionError::InvalidZlib);
    }
    Ok(out)
}
