#![forbid(unsafe_code)]

//! Pure-Rust Zero-Unsafe Baseline JPEG (JFIF) Encoder + BMP/TIFF Decoder (`O3` FIX).
//!
//! Produces strictly metadata-free, zero-EXIF, zero-APP1/APP2/COM baseline 4:4:4 JFIF `.jpg`
//! images directly from Anti-PRNU-scrubbed RGBA8 pixels so `.jpg`/`.jpeg` and `HEIC` photos retain
//! compact `.jpg` format with ZERO camera/device fingerprints!

use shadow_types::ShadowError;

// Standard ISO/IEC 10918-1 Annex K luminance & chrominance quantization tables (scaled for Q ~88).
const BASE_LUMA_QUANT: [u8; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

const BASE_CHROMA_QUANT: [u8; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

// Annex K standard Huffman tables
const DC_LUMA_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_LUMA_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

const DC_CHROMA_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const DC_CHROMA_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

const AC_LUMA_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
const AC_LUMA_VALS: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

const AC_CHROMA_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
const AC_CHROMA_VALS: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
    0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
    0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

fn build_huffman_table(bits: &[u8; 16], vals: &[u8]) -> [(u16, u8); 256] {
    let mut table = [(0u16, 0u8); 256];
    let mut code = 0u32;
    let mut k = 0usize;
    for (i, &count) in bits.iter().enumerate() {
        let len = (i + 1) as u8;
        for _ in 0..count {
            if k < vals.len() {
                table[usize::from(vals[k])] = (code as u16, len);
                k += 1;
            }
            code += 1;
        }
        code <<= 1;
    }
    table
}

fn scale_quant_table(base: &[u8; 64], quality: u8) -> [u8; 64] {
    let q = quality.clamp(10, 98) as i32;
    let scale = if q < 50 { 5000 / q } else { 200 - q * 2 };
    let mut out = [1u8; 64];
    for (i, &v) in base.iter().enumerate() {
        let s = ((i32::from(v) * scale + 50) / 100).clamp(1, 255);
        out[i] = s as u8;
    }
    out
}

struct BitWriter {
    buf: Vec<u8>,
    acc: u32,
    bits: u8,
}

impl BitWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            acc: 0,
            bits: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, value: u16, len: u8) {
        if len == 0 {
            return;
        }
        self.acc = (self.acc << len) | u32::from(value & ((1u32 << len) - 1) as u16);
        self.bits += len;
        while self.bits >= 8 {
            self.bits -= 8;
            let byte = ((self.acc >> self.bits) & 0xFF) as u8;
            self.buf.push(byte);
            if byte == 0xFF {
                self.buf.push(0x00); // JPEG byte-stuffing
            }
        }
    }

    fn flush(&mut self) {
        if self.bits > 0 {
            let pad = 8 - self.bits;
            self.write_bits((1u16 << pad) - 1, pad);
        }
    }
}

#[inline]
fn category_and_bits(val: i32) -> (u8, u16) {
    if val == 0 {
        return (0, 0);
    }
    let abs_v = val.unsigned_abs();
    let cat = (32 - abs_v.leading_zeros()) as u8;
    let bits = if val > 0 {
        val as u16
    } else {
        ((1i32 << cat) - 1 + val) as u16
    };
    (cat, bits)
}

fn dct_2d_8x8(block: &[f32; 64], cos_table: &[[f32; 8]; 8]) -> [f32; 64] {
    let mut tmp = [0.0f32; 64];
    for r in 0..8 {
        for v in 0..8 {
            let mut sum = 0.0f32;
            for x in 0..8 {
                sum += block[r * 8 + x] * cos_table[x][v];
            }
            tmp[r * 8 + v] = sum;
        }
    }
    let mut out = [0.0f32; 64];
    for u in 0..8 {
        let cu = if u == 0 {
            core::f32::consts::FRAC_1_SQRT_2
        } else {
            1.0
        };
        for v in 0..8 {
            let cv = if v == 0 {
                core::f32::consts::FRAC_1_SQRT_2
            } else {
                1.0
            };
            let mut sum = 0.0f32;
            for y in 0..8 {
                sum += tmp[y * 8 + v] * cos_table[y][u];
            }
            out[u * 8 + v] = 0.25 * cu * cv * sum;
        }
    }
    out
}

fn encode_block(
    bw: &mut BitWriter,
    block: &[f32; 64],
    cos_table: &[[f32; 8]; 8],
    quant: &[u8; 64],
    dc_huff: &[(u16, u8); 256],
    ac_huff: &[(u16, u8); 256],
    prev_dc: &mut i32,
) {
    let coeffs = dct_2d_8x8(block, cos_table);
    let mut zz = [0i32; 64];
    for i in 0..64 {
        let idx = ZIGZAG[i];
        let q = f32::from(quant[idx]);
        zz[i] = (coeffs[idx] / q).round() as i32;
    }

    let dc_diff = zz[0] - *prev_dc;
    *prev_dc = zz[0];
    let (dc_cat, dc_bits) = category_and_bits(dc_diff);
    let (hc, hl) = dc_huff[usize::from(dc_cat)];
    bw.write_bits(hc, hl);
    bw.write_bits(dc_bits, dc_cat);

    let mut zero_run = 0u8;
    for &ac in &zz[1..] {
        if ac == 0 {
            zero_run += 1;
        } else {
            while zero_run >= 16 {
                let (zc, zl) = ac_huff[0xF0];
                bw.write_bits(zc, zl);
                zero_run -= 16;
            }
            let (cat, bits) = category_and_bits(ac);
            let sym = (zero_run << 4) | cat;
            let (hc, hl) = ac_huff[usize::from(sym)];
            bw.write_bits(hc, hl);
            bw.write_bits(bits, cat);
            zero_run = 0;
        }
    }
    if zero_run > 0 {
        let (ec, el) = ac_huff[0x00]; // EOB
        bw.write_bits(ec, el);
    }
}

fn write_dqt(out: &mut Vec<u8>, table_id: u8, quant: &[u8; 64]) {
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 67, table_id]);
    for &idx in &ZIGZAG {
        out.push(quant[idx]);
    }
}

fn write_dht(out: &mut Vec<u8>, class_and_id: u8, bits: &[u8; 16], vals: &[u8]) {
    let len = (2 + 1 + 16 + vals.len()) as u16;
    out.extend_from_slice(&[0xFF, 0xC4]);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(class_and_id);
    out.extend_from_slice(bits);
    out.extend_from_slice(vals);
}

/// Encode clean RGBA8 pixels into a strictly zero-metadata Baseline JFIF `.jpg` (`quality` 10..=98).
pub fn encode_clean_rgba_jpeg(
    rgba: &[u8],
    width: u32,
    height: u32,
    quality: u8,
) -> Result<Vec<u8>, ShadowError> {
    if width == 0 || height == 0 || width > 65_535 || height > 65_535 {
        return Err(ShadowError::MediaSanitizationRejected(
            "JPEG dimensions out of valid range".into(),
        ));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("JPEG pixel overflow".into()))?;
    if rgba.len() != expected {
        return Err(ShadowError::MediaSanitizationRejected(
            "JPEG RGBA buffer length mismatch".into(),
        ));
    }

    let q_luma = scale_quant_table(&BASE_LUMA_QUANT, quality);
    let q_chroma = scale_quant_table(&BASE_CHROMA_QUANT, quality);
    let dc_luma = build_huffman_table(&DC_LUMA_BITS, &DC_LUMA_VALS);
    let dc_chroma = build_huffman_table(&DC_CHROMA_BITS, &DC_CHROMA_VALS);
    let ac_luma = build_huffman_table(&AC_LUMA_BITS, &AC_LUMA_VALS);
    let ac_chroma = build_huffman_table(&AC_CHROMA_BITS, &AC_CHROMA_VALS);

    let mut cos_table = [[0.0f32; 8]; 8];
    for (x, row) in cos_table.iter_mut().enumerate() {
        for (u, cell) in row.iter_mut().enumerate() {
            *cell = (((2 * x + 1) * u) as f32 * core::f32::consts::PI / 16.0).cos();
        }
    }

    let mut out = Vec::with_capacity((width as usize * height as usize) / 2 + 1024);
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // Minimal JFIF APP0 (zero EXIF/GPS/XMP/ICC/camera/software!)
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    // DQT
    write_dqt(&mut out, 0, &q_luma);
    write_dqt(&mut out, 1, &q_chroma);
    // SOF0 (Baseline DCT, 8-bit, 3 components, 4:4:4 sampling 1x1)
    out.extend_from_slice(&[0xFF, 0xC0, 0x00, 17, 8]);
    out.extend_from_slice(&(height as u16).to_be_bytes());
    out.extend_from_slice(&(width as u16).to_be_bytes());
    out.extend_from_slice(&[3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]);
    // DHT
    write_dht(&mut out, 0x00, &DC_LUMA_BITS, &DC_LUMA_VALS);
    write_dht(&mut out, 0x10, &AC_LUMA_BITS, &AC_LUMA_VALS);
    write_dht(&mut out, 0x01, &DC_CHROMA_BITS, &DC_CHROMA_VALS);
    write_dht(&mut out, 0x11, &AC_CHROMA_BITS, &AC_CHROMA_VALS);
    // SOS
    out.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 12, 3, 1, 0x00, 2, 0x11, 3, 0x11, 0x00, 0x3F, 0x00,
    ]);

    let mut bw = BitWriter::new((width as usize * height as usize) / 2);
    let mut prev_y = 0i32;
    let mut prev_cb = 0i32;
    let mut prev_cr = 0i32;
    let w = width as usize;
    let h = height as usize;

    let mut y_blk = [0.0f32; 64];
    let mut cb_blk = [0.0f32; 64];
    let mut cr_blk = [0.0f32; 64];

    for by in (0..h).step_by(8) {
        for bx in (0..w).step_by(8) {
            for dy in 0..8 {
                let sy = (by + dy).min(h - 1);
                for dx in 0..8 {
                    let sx = (bx + dx).min(w - 1);
                    let p = (sy * w + sx) * 4;
                    let r = f32::from(rgba[p]);
                    let g = f32::from(rgba[p + 1]);
                    let b = f32::from(rgba[p + 2]);
                    let i = dy * 8 + dx;
                    y_blk[i] = 0.299 * r + 0.587 * g + 0.114 * b - 128.0;
                    cb_blk[i] = -0.168_736 * r - 0.331_264 * g + 0.5 * b;
                    cr_blk[i] = 0.5 * r - 0.418_688 * g - 0.081_312 * b;
                }
            }
            encode_block(
                &mut bw,
                &y_blk,
                &cos_table,
                &q_luma,
                &dc_luma,
                &ac_luma,
                &mut prev_y,
            );
            encode_block(
                &mut bw,
                &cb_blk,
                &cos_table,
                &q_chroma,
                &dc_chroma,
                &ac_chroma,
                &mut prev_cb,
            );
            encode_block(
                &mut bw,
                &cr_blk,
                &cos_table,
                &q_chroma,
                &dc_chroma,
                &ac_chroma,
                &mut prev_cr,
            );
        }
    }
    bw.flush();
    out.extend_from_slice(&bw.buf);
    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    Ok(out)
}

/// Pure-Rust BMP (`BM`) 24-bit / 32-bit uncompressed decoder -> clean RGBA8 for full pixel CDR!
pub fn decode_bmp_to_rgba(raw: &[u8], max_dim: u32) -> Result<(u32, u32, Vec<u8>), ShadowError> {
    if raw.len() < 54 || &raw[0..2] != b"BM" {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid BMP header".into(),
        ));
    }
    let pixel_offset = u32::from_le_bytes([raw[10], raw[11], raw[12], raw[13]]) as usize;
    let dib_size = u32::from_le_bytes([raw[14], raw[15], raw[16], raw[17]]);
    if dib_size < 40 {
        return Err(ShadowError::MediaSanitizationRejected(
            "unsupported BMP DIB header".into(),
        ));
    }
    let w_i32 = i32::from_le_bytes([raw[18], raw[19], raw[20], raw[21]]);
    let h_i32 = i32::from_le_bytes([raw[22], raw[23], raw[24], raw[25]]);
    let bpp = u16::from_le_bytes([raw[28], raw[29]]);
    let compression = u32::from_le_bytes([raw[30], raw[31], raw[32], raw[33]]);
    if w_i32 <= 0
        || h_i32 == 0
        || (compression != 0 && compression != 3)
        || (bpp != 24 && bpp != 32)
    {
        return Err(ShadowError::MediaSanitizationRejected(
            "unsupported BMP encoding/bpp".into(),
        ));
    }
    let top_down = h_i32 < 0;
    let w = w_i32 as u32;
    let h = h_i32.unsigned_abs();
    if w > max_dim || h > max_dim || (w as usize).saturating_mul(h as usize) > 16_777_216 {
        return Err(ShadowError::MediaSanitizationRejected(
            "BMP dimensions exceed CDR bounds".into(),
        ));
    }
    let bytes_per_px = usize::from(bpp / 8);
    let stride = (w as usize * bytes_per_px).div_ceil(4) * 4;
    let needed = pixel_offset
        .checked_add(stride.checked_mul(h as usize).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("BMP row stride overflow".into())
        })?)
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("BMP size overflow".into()))?;
    if needed > raw.len() {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated BMP pixel data".into(),
        ));
    }
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    for y in 0..(h as usize) {
        let src_row = if top_down { y } else { (h as usize) - 1 - y };
        let row_start = pixel_offset + src_row * stride;
        for x in 0..(w as usize) {
            let s = row_start + x * bytes_per_px;
            let d = (y * (w as usize) + x) * 4;
            rgba[d] = raw[s + 2]; // R
            rgba[d + 1] = raw[s + 1]; // G
            rgba[d + 2] = raw[s]; // B
            rgba[d + 3] = if bytes_per_px == 4 { raw[s + 3] } else { 255 };
        }
    }
    Ok((w, h, rgba))
}

/// Pure-Rust Uncompressed RGB/RGBA TIFF (`II*` / `MM*`) decoder -> clean RGBA8 for full pixel CDR!
pub fn decode_uncompressed_tiff_to_rgba(
    raw: &[u8],
    max_dim: u32,
) -> Result<(u32, u32, Vec<u8>), ShadowError> {
    if raw.len() < 16 {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated TIFF".into(),
        ));
    }
    let le = if &raw[0..4] == b"II*\x00" {
        true
    } else if &raw[0..4] == b"MM\x00*" {
        false
    } else {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid TIFF magic".into(),
        ));
    };
    let r16 = |o: usize| -> u16 {
        if le {
            u16::from_le_bytes([raw[o], raw[o + 1]])
        } else {
            u16::from_be_bytes([raw[o], raw[o + 1]])
        }
    };
    let r32 = |o: usize| -> u32 {
        if le {
            u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]])
        } else {
            u32::from_be_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]])
        }
    };
    let ifd_off = r32(4) as usize;
    if ifd_off.checked_add(2).is_none_or(|e| e > raw.len()) {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid TIFF IFD offset".into(),
        ));
    }
    let count = usize::from(r16(ifd_off)).min(128);
    let mut width = 0u32;
    let mut height = 0u32;
    let mut compression = 1u32;
    let mut samples_per_px = 3u32;
    let mut strip_offsets: Vec<usize> = Vec::new();
    let mut strip_counts: Vec<usize> = Vec::new();

    for i in 0..count {
        let e = ifd_off + 2 + i * 12;
        if e + 12 > raw.len() {
            break;
        }
        let tag = r16(e);
        let ty = r16(e + 2);
        let cnt = r32(e + 4) as usize;
        let val_single = if ty == 3 {
            u32::from(r16(e + 8))
        } else {
            r32(e + 8)
        };
        let read_vec = |out: &mut Vec<usize>| {
            if cnt == 1 {
                out.push(val_single as usize);
            } else {
                let ptr = r32(e + 8) as usize;
                let step = if ty == 3 { 2 } else { 4 };
                for j in 0..cnt.min(4096) {
                    let p = ptr + j * step;
                    if p + step <= raw.len() {
                        out.push(if ty == 3 {
                            usize::from(r16(p))
                        } else {
                            r32(p) as usize
                        });
                    }
                }
            }
        };
        match tag {
            256 => width = val_single,
            257 => height = val_single,
            259 => compression = val_single,
            273 => read_vec(&mut strip_offsets),
            277 => samples_per_px = val_single,
            279 => read_vec(&mut strip_counts),
            _ => {}
        }
    }
    if compression != 1
        || width == 0
        || height == 0
        || width > max_dim
        || height > max_dim
        || (samples_per_px != 3 && samples_per_px != 4 && samples_per_px != 1)
    {
        return Err(ShadowError::MediaSanitizationRejected(
            "unsupported TIFF compression/layout".into(),
        ));
    }
    let total_px = (width as usize).saturating_mul(height as usize);
    if total_px > 16_777_216 {
        return Err(ShadowError::MediaSanitizationRejected(
            "TIFF pixel cap exceeded".into(),
        ));
    }
    let mut raw_px = Vec::with_capacity(total_px * samples_per_px as usize);
    for (idx, &so) in strip_offsets.iter().enumerate() {
        let sc = strip_counts.get(idx).copied().unwrap_or(0);
        if so.checked_add(sc).is_some_and(|end| end <= raw.len()) {
            raw_px.extend_from_slice(&raw[so..so + sc]);
        }
    }
    let needed = total_px * (samples_per_px as usize);
    if raw_px.len() < needed {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated TIFF strip payload".into(),
        ));
    }
    let mut rgba = Vec::with_capacity(total_px * 4);
    match samples_per_px {
        4 => rgba.extend_from_slice(&raw_px[..needed]),
        3 => {
            for px in raw_px[..needed].as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        _ => {
            for &g in &raw_px[..needed] {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
    }
    Ok((width, height, rgba))
}
