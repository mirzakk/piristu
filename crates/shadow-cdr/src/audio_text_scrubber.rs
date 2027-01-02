#![forbid(unsafe_code)]

//! Pure-Rust Zero-Unsafe Audio, Web/Vector/RTF, and Plain-Text Privacy Scrubber (`O3` FIX).
//!
//! Formats covered with preserved extension & ZERO owner/GPS/tracking/stego leakage:
//! - `.mp3`: strips ID3v2, ID3v1, ID3v1+, APEv2, and Lyrics3 tags.
//! - `.wav`: strict RIFF/WAVE chunk allowlist (`fmt ` + `data` only) + 50/60 Hz ENF power-grid notch filter!
//! - `.flac`: strips `VORBIS_COMMENT`, `PICTURE`, `APPLICATION`, `CUESHEET`, `PADDING`.
//! - `.ogg`: wipes `VorbisComment` & `OpusTags` vendor/user comments + recomputes exact Ogg CRC-32!
//! - `.svg` / `.html`: removes `<script>`, `<foreignObject>`, `<iframe>`, `<object>`, `<embed>`, `<metadata>`,
//!   `<rdf:RDF>`, comments, `on*=` event handlers, `javascript:`/`http(s)://` external tracking URLs, Inkscape/Adobe tags.
//! - `.rtf`: balanced-brace scrubber removing `{\info ...}`, `{\*\datastore ...}`, `{\object ...}`, `{\*\rsidtbl ...}`,
//!   `\rsid*` session IDs, and external `INCLUDEPICTURE` / `HYPERLINK` tracking fields.
//! - `.txt` / `.md` / `.csv` / `.json` / `.xml` / `.log`: strips BOM + invisible Unicode Zero-Width / BiDi /
//!   Tag-Plane (`U+E0000..E007F`) canary steganography characters!

use shadow_types::ShadowError;

/// Strip ID3v2 (leading/chained), ID3v1, ID3v1+, APEv2, and Lyrics3 tags from an MP3 audio stream.
pub fn scrub_mp3_metadata(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if raw.is_empty() {
        return Err(ShadowError::MediaSanitizationRejected("empty MP3".into()));
    }
    let mut start = 0usize;
    // Strip one or more leading ID3v2 tags (`ID3` + ver[2] + flags[1] + synchsafe_size[4])
    while start + 10 <= raw.len() && &raw[start..start + 3] == b"ID3" {
        let flags = raw[start + 5];
        let s0 = usize::from(raw[start + 6] & 0x7F);
        let s1 = usize::from(raw[start + 7] & 0x7F);
        let s2 = usize::from(raw[start + 8] & 0x7F);
        let s3 = usize::from(raw[start + 9] & 0x7F);
        let tag_size = (s0 << 21) | (s1 << 14) | (s2 << 7) | s3;
        let footer = if (flags & 0x10) != 0 { 10 } else { 0 };
        let next = start.saturating_add(10 + tag_size + footer);
        if next <= raw.len() {
            start = next;
        } else {
            break;
        }
    }

    let mut end = raw.len();
    // Iteratively strip trailing ID3v1 (`TAG`, 128 B), ID3v1+ (`TAG+`, 227 B), APEv2 (`APETAGEX`), Lyrics3
    loop {
        let before = end;
        if end >= start + 128 && &raw[end - 128..end - 125] == b"TAG" {
            end -= 128;
            if end >= start + 227 && &raw[end - 227..end - 223] == b"TAG+" {
                end -= 227;
            }
        }
        if end >= start + 32 && &raw[end - 32..end - 24] == b"APETAGEX" {
            let ape_size =
                u32::from_le_bytes([raw[end - 20], raw[end - 19], raw[end - 18], raw[end - 17]])
                    as usize;
            let flags =
                u32::from_le_bytes([raw[end - 12], raw[end - 11], raw[end - 10], raw[end - 9]]);
            let has_header = (flags & (1 << 31)) != 0;
            let total = ape_size.saturating_add(if has_header { 32 } else { 0 });
            if total <= end - start {
                end -= total;
            }
        }
        if end >= start + 15
            && &raw[end - 9..end] == b"LYRICS200"
            && let Ok(len_str) = core::str::from_utf8(&raw[end - 15..end - 9])
            && let Ok(l3_len) = len_str.parse::<usize>()
        {
            let total = l3_len.saturating_add(15);
            if total <= end - start {
                end -= total;
            }
        }
        if end == before {
            break;
        }
    }

    if start >= end {
        return Err(ShadowError::MediaSanitizationRejected(
            "MP3 contains no audio frames after metadata removal".into(),
        ));
    }
    Ok(raw[start..end].to_vec())
}

/// Strict allowlist RIFF/WAVE scrubber (`fmt ` + `data` only) + optional 50/60 Hz ENF power-grid notch filter!
pub fn scrub_wav_metadata(raw: &[u8], apply_enf_notch: bool) -> Result<Vec<u8>, ShadowError> {
    if raw.len() < 12 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WAVE" {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid RIFF/WAVE header".into(),
        ));
    }
    let mut pos = 12usize;
    let mut fmt_chunk: Option<Vec<u8>> = None;
    let mut data_chunk: Option<Vec<u8>> = None;

    while pos + 8 <= raw.len() {
        let id = &raw[pos..pos + 4];
        let size =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        pos += 8;
        if pos.checked_add(size).is_none_or(|e| e > raw.len()) {
            break;
        }
        if id == b"fmt " && fmt_chunk.is_none() {
            fmt_chunk = Some(raw[pos..pos + size].to_vec());
        } else if id == b"data" && data_chunk.is_none() {
            data_chunk = Some(raw[pos..pos + size].to_vec());
        }
        // All other chunks (`LIST`/`INFO`, `bext`, `iXML`, `id3 `, `cue `, `JUNK`, etc.) are dropped!
        pos += size + (size & 1);
    }

    let fmt = fmt_chunk
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("WAV missing fmt chunk".into()))?;
    let mut data = data_chunk
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("WAV missing data chunk".into()))?;

    // Optional 50 Hz + 60 Hz biquad notch filter destroying Electrical Network Frequency (ENF) timestamping!
    if apply_enf_notch && fmt.len() >= 16 {
        let audio_fmt = u16::from_le_bytes([fmt[0], fmt[1]]);
        let channels = usize::from(u16::from_le_bytes([fmt[2], fmt[3]]));
        let sample_rate = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
        let bits_per_sample = u16::from_le_bytes([fmt[14], fmt[15]]);
        if audio_fmt == 1
            && (1..=2).contains(&channels)
            && (8_000..=96_000).contains(&sample_rate)
            && bits_per_sample == 16
        {
            apply_enf_50_60hz_notch_pcm16(&mut data, channels, f64::from(sample_rate));
        }
    }

    let fmt_pad = fmt.len() & 1;
    let data_pad = data.len() & 1;
    let riff_size = 4 + 8 + fmt.len() + fmt_pad + 8 + data.len() + data_pad;
    let mut out = Vec::with_capacity(8 + riff_size);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(riff_size as u32).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    out.extend_from_slice(&fmt);
    if fmt_pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&data);
    if data_pad == 1 {
        out.push(0);
    }
    Ok(out)
}

fn apply_enf_50_60hz_notch_pcm16(pcm_le: &mut [u8], channels: usize, fs: f64) {
    for &freq in &[50.0f64, 60.0f64] {
        let w0 = 2.0 * core::f64::consts::PI * freq / fs;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / (2.0 * 18.0);
        let a0 = 1.0 + alpha;
        let b0 = 1.0 / a0;
        let b1 = (-2.0 * cos_w0) / a0;
        let b2 = 1.0 / a0;
        let a1 = (-2.0 * cos_w0) / a0;
        let a2 = (1.0 - alpha) / a0;

        for ch in 0..channels {
            let mut x1 = 0.0f64;
            let mut x2 = 0.0f64;
            let mut y1 = 0.0f64;
            let mut y2 = 0.0f64;
            let step = channels * 2;
            let mut pos = ch * 2;
            while pos + 2 <= pcm_le.len() {
                let x0 = f64::from(i16::from_le_bytes([pcm_le[pos], pcm_le[pos + 1]]));
                let y0 = b0 * x0 + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2;
                x2 = x1;
                x1 = x0;
                y2 = y1;
                y1 = y0;
                let clamped = y0.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
                let b = clamped.to_le_bytes();
                pcm_le[pos] = b[0];
                pcm_le[pos + 1] = b[1];
                pos += step;
            }
        }
    }
}

/// Strip `VORBIS_COMMENT` (4), `PICTURE` (6), `APPLICATION` (2), `CUESHEET` (5), and `PADDING` (1)
/// metadata blocks from a `.flac` file while preserving exact `STREAMINFO` (0), `SEEKTABLE` (3), and audio frames!
pub fn scrub_flac_metadata(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if raw.len() < 42 || &raw[0..4] != b"fLaC" {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid FLAC magic".into(),
        ));
    }
    let mut pos = 4usize;
    let mut kept_blocks: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut last = false;

    while !last && pos + 4 <= raw.len() {
        let hdr = raw[pos];
        last = (hdr & 0x80) != 0;
        let block_type = hdr & 0x7F;
        let len = (usize::from(raw[pos + 1]) << 16)
            | (usize::from(raw[pos + 2]) << 8)
            | usize::from(raw[pos + 3]);
        pos += 4;
        if pos.checked_add(len).is_none_or(|e| e > raw.len()) {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated FLAC metadata block".into(),
            ));
        }
        // Keep ONLY STREAMINFO (0) and SEEKTABLE (3)
        if block_type == 0 || block_type == 3 {
            kept_blocks.push((block_type, raw[pos..pos + len].to_vec()));
        }
        pos += len;
    }
    if kept_blocks.is_empty() || kept_blocks[0].0 != 0 {
        return Err(ShadowError::MediaSanitizationRejected(
            "FLAC missing STREAMINFO block".into(),
        ));
    }

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(b"fLaC");
    let count = kept_blocks.len();
    for (idx, (btype, payload)) in kept_blocks.into_iter().enumerate() {
        let is_last = if idx + 1 == count { 0x80 } else { 0x00 };
        out.push(is_last | (btype & 0x7F));
        let l = payload.len();
        out.push(((l >> 16) & 0xFF) as u8);
        out.push(((l >> 8) & 0xFF) as u8);
        out.push((l & 0xFF) as u8);
        out.extend_from_slice(&payload);
    }
    out.extend_from_slice(&raw[pos..]);
    Ok(out)
}

/// Scrub `VorbisComment` (`\x03vorbis`) and `OpusTags` vendor/user comments from `.ogg` streams
/// and recompute exact RFC 3533 Ogg CRC-32 checksums on every page!
pub fn scrub_ogg_metadata(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if raw.len() < 27 || &raw[0..4] != b"OggS" {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid OggS header".into(),
        ));
    }
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(raw.len());

    while pos + 27 <= raw.len() && &raw[pos..pos + 4] == b"OggS" {
        let seg_count = usize::from(raw[pos + 26]);
        if pos + 27 + seg_count > raw.len() {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated OggS segment table".into(),
            ));
        }
        let lacing = &raw[pos + 27..pos + 27 + seg_count];
        let body_len: usize = lacing.iter().map(|&b| usize::from(b)).sum();
        let body_start = pos + 27 + seg_count;
        if body_start + body_len > raw.len() {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated OggS page body".into(),
            ));
        }
        let body = &raw[body_start..body_start + body_len];

        let new_body: Option<Vec<u8>> = if body.starts_with(b"OpusTags") {
            // Minimal clean OpusTags: "OpusTags" + vendor_len(0) + comment_count(0)
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(b"OpusTags");
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            Some(b)
        } else if body.starts_with(b"\x03vorbis") {
            // Minimal clean VorbisComment: "\x03vorbis" + vendor_len(0) + comment_count(0) + framing(1)
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(b"\x03vorbis");
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.push(1u8);
            Some(b)
        } else {
            None
        };

        if let Some(nb) = new_body {
            let mut page = Vec::with_capacity(28 + nb.len());
            page.extend_from_slice(&raw[pos..pos + 22]);
            page.extend_from_slice(&[0u8; 4]); // CRC placeholder
            // Build fresh lacing table for `nb`
            let mut new_lacing = Vec::new();
            let mut rem = nb.len();
            while rem >= 255 {
                new_lacing.push(255u8);
                rem -= 255;
            }
            new_lacing.push(rem as u8);
            page.push(new_lacing.len() as u8);
            page.extend_from_slice(&new_lacing);
            page.extend_from_slice(&nb);
            let crc = ogg_crc32(&page);
            page[22..26].copy_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&page);
        } else {
            out.extend_from_slice(&raw[pos..body_start + body_len]);
        }

        pos = body_start + body_len;
    }

    if out.is_empty() {
        return Err(ShadowError::MediaSanitizationRejected(
            "empty OggS stream".into(),
        ));
    }
    Ok(out)
}

fn ogg_crc32(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Deep-scrub `.svg` and `.html` documents:
/// - Strips UTF-8/16 BOM & XML/HTML comments (`<!-- ... -->`).
/// - Removes dangerous/metadata elements: `<script>`, `<foreignObject>`, `<iframe>`, `<object>`,
///   `<embed>`, `<applet>`, `<metadata>`, `<rdf:RDF>`, `<sodipodi:namedview>`, `<meta>`.
/// - Strips ALL `on*=`, `inkscape:*`, `sodipodi:*` attributes.
/// - Neutralizes `javascript:`, `vbscript:`, `data:text/html`, and external `http(s)://`/`file://`/`smb://`
///   tracking URLs!
pub fn scrub_svg_or_html(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    let text = strip_bom_to_utf8(raw);
    let mut s = strip_comments(&text);

    for tag in [
        "script",
        "foreignobject",
        "iframe",
        "object",
        "applet",
        "metadata",
        "rdf:rdf",
        "sodipodi:namedview",
    ] {
        s = strip_paired_tag_ci(&s, tag);
    }
    for self_tag in ["embed", "meta", "base", "link", "sodipodi:namedview"] {
        s = strip_single_tag_ci(&s, self_tag);
    }

    s = strip_dangerous_markup_attributes(&s);
    let cleaned = strip_invisible_stego_chars(&s);
    Ok(cleaned.into_bytes())
}

/// Balanced-brace RTF scrubber removing `{\info ...}`, `{\*\datastore ...}`, `{\*\themedata ...}`,
/// `{\*\rsidtbl ...}`, `{\object ...}`, `{\*\objdata ...}`, `\rsid*` session tags, and external
/// `INCLUDEPICTURE` / `INCLUDETEXT` / `HYPERLINK` tracking fields!
pub fn scrub_rtf_document(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    let text = strip_bom_to_utf8(raw);
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    const DROP_GROUPS: &[&[u8]] = &[
        b"{\\info",
        b"{\\*\\datastore",
        b"{\\*\\themedata",
        b"{\\*\\colorschememapping",
        b"{\\*\\latentstyles",
        b"{\\*\\rsidtbl",
        b"{\\*\\mmathpr",
        b"{\\object",
        b"{\\*\\objdata",
        b"{\\*\\objclass",
        b"{\\*\\fldinst",
    ];

    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut should_drop = false;
            for pat in DROP_GROUPS {
                if i + pat.len() <= bytes.len() && bytes[i..i + pat.len()].eq_ignore_ascii_case(pat)
                {
                    let next = bytes.get(i + pat.len()).copied().unwrap_or(b' ');
                    if !next.is_ascii_alphabetic() {
                        // For `{\*\fldinst ...}`, only drop if it contains external tracking fields!
                        if *pat == b"{\\*\\fldinst" {
                            let end = find_matching_brace(bytes, i);
                            let seg = String::from_utf8_lossy(&bytes[i..end]).to_ascii_uppercase();
                            if seg.contains("INCLUDEPICTURE")
                                || seg.contains("INCLUDETEXT")
                                || seg.contains("HYPERLINK")
                                || seg.contains("HTTP://")
                                || seg.contains("HTTPS://")
                                || seg.contains("\\\\")
                            {
                                should_drop = true;
                            }
                        } else {
                            should_drop = true;
                        }
                        break;
                    }
                }
            }
            if should_drop {
                i = find_matching_brace(bytes, i);
                continue;
            }
        }
        // Strip `\rsid12345`, `\insrsid12345`, `\delrsid12345`, `\charrsid12345`, `\pararsid12345`
        if bytes[i] == b'\\' {
            let rest = &bytes[i + 1..];
            let rsid_prefixes: &[&[u8]] = &[
                b"rsid",
                b"insrsid",
                b"delrsid",
                b"charrsid",
                b"pararsid",
                b"tblrsid",
                b"sectrsid",
            ];
            let mut matched_rsid = false;
            for pref in rsid_prefixes {
                if rest.len() >= pref.len() && rest[..pref.len()].eq_ignore_ascii_case(pref) {
                    let mut j = i + 1 + pref.len();
                    while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'-') {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    i = j;
                    matched_rsid = true;
                    break;
                }
            }
            if matched_rsid {
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    Ok(out)
}

/// Scrub plain text files (`.txt`, `.md`, `.csv`, `.json`, `.xml`, `.log`) by stripping BOM and
/// invisible Unicode Zero-Width / BiDi / Tag-Plane canary steganography characters!
pub fn scrub_plain_text(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    let text = strip_bom_to_utf8(raw);
    let cleaned = strip_invisible_stego_chars(&text);
    Ok(cleaned.into_bytes())
}

pub fn strip_invisible_stego_chars(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            )
        })
        .collect()
}

fn strip_bom_to_utf8(raw: &[u8]) -> String {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(&raw[3..]).into_owned()
    } else if raw.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

fn find_matching_brace(bytes: &[u8], start: usize) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn strip_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(s) = rest.find("<!--") {
        out.push_str(&rest[..s]);
        if let Some(e) = rest[s + 4..].find("-->") {
            rest = &rest[s + 4 + e + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_paired_tag_ci(input: &str, tag_lower: &str) -> String {
    let open_pat = format!("<{tag_lower}");
    let close_pat = format!("</{tag_lower}");
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let lower = input.to_ascii_lowercase();

    while pos < input.len() {
        let Some(rel) = lower[pos..].find(&open_pat) else {
            out.push_str(&input[pos..]);
            break;
        };
        let s = pos + rel;
        let after = s + open_pat.len();
        let next_b = lower.as_bytes().get(after).copied().unwrap_or(b'>');
        if !matches!(next_b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/') {
            out.push_str(&input[pos..after]);
            pos = after;
            continue;
        }
        out.push_str(&input[pos..s]);
        // Check self-closing `<tag ... />`
        if let Some(gt_rel) = lower[after..].find('>') {
            let gt_abs = after + gt_rel;
            if lower[after..gt_abs].trim_end().ends_with('/') {
                pos = gt_abs + 1;
                continue;
            }
            if let Some(close_rel) = lower[gt_abs + 1..].find(&close_pat) {
                let close_abs = gt_abs + 1 + close_rel;
                if let Some(close_gt) = lower[close_abs..].find('>') {
                    pos = close_abs + close_gt + 1;
                    continue;
                }
            }
        }
        break;
    }
    out
}

fn strip_single_tag_ci(input: &str, tag_lower: &str) -> String {
    let open_pat = format!("<{tag_lower}");
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let lower = input.to_ascii_lowercase();
    while pos < input.len() {
        let Some(rel) = lower[pos..].find(&open_pat) else {
            out.push_str(&input[pos..]);
            break;
        };
        let s = pos + rel;
        let after = s + open_pat.len();
        let next_b = lower.as_bytes().get(after).copied().unwrap_or(b'>');
        if !matches!(next_b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/') {
            out.push_str(&input[pos..after]);
            pos = after;
            continue;
        }
        out.push_str(&input[pos..s]);
        if let Some(gt_rel) = lower[after..].find('>') {
            pos = after + gt_rel + 1;
        } else {
            break;
        }
    }
    out
}

fn strip_dangerous_markup_attributes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(lt_rel) = input[pos..].find('<') else {
            out.push_str(&input[pos..]);
            break;
        };
        let lt = pos + lt_rel;
        out.push_str(&input[pos..lt]);
        let Some(gt_rel) = input[lt..].find('>') else {
            out.push_str(&input[lt..]);
            break;
        };
        let gt = lt + gt_rel;
        let tag_body = &input[lt + 1..gt];
        if tag_body.starts_with('/') || tag_body.starts_with('!') || tag_body.starts_with('?') {
            out.push('<');
            out.push_str(tag_body);
            out.push('>');
        } else {
            out.push('<');
            out.push_str(&scrub_tag_attributes(tag_body));
            out.push('>');
        }
        pos = gt + 1;
    }
    out
}

fn scrub_tag_attributes(tag_body: &str) -> String {
    let bytes = tag_body.as_bytes();
    let mut i = 0usize;
    // Copy element tag name verbatim
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
        i += 1;
    }
    let mut out = String::with_capacity(tag_body.len());
    out.push_str(&tag_body[..i]);

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'/' {
            out.push_str(" /");
            i += 1;
            continue;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &tag_body[name_start..i];
        let attr_low = attr_name.to_ascii_lowercase();

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut attr_val = String::new();
        let mut has_val = false;
        if i < bytes.len() && bytes[i] == b'=' {
            has_val = true;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vs = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                attr_val = tag_body[vs..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let vs = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                    i += 1;
                }
                attr_val = tag_body[vs..i].to_string();
            }
        }

        // Drop all event handlers (`on*`) & vector editor metadata attributes (`inkscape:*`, `sodipodi:*`)
        if attr_low.starts_with("on")
            || attr_low.starts_with("inkscape:")
            || attr_low.starts_with("sodipodi:")
            || attr_low.starts_with("xmlns:inkscape")
            || attr_low.starts_with("xmlns:sodipodi")
        {
            continue;
        }
        // Drop external tracking / script URLs in href/src/action/style
        let val_low = attr_val.trim().to_ascii_lowercase();
        if val_low.starts_with("javascript:")
            || val_low.starts_with("vbscript:")
            || val_low.starts_with("data:text/html")
            || ((attr_low == "href"
                || attr_low == "xlink:href"
                || attr_low == "src"
                || attr_low == "action"
                || attr_low == "formaction")
                && (val_low.starts_with("http://")
                    || val_low.starts_with("https://")
                    || val_low.starts_with("//")
                    || val_low.starts_with("file://")
                    || val_low.starts_with("smb://")))
            || (attr_low == "style"
                && (val_low.contains("http://")
                    || val_low.contains("https://")
                    || val_low.contains("javascript:")
                    || val_low.contains("expression(")))
        {
            continue;
        }

        out.push(' ');
        out.push_str(attr_name);
        if has_val {
            out.push_str("=\"");
            out.push_str(&attr_val.replace('"', "&quot;"));
            out.push('"');
        }
    }
    out
}
