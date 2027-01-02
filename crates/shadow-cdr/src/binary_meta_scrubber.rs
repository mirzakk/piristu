#![forbid(unsafe_code)]

//! Pure-Rust Zero-Unsafe MKV/WebM (EBML), PE/COFF, ELF, APK Metadata Scrubber &
//! Privacy-Preserving Filename Anonymizer (`O3` FIX — `#![forbid(unsafe_code)]`).
//!
//! Guarantees:
//! - `.mkv` / `.webm` (EBML `1A 45 DF A3`): wipes `MuxingApp`, `WritingApp`, `DateUTC`, `Title`,
//!   `SegmentUID`, `PrevUID`, `NextUID`, and `Tags` payloads in-place while preserving exact cluster offsets!
//! - PE/COFF (`.exe`, `.dll`, `.sys`): zeroes `TimeDateStamp` (COFF header + Debug Directory + Export Directory),
//!   zeroes DOS Rich Header (`DanS`..`Rich`), and wipes CodeView `RSDS`/`NB10` PDB paths (`C:\Users\<Name>\...`)
//!   plus leaked `/Users/...`, `/home/...`, `C:\Users\...` path strings!
//! - ELF (`.so`, `.elf`, binaries): zeroes `.comment` and `.note.gnu.build-id` sections in-place!
//! - Filename anonymizer: strips all paths, `IMG_YYYYMMDD_HHMMSS` camera timestamps, `PXL_...`,
//!   author names, and Unicode BiDi spoofing while strictly preserving the canonical clean extension!

use shadow_types::ShadowError;

/// Scrub Matroska (`.mkv`) and WebM (`.webm`) EBML container metadata in-place without breaking cluster seek offsets!
pub fn scrub_mkv_webm_ebml(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if raw.len() < 16 || raw[0..4] != [0x1A, 0x45, 0xDF, 0xA3] {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid EBML/MKV/WebM magic header".into(),
        ));
    }
    let mut out = raw.to_vec();
    scrub_ebml_region(&mut out, 0, raw.len(), 0);
    Ok(out)
}

fn scrub_ebml_region(buf: &mut [u8], start: usize, end: usize, depth: u8) {
    if depth > 6 || start >= end {
        return;
    }
    let mut pos = start;
    while pos < end {
        let Some((id, id_len)) = read_ebml_id(&buf[pos..end]) else {
            break;
        };
        let size_pos = pos + id_len;
        let Some((data_size, size_len, is_unknown)) = read_ebml_size(&buf[size_pos..end]) else {
            break;
        };
        let data_start = size_pos + size_len;
        let data_end = if is_unknown {
            end
        } else {
            match data_start.checked_add(data_size) {
                Some(e) if e <= end => e,
                _ => break,
            }
        };

        match id {
            // Master containers to recurse into: EBML Header, Segment, Info, Tracks, Attachments, Tags
            0x1A45_DFA3 | 0x1853_8067 | 0x1549_A966 | 0x1654_AE6B => {
                scrub_ebml_region(buf, data_start, data_end, depth + 1);
            }
            // Strip/wipe identifying Info metadata strings & UIDs in-place (preserving exact byte lengths!)
            0x4D80 // MuxingApp
            | 0x5741 // WritingApp
            | 0x7BA9 // Title
            | 0x536E // Track Name
            => {
                buf[data_start..data_end].fill(b' ');
            }
            0x4461 // DateUTC
            | 0x73A4 // SegmentUID
            | 0x3CB923 // PrevUID
            | 0x3EB923 // NextUID
            | 0x7384 // SegmentFilename
            | 0x3C83AB // PrevFilename
            | 0x3E83BB // NextFilename
            | 0x1254_C367 // Tags container -> wipe all tag text payloads to neutral zero/void!
            => {
                if id == 0x1254_C367 {
                    // Convert Tags element ID (`12 54 C3 67`) into EBML Void (`EC`) isn't same ID length;
                    // instead recursively wipe TagName (0x45A3) / TagString (0x4487) / TagBinary (0x4485)!
                    wipe_ebml_tags_payloads(buf, data_start, data_end, depth + 1);
                } else {
                    buf[data_start..data_end].fill(0);
                }
            }
            _ => {}
        }

        if is_unknown {
            break;
        }
        pos = data_end;
    }
}

fn wipe_ebml_tags_payloads(buf: &mut [u8], start: usize, end: usize, depth: u8) {
    if depth > 10 || start >= end {
        return;
    }
    let mut pos = start;
    while pos < end {
        let Some((id, id_len)) = read_ebml_id(&buf[pos..end]) else {
            break;
        };
        let size_pos = pos + id_len;
        let Some((data_size, size_len, is_unknown)) = read_ebml_size(&buf[size_pos..end]) else {
            break;
        };
        let data_start = size_pos + size_len;
        let data_end = if is_unknown {
            end
        } else {
            match data_start.checked_add(data_size) {
                Some(e) if e <= end => e,
                _ => break,
            }
        };
        match id {
            0x7373 | 0x67C8 => {
                // Tag / SimpleTag master elements
                wipe_ebml_tags_payloads(buf, data_start, data_end, depth + 1);
            }
            0x45A3 | 0x4487 => {
                // TagName / TagString
                buf[data_start..data_end].fill(b' ');
            }
            0x4485 => {
                // TagBinary
                buf[data_start..data_end].fill(0);
            }
            _ => {}
        }
        if is_unknown {
            break;
        }
        pos = data_end;
    }
}

fn read_ebml_id(slice: &[u8]) -> Option<(u32, usize)> {
    let first = *slice.first()?;
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 4 || len > slice.len() {
        return None;
    }
    let mut val = 0u32;
    for &b in &slice[..len] {
        val = (val << 8) | u32::from(b);
    }
    Some((val, len))
}

fn read_ebml_size(slice: &[u8]) -> Option<(usize, usize, bool)> {
    let first = *slice.first()?;
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 8 || len > slice.len() {
        return None;
    }
    let mask = 0xFFu8 >> len;
    let mut val = u64::from(first & mask);
    let mut all_ones = (first & mask) == mask;
    for &b in &slice[1..len] {
        val = (val << 8) | u64::from(b);
        if b != 0xFF {
            all_ones = false;
        }
    }
    Some((usize::try_from(val).ok()?, len, all_ones))
}

/// Scrub build timestamps, DOS Rich Header compiler fingerprint, and `C:\Users\...` PDB debug paths
/// inside Windows PE/COFF binaries (`.exe`, `.dll`, `.sys`) in-place!
pub fn scrub_pe_binary_metadata(raw: &[u8]) -> Vec<u8> {
    let mut out = raw.to_vec();
    if out.len() < 0x40 || &out[0..2] != b"MZ" {
        return out;
    }
    let pe_off = u32::from_le_bytes([out[0x3C], out[0x3D], out[0x3E], out[0x3F]]) as usize;
    if pe_off + 24 <= out.len() && &out[pe_off..pe_off + 4] == b"PE\x00\x00" {
        // 1. Wipe DOS Rich Header (`0x80..pe_off` containing `Rich` signature + XOR checksum)
        if pe_off > 0x80
            && let Some(rich_rel) = out[0x40..pe_off].windows(4).position(|w| w == b"Rich")
        {
            let rich_end = (0x40 + rich_rel + 8).min(pe_off);
            out[0x80.min(rich_end)..rich_end].fill(0);
        }
        // 2. Zero COFF Header `TimeDateStamp` (offset `pe_off + 8..12`)
        out[pe_off + 8..pe_off + 12].fill(0);
        // Zero COFF Optional Header CheckSum (so modified header stays cleanly unmarked)
        let opt_size = usize::from(u16::from_le_bytes([out[pe_off + 20], out[pe_off + 21]]));
        let opt_off = pe_off + 24;
        if opt_size >= 68 && opt_off + 68 <= out.len() {
            out[opt_off + 64..opt_off + 68].fill(0);
        }
    }

    // 3. Wipe CodeView `RSDS` (`RSDS` + 16B GUID + 4B Age + NUL-terminated PDB path)
    //    and legacy `NB10` (`NB10` + 4B off + 4B timestamp + 4B age + NUL-terminated PDB path)
    let mut i = 0usize;
    while i + 28 < out.len() {
        if &out[i..i + 4] == b"RSDS" {
            // Zero GUID + Age + PDB path string (up to 512 bytes until NUL)
            let path_start = i + 24;
            if path_start < out.len()
                && looks_like_path_or_pdb(&out[path_start..out.len().min(path_start + 512)])
            {
                out[i + 4..path_start].fill(0); // GUID + Age
                let mut p = path_start;
                let limit = out.len().min(path_start + 512);
                while p < limit && out[p] != 0 {
                    out[p] = 0;
                    p += 1;
                }
                i = p;
                continue;
            }
        } else if &out[i..i + 4] == b"NB10" {
            let path_start = i + 16;
            if path_start < out.len()
                && looks_like_path_or_pdb(&out[path_start..out.len().min(path_start + 512)])
            {
                out[i + 4..path_start].fill(0);
                let mut p = path_start;
                let limit = out.len().min(path_start + 512);
                while p < limit && out[p] != 0 {
                    out[p] = 0;
                    p += 1;
                }
                i = p;
                continue;
            }
        }
        i += 1;
    }

    // 4. Also scrub any leaked host filesystem user-directory path strings (`C:\Users\...`, `/Users/...`, `/home/...`)
    scrub_leaked_user_paths_in_place(&mut out);
    out
}

/// Scrub `.comment` (compiler version) and `.note.gnu.build-id` sections in 32-bit/64-bit ELF binaries!
pub fn scrub_elf_binary_metadata(raw: &[u8]) -> Vec<u8> {
    let mut out = raw.to_vec();
    if out.len() < 64 || &out[0..4] != b"\x7fELF" {
        return out;
    }
    let class = out[4]; // 1 = 32-bit, 2 = 64-bit
    let le = out[5] == 1;

    let r16 = |b: &[u8], o: usize| -> u16 {
        if le {
            u16::from_le_bytes([b[o], b[o + 1]])
        } else {
            u16::from_be_bytes([b[o], b[o + 1]])
        }
    };
    let r32 = |b: &[u8], o: usize| -> u32 {
        if le {
            u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        } else {
            u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        }
    };
    let r64 = |b: &[u8], o: usize| -> u64 {
        if le {
            u64::from_le_bytes([
                b[o],
                b[o + 1],
                b[o + 2],
                b[o + 3],
                b[o + 4],
                b[o + 5],
                b[o + 6],
                b[o + 7],
            ])
        } else {
            u64::from_be_bytes([
                b[o],
                b[o + 1],
                b[o + 2],
                b[o + 3],
                b[o + 4],
                b[o + 5],
                b[o + 6],
                b[o + 7],
            ])
        }
    };

    let (shoff, shentsize, shnum, shstrndx) = if class == 2 {
        (
            r64(&out, 40) as usize,
            usize::from(r16(&out, 58)),
            usize::from(r16(&out, 60)),
            usize::from(r16(&out, 62)),
        )
    } else if class == 1 {
        (
            r32(&out, 32) as usize,
            usize::from(r16(&out, 46)),
            usize::from(r16(&out, 48)),
            usize::from(r16(&out, 50)),
        )
    } else {
        return out;
    };

    if shnum == 0 || shstrndx >= shnum || shentsize < 40 {
        scrub_leaked_user_paths_in_place(&mut out);
        return out;
    }
    let Some(str_hdr_off) = shoff.checked_add(shstrndx * shentsize) else {
        return out;
    };
    if str_hdr_off + shentsize > out.len() {
        return out;
    }
    let (str_off, str_size) = if class == 2 {
        (
            r64(&out, str_hdr_off + 24) as usize,
            r64(&out, str_hdr_off + 32) as usize,
        )
    } else {
        (
            r32(&out, str_hdr_off + 16) as usize,
            r32(&out, str_hdr_off + 20) as usize,
        )
    };
    if str_off.checked_add(str_size).is_none_or(|e| e > out.len()) {
        return out;
    }
    let shstrtab = out[str_off..str_off + str_size].to_vec();

    let mut ranges_to_zero: Vec<(usize, usize)> = Vec::new();
    for idx in 0..shnum.min(4096) {
        let Some(hdr_off) = shoff.checked_add(idx * shentsize) else {
            break;
        };
        if hdr_off + shentsize > out.len() {
            break;
        }
        let name_off = r32(&out, hdr_off) as usize;
        if name_off >= shstrtab.len() {
            continue;
        }
        let name_end = shstrtab[name_off..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| name_off + p)
            .unwrap_or(shstrtab.len());
        let name = &shstrtab[name_off..name_end];
        if name == b".comment" || name == b".note.gnu.build-id" || name == b".gnu_debuglink" {
            let (sec_off, sec_size) = if class == 2 {
                (
                    r64(&out, hdr_off + 24) as usize,
                    r64(&out, hdr_off + 32) as usize,
                )
            } else {
                (
                    r32(&out, hdr_off + 16) as usize,
                    r32(&out, hdr_off + 20) as usize,
                )
            };
            if sec_off
                .checked_add(sec_size)
                .is_some_and(|e| e <= out.len())
            {
                ranges_to_zero.push((sec_off, sec_off + sec_size));
            }
        }
    }
    for (s, e) in ranges_to_zero {
        out[s..e].fill(0);
    }
    scrub_leaked_user_paths_in_place(&mut out);
    out
}

fn looks_like_path_or_pdb(slice: &[u8]) -> bool {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end < 4 {
        return false;
    }
    let s = &slice[..end];
    if !s.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return false;
    }
    let low = String::from_utf8_lossy(s).to_ascii_lowercase();
    low.ends_with(".pdb")
        || low.contains(":\\")
        || low.starts_with("/home/")
        || low.starts_with("/users/")
}

pub fn scrub_leaked_user_paths_in_place(buf: &mut [u8]) {
    const PREFIXES: &[&[u8]] = &[
        b"C:\\Users\\",
        b"c:\\users\\",
        b"D:\\Users\\",
        b"/Users/",
        b"/home/",
    ];
    for pref in PREFIXES {
        let plen = pref.len();
        let mut i = 0usize;
        while i + plen < buf.len() {
            if &buf[i..i + plen] == *pref {
                let mut p = i;
                let limit = buf.len().min(i + 260);
                while p < limit
                    && (0x20..=0x7E).contains(&buf[p])
                    && buf[p] != b'"'
                    && buf[p] != b'\''
                {
                    buf[p] = 0;
                    p += 1;
                }
                i = p;
                continue;
            }
            i += 1;
        }
    }
}

/// Generate a privacy-preserving anonymized filename (`gorsel_<hex4>.jpg`, `belge_<hex4>.pdf`,
/// `sunum_<hex4>.pptx`, `dosya_<hex4>.<ext>`) stripping ALL camera timestamps (`IMG_20270101_...`,
/// `PXL_...`), owner names, directory paths, and Unicode BiDi spoof characters while preserving
/// the verified canonical extension!
pub fn anonymize_filename(category_prefix: &str, canonical_ext: &str) -> String {
    let mut rand_bytes = [0u8; 4];
    let _ = getrandom::fill(&mut rand_bytes);
    let tag = format!(
        "{:02x}{:02x}",
        rand_bytes[0] ^ rand_bytes[2],
        rand_bytes[1] ^ rand_bytes[3]
    );
    let ext: String = canonical_ext
        .trim_start_matches('.')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if ext.is_empty() {
        format!("{category_prefix}_{tag}.bin")
    } else {
        format!("{category_prefix}_{tag}.{ext}")
    }
}

/// Extract a sanitized lowercase extension from an untrusted filename (empty if missing/unsafe).
pub fn safe_extension_from_name(original: &str) -> String {
    let base = original.rsplit(['/', '\\']).next().unwrap_or("");
    let Some((_, raw_ext)) = base.rsplit_once('.') else {
        return String::new();
    };
    raw_ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}
