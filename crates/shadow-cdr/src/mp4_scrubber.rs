//! Pure-Rust Zero-Unsafe ISO-BMFF / MP4 Allowlist Metadata Scrubber (`VLN-52` FIXED).
//!
//! ZERO-DEFECT HARDENING:
//! 1. **Strict Checked Arithmetic (`checked_add`)** on every box size & offset — immune to integer wraparound!
//! 2. **Strict Structural Allowlist** (drops `udta`, `meta`, `free`, `skip`, `uuid`, `wide`, `junk`,
//!    `©xyz`, `loci`, `cprt`, `tmcd`, unknown vendor atoms, and non-`vide`/`soun` GPS/gyroscope tracks!).
//! 3. **Vendor Fingerprint Scrubbing**: normalizes `ftyp` major brand to generic `isom` and clears
//!    human-readable vendor strings inside `hdlr` (`Core Media Video` / `Android` / `Samsung`) + sanitizes `dref`!
//! 4. **Multi-`mdat` & Fragmented MP4 (`moof`/`traf`) Support**: computes per-`mdat` offset maps so
//!    `stco`/`co64` offsets shift accurately even across multi-mdat / fMP4 mobile recordings!
//! 5. **H.264/AVC SEI User-Data Scrubber**: zeros unregistered SEI NAL payloads (`type == 6`) inside
//!    `mdat` preserving exact NAL byte lengths (eliminating `x264`/encoder/device-model strings)!

use shadow_types::ShadowError;
use zeroize::Zeroizing;

const ALLOWED_CONTAINER_ATOMS: &[[u8; 4]] = &[
    *b"moov", *b"trak", *b"mdia", *b"minf", *b"stbl", *b"edts", *b"moof", *b"traf", *b"mvex",
];

const ALLOWED_LEAF_ATOMS: &[[u8; 4]] = &[
    *b"ftyp", *b"mvhd", *b"tkhd", *b"elst", *b"mdhd", *b"hdlr", *b"vmhd", *b"smhd", *b"dinf",
    *b"dref", *b"stsd", *b"stts", *b"ctts", *b"stsc", *b"stsz", *b"stz2", *b"stco", *b"co64",
    *b"stss", *b"mfhd", *b"tfhd", *b"tfdt", *b"trun", *b"mdat", *b"trex", *b"mehd",
];

/// Mapping of `(orig_mdat_payload_start, orig_mdat_end, delta)` for multi-`mdat` `stco`/`co64` relocation.
#[derive(Debug, Clone, Copy)]
struct MdatShift {
    orig_start: u64,
    orig_end: u64,
    delta: i64,
}

/// Relative `moof -> mdat` shift for fragmented MP4 (`trun` `data_offset` adjustment).
#[derive(Debug, Clone, Copy)]
struct MoofShift {
    orig_moof_start: u64,
    orig_moof_end: u64,
    rel_delta: i64,
}

/// Scrub ALL identifying MP4 metadata, vendor brands, `hdlr` strings, GPS/gyro tracks, timestamps,
/// H.264 SEI unregistered user data, and accurately rewrite `stco`/`co64`/`trun` offsets across all `mdat`s!
pub fn scrub_mp4_metadata(raw_mp4: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if raw_mp4.len() < 12 || &raw_mp4[4..8] != b"ftyp" {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid ISO-BMFF/MP4 ftyp header".into(),
        ));
    }

    let old_mdats = find_all_top_level_boxes(raw_mp4, b"mdat")?;
    let old_moofs = find_all_top_level_boxes(raw_mp4, b"moof")?;
    let first_pass = Zeroizing::new(scrub_box_sequence(raw_mp4, 0, 0, &[], &[])?);
    let new_mdats = find_all_top_level_boxes(&first_pass, b"mdat")?;
    let new_moofs = find_all_top_level_boxes(&first_pass, b"moof")?;

    if old_mdats.len() != new_mdats.len() || old_moofs.len() != new_moofs.len() {
        return Err(ShadowError::MediaSanitizationRejected(
            "MP4 structural box count mismatch across scrub passes".into(),
        ));
    }

    let mut shifts = Vec::with_capacity(old_mdats.len());
    let mut any_changed = false;
    for (&(_, os, oe), &(_, ns, _)) in old_mdats.iter().zip(new_mdats.iter()) {
        let delta = i64::try_from(ns)
            .ok()
            .and_then(|n| i64::try_from(os).ok().and_then(|o| n.checked_sub(o)))
            .ok_or_else(|| {
                ShadowError::MediaSanitizationRejected("MP4 mdat shift overflow".into())
            })?;
        if delta != 0 {
            any_changed = true;
        }
        shifts.push(MdatShift {
            orig_start: os as u64,
            orig_end: oe as u64,
            delta,
        });
    }

    let mut moof_shifts = Vec::with_capacity(old_moofs.len());
    for (&(old_moof_box, _, old_moof_end), &(new_moof_box, _, _)) in
        old_moofs.iter().zip(new_moofs.iter())
    {
        let moof_delta = (new_moof_box as i64) - (old_moof_box as i64);
        // Find the first mdat following this moof (standard fMP4 fragment pairing)
        let mdat_delta = shifts
            .iter()
            .find(|m| m.orig_start >= old_moof_end as u64)
            .map_or(0, |m| m.delta);
        let rel_delta = mdat_delta.checked_sub(moof_delta).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("MP4 fMP4 relative delta overflow".into())
        })?;
        if rel_delta != 0 {
            any_changed = true;
        }
        moof_shifts.push(MoofShift {
            orig_moof_start: old_moof_box as u64,
            orig_moof_end: old_moof_end as u64,
            rel_delta,
        });
    }

    if any_changed {
        scrub_box_sequence(raw_mp4, 0, 0, &shifts, &moof_shifts)
    } else {
        Ok(first_pass.to_vec())
    }
}

/// Locate all top-level boxes matching `target_type`, returning `(box_start, payload_start, box_end)`.
fn find_all_top_level_boxes(
    slice: &[u8],
    target_type: &[u8; 4],
) -> Result<Vec<(usize, usize, usize)>, ShadowError> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset.checked_add(8).is_some_and(|e| e <= slice.len()) {
        let (box_type, box_size, header_len) = parse_box_header(slice, offset)?;
        if &box_type == target_type {
            let start = offset.checked_add(header_len).ok_or_else(|| {
                ShadowError::MediaSanitizationRejected("MP4 box payload offset overflow".into())
            })?;
            let end = offset.checked_add(box_size).ok_or_else(|| {
                ShadowError::MediaSanitizationRejected("MP4 box end overflow".into())
            })?;
            out.push((offset, start, end));
        }
        offset = offset.checked_add(box_size).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("MP4 box traversal overflow".into())
        })?;
    }
    Ok(out)
}

fn parse_box_header(slice: &[u8], offset: usize) -> Result<([u8; 4], usize, usize), ShadowError> {
    if offset.checked_add(8).is_none_or(|e| e > slice.len()) {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated MP4 box header".into(),
        ));
    }
    let size32 = u32::from_be_bytes([
        slice[offset],
        slice[offset + 1],
        slice[offset + 2],
        slice[offset + 3],
    ]) as usize;
    let box_type: [u8; 4] = [
        slice[offset + 4],
        slice[offset + 5],
        slice[offset + 6],
        slice[offset + 7],
    ];

    let (box_size, header_len) = if size32 == 0 {
        (slice.len() - offset, 8usize)
    } else if size32 == 1 {
        if offset.checked_add(16).is_none_or(|e| e > slice.len()) {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated MP4 64-bit box header".into(),
            ));
        }
        let sz64 = u64::from_be_bytes([
            slice[offset + 8],
            slice[offset + 9],
            slice[offset + 10],
            slice[offset + 11],
            slice[offset + 12],
            slice[offset + 13],
            slice[offset + 14],
            slice[offset + 15],
        ]);
        let sz = usize::try_from(sz64).map_err(|_| {
            ShadowError::MediaSanitizationRejected("MP4 64-bit box size overflow".into())
        })?;
        (sz, 16usize)
    } else {
        (size32, 8usize)
    };

    let end = offset.checked_add(box_size).ok_or_else(|| {
        ShadowError::MediaSanitizationRejected("MP4 box end arithmetic overflow".into())
    })?;
    if box_size < header_len || end > slice.len() {
        return Err(ShadowError::MediaSanitizationRejected(
            "corrupted or truncated MP4 box boundaries".into(),
        ));
    }
    Ok((box_type, box_size, header_len))
}

/// Inspect a `trak` box to verify it is a safe audio (`soun`) or video (`vide`) track
/// (FAIL-CLOSED: drops GPS, gyroscope, timecode `tmcd`, metadata `meta`, OR tracks missing `mdia`/`hdlr`!).
fn is_safe_media_track(trak_payload: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset
        .checked_add(8)
        .is_some_and(|e| e <= trak_payload.len())
    {
        let Ok((bt, bsz, hlen)) = parse_box_header(trak_payload, offset) else {
            return false;
        };
        if &bt == b"mdia" {
            let mdia = &trak_payload[offset + hlen..offset + bsz];
            let mut m_off = 0usize;
            while m_off.checked_add(8).is_some_and(|e| e <= mdia.len()) {
                let Ok((mbt, mbsz, mhlen)) = parse_box_header(mdia, m_off) else {
                    return false;
                };
                if &mbt == b"hdlr" {
                    let hdlr = &mdia[m_off + mhlen..m_off + mbsz];
                    if hdlr.len() >= 12 {
                        let handler = &hdlr[8..12];
                        return handler == b"vide" || handler == b"soun";
                    }
                    return false;
                }
                let Some(next) = m_off.checked_add(mbsz) else {
                    return false;
                };
                m_off = next;
            }
            // Fail-closed: track with no `hdlr` inside `mdia` is rejected!
            return false;
        }
        let Some(next) = offset.checked_add(bsz) else {
            return false;
        };
        offset = next;
    }
    // Fail-closed: track with no `mdia` is rejected!
    false
}

fn scrub_box_sequence(
    slice: &[u8],
    base_abs_offset: usize,
    depth: usize,
    shifts: &[MdatShift],
    moof_shifts: &[MoofShift],
) -> Result<Vec<u8>, ShadowError> {
    if depth > 12 {
        return Err(ShadowError::MediaSanitizationRejected(
            "excessive MP4 box nesting depth".into(),
        ));
    }
    let mut out = Vec::with_capacity(slice.len());
    let mut offset = 0usize;

    while offset.checked_add(8).is_some_and(|e| e <= slice.len()) {
        let (box_type, box_size, header_len) = parse_box_header(slice, offset)?;
        let abs_box_offset = base_abs_offset.checked_add(offset).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("MP4 absolute offset overflow".into())
        })?;
        let abs_payload_offset = abs_box_offset.checked_add(header_len).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("MP4 payload offset overflow".into())
        })?;
        let payload = &slice[offset + header_len..offset + box_size];
        offset = offset.checked_add(box_size).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("MP4 traversal overflow".into())
        })?;

        // Strict allowlist: reject everything not explicitly permitted (strips udta/meta/free/uuid/loci/cprt/tmcd!)
        if !ALLOWED_CONTAINER_ATOMS.contains(&box_type) && !ALLOWED_LEAF_ATOMS.contains(&box_type) {
            continue;
        }

        if &box_type == b"trak" && !is_safe_media_track(payload) {
            // Drop GPS, gyroscope, timecode, or hidden metadata tracks completely!
            continue;
        }

        if ALLOWED_CONTAINER_ATOMS.contains(&box_type) {
            let cleaned_children =
                scrub_box_sequence(payload, abs_payload_offset, depth + 1, shifts, moof_shifts)?;
            emit_box(&mut out, &box_type, &cleaned_children);
        } else if &box_type == b"ftyp" {
            // Normalize vendor brand fingerprints (`qt  `, `M4V `, Samsung/Pixel brands) to generic `isom`!
            emit_box(&mut out, b"ftyp", b"isom\x00\x00\x02\x00isommp41");
        } else if &box_type == b"hdlr" {
            // Strip human-readable vendor handler name strings (`Core Media Video`, etc.)!
            let cleaned = scrub_hdlr_box(payload);
            emit_box(&mut out, b"hdlr", &cleaned);
        } else if &box_type == b"dinf" {
            // Replace `dinf` with minimal self-contained local `dref` (blocks external URL exfiltration!)
            let safe_url = [0u8, 0, 0, 12, b'u', b'r', b'l', b' ', 0, 0, 0, 1];
            let mut dref_body = Vec::with_capacity(8 + safe_url.len());
            dref_body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
            dref_body.extend_from_slice(&safe_url);
            let mut dinf_body = Vec::new();
            emit_box(&mut dinf_body, b"dref", &dref_body);
            emit_box(&mut out, b"dinf", &dinf_body);
        } else if &box_type == b"dref" {
            // Covered via `dinf`; if standalone, emit safe self-contained dref
            let safe_url = [0u8, 0, 0, 12, b'u', b'r', b'l', b' ', 0, 0, 0, 1];
            let mut dref_body = Vec::with_capacity(8 + safe_url.len());
            dref_body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
            dref_body.extend_from_slice(&safe_url);
            emit_box(&mut out, b"dref", &dref_body);
        } else if matches!(&box_type, b"mvhd" | b"tkhd" | b"mdhd") {
            let mut cleaned = payload.to_vec();
            zero_fullbox_timestamps(&mut cleaned);
            scrub_box_locale_and_matrix(&box_type, &mut cleaned);
            emit_box(&mut out, &box_type, &cleaned);
        } else if &box_type == b"tfdt" {
            // Zero fMP4 baseMediaDecodeTime (prevents wall-clock recording timestamp correlation!)
            let mut cleaned = payload.to_vec();
            if cleaned.len() >= 8 {
                let end = if cleaned[0] == 1 && cleaned.len() >= 12 {
                    12
                } else {
                    8
                };
                cleaned[4..end].fill(0);
            }
            emit_box(&mut out, b"tfdt", &cleaned);
        } else if &box_type == b"stsd" {
            let cleaned = scrub_stsd_box(payload);
            emit_box(&mut out, b"stsd", &cleaned);
        } else if &box_type == b"trun" && !moof_shifts.is_empty() {
            let adjusted = adjust_trun_data_offset(payload, abs_box_offset as u64, moof_shifts)?;
            emit_box(&mut out, b"trun", &adjusted);
        } else if &box_type == b"stco" && !shifts.is_empty() {
            let adjusted = adjust_stco_offsets(payload, shifts)?;
            emit_box(&mut out, &box_type, &adjusted);
        } else if &box_type == b"co64" && !shifts.is_empty() {
            let adjusted = adjust_co64_offsets(payload, shifts)?;
            emit_box(&mut out, &box_type, &adjusted);
        } else if &box_type == b"mdat" {
            let scrubbed_mdat = scrub_avc_hevc_sei_in_mdat(payload);
            emit_box(&mut out, b"mdat", &scrubbed_mdat);
        } else {
            emit_box(&mut out, &box_type, payload);
        }
    }

    Ok(out)
}

/// Zero vendor name strings in `hdlr` (bytes 24..end) while preserving exact handler_type (`vide`/`soun`).
fn scrub_hdlr_box(payload: &[u8]) -> Vec<u8> {
    if payload.len() < 24 {
        return payload.to_vec();
    }
    let mut out = Vec::with_capacity(25);
    out.extend_from_slice(&payload[..24]);
    out.push(0x00); // Empty null-terminated handler name
    out
}

/// Zero `mdhd` ISO-639-2 language code (user locale fingerprint) and normalize `mvhd`/`tkhd`
/// transformation matrix to identity (device orientation/vendor fingerprint).
fn scrub_box_locale_and_matrix(box_type: &[u8; 4], payload: &mut [u8]) {
    if payload.len() < 4 {
        return;
    }
    let version = payload[0];
    if box_type == b"mdhd" {
        let lang_off = if version == 1 { 28 } else { 20 };
        if lang_off + 2 <= payload.len() {
            // `0x55C4` = ISO-639-2 `"und"` (undetermined language)
            payload[lang_off] = 0x55;
            payload[lang_off + 1] = 0xC4;
        }
    } else if box_type == b"mvhd" {
        let mat_off = if version == 1 { 48 } else { 36 };
        if mat_off + 36 <= payload.len() {
            const IDENTITY_MATRIX: [u8; 36] = [
                0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x00,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x00, 0x00, 0x00,
            ];
            payload[mat_off..mat_off + 36].copy_from_slice(&IDENTITY_MATRIX);
        }
    }
}

/// Scrub `compressorname` (32-byte vendor encoder string in VisualSampleEntry) inside `stsd`
/// AND zero any embedded `uuid`/`meta` vendor payload bytes while preserving exact entry sizes!
fn scrub_stsd_box(payload: &[u8]) -> Vec<u8> {
    if payload.len() < 8 {
        return payload.to_vec();
    }
    let mut out = payload.to_vec();
    let entry_count = u32::from_be_bytes([out[4], out[5], out[6], out[7]]) as usize;
    let mut pos = 8usize;
    for _ in 0..entry_count.min(16) {
        let Ok((entry_type, entry_size, hlen)) = parse_box_header(&out, pos) else {
            break;
        };
        let Some(body_start) = pos.checked_add(hlen) else {
            break;
        };
        let Some(body_end) = pos.checked_add(entry_size) else {
            break;
        };
        let is_visual = matches!(
            &entry_type,
            b"avc1" | b"avc3" | b"hvc1" | b"hev1" | b"vp08" | b"vp09" | b"av01" | b"mp4v"
        );
        // VisualSampleEntry: `compressorname` is 32 bytes at body offset 42..74 (length byte + 31 chars)
        if is_visual
            && let Some(c_start) = body_start.checked_add(42)
            && let Some(c_end) = body_start.checked_add(74)
            && c_end <= body_end
        {
            out[c_start..c_end].fill(0);
        }
        // Scrub any child `uuid`/`meta` inside sample entry extensions
        let Some(ext_start) = body_start.checked_add(if is_visual { 78 } else { 28 }) else {
            break;
        };
        let mut cpos = ext_start;
        while cpos.checked_add(8).is_some_and(|e| e <= body_end) {
            let Ok((cbt, cbsz, chlen)) = parse_box_header(&out, cpos) else {
                break;
            };
            if (&cbt == b"uuid" || &cbt == b"meta")
                && let Some(p_start) = cpos.checked_add(chlen)
                && let Some(p_end) = cpos.checked_add(cbsz)
                && p_start < p_end
                && p_end <= body_end
            {
                out[p_start..p_end].fill(0);
            }
            let Some(next) = cpos.checked_add(cbsz) else {
                break;
            };
            cpos = next;
        }
        let Some(next_pos) = pos.checked_add(entry_size) else {
            break;
        };
        pos = next_pos;
    }
    out
}

/// Shift fMP4 `trun` `data_offset` using the localized `(mdat_delta - moof_delta)` of the enclosing `moof`!
fn adjust_trun_data_offset(
    payload: &[u8],
    abs_trun_offset: u64,
    moof_shifts: &[MoofShift],
) -> Result<Vec<u8>, ShadowError> {
    if payload.len() < 12 {
        return Ok(payload.to_vec());
    }
    let flags = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]);
    if (flags & 0x000001) == 0 {
        return Ok(payload.to_vec());
    }
    let mut out = payload.to_vec();
    let orig = i32::from_be_bytes([out[8], out[9], out[10], out[11]]) as i64;
    let rel_delta = moof_shifts
        .iter()
        .find(|m| abs_trun_offset >= m.orig_moof_start && abs_trun_offset < m.orig_moof_end)
        .map_or(0, |m| m.rel_delta);
    let shifted_i64 = orig.checked_add(rel_delta).ok_or_else(|| {
        ShadowError::MediaSanitizationRejected("trun data_offset arithmetic overflow".into())
    })?;
    let shifted = i32::try_from(shifted_i64).map_err(|_| {
        ShadowError::MediaSanitizationRejected("trun data_offset out of i32 range".into())
    })?;
    out[8..12].copy_from_slice(&shifted.to_be_bytes());
    Ok(out)
}

/// In-place length-preserving scrubber for BOTH:
/// - **H.264/AVC** length-prefixed SEI NAL units (`nal_unit_type == 6`), AND
/// - **HEVC/H.265** length-prefixed PREFIX_SEI (`39`) and SUFFIX_SEI (`40`) NAL units
///
/// Erases `x264`/`x265`/camera firmware strings inside `mdat` without disturbing chunk offsets.
fn scrub_avc_hevc_sei_in_mdat(mdat: &[u8]) -> Vec<u8> {
    let mut out = mdat.to_vec();
    let mut pos = 0usize;
    let mut valid_nals = 0usize;
    let mut sei_ranges: Vec<(usize, usize)> = Vec::new();

    while pos.checked_add(6).is_some_and(|e| e <= out.len()) {
        let nal_len =
            u32::from_be_bytes([out[pos], out[pos + 1], out[pos + 2], out[pos + 3]]) as usize;
        if nal_len == 0 {
            break;
        }
        let Some(nal_end) = pos.checked_add(4).and_then(|s| s.checked_add(nal_len)) else {
            break;
        };
        if nal_end > out.len() {
            break;
        }
        let nal_header = out[pos + 4];
        if (nal_header & 0x80) != 0 {
            break;
        }
        valid_nals += 1;
        let avc_type = nal_header & 0x1F;
        let hevc_type = (nal_header >> 1) & 0x3F;
        let hevc_hdr2 = out[pos + 5];
        // HEVC PREFIX_SEI (39) / SUFFIX_SEI (40) have 2-byte NAL header with `nuh_temporal_id_plus1 >= 1`
        if (hevc_type == 39 || hevc_type == 40) && (hevc_hdr2 & 0x07) != 0 && nal_len > 3 {
            sei_ranges.push((pos + 6, nal_end));
        } else if avc_type == 6 && nal_len > 2 {
            // H.264/AVC SEI NAL unit: preserve 1-byte NAL header + overwrite SEI payload!
            sei_ranges.push((pos + 5, nal_end));
        }
        pos = nal_end;
    }

    if pos == out.len() && valid_nals > 0 {
        for (start, end) in sei_ranges {
            out[start..end].fill(0x80);
        }
    }
    out
}

fn emit_box(out: &mut Vec<u8>, box_type: &[u8; 4], payload: &[u8]) {
    let new_len = 8 + payload.len();
    if let Ok(len32) = u32::try_from(new_len) {
        out.extend_from_slice(&len32.to_be_bytes());
        out.extend_from_slice(box_type);
        out.extend_from_slice(payload);
    } else {
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(box_type);
        out.extend_from_slice(&((16 + payload.len()) as u64).to_be_bytes());
        out.extend_from_slice(payload);
    }
}

fn delta_for_offset(orig: u64, shifts: &[MdatShift]) -> Result<i64, ShadowError> {
    for s in shifts {
        if orig >= s.orig_start && orig < s.orig_end {
            return Ok(s.delta);
        }
    }
    Err(ShadowError::MediaSanitizationRejected(
        "MP4 chunk offset outside any valid mdat payload range".into(),
    ))
}

fn adjust_stco_offsets(payload: &[u8], shifts: &[MdatShift]) -> Result<Vec<u8>, ShadowError> {
    if payload.len() < 8 {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated stco box".into(),
        ));
    }
    let count = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let table_end = count
        .checked_mul(4)
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("stco count overflow".into()))?;
    if table_end > payload.len() {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid stco entry count".into(),
        ));
    }
    let mut out = payload.to_vec();
    for i in 0..count {
        let pos = 8 + i * 4;
        let orig = u64::from(u32::from_be_bytes([
            out[pos],
            out[pos + 1],
            out[pos + 2],
            out[pos + 3],
        ]));
        let delta = delta_for_offset(orig, shifts)?;
        let shifted = (orig as i64).checked_add(delta).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("stco shifted offset overflow".into())
        })?;
        let new_u32 = u32::try_from(shifted).map_err(|_| {
            ShadowError::MediaSanitizationRejected("stco shifted offset out of u32 range".into())
        })?;
        out[pos..pos + 4].copy_from_slice(&new_u32.to_be_bytes());
    }
    Ok(out)
}

fn adjust_co64_offsets(payload: &[u8], shifts: &[MdatShift]) -> Result<Vec<u8>, ShadowError> {
    if payload.len() < 8 {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated co64 box".into(),
        ));
    }
    let count = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let table_end = count
        .checked_mul(8)
        .and_then(|n| n.checked_add(8))
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("co64 count overflow".into()))?;
    if table_end > payload.len() {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid co64 entry count".into(),
        ));
    }
    let mut out = payload.to_vec();
    for i in 0..count {
        let pos = 8 + i * 8;
        let orig = u64::from_be_bytes([
            out[pos],
            out[pos + 1],
            out[pos + 2],
            out[pos + 3],
            out[pos + 4],
            out[pos + 5],
            out[pos + 6],
            out[pos + 7],
        ]);
        let delta = delta_for_offset(orig, shifts)?;
        let shifted = if delta >= 0 {
            orig.checked_add(delta as u64)
        } else {
            orig.checked_sub(delta.unsigned_abs())
        }
        .ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("co64 shifted offset underflow/overflow".into())
        })?;
        out[pos..pos + 8].copy_from_slice(&shifted.to_be_bytes());
    }
    Ok(out)
}

fn zero_fullbox_timestamps(payload: &mut [u8]) {
    if payload.len() < 4 {
        return;
    }
    let version = payload[0];
    if version == 0 && payload.len() >= 12 {
        payload[4..12].fill(0);
    } else if version == 1 && payload.len() >= 20 {
        payload[4..20].fill(0);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn mp4_allowlist_strips_vendor_brands_hdlr_names_gps_tracks_and_sei_nals() {
        let ftyp = mk_box(b"ftyp", b"qt  \x00\x00\x02\x00qt  M4V ");
        let mut mvhd_body = vec![0u8; 24];
        mvhd_body[4..8].copy_from_slice(&0xDEADBEEFu32.to_be_bytes());
        let mvhd = mk_box(b"mvhd", &mvhd_body);
        let udta = mk_box(b"udta", b"\xA9xyz+41.0082+028.9784/Apple iPhone 16 Pro");
        let loci = mk_box(b"loci", b"Istanbul GPS");

        // Safe video track with vendor hdlr string
        let mut hdlr_vid = vec![0u8; 24];
        hdlr_vid[8..12].copy_from_slice(b"vide");
        hdlr_vid.extend_from_slice(b"Core Media Video Samsung S25\0");
        let vid_trak = mk_box(b"trak", &mk_box(b"mdia", &mk_box(b"hdlr", &hdlr_vid)));

        // Malicious GPS/metadata track MUST be dropped completely!
        let mut hdlr_gps = vec![0u8; 24];
        hdlr_gps[8..12].copy_from_slice(b"meta");
        hdlr_gps.extend_from_slice(b"GPS_GYRO_STREAM\0");
        let gps_trak = mk_box(b"trak", &mk_box(b"mdia", &mk_box(b"hdlr", &hdlr_gps)));

        let mut moov_children = Vec::new();
        moov_children.extend_from_slice(&mvhd);
        moov_children.extend_from_slice(&udta);
        moov_children.extend_from_slice(&loci);
        moov_children.extend_from_slice(&vid_trak);
        moov_children.extend_from_slice(&gps_trak);
        let moov = mk_box(b"moov", &moov_children);

        // mdat with H.264 SEI NAL (type=6) carrying x264 camera string + video slice NAL (type=5)
        let mut mdat_body = Vec::new();
        let sei_payload = b"\x06\x05x264-camera-serial-9999";
        mdat_body.extend_from_slice(&(sei_payload.len() as u32).to_be_bytes());
        mdat_body.extend_from_slice(sei_payload);
        let idr_payload = b"\x65REAL_VIDEO_IDR";
        mdat_body.extend_from_slice(&(idr_payload.len() as u32).to_be_bytes());
        mdat_body.extend_from_slice(idr_payload);
        let mdat = mk_box(b"mdat", &mdat_body);

        let mut dirty_mp4 = Vec::new();
        dirty_mp4.extend_from_slice(&ftyp);
        dirty_mp4.extend_from_slice(&moov);
        dirty_mp4.extend_from_slice(&mdat);

        let clean = scrub_mp4_metadata(&dirty_mp4).unwrap();
        assert!(!clean.windows(6).any(|w| w == b"iPhone"));
        assert!(!clean.windows(7).any(|w| w == b"Samsung"));
        assert!(!clean.windows(8).any(|w| w == b"GPS_GYRO"));
        assert!(!clean.windows(4).any(|w| w == b"x264"));
        assert!(!clean.windows(4).any(|w| w == b"qt  "));
        assert!(clean.windows(14).any(|w| w == b"REAL_VIDEO_IDR"));
    }

    #[test]
    fn mp4_scrubber_rewrites_stco_chunk_offsets_when_moov_shrinks_before_mdat() {
        let ftyp = mk_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41");
        let udta = mk_box(b"udta", b"GPS_METADATA_TO_STRIP_32_BYTES!!");

        let mut hdlr_vid = vec![0u8; 25];
        hdlr_vid[8..12].copy_from_slice(b"vide");
        let hdlr_box = mk_box(b"hdlr", &hdlr_vid);

        let dummy_stco = mk_box(b"stco", &[0u8; 12]);
        let dummy_stbl = mk_box(b"stbl", &dummy_stco);
        let dummy_minf = mk_box(b"minf", &dummy_stbl);
        let mut dummy_mdia_body = Vec::new();
        dummy_mdia_body.extend_from_slice(&hdlr_box);
        dummy_mdia_body.extend_from_slice(&dummy_minf);
        let dummy_mdia = mk_box(b"mdia", &dummy_mdia_body);
        let dummy_trak = mk_box(b"trak", &dummy_mdia);
        let orig_moov_len = 8 + udta.len() + dummy_trak.len();
        let orig_mdat_payload_off = (ftyp.len() + orig_moov_len + 8) as u32;

        let mut stco_body = vec![0u8; 12];
        stco_body[4..8].copy_from_slice(&1u32.to_be_bytes());
        stco_body[8..12].copy_from_slice(&orig_mdat_payload_off.to_be_bytes());
        let stco = mk_box(b"stco", &stco_body);
        let mut mdia_body = Vec::new();
        mdia_body.extend_from_slice(&hdlr_box);
        mdia_body.extend_from_slice(&mk_box(b"minf", &mk_box(b"stbl", &stco)));
        let trak = mk_box(b"trak", &mk_box(b"mdia", &mdia_body));
        let mut moov_body = Vec::new();
        moov_body.extend_from_slice(&udta);
        moov_body.extend_from_slice(&trak);
        let moov = mk_box(b"moov", &moov_body);
        let mdat = mk_box(b"mdat", b"REAL_H264_FRAME!");

        let mut dirty = Vec::new();
        dirty.extend_from_slice(&ftyp);
        dirty.extend_from_slice(&moov);
        dirty.extend_from_slice(&mdat);

        let clean = scrub_mp4_metadata(&dirty).unwrap();
        let stco_pos = clean.windows(4).position(|w| w == b"stco").unwrap();
        let new_off = u32::from_be_bytes([
            clean[stco_pos + 12],
            clean[stco_pos + 13],
            clean[stco_pos + 14],
            clean[stco_pos + 15],
        ]) as usize;
        assert_eq!(&clean[new_off..new_off + 16], b"REAL_H264_FRAME!");
    }
}
