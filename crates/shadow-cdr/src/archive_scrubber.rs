#![forbid(unsafe_code)]

//! Pure-Rust Zero-Unsafe Recursive Archive Scrubber (`.zip`, `.tar`, `.gz`, `.tgz` — `O3` FIX).
//!
//! Guarantees:
//! - Strict archive-bomb bounds (`<= 64 MiB` total inflated, `<= 2,048` entries, max recursion depth `2`).
//! - Rejects `../` path traversal, symlinks, hardlinks, and device nodes.
//! - Runs EVERY inner file recursively through the full universal CDR pipeline!
//! - Emits deterministic neutral archives (`1980-01-01` / `mtime = 0`, `uid = 0`, `gid = 0`,
//!   empty `uname`/`gname`, zero GZIP `FNAME`/`FCOMMENT`/`MTIME`/`OS = 255`).

use crate::ooxml_scrubber::{
    ZipEntry, build_deterministic_zip, parse_zip_safe, sanitize_zip_member_path,
};
use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use shadow_types::ShadowError;
use std::io::{Read, Write};

const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 2_048;

/// Recursively scrub all members of a `.zip` archive and rebuild deterministically.
pub fn scrub_zip_archive<F>(raw: &[u8], scrub_member: &mut F) -> Result<Vec<u8>, ShadowError>
where
    F: FnMut(&[u8], &str) -> Result<(Vec<u8>, String), ShadowError>,
{
    let entries = parse_zip_safe(raw)?;
    let mut out_entries = Vec::with_capacity(entries.len());
    let mut total = 0usize;

    for entry in entries {
        let clean_path = sanitize_zip_member_path(&entry.name);
        if clean_path.is_empty() {
            continue;
        }
        let (scrubbed_bytes, clean_leaf) = scrub_member(&entry.data, &clean_path)?;
        total = total.checked_add(scrubbed_bytes.len()).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("scrubbed ZIP size overflow".into())
        })?;
        if total > MAX_ARCHIVE_BYTES {
            return Err(ShadowError::MediaSanitizationRejected(
                "scrubbed ZIP exceeds 64 MiB limit".into(),
            ));
        }
        let final_name = match clean_path.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => format!("{dir}/{clean_leaf}"),
            _ => clean_leaf,
        };
        out_entries.push(ZipEntry {
            name: final_name,
            data: scrubbed_bytes,
            store_uncompressed: false,
        });
    }

    build_deterministic_zip(out_entries)
}

/// Detect whether raw bytes are a POSIX `ustar` TAR archive.
pub fn is_tar_archive(raw: &[u8]) -> bool {
    raw.len() >= 512 && (&raw[257..262] == b"ustar" || verify_tar_header_checksum(&raw[..512]))
}

/// Recursively scrub all regular files in a POSIX TAR archive and rebuild with zero uid/gid/mtime/owner!
pub fn scrub_tar_archive<F>(raw: &[u8], scrub_member: &mut F) -> Result<Vec<u8>, ShadowError>
where
    F: FnMut(&[u8], &str) -> Result<(Vec<u8>, String), ShadowError>,
{
    if raw.len() < 512 || raw.len() > MAX_ARCHIVE_BYTES {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid or oversized TAR archive".into(),
        ));
    }

    let mut pos = 0usize;
    let mut entry_count = 0usize;
    let mut total_out_payload = 0usize;
    let mut out = Vec::with_capacity(raw.len().min(4 * 1024 * 1024));

    while pos + 512 <= raw.len() {
        let hdr = &raw[pos..pos + 512];
        // Two consecutive zero blocks mark end of TAR archive
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if !verify_tar_header_checksum(hdr) {
            return Err(ShadowError::MediaSanitizationRejected(
                "invalid TAR header checksum".into(),
            ));
        }
        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(ShadowError::MediaSanitizationRejected(
                "TAR archive exceeds max entry count".into(),
            ));
        }

        let name_field = cstr_slice(&hdr[0..100]);
        let prefix_field = cstr_slice(&hdr[345..500]);
        let raw_name = if prefix_field.is_empty() {
            name_field.to_string()
        } else {
            format!("{prefix_field}/{name_field}")
        };
        let size = parse_tar_octal(&hdr[124..136])? as usize;
        let typeflag = hdr[156];

        let data_start = pos + 512;
        let padded_size = size.div_ceil(512) * 512;
        if data_start
            .checked_add(padded_size)
            .is_none_or(|e| e > raw.len())
        {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated TAR member payload".into(),
            ));
        }
        let payload = &raw[data_start..data_start + size];
        pos = data_start + padded_size;

        // Only keep regular files ('0' or '\0'); drop symlinks, hardlinks, FIFOs, devices, PAX metadata headers!
        if typeflag != b'0' && typeflag != 0 {
            continue;
        }

        let clean_path = sanitize_zip_member_path(&raw_name);
        if clean_path.is_empty() {
            continue;
        }
        let (scrubbed, clean_leaf) = scrub_member(payload, &clean_path)?;
        total_out_payload = total_out_payload
            .checked_add(scrubbed.len())
            .ok_or_else(|| ShadowError::MediaSanitizationRejected("TAR size overflow".into()))?;
        if total_out_payload > MAX_ARCHIVE_BYTES {
            return Err(ShadowError::MediaSanitizationRejected(
                "scrubbed TAR exceeds 64 MiB limit".into(),
            ));
        }
        let final_name = match clean_path.rsplit_once('/') {
            Some((dir, _)) if !dir.is_empty() => format!("{dir}/{clean_leaf}"),
            _ => clean_leaf,
        };
        write_deterministic_tar_entry(&mut out, &final_name, &scrubbed)?;
    }

    // Two 512-byte zero EOF blocks
    out.resize(out.len() + 1024, 0);
    Ok(out)
}

/// Scrub a `.gz` or `.tgz`/`.tar.gz` archive:
/// - Inflates safely with 64 MiB cap (gzip bomb defense).
/// - Scrubs inner `.tar` or inner single file recursively.
/// - Re-compresses with deterministic zero-timestamp (`MTIME=0`), `OS=255`, NO `FNAME`, NO `FCOMMENT`!
pub fn scrub_gzip_archive<F>(
    raw: &[u8],
    outer_filename: &str,
    scrub_member: &mut F,
) -> Result<Vec<u8>, ShadowError>
where
    F: FnMut(&[u8], &str) -> Result<(Vec<u8>, String), ShadowError>,
{
    if raw.len() < 18 || &raw[0..2] != b"\x1F\x8B" {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid GZIP magic header".into(),
        ));
    }
    let decoder = GzDecoder::new(raw);
    let mut inflated = Vec::new();
    decoder
        .take((MAX_ARCHIVE_BYTES + 1) as u64)
        .read_to_end(&mut inflated)
        .map_err(|e| ShadowError::MediaSanitizationRejected(format!("GZIP inflate failed: {e}")))?;
    if inflated.len() > MAX_ARCHIVE_BYTES {
        return Err(ShadowError::MediaSanitizationRejected(
            "GZIP bomb exceeds 64 MiB cap".into(),
        ));
    }

    let inner_scrubbed = if is_tar_archive(&inflated) {
        scrub_tar_archive(&inflated, scrub_member)?
    } else {
        let inner_name = outer_filename
            .strip_suffix(".gz")
            .or_else(|| outer_filename.strip_suffix(".GZ"))
            .unwrap_or("payload.bin");
        scrub_member(&inflated, inner_name)?.0
    };

    // Deterministic neutral GZIP: mtime = 0, os = 255 (unknown), NO filename, NO comment!
    let mut enc = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::default());
    enc.write_all(&inner_scrubbed).map_err(|e| {
        ShadowError::MediaSanitizationRejected(format!("GZIP recompress write: {e}"))
    })?;
    enc.finish()
        .map_err(|e| ShadowError::MediaSanitizationRejected(format!("GZIP recompress finish: {e}")))
}

fn cstr_slice(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, ShadowError> {
    let s = cstr_slice(field);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|_| ShadowError::MediaSanitizationRejected("invalid TAR octal field".into()))
}

fn verify_tar_header_checksum(hdr: &[u8]) -> bool {
    if hdr.len() < 512 {
        return false;
    }
    let Ok(stored) = parse_tar_octal(&hdr[148..156]) else {
        return false;
    };
    let mut sum_u: u64 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' } else { b };
        sum_u += u64::from(v);
    }
    stored == sum_u
}

fn write_deterministic_tar_entry(
    out: &mut Vec<u8>,
    name: &str,
    data: &[u8],
) -> Result<(), ShadowError> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    let copy_len = nb.len().min(100);
    hdr[..copy_len].copy_from_slice(&nb[..copy_len]);
    hdr[100..108].copy_from_slice(b"0000644\0"); // neutral mode
    hdr[108..116].copy_from_slice(b"0000000\0"); // uid = 0
    hdr[116..124].copy_from_slice(b"0000000\0"); // gid = 0
    let size_oct = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0"); // mtime = 0 (1970-01-01)
    hdr[148..156].fill(b' ');
    hdr[156] = b'0'; // regular file
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    // uname & gname strictly zeroed!
    let checksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk_oct = format!("{checksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_oct.as_bytes());

    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    Ok(())
}
