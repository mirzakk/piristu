#![forbid(unsafe_code)]

//! Pure-Rust Zero-Unsafe Legacy Binary Office (`.doc`, `.xls`, `.ppt` — `[MS-CFB]` OLE2/CFBF)
//! Deep Privacy & Macro Scrubber (`O3` FIX — `#![forbid(unsafe_code)]`).
//!
//! Preserves exact legacy binary Office readability while scrubbing:
//! 1. All 128-byte Directory Entry `CreationTime` & `ModifiedTime` FILETIMEs (zeroed to `0`).
//! 2. `\x05SummaryInformation` (Author, Last Saved By, Template, Create/Modify/Print Dates, AppName)
//!    and `\x05DocumentSummaryInformation` (Company, Manager, Custom Properties): stream payload wiped
//!    and directory entry marked zero-length.
//! 3. `Macros`, `VBA`, `_VBA_PROJECT_CUR`, `_VBA_PROJECT`, `PROJECT`, `PROJECTwm` streams/storages:
//!    payload sectors zeroed and names neutralized so embedded VBA macros CANNOT execute!
//! 4. Length-preserving in-place scrubbing of embedded JPEG `APP1..APP15`/`COM` (EXIF/XMP/ICC)
//!    and PNG `tEXt`/`iTXt`/`zTXt`/`eXIf`/`tIME` metadata inside document binary streams!

use shadow_types::ShadowError;

const OLE2_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
const FREESECT: u32 = 0xFFFF_FFFF;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FATSECT: u32 = 0xFFFF_FFFD;
const DIFSECT: u32 = 0xFFFF_FFFC;

/// Scrub metadata, FILETIMEs, author/company properties, VBA macros, and embedded image EXIF
/// inside a legacy `.doc`/`.xls`/`.ppt` OLE2 Compound File Binary container.
pub fn scrub_ole2_compound_file(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if raw.len() < 512 || &raw[0..8] != OLE2_MAGIC {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid OLE2/CFBF magic header".into(),
        ));
    }

    let mut out = raw.to_vec();
    let sector_shift = u16::from_le_bytes([out[30], out[31]]);
    let sector_size: usize = match sector_shift {
        9 => 512,
        12 => 4096,
        _ => {
            return Err(ShadowError::MediaSanitizationRejected(
                "unsupported OLE2 sector shift".into(),
            ));
        }
    };
    let mini_cutoff = u32::from_le_bytes([out[56], out[57], out[58], out[59]]) as u64;
    let first_dir_sector = u32::from_le_bytes([out[48], out[49], out[50], out[51]]);
    let first_mini_fat_sector = u32::from_le_bytes([out[60], out[61], out[62], out[63]]);

    // 1. Collect FAT table from the 109 inline DIFAT slots in the 512-byte header
    let mut fat: Vec<u32> = Vec::new();
    for i in 0..109 {
        let off = 76 + i * 4;
        let fat_sec = u32::from_le_bytes([out[off], out[off + 1], out[off + 2], out[off + 3]]);
        if fat_sec == FREESECT || fat_sec == ENDOFCHAIN || fat_sec == FATSECT || fat_sec == DIFSECT
        {
            continue;
        }
        if let Some(sec_off) = sector_offset(fat_sec, sector_size, out.len()) {
            for pos in (sec_off..sec_off + sector_size).step_by(4) {
                if pos + 4 <= out.len() {
                    fat.push(u32::from_le_bytes([
                        out[pos],
                        out[pos + 1],
                        out[pos + 2],
                        out[pos + 3],
                    ]));
                }
            }
        }
    }

    // 2. Collect MiniFAT table (if present) + Root Entry mini-stream chain
    let mut mini_fat: Vec<u32> = Vec::new();
    for sec in walk_chain(first_mini_fat_sector, &fat, 1024) {
        if let Some(sec_off) = sector_offset(sec, sector_size, out.len()) {
            for pos in (sec_off..sec_off + sector_size).step_by(4) {
                if pos + 4 <= out.len() {
                    mini_fat.push(u32::from_le_bytes([
                        out[pos],
                        out[pos + 1],
                        out[pos + 2],
                        out[pos + 3],
                    ]));
                }
            }
        }
    }

    let dir_sectors = walk_chain(first_dir_sector, &fat, 2048);
    let mut root_mini_stream_sectors: Vec<u32> = Vec::new();
    let mut wipe_regular_chains: Vec<u32> = Vec::new();
    let mut wipe_mini_chains: Vec<u32> = Vec::new();

    // 3. Walk EVERY 128-byte Directory Entry across the directory chain
    for &dsec in &dir_sectors {
        let Some(sec_off) = sector_offset(dsec, sector_size, out.len()) else {
            continue;
        };
        let entries_per_sec = sector_size / 128;
        for idx in 0..entries_per_sec {
            let e = sec_off + idx * 128;
            if e + 128 > out.len() {
                break;
            }
            let obj_type = out[e + 66]; // 0=unknown, 1=storage, 2=stream, 5=root
            if obj_type == 0 {
                continue;
            }
            // Zero CreationTime (e+100..e+108) and ModifiedTime (e+108..e+116) on EVERY entry!
            out[e + 100..e + 116].fill(0);

            let name_len = usize::from(u16::from_le_bytes([out[e + 64], out[e + 65]])).min(64);
            let name = decode_utf16le_name(&out[e..e + name_len]);
            let start_sec =
                u32::from_le_bytes([out[e + 116], out[e + 117], out[e + 118], out[e + 119]]);
            let stream_size = u64::from_le_bytes([
                out[e + 120],
                out[e + 121],
                out[e + 122],
                out[e + 123],
                if sector_size == 4096 { out[e + 124] } else { 0 },
                if sector_size == 4096 { out[e + 125] } else { 0 },
                if sector_size == 4096 { out[e + 126] } else { 0 },
                if sector_size == 4096 { out[e + 127] } else { 0 },
            ]);

            if obj_type == 5 {
                // Root Entry owns the Mini-Stream container chain
                root_mini_stream_sectors = walk_chain(start_sec, &fat, 16_384);
                continue;
            }

            let low = name.to_ascii_lowercase();
            let is_metadata_stream = low.contains("summaryinformation");
            let is_macro_entry = low == "macros"
                || low == "vba"
                || low == "_vba_project_cur"
                || low == "_vba_project"
                || low == "project"
                || low == "projectwm"
                || low == "thisdocument"
                || low == "thisworkbook";

            if is_metadata_stream || is_macro_entry {
                if obj_type == 2 && stream_size > 0 {
                    if stream_size < mini_cutoff && !mini_fat.is_empty() {
                        wipe_mini_chains.push(start_sec);
                    } else {
                        wipe_regular_chains.push(start_sec);
                    }
                    // Mark stream length = 0 and starting sector = ENDOFCHAIN
                    out[e + 116..e + 120].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
                    out[e + 120..e + 128].fill(0);
                }
                if is_macro_entry {
                    // Neutralize macro storage/stream name in-place so Office never loads VBA project
                    let neutral: [u16; 6] = [
                        '_' as u16, 's' as u16, 'c' as u16, 'r' as u16, 'u' as u16, 'b' as u16,
                    ];
                    out[e..e + 64].fill(0);
                    for (k, ch) in neutral.iter().enumerate() {
                        out[e + k * 2..e + k * 2 + 2].copy_from_slice(&ch.to_le_bytes());
                    }
                    out[e + 64..e + 66].copy_from_slice(&14u16.to_le_bytes()); // 6 chars + NUL
                }
            }
        }
    }

    // 4. Wipe all regular-FAT sectors belonging to SummaryInformation / DocumentSummaryInformation / VBA!
    for start_sec in wipe_regular_chains {
        for sec in walk_chain(start_sec, &fat, 4096) {
            if let Some(sec_off) = sector_offset(sec, sector_size, out.len()) {
                out[sec_off..sec_off + sector_size].fill(0);
            }
        }
    }

    // 5. Wipe all MiniFAT 64-byte mini-sectors belonging to SummaryInformation / VBA!
    if !root_mini_stream_sectors.is_empty() {
        let minis_per_sec = sector_size / 64;
        for start_mini in wipe_mini_chains {
            for m_sec in walk_chain(start_mini, &mini_fat, 4096) {
                let container_idx = (m_sec as usize) / minis_per_sec;
                let within = ((m_sec as usize) % minis_per_sec) * 64;
                if let Some(&reg_sec) = root_mini_stream_sectors.get(container_idx)
                    && let Some(sec_off) = sector_offset(reg_sec, sector_size, out.len())
                    && sec_off + within + 64 <= out.len()
                {
                    out[sec_off + within..sec_off + within + 64].fill(0);
                }
            }
        }
    }

    // 6. Length-preserving scrub of embedded JPEG EXIF/XMP/ICC & PNG text/exif chunks inside binary streams!
    scrub_embedded_image_metadata_in_place(&mut out);

    Ok(out)
}

fn sector_offset(sector_id: u32, sector_size: usize, total_len: usize) -> Option<usize> {
    let off = (sector_id as usize)
        .checked_add(1)?
        .checked_mul(sector_size)?;
    if off.checked_add(sector_size)? <= total_len {
        Some(off)
    } else {
        None
    }
}

fn walk_chain(start: u32, fat: &[u32], max_steps: usize) -> Vec<u32> {
    let mut out = Vec::new();
    let mut cur = start;
    for _ in 0..max_steps {
        if cur >= FATSECT {
            break;
        }
        out.push(cur);
        match fat.get(cur as usize).copied() {
            Some(next) if next != cur && next < FATSECT => cur = next,
            _ => break,
        }
    }
    out
}

fn decode_utf16le_name(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

/// Length-preserving in-place scrubber for embedded JPEG `APP1..APP15`/`COM` and PNG `tEXt`/`iTXt`/`zTXt`/`eXIf`/`tIME`!
pub fn scrub_embedded_image_metadata_in_place(buf: &mut [u8]) {
    // 1. Embedded JPEG APP1..APP15 (0xFFE1..0xFFEF) and COM (0xFFFE) segments
    let mut i = 0usize;
    while i + 6 < buf.len() {
        if buf[i] == 0xFF && buf[i + 1] == 0xD8 && buf[i + 2] == 0xFF {
            let mut j = i + 2;
            while j + 4 < buf.len() && buf[j] == 0xFF {
                let marker = buf[j + 1];
                if marker == 0xD9 || marker == 0xDA {
                    break;
                }
                let seg_len = usize::from(u16::from_be_bytes([buf[j + 2], buf[j + 3]]));
                if seg_len < 2 || j + 2 + seg_len > buf.len() {
                    break;
                }
                if (0xE1..=0xEF).contains(&marker) || marker == 0xFE {
                    // Preserve marker + length; zero payload bytes cleanly!
                    buf[j + 4..j + 2 + seg_len].fill(0);
                }
                j += 2 + seg_len;
            }
            i = j;
        } else {
            i += 1;
        }
    }

    // 2. Embedded PNG tEXt / iTXt / zTXt / eXIf / tIME chunks
    let mut p = 0usize;
    while p + 12 < buf.len() {
        let tag = &buf[p + 4..p + 8];
        if matches!(tag, b"tEXt" | b"iTXt" | b"zTXt" | b"eXIf" | b"tIME") {
            let clen = u32::from_be_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]) as usize;
            if clen <= 1_048_576 && p + 12 + clen <= buf.len() {
                buf[p + 8..p + 8 + clen].fill(0);
                let new_crc = crc32fast::hash(&buf[p + 4..p + 8 + clen]);
                buf[p + 8 + clen..p + 12 + clen].copy_from_slice(&new_crc.to_be_bytes());
                p += 12 + clen;
                continue;
            }
        }
        p += 1;
    }
}
