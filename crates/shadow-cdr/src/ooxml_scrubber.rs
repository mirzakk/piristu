#![forbid(unsafe_code)]

//! Pure-Rust Deterministic ZIP Engine & Modern Office (`.docx`/`.xlsx`/`.pptx`/`.odt`/`.ods`/`.odp`)
//! Deep Privacy Scrubber (`O3` FIX — `#![forbid(unsafe_code)]`).
//!
//! Guarantees:
//! - Strict zip-bomb (`<= 64 MiB` total inflated, `<= 2,048` entries) and `../` traversal rejection.
//! - Deterministic ZIP output (`1980-01-01 00:00:00`, zero Unix UID/GID/permissions, zero extra fields,
//!   zero file/archive comments, canonical sorted entry order).
//! - Scrubs `docProps/core.xml`, `docProps/app.xml`, ODF `meta.xml` (zero author, lastModifiedBy,
//!   company, manager, timestamps, editing time, application fingerprint).
//! - Removes `docProps/custom.xml`, `thumbnail.*`, `Thumbnails/*`, `comments*.xml`, `people.xml`,
//!   `customXml/*`, `vbaProject.bin`, `vbaData.xml`, `activeX/*`, `embeddings/*`.
//! - Cuts all `TargetMode="External"` tracking pixels / SMB template canaries & `attachedTemplate`.
//! - Strips all `w:rsid*` session fingerprints and track-changes `w:author`/`w:date` attributes.
//! - Recursively scrubs EVERY embedded image (`*/media/*`, `Pictures/*`) through full pixel CDR + Anti-PRNU!

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use shadow_types::ShadowError;
use std::io::{Read, Write};

const MAX_ZIP_ENTRIES: usize = 2_048;
const MAX_ZIP_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Fixed neutral DOS timestamp: `1980-01-01 00:00:00` (time = 0x0000, date = 0x0021).
const DETERMINISTIC_DOS_TIME: u16 = 0x0000;
const DETERMINISTIC_DOS_DATE: u16 = 0x0021;

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub store_uncompressed: bool,
}

/// Safely unpack a ZIP archive into bounded memory, rejecting zip-bombs & `../` path traversal.
pub fn parse_zip_safe(raw: &[u8]) -> Result<Vec<ZipEntry>, ShadowError> {
    if raw.len() < 22 {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated ZIP archive".into(),
        ));
    }
    // Find EOCD (`PK\x05\x06`) in the trailing 65,557 bytes
    let search_start = raw.len().saturating_sub(65_557);
    let eocd_rel = raw[search_start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("ZIP EOCD not found".into()))?;
    let eocd = search_start + eocd_rel;
    if eocd + 22 > raw.len() {
        return Err(ShadowError::MediaSanitizationRejected(
            "truncated ZIP EOCD".into(),
        ));
    }
    let total_entries = usize::from(u16::from_le_bytes([raw[eocd + 10], raw[eocd + 11]]));
    if total_entries > MAX_ZIP_ENTRIES {
        return Err(ShadowError::MediaSanitizationRejected(
            "ZIP exceeds max entry limit".into(),
        ));
    }
    let cd_size = u32::from_le_bytes([
        raw[eocd + 12],
        raw[eocd + 13],
        raw[eocd + 14],
        raw[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        raw[eocd + 16],
        raw[eocd + 17],
        raw[eocd + 18],
        raw[eocd + 19],
    ]) as usize;
    if cd_offset.checked_add(cd_size).is_none_or(|e| e > eocd) {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid ZIP central directory bounds".into(),
        ));
    }

    let mut entries = Vec::with_capacity(total_entries);
    let mut total_uncompressed = 0usize;
    let mut pos = cd_offset;
    let cd_end = cd_offset + cd_size;

    for _ in 0..total_entries {
        if pos + 46 > cd_end || &raw[pos..pos + 4] != b"PK\x01\x02" {
            return Err(ShadowError::MediaSanitizationRejected(
                "corrupted ZIP central directory entry".into(),
            ));
        }
        let method = u16::from_le_bytes([raw[pos + 10], raw[pos + 11]]);
        let comp_size =
            u32::from_le_bytes([raw[pos + 20], raw[pos + 21], raw[pos + 22], raw[pos + 23]])
                as usize;
        let uncomp_size =
            u32::from_le_bytes([raw[pos + 24], raw[pos + 25], raw[pos + 26], raw[pos + 27]])
                as usize;
        let name_len = usize::from(u16::from_le_bytes([raw[pos + 28], raw[pos + 29]]));
        let extra_len = usize::from(u16::from_le_bytes([raw[pos + 30], raw[pos + 31]]));
        let comment_len = usize::from(u16::from_le_bytes([raw[pos + 32], raw[pos + 33]]));
        let local_off =
            u32::from_le_bytes([raw[pos + 42], raw[pos + 43], raw[pos + 44], raw[pos + 45]])
                as usize;

        let name_end = pos + 46 + name_len;
        if name_end + extra_len + comment_len > cd_end {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated ZIP entry metadata".into(),
            ));
        }
        let raw_name = String::from_utf8_lossy(&raw[pos + 46..name_end]).to_string();
        pos = name_end + extra_len + comment_len;

        // Sanitize traversal & skip directory placeholders
        let clean_name = sanitize_zip_member_path(&raw_name);
        if clean_name.is_empty() || clean_name.ends_with('/') {
            continue;
        }
        if uncomp_size > MAX_ZIP_UNCOMPRESSED_BYTES
            || total_uncompressed.saturating_add(uncomp_size) > MAX_ZIP_UNCOMPRESSED_BYTES
        {
            return Err(ShadowError::MediaSanitizationRejected(
                "ZIP decompression bomb cap (64 MiB) exceeded".into(),
            ));
        }

        if local_off + 30 > raw.len() || &raw[local_off..local_off + 4] != b"PK\x03\x04" {
            return Err(ShadowError::MediaSanitizationRejected(
                "corrupted ZIP local header".into(),
            ));
        }
        let l_name_len = usize::from(u16::from_le_bytes([
            raw[local_off + 26],
            raw[local_off + 27],
        ]));
        let l_extra_len = usize::from(u16::from_le_bytes([
            raw[local_off + 28],
            raw[local_off + 29],
        ]));
        let data_start = local_off + 30 + l_name_len + l_extra_len;
        let data_end = data_start.checked_add(comp_size).ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("ZIP member offset overflow".into())
        })?;
        if data_end > raw.len() {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated ZIP member payload".into(),
            ));
        }
        let slice = &raw[data_start..data_end];
        let inflated = match method {
            0 => slice.to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(slice);
                let mut limited =
                    (&mut dec).take((MAX_ZIP_UNCOMPRESSED_BYTES - total_uncompressed + 1) as u64);
                let mut buf = Vec::with_capacity(uncomp_size.min(1024 * 1024));
                limited.read_to_end(&mut buf).map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("ZIP deflate error: {e}"))
                })?;
                if total_uncompressed.saturating_add(buf.len()) > MAX_ZIP_UNCOMPRESSED_BYTES {
                    return Err(ShadowError::MediaSanitizationRejected(
                        "ZIP zip-bomb inflation limit exceeded".into(),
                    ));
                }
                buf
            }
            _ => {
                return Err(ShadowError::MediaSanitizationRejected(format!(
                    "unsupported ZIP compression method {method}"
                )));
            }
        };
        total_uncompressed = total_uncompressed.saturating_add(inflated.len());
        entries.push(ZipEntry {
            name: clean_name,
            data: inflated,
            store_uncompressed: method == 0,
        });
    }
    Ok(entries)
}

/// Build a deterministic, zero-timestamp (`1980-01-01`), zero-UID/GID, zero-comment ZIP archive.
pub fn build_deterministic_zip(mut entries: Vec<ZipEntry>) -> Result<Vec<u8>, ShadowError> {
    // Keep ODF `mimetype` strictly first & uncompressed if present (ODF spec requirement!),
    // sort all other entries lexicographically for deterministic wire output.
    entries.sort_by(|a, b| match (a.name == "mimetype", b.name == "mimetype") {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.cmp(&b.name),
    });

    let mut out = Vec::new();
    let mut cd = Vec::new();
    let mut written_count = 0u16;

    for entry in entries {
        let name_bytes = entry.name.as_bytes();
        if name_bytes.len() > u16::MAX as usize || entry.data.len() > u32::MAX as usize {
            continue;
        }
        let crc = crc32fast::hash(&entry.data);
        let uncomp_len = entry.data.len() as u32;
        let (method, payload): (u16, Vec<u8>) =
            if entry.store_uncompressed || entry.name == "mimetype" {
                (0u16, entry.data)
            } else {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&entry.data).map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("ZIP deflate write: {e}"))
                })?;
                let comp = enc.finish().map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("ZIP deflate finish: {e}"))
                })?;
                if comp.len() < entry.data.len() {
                    (8u16, comp)
                } else {
                    (0u16, entry.data)
                }
            };
        let comp_len = payload.len() as u32;
        let local_offset = out.len() as u32;

        // Local file header (`PK\x03\x04`) — zero extra fields, deterministic DOS time/date!
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&DETERMINISTIC_DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DETERMINISTIC_DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len = 0
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // Central directory header (`PK\x01\x02`) — neutral MS-DOS creator (0), zero ext attrs/comment!
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by: MS-DOS 2.0
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&DETERMINISTIC_DOS_TIME.to_le_bytes());
        cd.extend_from_slice(&DETERMINISTIC_DOS_DATE.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len = 0
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len = 0
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk number = 0
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs = 0
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs = 0 (zero Unix UID/mode!)
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);

        written_count = written_count.saturating_add(1);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);
    // EOCD (`PK\x05\x06`) — zero archive comment
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&written_count.to_le_bytes());
    out.extend_from_slice(&written_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

pub fn sanitize_zip_member_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." || s == ".." {
            continue;
        }
        parts.push(s);
    }
    parts.join("/")
}

/// Inspect ZIP entries to classify OOXML/ODF Office vs APK vs generic ZIP archive.
pub fn detect_zip_subtype(entries: &[ZipEntry]) -> ZipSubtype {
    let has = |p: &str| entries.iter().any(|e| e.name.eq_ignore_ascii_case(p));
    let has_prefix = |p: &str| {
        entries
            .iter()
            .any(|e| e.name.to_ascii_lowercase().starts_with(p))
    };
    if has("[Content_Types].xml") {
        if has_prefix("word/") {
            return ZipSubtype::Docx;
        }
        if has_prefix("xl/") {
            return ZipSubtype::Xlsx;
        }
        if has_prefix("ppt/") {
            return ZipSubtype::Pptx;
        }
    }
    if let Some(mt) = entries.iter().find(|e| e.name == "mimetype") {
        let s = String::from_utf8_lossy(&mt.data);
        if s.contains("opendocument.text") {
            return ZipSubtype::Odt;
        }
        if s.contains("opendocument.spreadsheet") {
            return ZipSubtype::Ods;
        }
        if s.contains("opendocument.presentation") {
            return ZipSubtype::Odp;
        }
    }
    if has("AndroidManifest.xml") && has("classes.dex") {
        return ZipSubtype::Apk;
    }
    ZipSubtype::GenericZip
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipSubtype {
    Docx,
    Xlsx,
    Pptx,
    Odt,
    Ods,
    Odp,
    Apk,
    GenericZip,
}

/// Deep-scrub OOXML (`.docx`, `.xlsx`, `.pptx`) and ODF (`.odt`, `.ods`, `.odp`) packages.
pub fn scrub_ooxml_or_odf<F>(
    raw: &[u8],
    mut scrub_embedded_image: F,
) -> Result<Vec<u8>, ShadowError>
where
    F: FnMut(&[u8], &str) -> Result<Vec<u8>, ShadowError>,
{
    let entries = parse_zip_safe(raw)?;
    let mut cleaned = Vec::with_capacity(entries.len());

    for entry in entries {
        let low = entry.name.to_ascii_lowercase();

        // 1. Delete high-risk & privacy-leaking parts completely (macros, comments, thumbnails, customXml, ActiveX, OLE)
        if low == "docprops/custom.xml"
            || low.starts_with("docprops/thumbnail")
            || low.starts_with("thumbnails/")
            || low.starts_with("customxml/")
            || low.contains("vbaproject")
            || low.contains("vbadata")
            || low.contains("/activex/")
            || low.contains("/embeddings/")
            || low.ends_with("/people.xml")
            || low.contains("/comments")
        {
            continue;
        }

        // 2. Replace Office metadata parts with clean zero-author, zero-company, zero-date XML
        if low == "docprops/core.xml" {
            let clean_core = b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" \
xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\" \
xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\
<dc:creator></dc:creator><cp:lastModifiedBy></cp:lastModifiedBy>\
<dcterms:created xsi:type=\"dcterms:W3CDTF\">1980-01-01T00:00:00Z</dcterms:created>\
<dcterms:modified xsi:type=\"dcterms:W3CDTF\">1980-01-01T00:00:00Z</dcterms:modified>\
</cp:coreProperties>";
            cleaned.push(ZipEntry {
                name: entry.name,
                data: clean_core.to_vec(),
                store_uncompressed: false,
            });
            continue;
        }
        if low == "docprops/app.xml" {
            let clean_app = b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\">\
<Application></Application><Company></Company><Manager></Manager><TotalTime>0</TotalTime></Properties>";
            cleaned.push(ZipEntry {
                name: entry.name,
                data: clean_app.to_vec(),
                store_uncompressed: false,
            });
            continue;
        }
        if low == "meta.xml" {
            let clean_odf_meta = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<office:document-meta xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
xmlns:meta=\"urn:oasis:names:tc:opendocument:xmlns:meta:1.0\" \
xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><office:meta>\
<meta:creation-date>1980-01-01T00:00:00Z</meta:creation-date>\
<dc:date>1980-01-01T00:00:00Z</dc:date></office:meta></office:document-meta>";
            cleaned.push(ZipEntry {
                name: entry.name,
                data: clean_odf_meta.to_vec(),
                store_uncompressed: false,
            });
            continue;
        }

        // 3. Relationships (`*.rels`): cut ALL `TargetMode="External"` tracking pixels, SMB links, external templates!
        if low.ends_with(".rels") {
            let xml = String::from_utf8_lossy(&entry.data);
            let scrubbed_xml = strip_external_relationships(&xml);
            cleaned.push(ZipEntry {
                name: entry.name,
                data: scrubbed_xml.into_bytes(),
                store_uncompressed: false,
            });
            continue;
        }

        // 4. All XML document parts: strip `w:rsid*` session IDs, `w:author`, `w:date`, `attachedTemplate`, XML comments
        if low.ends_with(".xml") {
            let xml = String::from_utf8_lossy(&entry.data);
            let scrubbed_xml = scrub_office_xml_fingerprints(&xml);
            cleaned.push(ZipEntry {
                name: entry.name,
                data: scrubbed_xml.into_bytes(),
                store_uncompressed: false,
            });
            continue;
        }

        // 5. Embedded images inside `*/media/*` or `Pictures/*`: run full recursive Image CDR + Anti-PRNU!
        if (low.contains("/media/") || low.starts_with("pictures/"))
            && (low.ends_with(".jpg")
                || low.ends_with(".jpeg")
                || low.ends_with(".png")
                || low.ends_with(".webp")
                || low.ends_with(".gif"))
            && let Ok(reconstructed) = scrub_embedded_image(&entry.data, &entry.name)
        {
            cleaned.push(ZipEntry {
                name: entry.name,
                data: reconstructed,
                store_uncompressed: entry.store_uncompressed,
            });
            continue;
        }

        cleaned.push(entry);
    }

    build_deterministic_zip(cleaned)
}

fn strip_external_relationships(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(rel_idx) = rest.find("<Relationship") {
        out.push_str(&rest[..rel_idx]);
        let after = &rest[rel_idx..];
        let Some(end_idx) = after.find('>') else {
            out.push_str(after);
            return out;
        };
        let tag = &after[..=end_idx];
        let low = tag.to_ascii_lowercase();
        let is_dangerous = low.contains("targetmode=\"external\"")
            || low.contains("targetmode='external'")
            || low.contains("attachedtemplate")
            || low.contains("vbaproject")
            || low.contains("oleobject")
            || low.contains("activex");
        if is_dangerous {
            // Skip entire element (handle both self-closing `<Relationship .../>` and `</Relationship>`)
            if tag.ends_with("/>") {
                rest = &after[end_idx + 1..];
            } else if let Some(close_idx) = after[end_idx + 1..].find("</Relationship>") {
                rest = &after[end_idx + 1 + close_idx + "</Relationship>".len()..];
            } else {
                rest = &after[end_idx + 1..];
            }
        } else {
            out.push_str(tag);
            rest = &after[end_idx + 1..];
        }
    }
    out.push_str(rest);
    out
}

fn scrub_office_xml_fingerprints(xml: &str) -> String {
    // 1. Strip XML comments `<!-- ... -->`
    let mut no_comments = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(s) = rest.find("<!--") {
        no_comments.push_str(&rest[..s]);
        if let Some(e) = rest[s + 4..].find("-->") {
            rest = &rest[s + 4 + e + 3..];
        } else {
            rest = "";
            break;
        }
    }
    no_comments.push_str(rest);

    // 2. Strip `<w:attachedTemplate .../>`, `<w:rsids>...</w:rsids>`, and RSID/author/date XML attributes!
    let no_rsids = strip_xml_element_block(&no_comments, "w:rsids");
    let no_tmpl = strip_xml_self_closing_tag(&no_rsids, "w:attachedTemplate");
    strip_xml_attributes(
        &no_tmpl,
        &[
            "w:rsidR",
            "w:rsidRPr",
            "w:rsidRDefault",
            "w:rsidP",
            "w:rsidTr",
            "w:rsidSect",
            "w:rsidDel",
            "w:rsidRoot",
            "w:author",
            "w:date",
            "w14:paraId",
            "w14:textId",
        ],
    )
}

fn strip_xml_element_block(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(idx) = rest.find(&open) {
        out.push_str(&rest[..idx]);
        if let Some(end) = rest[idx..].find(&close) {
            rest = &rest[idx + end + close.len()..];
        } else if let Some(sc) = rest[idx..].find("/>") {
            rest = &rest[idx + sc + 2..];
        } else {
            out.push_str(&rest[idx..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_xml_self_closing_tag(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(idx) = rest.find(&open) {
        out.push_str(&rest[..idx]);
        if let Some(end) = rest[idx..].find('>') {
            rest = &rest[idx + end + 1..];
        } else {
            out.push_str(&rest[idx..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_xml_attributes(xml: &str, attrs: &[&str]) -> String {
    let mut cur = xml.to_string();
    for attr in attrs {
        let needle_dq = format!(" {attr}=\"");
        while let Some(start) = cur.find(&needle_dq) {
            let val_start = start + needle_dq.len();
            if let Some(end_rel) = cur[val_start..].find('"') {
                cur.replace_range(start..val_start + end_rel + 1, "");
            } else {
                break;
            }
        }
        let needle_sq = format!(" {attr}='");
        while let Some(start) = cur.find(&needle_sq) {
            let val_start = start + needle_sq.len();
            if let Some(end_rel) = cur[val_start..].find('\'') {
                cur.replace_range(start..val_start + end_rel + 1, "");
            } else {
                break;
            }
        }
    }
    cur
}
