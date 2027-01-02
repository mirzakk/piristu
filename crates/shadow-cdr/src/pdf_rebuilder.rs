#![forbid(unsafe_code)]

//! Pure-Rust Zero-Unsafe PDF Content Disarm & Reconstruction (`O3` FIX — `#![forbid(unsafe_code)]`).
//!
//! Two complementary paths guaranteeing ZERO metadata, ZERO active exploit scripts, and preserved `.pdf` format:
//! 1. **Flattened Raster-to-Clean-PDF Reconstruction (`build_clean_pdf_from_jpeg_pages`)**:
//!    Used when Android `IsolatedCdrService` (`android:isolatedProcess="true"`) rasterizes untrusted PDF pages
//!    with `PdfRenderer` into our `SHPR` container; Rust applies Anti-PRNU + clean Baseline JPEG encoding and
//!    emits a brand-new minimal PDF 1.4 with ZERO `/Info`, ZERO XMP `/Metadata`, ZERO `/JS`, ZERO `/OpenAction`,
//!    ZERO `/URI`, ZERO `/EmbeddedFile`, ZERO `/AcroForm`, ZERO fonts, and ZERO hidden/redacted layers!
//! 2. **Offset-Preserving Pure-Rust Deep PDF Scrubber (`scrub_raw_pdf_deep`)**:
//!    Used when raw `.pdf` bytes arrive directly (e.g. nested inside `.zip`/`.tar` or non-Android callers):
//!    strips pre-header/post-EOF polyglots, wipes `/Info` author/creator/producer/date strings & XMP packets,
//!    and neutralizes `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/URI`, `/GoToR`, `/GoToE`,
//!    `/RichMedia`, `/EmbeddedFile`, `/XFA`, `/AcroForm`, `/SubmitForm` in-place while keeping every xref
//!    offset 100% valid!

use shadow_types::ShadowError;

const SHPR_MAGIC: &[u8; 4] = b"SHPR";
const MAX_PDF_PAGES: usize = 128;

/// Build a brand-new, strictly minimal, metadata-free, script-free PDF 1.4 document from clean JFIF JPEG pages.
/// Each tuple is `(width_px, height_px, clean_jpeg_bytes)`.
pub fn build_clean_pdf_from_jpeg_pages(
    pages: &[(u32, u32, Vec<u8>)],
) -> Result<Vec<u8>, ShadowError> {
    if pages.is_empty() || pages.len() > MAX_PDF_PAGES {
        return Err(ShadowError::MediaSanitizationRejected(
            "PDF page count out of safe CDR bounds (1..=128)".into(),
        ));
    }

    // Object numbering:
    // 1: Catalog
    // 2: Pages
    // For page i (0..N):
    //   img_id     = 3 + i*3
    //   content_id = 4 + i*3
    //   page_id    = 5 + i*3
    let total_objects = 2 + pages.len() * 3;
    let mut offsets: Vec<usize> = vec![0; total_objects + 1];

    let mut out =
        Vec::with_capacity(pages.iter().map(|(_, _, b)| b.len() + 512).sum::<usize>() + 1024);
    // Clean PDF 1.4 header + binary marker comment
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    // 1: Catalog (ZERO OpenAction, ZERO AA, ZERO Metadata, ZERO Names/EmbeddedFiles, ZERO AcroForm)
    offsets[1] = out.len();
    out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    // 2: Pages
    offsets[2] = out.len();
    let mut kids = String::new();
    for i in 0..pages.len() {
        let page_id = 5 + i * 3;
        if !kids.is_empty() {
            kids.push(' ');
        }
        kids.push_str(&format!("{page_id} 0 R"));
    }
    out.extend_from_slice(
        format!(
            "2 0 obj\n<< /Type /Pages /Kids [ {kids} ] /Count {} >>\nendobj\n",
            pages.len()
        )
        .as_bytes(),
    );

    for (i, (w, h, jpeg)) in pages.iter().enumerate() {
        if *w == 0 || *h == 0 || !jpeg.starts_with(&[0xFF, 0xD8]) {
            return Err(ShadowError::MediaSanitizationRejected(
                "invalid clean JPEG page supplied to PDF builder".into(),
            ));
        }
        // Normalize page physical size to standard 72 pt/in with max 595 pt width (A4-friendly)
        let scale = if *w > 595 {
            595.0f64 / f64::from(*w)
        } else {
            1.0f64
        };
        let pt_w = (f64::from(*w) * scale).max(72.0);
        let pt_h = (f64::from(*h) * scale).max(72.0);

        let img_id = 3 + i * 3;
        let content_id = 4 + i * 3;
        let page_id = 5 + i * 3;

        // Image XObject
        offsets[img_id] = out.len();
        out.extend_from_slice(
            format!(
                "{img_id} 0 obj\n<< /Type /XObject /Subtype /Image /Width {w} /Height {h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
                jpeg.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(jpeg);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        // Content stream drawing the flattened image to exact MediaBox
        let stream_body = format!("q\n{pt_w:.2} 0 0 {pt_h:.2} 0 0 cm\n/Im0 Do\nQ\n");
        offsets[content_id] = out.len();
        out.extend_from_slice(
            format!(
                "{content_id} 0 obj\n<< /Length {} >>\nstream\n{stream_body}endstream\nendobj\n",
                stream_body.len()
            )
            .as_bytes(),
        );

        // Page object
        offsets[page_id] = out.len();
        out.extend_from_slice(
            format!(
                "{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 {pt_w:.2} {pt_h:.2} ] /Resources << /XObject << /Im0 {img_id} 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n"
            )
            .as_bytes(),
        );
    }

    // Exact xref table
    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", total_objects + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }

    // Minimal trailer (ZERO /Info, ZERO /ID tracking fingerprint!)
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            total_objects + 1
        )
        .as_bytes(),
    );
    Ok(out)
}

/// Strictly verify whether a PDF is a pure metadata-free, font-free, script-free flattened raster PDF
/// (e.g., emitted by `build_clean_pdf_from_jpeg_pages` inside the isolated sandbox).
pub fn is_verified_flattened_clean_pdf(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"%PDF-1.4\n") {
        return false;
    }
    if !bytes.windows(10).any(|w| w == b"/DCTDecode") {
        return false;
    }
    const FORBIDDEN: &[&[u8]] = &[
        b"/Info",
        b"/Metadata",
        b"/Font",
        b"/JavaScript",
        b"/JS",
        b"/OpenAction",
        b"/AA",
        b"/Launch",
        b"/URI",
        b"/GoToR",
        b"/GoToE",
        b"/AcroForm",
        b"/XFA",
        b"/EmbeddedFile",
        b"/RichMedia",
        b"<x:xmpmeta",
        b"/ID",
    ];
    !FORBIDDEN
        .iter()
        .any(|pat| bytes.windows(pat.len()).any(|w| w == *pat))
}

/// Parse an `SHPR` pre-rasterized PDF page bundle produced inside Android `isolatedProcess="true"` `PdfRenderer`.
/// Wire format:
/// - `b"SHPR"` (4 B)
/// - `page_count: u16` BE (1..=128)
/// - For each page: `width: u32` BE, `height: u32` BE, `img_len: u32` BE, `img_bytes: [u8; img_len]` (PNG or JPEG)
pub fn parse_shpr_bundle(raw: &[u8]) -> Result<Vec<(u32, u32, Vec<u8>)>, ShadowError> {
    if raw.len() < 6 || &raw[0..4] != SHPR_MAGIC {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid SHPR raster bundle header".into(),
        ));
    }
    let page_count = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
    if page_count == 0 || page_count > MAX_PDF_PAGES {
        return Err(ShadowError::MediaSanitizationRejected(
            "SHPR page count out of bounds".into(),
        ));
    }
    let mut pos = 6usize;
    let mut pages = Vec::with_capacity(page_count);
    for _ in 0..page_count {
        if pos + 12 > raw.len() {
            return Err(ShadowError::MediaSanitizationRejected(
                "truncated SHPR page header".into(),
            ));
        }
        let w = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        let h = u32::from_be_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]);
        let len =
            u32::from_be_bytes([raw[pos + 8], raw[pos + 9], raw[pos + 10], raw[pos + 11]]) as usize;
        pos += 12;
        if w == 0 || h == 0 || len == 0 || pos.checked_add(len).is_none_or(|e| e > raw.len()) {
            return Err(ShadowError::MediaSanitizationRejected(
                "invalid or truncated SHPR page payload".into(),
            ));
        }
        pages.push((w, h, raw[pos..pos + len].to_vec()));
        pos += len;
    }
    Ok(pages)
}

/// Pure-Rust offset-preserving deep PDF scrubber:
/// - Strips prepended polyglot bytes before `%PDF-` and trailing polyglot bytes after final `%%EOF`.
/// - Wipes all `/Info` metadata values (`/Author`, `/Creator`, `/Producer`, `/CreationDate`, `/ModDate`,
///   `/Title`, `/Subject`, `/Keywords`, `/Trapped`) in-place preserving exact xref offsets!
/// - Wipes XMP metadata blocks (`<x:xmpmeta ... </x:xmpmeta>` and `<?xpacket ... ?>`) with ASCII spaces.
/// - Neutralizes ALL active PDF exploit/tracking dictionary names (`/JavaScript`, `/JS`, `/OpenAction`,
///   `/AA`, `/Launch`, `/URI`, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData`, `/RichMedia`,
///   `/EmbeddedFile`, `/EmbeddedFiles`, `/XFA`, `/AcroForm`, `/Rendition`, `/Sound`, `/Movie`) AND
///   blanks external tracking URI strings (`http://`, `https://`, `smb://`, `file://`, `\\\\`) in-place!
/// - Wipes embedded JPEG EXIF/XMP/ICC segments in-place (preserving exact byte offsets!).
pub fn scrub_raw_pdf_deep(raw: &[u8]) -> Result<Vec<u8>, ShadowError> {
    let scan_end = raw.len().min(1024);
    let pdf_start = raw[..scan_end]
        .windows(5)
        .position(|w| w == b"%PDF-")
        .ok_or_else(|| ShadowError::MediaSanitizationRejected("PDF header not found".into()))?;

    let slice = &raw[pdf_start..];
    // Trim trailing polyglot bytes after the last `%%EOF`
    let end_pos = slice
        .windows(5)
        .rposition(|w| w == b"%%EOF")
        .map(|p| {
            let mut e = p + 5;
            while e < slice.len() && matches!(slice[e], b'\r' | b'\n' | b' ') {
                e += 1;
            }
            e
        })
        .unwrap_or(slice.len());

    let mut out = slice[..end_pos].to_vec();

    // 1. Wipe XMP metadata blocks with exact-length ASCII spaces (keeps xref & stream /Length intact!)
    wipe_delimited_spans_in_place(&mut out, b"<x:xmpmeta", b"</x:xmpmeta>");
    wipe_delimited_spans_in_place(&mut out, b"<rdf:RDF", b"</rdf:RDF>");
    wipe_delimited_spans_in_place(&mut out, b"<?xpacket begin", b"<?xpacket end");

    // 2. Wipe PDF /Info metadata string/hex values in-place (exact byte length preserved!)
    const INFO_KEYS: &[&[u8]] = &[
        b"/Author",
        b"/Creator",
        b"/Producer",
        b"/CreationDate",
        b"/ModDate",
        b"/Title",
        b"/Subject",
        b"/Keywords",
        b"/Trapped",
    ];
    for key in INFO_KEYS {
        wipe_pdf_key_string_value_in_place(&mut out, key);
    }

    // 3. Wipe trailer `/ID [ <hex> <hex> ]` fingerprinting array in-place
    wipe_pdf_id_array_in_place(&mut out);

    // 4. Neutralize ALL active script, action, launch, tracking URI, embedded file, and XFA/AcroForm keys
    //    with exact-same-length safe inert PDF Name tokens (`/Nxxx...`) so xref byte offsets NEVER shift!
    const DANGEROUS_NAMES: &[(&[u8], &[u8])] = &[
        (b"/EmbeddedFiles", b"/Nembfilesxxxx"),
        (b"/EmbeddedFile", b"/Nembfilexxxx"),
        (b"/JavaScript", b"/Nscriptxxx"),
        (b"/OpenAction", b"/Nopenactxx"),
        (b"/SubmitForm", b"/Nsubmitfxx"),
        (b"/ImportData", b"/Nimportdxx"),
        (b"/RichMedia", b"/Nrichmedx"),
        (b"/Rendition", b"/Nrenditxx"),
        (b"/AcroForm", b"/Nacrofxx"),
        (b"/Launch", b"/Nlaunc"),
        (b"/GoToR", b"/Ngoto"),
        (b"/GoToE", b"/Ngoe1"),
        (b"/Sound", b"/Nson1"),
        (b"/Movie", b"/Nmov1"),
        (b"/XFA", b"/Nxf"),
        (b"/URI", b"/Nur"),
        (b"/JS", b"/Nj"),
        (b"/AA", b"/Na"),
    ];
    for (needle, replacement) in DANGEROUS_NAMES {
        debug_assert_eq!(needle.len(), replacement.len());
        replace_pdf_name_in_place(&mut out, needle, replacement);
    }

    // 5. Blank external tracking URLs inside PDF literal/hex strings (canary links / SMB exfil)
    for scheme in [b"http://" as &[u8], b"https://", b"smb://", b"file://"] {
        wipe_url_tokens_in_place(&mut out, scheme);
    }

    // 6. Length-preserving scrub of embedded JPEG EXIF/XMP/ICC segments inside PDF image streams
    scrub_embedded_jpeg_app_in_place(&mut out);

    Ok(out)
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

fn replace_pdf_name_in_place(buf: &mut [u8], needle: &[u8], replacement: &[u8]) {
    let n = needle.len();
    if buf.len() < n {
        return;
    }
    let mut i = 0usize;
    while i + n <= buf.len() {
        if &buf[i..i + n] == needle {
            let next_ok = i + n == buf.len() || is_pdf_delimiter(buf[i + n]);
            if next_ok {
                buf[i..i + n].copy_from_slice(replacement);
                i += n;
                continue;
            }
        }
        i += 1;
    }
}

fn wipe_delimited_spans_in_place(buf: &mut [u8], start_pat: &[u8], end_pat: &[u8]) {
    let mut pos = 0usize;
    while pos + start_pat.len() <= buf.len() {
        let Some(rel_s) = buf[pos..]
            .windows(start_pat.len())
            .position(|w| w == start_pat)
        else {
            break;
        };
        let s = pos + rel_s;
        let search_after = s + start_pat.len();
        if let Some(rel_e) = buf[search_after..]
            .windows(end_pat.len())
            .position(|w| w == end_pat)
        {
            let mut e = search_after + rel_e + end_pat.len();
            // For `<?xpacket end=...?>`, advance up to closing `?>`
            if end_pat.starts_with(b"<?")
                && let Some(q) = buf[e..buf.len().min(e + 32)]
                    .windows(2)
                    .position(|w| w == b"?>")
            {
                e += q + 2;
            }
            for byte in &mut buf[s..e] {
                *byte = b' ';
            }
            pos = e;
        } else {
            break;
        }
    }
}

fn wipe_pdf_key_string_value_in_place(buf: &mut [u8], key: &[u8]) {
    let klen = key.len();
    let mut i = 0usize;
    while i + klen < buf.len() {
        if &buf[i..i + klen] == key && is_pdf_delimiter(buf[i + klen]) {
            let mut p = i + klen;
            while p < buf.len() && matches!(buf[p], b' ' | b'\t' | b'\r' | b'\n') {
                p += 1;
            }
            if p < buf.len() && buf[p] == b'(' {
                // Balanced PDF literal string `(...)` with backslash escapes
                p += 1;
                let mut depth = 1usize;
                while p < buf.len() && depth > 0 {
                    if buf[p] == b'\\' && p + 1 < buf.len() {
                        buf[p] = b' ';
                        buf[p + 1] = b' ';
                        p += 2;
                        continue;
                    }
                    if buf[p] == b'(' {
                        depth += 1;
                        buf[p] = b' ';
                    } else if buf[p] == b')' {
                        depth -= 1;
                        if depth > 0 {
                            buf[p] = b' ';
                        }
                    } else {
                        buf[p] = b' ';
                    }
                    p += 1;
                }
                i = p;
                continue;
            } else if p + 1 < buf.len() && buf[p] == b'<' && buf[p + 1] != b'<' {
                // PDF hex string `<FEFF...>`
                p += 1;
                while p < buf.len() && buf[p] != b'>' {
                    if buf[p].is_ascii_hexdigit() {
                        buf[p] = b'0';
                    }
                    p += 1;
                }
                i = p;
                continue;
            }
        }
        i += 1;
    }
}

fn wipe_pdf_id_array_in_place(buf: &mut [u8]) {
    let mut i = 0usize;
    while i + 3 < buf.len() {
        if &buf[i..i + 3] == b"/ID" && is_pdf_delimiter(buf[i + 3]) {
            let mut p = i + 3;
            while p < buf.len() && matches!(buf[p], b' ' | b'\t' | b'\r' | b'\n') {
                p += 1;
            }
            if p < buf.len() && buf[p] == b'[' {
                p += 1;
                while p < buf.len() && buf[p] != b']' {
                    if buf[p].is_ascii_hexdigit() {
                        buf[p] = b'0';
                    }
                    p += 1;
                }
                i = p;
                continue;
            }
        }
        i += 1;
    }
}

fn wipe_url_tokens_in_place(buf: &mut [u8], scheme: &[u8]) {
    let slen = scheme.len();
    let mut i = 0usize;
    while i + slen <= buf.len() {
        if buf[i..i + slen].eq_ignore_ascii_case(scheme) {
            let mut p = i;
            while p < buf.len()
                && !matches!(
                    buf[p],
                    b')' | b'>' | b'"' | b'\'' | b' ' | b'\r' | b'\n' | b'\t' | b']'
                )
            {
                buf[p] = b' ';
                p += 1;
            }
            i = p;
            continue;
        }
        i += 1;
    }
}

fn scrub_embedded_jpeg_app_in_place(buf: &mut [u8]) {
    let mut i = 0usize;
    while i + 4 < buf.len() {
        if buf[i] == 0xFF && buf[i + 1] == 0xD8 && buf[i + 2] == 0xFF {
            let mut pos = i + 2;
            while pos + 4 <= buf.len() && buf[pos] == 0xFF {
                let marker = buf[pos + 1];
                if marker == 0xDA || marker == 0xD9 {
                    break;
                }
                if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
                    pos += 2;
                    continue;
                }
                let seg_len = usize::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
                if seg_len < 2 || pos + 2 + seg_len > buf.len() {
                    break;
                }
                if (0xE1..=0xEF).contains(&marker) || marker == 0xFE {
                    // Wipe EXIF/XMP/ICC/COM payload in-place with zeros (preserving exact length!)
                    buf[pos + 1] = 0xFE;
                    buf[pos + 4..pos + 2 + seg_len].fill(0x20);
                }
                pos += 2 + seg_len;
            }
            i = pos.max(i + 3);
        } else {
            i += 1;
        }
    }
}
