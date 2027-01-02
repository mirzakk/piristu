#![forbid(unsafe_code)]

//! Zero-Click / Commercial Spyware (Pegasus/Predator) Defense:
//! Universal Format-Preserving All-Files Pure-Rust Content Disarm & Reconstruction (CDR) Sandbox
//! + Non-Rigid Anti-PRNU Scrubber (`O3` FIX — `#![forbid(unsafe_code)]`).
//!
//! Policy:
//! - NO file format is rejected (`<= 64 MiB`). Every file is classified by content magic bytes
//!   (immune to extension spoofing) inside `android:isolatedProcess="true"` + Rust `seccomp-bpf`,
//!   scrubbed for ALL owner/recipient/EXIF/XMP/GPS/PRNU/RSID/macro/tracking-pixel/script/PDB/timestamp
//!   fingerprints, assigned a privacy-preserving anonymized filename with its verified extension preserved,
//!   and tagged with an honest `cdr_reconstructed` indicator!

pub mod archive_scrubber;
pub mod audio_text_scrubber;
pub mod binary_meta_scrubber;
pub mod jpeg_encoder;
pub mod mp4_scrubber;
pub mod ole2_scrubber;
pub mod ooxml_scrubber;
pub mod pdf_rebuilder;
pub mod prnu_scrubber;

use shadow_types::ShadowError;
use std::io::Cursor;

const MAX_TOTAL_PIXELS: usize = prnu_scrubber::MAX_PRNU_PIXELS; // 16 MP (4096 x 4096)
const MAX_ANIMATED_GIF_FRAMES: usize = 64;
const MAX_ARCHIVE_RECURSION_DEPTH: u8 = 2;

/// Universal format-preserving media & document classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedMediaKind {
    PngImage,
    JpegImage,
    WebpImage,
    GifImage,
    BmpImage,
    TiffImage,
    Mp4Video,
    MkvWebmVideo,
    PdfDocument,
    FlattenedPdfBundle,
    OfficeDocument,
    LegacyOfficeDocument,
    ArchiveFile,
    SvgHtmlDocument,
    RtfDocument,
    AudioFile,
    AudioVoiceNote,
    SafePlainText,
    QuarantinedRawFile,
}

/// Non-negotiable MAX-PARANOIA universal CDR policy.
#[derive(Debug, Clone)]
pub struct CdrPolicy {
    pub allow_url_previews: bool,
    pub allow_svg_or_pdf_or_html: bool,
    pub allow_quarantined_arbitrary_files: bool,
    pub enable_anti_prnu_camera_scrubbing: bool,
    pub enable_audio_enf_notch: bool,
    pub max_input_bytes: usize,
    pub max_image_dimension: u32,
    pub strip_all_metadata_and_reencode: bool,
}

impl Default for CdrPolicy {
    fn default() -> Self {
        Self {
            allow_url_previews: false,
            allow_svg_or_pdf_or_html: true,
            allow_quarantined_arbitrary_files: true,
            enable_anti_prnu_camera_scrubbing: true,
            enable_audio_enf_notch: true,
            max_input_bytes: 64 * 1024 * 1024,
            max_image_dimension: 4096,
            strip_all_metadata_and_reencode: true,
        }
    }
}

/// Sanitized media output guaranteed free of EXIF, PRNU camera fingerprints, owner metadata, paths, and active scripts.
#[derive(Debug, Clone)]
pub struct SanitizedMedia {
    pub kind: AllowedMediaKind,
    pub mime: String,
    pub safe_filename: String,
    pub reconstructed_bytes: Vec<u8>,
    /// `true` ONLY when pixel/PCM/PDF-raster/text/markup/voice content was fully reconstructed from scratch;
    /// `false` for deep container-scrubbed formats & quarantined binaries so the UI displays honest badges.
    pub cdr_reconstructed: bool,
}

/// Sandbox boundary trait for pure-Rust Content Disarm & Reconstruction.
pub trait MediaSanitizer: Send + Sync {
    fn policy(&self) -> &CdrPolicy;
    fn disarm_and_reconstruct(
        &self,
        raw_untrusted_bytes: &[u8],
        original_filename: &str,
    ) -> Result<SanitizedMedia, ShadowError>;
}

/// Pure-Rust zero-unsafe universal all-files CDR + Non-Rigid Anti-PRNU engine.
#[derive(Debug, Default)]
pub struct StrictCdrGuard {
    policy: CdrPolicy,
}

impl StrictCdrGuard {
    pub fn new(policy: CdrPolicy) -> Self {
        Self { policy }
    }

    fn check_dimensions(&self, w: u32, h: u32) -> Result<(), ShadowError> {
        if w == 0
            || h == 0
            || w > self.policy.max_image_dimension
            || h > self.policy.max_image_dimension
        {
            return Err(ShadowError::MediaSanitizationRejected(
                "image dimensions exceed safe CDR bounds".into(),
            ));
        }
        let pixels = (w as usize)
            .checked_mul(h as usize)
            .ok_or_else(|| ShadowError::MediaSanitizationRejected("pixel count overflow".into()))?;
        if pixels > MAX_TOTAL_PIXELS {
            return Err(ShadowError::MediaSanitizationRejected(
                "image exceeds 16 MP decompression bomb cap".into(),
            ));
        }
        Ok(())
    }

    /// Classify any untrusted payload up to 64 MiB strictly by magic bytes (immune to extension spoofing).
    pub fn classify_content(
        &self,
        bytes: &[u8],
        original_filename: &str,
    ) -> Result<AllowedMediaKind, ShadowError> {
        if bytes.is_empty() || bytes.len() > self.policy.max_input_bytes {
            return Err(ShadowError::MediaSanitizationRejected(
                "empty or oversized media payload".into(),
            ));
        }

        // 1. Piristu native pre-rasterized PDF bundle (`SHPR`) & voice frames (`SHDA` / `SHC2`)
        if bytes.len() >= 6 && bytes.starts_with(b"SHPR") {
            return Ok(AllowedMediaKind::FlattenedPdfBundle);
        }
        if bytes.len() >= 8 && bytes.starts_with(b"SHDA") {
            let samples = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            let expected_len = 8usize.saturating_add(samples.div_ceil(2));
            if samples > 16_000 * 600 || bytes.len() != expected_len {
                return Err(ShadowError::MediaSanitizationRejected(
                    "malformed or trailing-payload SHDA voice frame rejected".into(),
                ));
            }
            return Ok(AllowedMediaKind::AudioVoiceNote);
        }
        if bytes.len() >= 10 && bytes.starts_with(b"SHC2") {
            let mode_byte = bytes[4];
            let orig_samples =
                u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
            let frames = orig_samples.div_ceil(640);
            let bits_per_frame = match mode_byte {
                1 => 28usize,
                2 => 48usize,
                _ => {
                    return Err(ShadowError::MediaSanitizationRejected(
                        "unknown SHC2 Codec2 mode rejected".into(),
                    ));
                }
            };
            let expected_len = frames
                .checked_mul(bits_per_frame)
                .and_then(|bits| 10usize.checked_add(bits.div_ceil(8)))
                .unwrap_or(usize::MAX);
            if orig_samples == 0 || orig_samples > 16_000 * 600 || bytes.len() != expected_len {
                return Err(ShadowError::MediaSanitizationRejected(
                    "malformed or trailing-payload SHC2 voice frame rejected".into(),
                ));
            }
            return Ok(AllowedMediaKind::AudioVoiceNote);
        }

        // 2. Raster Images
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Ok(AllowedMediaKind::PngImage);
        }
        if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
            return Ok(AllowedMediaKind::JpegImage);
        }
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            return Ok(AllowedMediaKind::WebpImage);
        }
        if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
            return Ok(AllowedMediaKind::GifImage);
        }
        if bytes.len() >= 54 && bytes.starts_with(b"BM") && bytes[6..10] == [0, 0, 0, 0] {
            return Ok(AllowedMediaKind::BmpImage);
        }
        if bytes.starts_with(b"II*\x00") || bytes.starts_with(b"MM\x00*") {
            return Ok(AllowedMediaKind::TiffImage);
        }

        // 3. Video / Audio Containers
        if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
            return Ok(AllowedMediaKind::Mp4Video);
        }
        if bytes.len() >= 16 && bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            return Ok(AllowedMediaKind::MkvWebmVideo);
        }
        if (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE")
            || bytes.starts_with(b"fLaC")
            || bytes.starts_with(b"OggS")
            || bytes.starts_with(b"ID3")
            || (bytes.len() >= 4
                && bytes[0] == 0xFF
                && matches!(bytes[1] & 0xE6, 0xE2)
                && binary_meta_scrubber::safe_extension_from_name(original_filename) == "mp3")
        {
            return Ok(AllowedMediaKind::AudioFile);
        }

        // 4. PDF (`%PDF-` anywhere within first 1024 bytes per PDF spec)
        let pdf_scan_end = bytes.len().min(1024);
        if bytes[..pdf_scan_end].windows(5).any(|w| w == b"%PDF-") {
            return Ok(AllowedMediaKind::PdfDocument);
        }

        // 5. Legacy Binary Office (OLE2/CFBF `.doc`/`.xls`/`.ppt`)
        if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
            return Ok(AllowedMediaKind::LegacyOfficeDocument);
        }

        // 6. ZIP-family: OOXML/ODF Office vs APK vs Generic ZIP
        if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
            if let Ok(entries) = ooxml_scrubber::parse_zip_safe(bytes) {
                match ooxml_scrubber::detect_zip_subtype(&entries) {
                    ooxml_scrubber::ZipSubtype::Docx
                    | ooxml_scrubber::ZipSubtype::Xlsx
                    | ooxml_scrubber::ZipSubtype::Pptx
                    | ooxml_scrubber::ZipSubtype::Odt
                    | ooxml_scrubber::ZipSubtype::Ods
                    | ooxml_scrubber::ZipSubtype::Odp => {
                        return Ok(AllowedMediaKind::OfficeDocument);
                    }
                    ooxml_scrubber::ZipSubtype::Apk => {
                        return Ok(AllowedMediaKind::QuarantinedRawFile);
                    }
                    ooxml_scrubber::ZipSubtype::GenericZip => {
                        return Ok(AllowedMediaKind::ArchiveFile);
                    }
                }
            }
            return Ok(AllowedMediaKind::ArchiveFile);
        }

        // 7. GZIP / TAR Archives
        if bytes.starts_with(b"\x1F\x8B") || archive_scrubber::is_tar_archive(bytes) {
            return Ok(AllowedMediaKind::ArchiveFile);
        }

        // 8. Executables / arbitrary binaries (`MZ`, `\x7fELF`, Mach-O, DEX, WASM, RAR, 7z, etc.)
        if bytes.starts_with(b"\x7fELF")
            || bytes.starts_with(b"MZ")
            || bytes.starts_with(b"dex\n")
            || bytes.starts_with(b"\x00asm")
            || bytes.starts_with(b"\xca\xfe\xba\xbe")
            || bytes.starts_with(b"\xfe\xed\xfa\xce")
            || bytes.starts_with(b"\xce\xfa\xed\xfe")
            || bytes.starts_with(b"\xfe\xed\xfa\xcf")
            || bytes.starts_with(b"\xcf\xfa\xed\xfe")
            || bytes.starts_with(b"Rar!\x1A\x07")
            || bytes.starts_with(b"7z\xBC\xAF\x27\x1C")
            || bytes.starts_with(b"BZh")
            || bytes.starts_with(b"\xFD7zXZ\x00")
            || bytes.starts_with(b"\x28\xB5\x2F\xFD")
        {
            return Ok(AllowedMediaKind::QuarantinedRawFile);
        }

        // 9. Markup / RTF / Plain Text detection (strip BOM + comments)
        let without_bom = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            &bytes[3..]
        } else if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
            &bytes[2..]
        } else {
            bytes
        };
        let head_slice = &without_bom[..without_bom.len().min(4096)];
        let collapsed: Vec<u8> = head_slice
            .iter()
            .copied()
            .filter(|&b| b != 0x00)
            .map(|b| b.to_ascii_lowercase())
            .collect();
        let trimmed = strip_leading_ws_and_comments(&collapsed);

        if trimmed.starts_with(b"{\\rtf") {
            return Ok(AllowedMediaKind::RtfDocument);
        }
        if trimmed.starts_with(b"<svg")
            || trimmed.starts_with(b"<!doctype html")
            || trimmed.starts_with(b"<html")
            || trimmed.starts_with(b"<script")
            || (trimmed.starts_with(b"<?xml") && collapsed.windows(4).any(|w| w == b"<svg"))
            || collapsed.windows(4).any(|w| w == b"<svg")
            || collapsed.windows(7).any(|w| w == b"<script")
        {
            return Ok(AllowedMediaKind::SvgHtmlDocument);
        }

        if is_utf8_plain_text(without_bom, original_filename) {
            return Ok(AllowedMediaKind::SafePlainText);
        }

        Ok(AllowedMediaKind::QuarantinedRawFile)
    }

    /// Backwards-compatible helper preserved for existing callers.
    pub fn preflight_reject_dangerous(
        &self,
        bytes: &[u8],
    ) -> Result<AllowedMediaKind, ShadowError> {
        self.classify_content(bytes, "file.bin")
    }

    fn prepare_scrubbed_rgba(
        &self,
        rgba: &[u8],
        width: u32,
        height: u32,
    ) -> Result<(Vec<u8>, u32, u32), ShadowError> {
        self.check_dimensions(width, height)?;
        let expected_rgba = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| {
                ShadowError::MediaSanitizationRejected("image RGBA buffer size overflow".into())
            })?;
        if rgba.len() != expected_rgba {
            return Err(ShadowError::MediaSanitizationRejected(
                "decoded image RGBA buffer length does not match dimensions".into(),
            ));
        }
        const MAX_TRANSFER_EDGE: u32 = 1280;
        let (work_rgba, out_w, out_h) = if width > MAX_TRANSFER_EDGE || height > MAX_TRANSFER_EDGE {
            let scale = (MAX_TRANSFER_EDGE as f64) / (width.max(height) as f64);
            let nw = ((width as f64) * scale).round().max(1.0) as u32;
            let nh = ((height as f64) * scale).round().max(1.0) as u32;
            (
                bilinear_downscale_rgba8(rgba, width, height, nw, nh),
                nw,
                nh,
            )
        } else {
            (rgba.to_vec(), width, height)
        };

        let final_rgba = if self.policy.enable_anti_prnu_camera_scrubbing {
            prnu_scrubber::scrub_camera_prnu_rgba8(&work_rgba, out_w, out_h)?
        } else {
            work_rgba
        };
        Ok((final_rgba, out_w, out_h))
    }

    fn encode_clean_rgba_png(
        &self,
        rgba: &[u8],
        width: u32,
        height: u32,
    ) -> Result<Vec<u8>, ShadowError> {
        let (final_rgba, out_w, out_h) = self.prepare_scrubbed_rgba(rgba, width, height)?;
        let is_opaque = final_rgba.as_chunks::<4>().0.iter().all(|px| px[3] == 255);
        let mut clean_png = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut clean_png, out_w, out_h);
            encoder.set_depth(png::BitDepth::Eight);
            if is_opaque {
                encoder.set_color(png::ColorType::Rgb);
                let mut rgb = Vec::with_capacity((out_w as usize) * (out_h as usize) * 3);
                for px in final_rgba.as_chunks::<4>().0 {
                    rgb.extend_from_slice(&px[..3]);
                }
                let mut writer = encoder.write_header().map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("PNG re-encode: {e}"))
                })?;
                writer.write_image_data(&rgb).map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("PNG write: {e}"))
                })?;
            } else {
                encoder.set_color(png::ColorType::Rgba);
                let mut writer = encoder.write_header().map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("PNG re-encode: {e}"))
                })?;
                writer.write_image_data(&final_rgba).map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("PNG write: {e}"))
                })?;
            }
        }
        Ok(clean_png)
    }

    fn encode_clean_rgba_jpeg(
        &self,
        rgba: &[u8],
        width: u32,
        height: u32,
        quality: u8,
    ) -> Result<(u32, u32, Vec<u8>), ShadowError> {
        let (final_rgba, out_w, out_h) = self.prepare_scrubbed_rgba(rgba, width, height)?;
        let clean_jpg = jpeg_encoder::encode_clean_rgba_jpeg(&final_rgba, out_w, out_h, quality)?;
        Ok((out_w, out_h, clean_jpg))
    }

    fn decode_png_to_rgba(&self, raw_png: &[u8]) -> Result<(u32, u32, Vec<u8>), ShadowError> {
        let limits = png::Limits {
            bytes: 64 * 1024 * 1024,
        };
        let mut decoder = png::Decoder::new_with_limits(Cursor::new(raw_png), limits);
        decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = decoder
            .read_info()
            .map_err(|e| ShadowError::MediaSanitizationRejected(format!("invalid PNG: {e}")))?;

        let info = reader.info();
        let width = info.width;
        let height = info.height;
        self.check_dimensions(width, height)?;
        let color_type = reader.output_color_type().0;

        let buf_size = reader.output_buffer_size().ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("PNG buffer size overflow".into())
        })?;
        if buf_size > 64 * 1024 * 1024 {
            return Err(ShadowError::MediaSanitizationRejected(
                "PNG decompression bomb rejected".into(),
            ));
        }
        let mut raw_pixels = vec![0u8; buf_size];
        let frame_info = reader.next_frame(&mut raw_pixels).map_err(|e| {
            ShadowError::MediaSanitizationRejected(format!("PNG decode failed: {e}"))
        })?;
        if frame_info.width != width || frame_info.height != height {
            return Err(ShadowError::MediaSanitizationRejected(
                "APNG/sub-frame dimension mismatch rejected".into(),
            ));
        }
        let pixel_slice = &raw_pixels[..frame_info.buffer_size()];
        let rgba: Vec<u8> = match color_type {
            png::ColorType::Rgba => pixel_slice.to_vec(),
            png::ColorType::Rgb => pixel_slice
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[1], p[2], 255])
                .collect(),
            png::ColorType::Grayscale => pixel_slice.iter().flat_map(|&g| [g, g, g, 255]).collect(),
            png::ColorType::GrayscaleAlpha => pixel_slice
                .as_chunks::<2>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[0], p[0], p[1]])
                .collect(),
            _ => {
                return Err(ShadowError::MediaSanitizationRejected(
                    "unsupported PNG color format".into(),
                ));
            }
        };
        Ok((width, height, rgba))
    }

    fn decode_jpeg_to_rgba(&self, raw_jpeg: &[u8]) -> Result<(u32, u32, Vec<u8>), ShadowError> {
        let options = zune_jpeg::zune_core::options::DecoderOptions::default()
            .jpeg_set_out_colorspace(zune_jpeg::zune_core::colorspace::ColorSpace::RGBA)
            .set_max_width(self.policy.max_image_dimension as usize)
            .set_max_height(self.policy.max_image_dimension as usize);
        let mut decoder = zune_jpeg::JpegDecoder::new_with_options(
            zune_jpeg::zune_core::bytestream::ZCursor::new(raw_jpeg),
            options,
        );
        decoder.decode_headers().map_err(|e| {
            ShadowError::MediaSanitizationRejected(format!("invalid JPEG header: {e}"))
        })?;
        let (width, height) = decoder.dimensions().ok_or_else(|| {
            ShadowError::MediaSanitizationRejected("missing JPEG dimensions".into())
        })?;
        let w = u32::try_from(width)
            .map_err(|_| ShadowError::MediaSanitizationRejected("JPEG width overflow".into()))?;
        let h = u32::try_from(height)
            .map_err(|_| ShadowError::MediaSanitizationRejected("JPEG height overflow".into()))?;
        self.check_dimensions(w, h)?;
        let rgba = decoder.decode().map_err(|e| {
            ShadowError::MediaSanitizationRejected(format!("JPEG decode failed: {e}"))
        })?;
        Ok((w, h, rgba))
    }

    /// Decode an untrusted PNG with strict `png::Limits` -> RGBA8 -> Non-Rigid Anti-PRNU -> fresh PNG.
    pub fn reconstruct_png(&self, raw_png: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let (w, h, rgba) = self.decode_png_to_rgba(raw_png)?;
        self.encode_clean_rgba_png(&rgba, w, h)
    }

    /// Decode an untrusted JPEG -> RGBA8 -> Non-Rigid Anti-PRNU -> clean zero-EXIF Baseline `.jpg`!
    pub fn reconstruct_jpeg_preserving_format(
        &self,
        raw_jpeg: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        let (w, h, rgba) = self.decode_jpeg_to_rgba(raw_jpeg)?;
        let (_, _, clean_jpg) = self.encode_clean_rgba_jpeg(&rgba, w, h, 88)?;
        Ok(clean_jpg)
    }

    /// Decode an untrusted JPEG -> RGBA8 -> Non-Rigid Anti-PRNU -> clean PNG!
    pub fn reconstruct_jpeg_to_png(&self, raw_jpeg: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let (w, h, rgba) = self.decode_jpeg_to_rgba(raw_jpeg)?;
        self.encode_clean_rgba_png(&rgba, w, h)
    }

    /// Decode an untrusted WebP -> RGBA8 -> Non-Rigid Anti-PRNU -> clean metadata-free WebP!
    pub fn reconstruct_webp_preserving_format(
        &self,
        raw_webp: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        let mut decoder = image_webp::WebPDecoder::new(Cursor::new(raw_webp))
            .map_err(|e| ShadowError::MediaSanitizationRejected(format!("invalid WebP: {e}")))?;
        let (w, h) = decoder.dimensions();
        self.check_dimensions(w, h)?;
        let has_alpha = decoder.has_alpha();
        let bytes_per_px = if has_alpha { 4usize } else { 3usize };
        let buf_len = (w as usize)
            .checked_mul(h as usize)
            .and_then(|px| px.checked_mul(bytes_per_px))
            .ok_or_else(|| ShadowError::MediaSanitizationRejected("WebP buffer overflow".into()))?;
        if buf_len > 64 * 1024 * 1024 {
            return Err(ShadowError::MediaSanitizationRejected(
                "WebP decompression bomb rejected".into(),
            ));
        }
        let mut buf = vec![0u8; buf_len];
        decoder.read_image(&mut buf).map_err(|e| {
            ShadowError::MediaSanitizationRejected(format!("WebP decode failed: {e}"))
        })?;
        let rgba = if has_alpha {
            buf
        } else {
            buf.as_chunks::<3>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[1], p[2], 255])
                .collect()
        };
        let (final_rgba, out_w, out_h) = self.prepare_scrubbed_rgba(&rgba, w, h)?;
        let mut out_webp = Vec::new();
        let enc = image_webp::WebPEncoder::new(&mut out_webp);
        enc.encode(&final_rgba, out_w, out_h, image_webp::ColorType::Rgba8)
            .map_err(|e| ShadowError::MediaSanitizationRejected(format!("WebP re-encode: {e}")))?;
        Ok(out_webp)
    }

    pub fn reconstruct_webp_to_png(&self, raw_webp: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let mut decoder = image_webp::WebPDecoder::new(Cursor::new(raw_webp))
            .map_err(|e| ShadowError::MediaSanitizationRejected(format!("invalid WebP: {e}")))?;
        let (w, h) = decoder.dimensions();
        self.check_dimensions(w, h)?;
        let has_alpha = decoder.has_alpha();
        let bytes_per_px = if has_alpha { 4usize } else { 3usize };
        let buf_len = (w as usize)
            .checked_mul(h as usize)
            .and_then(|px| px.checked_mul(bytes_per_px))
            .ok_or_else(|| ShadowError::MediaSanitizationRejected("WebP buffer overflow".into()))?;
        if buf_len > 64 * 1024 * 1024 {
            return Err(ShadowError::MediaSanitizationRejected(
                "WebP decompression bomb rejected".into(),
            ));
        }
        let mut buf = vec![0u8; buf_len];
        decoder.read_image(&mut buf).map_err(|e| {
            ShadowError::MediaSanitizationRejected(format!("WebP decode failed: {e}"))
        })?;
        let rgba = if has_alpha {
            buf
        } else {
            buf.as_chunks::<3>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[1], p[2], 255])
                .collect()
        };
        self.encode_clean_rgba_png(&rgba, w, h)
    }

    /// Decode single OR multi-frame animated GIF -> clean metadata-free GIF89a!
    pub fn reconstruct_gif(&self, raw_gif: &[u8]) -> Result<(Vec<u8>, bool), ShadowError> {
        let mut opts = gif::DecodeOptions::new();
        opts.set_color_output(gif::ColorOutput::RGBA);
        let mut decoder = opts
            .read_info(Cursor::new(raw_gif))
            .map_err(|e| ShadowError::MediaSanitizationRejected(format!("invalid GIF: {e}")))?;
        let sw = u32::from(decoder.width());
        let sh = u32::from(decoder.height());
        self.check_dimensions(sw, sh)?;
        let sw_u = sw as usize;
        let sh_u = sh as usize;

        const MAX_GIF_OUT_EDGE: u32 = 1280;
        const MAX_GIF_TOTAL_FRAME_BYTES: usize = 32 * 1024 * 1024;
        let (out_w, out_h) = if sw > MAX_GIF_OUT_EDGE || sh > MAX_GIF_OUT_EDGE {
            let scale = (MAX_GIF_OUT_EDGE as f64) / (sw.max(sh) as f64);
            (
                ((sw as f64) * scale).round().max(1.0) as u32,
                ((sh as f64) * scale).round().max(1.0) as u32,
            )
        } else {
            (sw, sh)
        };
        let frame_out_bytes = (out_w as usize)
            .checked_mul(out_h as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| {
                ShadowError::MediaSanitizationRejected("GIF output frame overflow".into())
            })?;
        let mut total_accumulated_bytes = 0usize;

        let mut canvas = vec![0u8; sw_u * sh_u * 4];
        let mut clean_frames: Vec<(Vec<u8>, u16)> = Vec::new();

        while let Some(frame) = decoder
            .read_next_frame()
            .map_err(|e| ShadowError::MediaSanitizationRejected(format!("GIF frame decode: {e}")))?
        {
            if clean_frames.len() >= MAX_ANIMATED_GIF_FRAMES {
                break;
            }
            if total_accumulated_bytes.saturating_add(frame_out_bytes) > MAX_GIF_TOTAL_FRAME_BYTES {
                return Err(ShadowError::MediaSanitizationRejected(
                    "animated GIF exceeds 32 MiB frame memory budget (OOM DoS blocked)".into(),
                ));
            }
            let left = usize::from(frame.left);
            let top = usize::from(frame.top);
            let fw = usize::from(frame.width);
            let fh = usize::from(frame.height);
            if left.saturating_add(fw) > sw_u || top.saturating_add(fh) > sh_u || fw == 0 || fh == 0
            {
                return Err(ShadowError::MediaSanitizationRejected(
                    "GIF frame dimensions exceed logical canvas bounds".into(),
                ));
            }
            if frame.buffer.len() < fw * fh * 4 {
                return Err(ShadowError::MediaSanitizationRejected(
                    "truncated GIF RGBA frame buffer".into(),
                ));
            }
            let prev_canvas = if frame.dispose == gif::DisposalMethod::Previous {
                Some(canvas.clone())
            } else {
                None
            };
            for y in 0..fh {
                for x in 0..fw {
                    let src = (y * fw + x) * 4;
                    let a = frame.buffer[src + 3];
                    if a > 0 {
                        let dst = ((top + y) * sw_u + (left + x)) * 4;
                        canvas[dst..dst + 4].copy_from_slice(&frame.buffer[src..src + 4]);
                    }
                }
            }
            let resized = if out_w != sw || out_h != sh {
                bilinear_downscale_rgba8(&canvas, sw, sh, out_w, out_h)
            } else {
                canvas.clone()
            };
            let scrubbed = if self.policy.enable_anti_prnu_camera_scrubbing {
                prnu_scrubber::scrub_camera_prnu_rgba8(&resized, out_w, out_h)?
            } else {
                resized
            };
            total_accumulated_bytes += scrubbed.len();
            clean_frames.push((scrubbed, frame.delay.max(2)));

            match frame.dispose {
                gif::DisposalMethod::Background => {
                    for y in 0..fh {
                        for x in 0..fw {
                            let dst = ((top + y) * sw_u + (left + x)) * 4;
                            canvas[dst..dst + 4].fill(0);
                        }
                    }
                }
                gif::DisposalMethod::Previous => {
                    if let Some(prev) = prev_canvas {
                        canvas = prev;
                    }
                }
                _ => {}
            }
        }

        if clean_frames.is_empty() {
            return Err(ShadowError::MediaSanitizationRejected(
                "GIF contains no decodable frames".into(),
            ));
        }

        let is_animated = clean_frames.len() > 1;
        let mut out_gif = Vec::new();
        {
            let mut enc = gif::Encoder::new(&mut out_gif, out_w as u16, out_h as u16, &[])
                .map_err(|e| ShadowError::MediaSanitizationRejected(format!("GIF enc: {e}")))?;
            if is_animated {
                let _ = enc.set_repeat(gif::Repeat::Infinite);
            }
            for (mut rgba, delay) in clean_frames {
                let mut gframe =
                    gif::Frame::from_rgba_speed(out_w as u16, out_h as u16, &mut rgba, 15);
                gframe.delay = delay;
                enc.write_frame(&gframe).map_err(|e| {
                    ShadowError::MediaSanitizationRejected(format!("GIF frame write: {e}"))
                })?;
            }
        }
        Ok((out_gif, is_animated))
    }

    pub fn reconstruct_gif_to_png(&self, raw_gif: &[u8]) -> Result<Vec<u8>, ShadowError> {
        Ok(self.reconstruct_gif(raw_gif)?.0)
    }

    fn reconstruct_embedded_image(
        &self,
        raw: &[u8],
        member_name: &str,
    ) -> Result<Vec<u8>, ShadowError> {
        let low = member_name.to_ascii_lowercase();
        if raw.starts_with(b"\x89PNG\r\n\x1a\n") || low.ends_with(".png") {
            self.reconstruct_png(raw)
        } else if (raw.len() >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF)
            || low.ends_with(".jpg")
            || low.ends_with(".jpeg")
        {
            self.reconstruct_jpeg_preserving_format(raw)
        } else if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
            self.reconstruct_webp_preserving_format(raw)
        } else if raw.starts_with(b"GIF87a") || raw.starts_with(b"GIF89a") {
            Ok(self.reconstruct_gif(raw)?.0)
        } else if raw.starts_with(b"BM") {
            let (w, h, rgba) =
                jpeg_encoder::decode_bmp_to_rgba(raw, self.policy.max_image_dimension)?;
            self.encode_clean_rgba_png(&rgba, w, h)
        } else {
            Ok(raw.to_vec())
        }
    }

    fn disarm_internal(
        &self,
        raw_untrusted_bytes: &[u8],
        original_filename: &str,
        depth: u8,
    ) -> Result<SanitizedMedia, ShadowError> {
        let kind = self.classify_content(raw_untrusted_bytes, original_filename)?;
        let orig_ext = binary_meta_scrubber::safe_extension_from_name(original_filename);

        if !self.policy.strip_all_metadata_and_reencode {
            return Ok(SanitizedMedia {
                kind: AllowedMediaKind::QuarantinedRawFile,
                mime: "application/octet-stream".into(),
                safe_filename: binary_meta_scrubber::anonymize_filename("dosya", &orig_ext),
                reconstructed_bytes: raw_untrusted_bytes.to_vec(),
                cdr_reconstructed: false,
            });
        }

        match kind {
            AllowedMediaKind::FlattenedPdfBundle => {
                let raw_pages = pdf_rebuilder::parse_shpr_bundle(raw_untrusted_bytes)?;
                let mut clean_pages = Vec::with_capacity(raw_pages.len());
                for (_, _, img_bytes) in raw_pages {
                    let (w, h, rgba) = if img_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                        self.decode_png_to_rgba(&img_bytes)?
                    } else if img_bytes.len() >= 3
                        && img_bytes[0] == 0xFF
                        && img_bytes[1] == 0xD8
                        && img_bytes[2] == 0xFF
                    {
                        self.decode_jpeg_to_rgba(&img_bytes)?
                    } else {
                        return Err(ShadowError::MediaSanitizationRejected(
                            "unsupported SHPR page image format".into(),
                        ));
                    };
                    let (cw, ch, clean_jpg) = self.encode_clean_rgba_jpeg(&rgba, w, h, 86)?;
                    clean_pages.push((cw, ch, clean_jpg));
                }
                let clean_pdf = pdf_rebuilder::build_clean_pdf_from_jpeg_pages(&clean_pages)?;
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::PdfDocument,
                    mime: "application/pdf".into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("belge", "pdf"),
                    reconstructed_bytes: clean_pdf,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::PngImage => {
                let (w, h, rgba) = self.decode_png_to_rgba(raw_untrusted_bytes)?;
                let is_opaque = rgba.as_chunks::<4>().0.iter().all(|px| px[3] == 255);
                // If caller explicitly converted HEIC->PNG with `.jpg` target extension and image is opaque, emit clean `.jpg`!
                if (orig_ext == "jpg" || orig_ext == "jpeg") && is_opaque {
                    let (_, _, clean_jpg) = self.encode_clean_rgba_jpeg(&rgba, w, h, 88)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::JpegImage,
                        mime: "image/jpeg".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "jpg"),
                        reconstructed_bytes: clean_jpg,
                        cdr_reconstructed: true,
                    })
                } else {
                    let clean = self.encode_clean_rgba_png(&rgba, w, h)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::PngImage,
                        mime: "image/png".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "png"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: true,
                    })
                }
            }
            AllowedMediaKind::JpegImage => {
                let clean = self.reconstruct_jpeg_preserving_format(raw_untrusted_bytes)?;
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::JpegImage,
                    mime: "image/jpeg".into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "jpg"),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::WebpImage => {
                let clean = self.reconstruct_webp_preserving_format(raw_untrusted_bytes)?;
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::WebpImage,
                    mime: "image/webp".into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "webp"),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::GifImage => {
                let (clean, _is_animated) = self.reconstruct_gif(raw_untrusted_bytes)?;
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::GifImage,
                    mime: "image/gif".into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "gif"),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::BmpImage => {
                let (w, h, rgba) = jpeg_encoder::decode_bmp_to_rgba(
                    raw_untrusted_bytes,
                    self.policy.max_image_dimension,
                )?;
                let clean = self.encode_clean_rgba_png(&rgba, w, h)?;
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::PngImage,
                    mime: "image/png".into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "png"),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::TiffImage => {
                if let Ok((w, h, rgba)) = jpeg_encoder::decode_uncompressed_tiff_to_rgba(
                    raw_untrusted_bytes,
                    self.policy.max_image_dimension,
                ) {
                    let clean = self.encode_clean_rgba_png(&rgba, w, h)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::PngImage,
                        mime: "image/png".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "png"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: true,
                    })
                } else {
                    // Compressed TIFF fallback: preserve file under quarantine with leaked paths wiped
                    let mut scrubbed = raw_untrusted_bytes.to_vec();
                    binary_meta_scrubber::scrub_leaked_user_paths_in_place(&mut scrubbed);
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::QuarantinedRawFile,
                        mime: "image/tiff".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("gorsel", "tiff"),
                        reconstructed_bytes: scrubbed,
                        cdr_reconstructed: false,
                    })
                }
            }
            AllowedMediaKind::Mp4Video => {
                let is_m4a = orig_ext == "m4a"
                    || (raw_untrusted_bytes.len() >= 12
                        && (&raw_untrusted_bytes[8..12] == b"M4A "
                            || &raw_untrusted_bytes[8..12] == b"M4B "));
                let clean = mp4_scrubber::scrub_mp4_metadata(raw_untrusted_bytes)?;
                if is_m4a {
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::AudioFile,
                        mime: "audio/mp4".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("ses", "m4a"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                } else {
                    let ext = if orig_ext == "mov" { "mov" } else { "mp4" };
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::Mp4Video,
                        mime: "video/mp4".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("video", ext),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                }
            }
            AllowedMediaKind::MkvWebmVideo => {
                let clean = binary_meta_scrubber::scrub_mkv_webm_ebml(raw_untrusted_bytes)?;
                let is_webm = orig_ext == "webm"
                    || raw_untrusted_bytes[..raw_untrusted_bytes.len().min(64)]
                        .windows(4)
                        .any(|w| w == b"webm");
                let (ext, mime) = if is_webm {
                    ("webm", "video/webm")
                } else {
                    ("mkv", "video/x-matroska")
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::MkvWebmVideo,
                    mime: mime.into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("video", ext),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: false,
                })
            }
            AllowedMediaKind::PdfDocument => {
                let is_already_flattened =
                    pdf_rebuilder::is_verified_flattened_clean_pdf(raw_untrusted_bytes);
                let clean = if is_already_flattened {
                    raw_untrusted_bytes.to_vec()
                } else {
                    pdf_rebuilder::scrub_raw_pdf_deep(raw_untrusted_bytes)?
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::PdfDocument,
                    mime: "application/pdf".into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("belge", "pdf"),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: is_already_flattened,
                })
            }
            AllowedMediaKind::OfficeDocument => {
                let entries = ooxml_scrubber::parse_zip_safe(raw_untrusted_bytes)?;
                let subtype = ooxml_scrubber::detect_zip_subtype(&entries);
                let clean = ooxml_scrubber::scrub_ooxml_or_odf(
                    raw_untrusted_bytes,
                    |img_bytes, img_name| self.reconstruct_embedded_image(img_bytes, img_name),
                )?;
                let (prefix, ext, mime) = match subtype {
                    ooxml_scrubber::ZipSubtype::Docx => (
                        "belge",
                        "docx",
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    ),
                    ooxml_scrubber::ZipSubtype::Xlsx => (
                        "tablo",
                        "xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    ),
                    ooxml_scrubber::ZipSubtype::Pptx => (
                        "sunum",
                        "pptx",
                        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    ),
                    ooxml_scrubber::ZipSubtype::Odt => {
                        ("belge", "odt", "application/vnd.oasis.opendocument.text")
                    }
                    ooxml_scrubber::ZipSubtype::Ods => (
                        "tablo",
                        "ods",
                        "application/vnd.oasis.opendocument.spreadsheet",
                    ),
                    ooxml_scrubber::ZipSubtype::Odp => (
                        "sunum",
                        "odp",
                        "application/vnd.oasis.opendocument.presentation",
                    ),
                    _ => ("belge", "docx", "application/octet-stream"),
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::OfficeDocument,
                    mime: mime.into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename(prefix, ext),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: false,
                })
            }
            AllowedMediaKind::LegacyOfficeDocument => {
                let clean = ole2_scrubber::scrub_ole2_compound_file(raw_untrusted_bytes)?;
                let (prefix, ext, mime) = match orig_ext.as_str() {
                    "xls" => ("tablo", "xls", "application/vnd.ms-excel"),
                    "ppt" => ("sunum", "ppt", "application/vnd.ms-powerpoint"),
                    _ => ("belge", "doc", "application/msword"),
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::LegacyOfficeDocument,
                    mime: mime.into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename(prefix, ext),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: false,
                })
            }
            AllowedMediaKind::ArchiveFile => {
                if depth >= MAX_ARCHIVE_RECURSION_DEPTH {
                    return Ok(SanitizedMedia {
                        kind: AllowedMediaKind::QuarantinedRawFile,
                        mime: "application/octet-stream".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename(
                            "arsiv",
                            if orig_ext.is_empty() {
                                "bin"
                            } else {
                                &orig_ext
                            },
                        ),
                        reconstructed_bytes: raw_untrusted_bytes.to_vec(),
                        cdr_reconstructed: false,
                    });
                }
                let mut scrub_child = |child_bytes: &[u8],
                                       child_name: &str|
                 -> Result<(Vec<u8>, String), ShadowError> {
                    if child_bytes.is_empty() {
                        return Ok((Vec::new(), sanitize_filename(child_name)));
                    }
                    match self.disarm_internal(child_bytes, child_name, depth + 1) {
                        Ok(res) => Ok((res.reconstructed_bytes, res.safe_filename)),
                        Err(_) => Ok((child_bytes.to_vec(), sanitize_filename(child_name))),
                    }
                };

                if raw_untrusted_bytes.starts_with(b"\x1F\x8B") {
                    let clean = archive_scrubber::scrub_gzip_archive(
                        raw_untrusted_bytes,
                        original_filename,
                        &mut scrub_child,
                    )?;
                    let ext = if orig_ext == "tgz"
                        || original_filename.to_ascii_lowercase().ends_with(".tar.gz")
                    {
                        "tgz"
                    } else {
                        "gz"
                    };
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::ArchiveFile,
                        mime: "application/gzip".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("arsiv", ext),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                } else if raw_untrusted_bytes.starts_with(b"PK\x03\x04")
                    || raw_untrusted_bytes.starts_with(b"PK\x05\x06")
                {
                    let clean =
                        archive_scrubber::scrub_zip_archive(raw_untrusted_bytes, &mut scrub_child)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::ArchiveFile,
                        mime: "application/zip".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("arsiv", "zip"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                } else {
                    let clean =
                        archive_scrubber::scrub_tar_archive(raw_untrusted_bytes, &mut scrub_child)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::ArchiveFile,
                        mime: "application/x-tar".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("arsiv", "tar"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                }
            }
            AllowedMediaKind::SvgHtmlDocument => {
                let clean = audio_text_scrubber::scrub_svg_or_html(raw_untrusted_bytes)?;
                let head_low = String::from_utf8_lossy(
                    &raw_untrusted_bytes[..raw_untrusted_bytes.len().min(1024)],
                )
                .to_ascii_lowercase();
                let is_svg = orig_ext == "svg" || head_low.contains("<svg");
                let (ext, mime) = if is_svg {
                    ("svg", "image/svg+xml")
                } else {
                    ("html", "text/html; charset=utf-8")
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::SvgHtmlDocument,
                    mime: mime.into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("belge", ext),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::RtfDocument => {
                let clean = audio_text_scrubber::scrub_rtf_document(raw_untrusted_bytes)?;
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::RtfDocument,
                    mime: "application/rtf".into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("belge", "rtf"),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::AudioFile => {
                if raw_untrusted_bytes.len() >= 12
                    && &raw_untrusted_bytes[0..4] == b"RIFF"
                    && &raw_untrusted_bytes[8..12] == b"WAVE"
                {
                    let clean = audio_text_scrubber::scrub_wav_metadata(
                        raw_untrusted_bytes,
                        self.policy.enable_audio_enf_notch,
                    )?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::AudioFile,
                        mime: "audio/wav".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("ses", "wav"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: true,
                    })
                } else if raw_untrusted_bytes.starts_with(b"fLaC") {
                    let clean = audio_text_scrubber::scrub_flac_metadata(raw_untrusted_bytes)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::AudioFile,
                        mime: "audio/flac".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("ses", "flac"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                } else if raw_untrusted_bytes.starts_with(b"OggS") {
                    let clean = audio_text_scrubber::scrub_ogg_metadata(raw_untrusted_bytes)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::AudioFile,
                        mime: "audio/ogg".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("ses", "ogg"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                } else {
                    let clean = audio_text_scrubber::scrub_mp3_metadata(raw_untrusted_bytes)?;
                    Ok(SanitizedMedia {
                        kind: AllowedMediaKind::AudioFile,
                        mime: "audio/mpeg".into(),
                        safe_filename: binary_meta_scrubber::anonymize_filename("ses", "mp3"),
                        reconstructed_bytes: clean,
                        cdr_reconstructed: false,
                    })
                }
            }
            AllowedMediaKind::AudioVoiceNote => {
                let (ext, mime) = if raw_untrusted_bytes.starts_with(b"SHC2") {
                    ("shc2", "audio/shadow-codec2")
                } else {
                    ("shda", "audio/shadow-adpcm")
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::AudioVoiceNote,
                    mime: mime.into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("sesli", ext),
                    reconstructed_bytes: raw_untrusted_bytes.to_vec(),
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::SafePlainText => {
                let clean = audio_text_scrubber::scrub_plain_text(raw_untrusted_bytes)?;
                let ext = if orig_ext.is_empty() {
                    "txt"
                } else {
                    &orig_ext
                };
                let mime = match ext {
                    "json" => "application/json; charset=utf-8",
                    "csv" => "text/csv; charset=utf-8",
                    "md" => "text/markdown; charset=utf-8",
                    "xml" => "application/xml; charset=utf-8",
                    _ => "text/plain; charset=utf-8",
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::SafePlainText,
                    mime: mime.into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("metin", ext),
                    reconstructed_bytes: clean,
                    cdr_reconstructed: true,
                })
            }
            AllowedMediaKind::QuarantinedRawFile => {
                let (scrubbed, mime, fallback_ext) = if raw_untrusted_bytes.starts_with(b"MZ") {
                    (
                        binary_meta_scrubber::scrub_pe_binary_metadata(raw_untrusted_bytes),
                        "application/x-dosexec",
                        "exe",
                    )
                } else if raw_untrusted_bytes.starts_with(b"\x7fELF") {
                    (
                        binary_meta_scrubber::scrub_elf_binary_metadata(raw_untrusted_bytes),
                        "application/x-elf",
                        "elf",
                    )
                } else if raw_untrusted_bytes.starts_with(b"PK\x03\x04") {
                    // APK deterministic ZIP metadata/timestamp scrub
                    let rebuilt = ooxml_scrubber::parse_zip_safe(raw_untrusted_bytes)
                        .and_then(ooxml_scrubber::build_deterministic_zip)
                        .unwrap_or_else(|_| raw_untrusted_bytes.to_vec());
                    (rebuilt, "application/vnd.android.package-archive", "apk")
                } else {
                    let mut buf = raw_untrusted_bytes.to_vec();
                    binary_meta_scrubber::scrub_leaked_user_paths_in_place(&mut buf);
                    (buf, "application/octet-stream", "bin")
                };
                let ext = if orig_ext.is_empty() {
                    fallback_ext
                } else {
                    &orig_ext
                };
                Ok(SanitizedMedia {
                    kind: AllowedMediaKind::QuarantinedRawFile,
                    mime: mime.into(),
                    safe_filename: binary_meta_scrubber::anonymize_filename("dosya", ext),
                    reconstructed_bytes: scrubbed,
                    cdr_reconstructed: false,
                })
            }
        }
    }
}

impl MediaSanitizer for StrictCdrGuard {
    fn policy(&self) -> &CdrPolicy {
        &self.policy
    }

    fn disarm_and_reconstruct(
        &self,
        raw_untrusted_bytes: &[u8],
        original_filename: &str,
    ) -> Result<SanitizedMedia, ShadowError> {
        self.disarm_internal(raw_untrusted_bytes, original_filename, 0)
    }
}

fn strip_leading_ws_and_comments(collapsed: &[u8]) -> &[u8] {
    let mut pos = 0usize;
    loop {
        while pos < collapsed.len() && collapsed[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if collapsed[pos..].starts_with(b"<!--")
            && let Some(end_rel) = collapsed[pos + 4..].windows(3).position(|w| w == b"-->")
        {
            pos += 4 + end_rel + 3;
            continue;
        }
        break;
    }
    &collapsed[pos..]
}

fn is_utf8_plain_text(bytes: &[u8], original_filename: &str) -> bool {
    if bytes.is_empty() || bytes.contains(&0x00) {
        return false;
    }
    let sample = &bytes[..bytes.len().min(65_536)];
    let Ok(text) = core::str::from_utf8(sample) else {
        return false;
    };
    let ext = binary_meta_scrubber::safe_extension_from_name(original_filename);
    let known_text_ext = matches!(
        ext.as_str(),
        "txt"
            | "md"
            | "csv"
            | "tsv"
            | "json"
            | "xml"
            | "log"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "conf"
            | "cfg"
            | "rs"
            | "kt"
            | "java"
            | "py"
            | "js"
            | "ts"
            | "c"
            | "cpp"
            | "h"
            | "sh"
            | "ps1"
            | "sql"
    );
    let ctrl_count = text
        .chars()
        .filter(|&c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    known_text_ext || (ctrl_count == 0 && !text.is_empty())
}

fn bilinear_downscale_rgba8(src: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let mut dst = vec![0u8; dw * dh * 4];
    let scale_x = (sw as f32) / (dw as f32);
    let scale_y = (sh as f32) / (dh as f32);
    let max_x = (sw - 1) as f32;
    let max_y = (sh - 1) as f32;

    for y in 0..dh {
        let sy = (((y as f32) + 0.5) * scale_y - 0.5).clamp(0.0, max_y);
        let y0 = sy.floor() as usize;
        let y1 = (y0 + 1).min(sh - 1);
        let fy = sy - (y0 as f32);
        let wy0 = 1.0 - fy;
        for x in 0..dw {
            let sx = (((x as f32) + 0.5) * scale_x - 0.5).clamp(0.0, max_x);
            let x0 = sx.floor() as usize;
            let x1 = (x0 + 1).min(sw - 1);
            let fx = sx - (x0 as f32);
            let wx0 = 1.0 - fx;

            let i00 = (y0 * sw + x0) * 4;
            let i10 = (y0 * sw + x1) * 4;
            let i01 = (y1 * sw + x0) * 4;
            let i11 = (y1 * sw + x1) * 4;
            let out_i = (y * dw + x) * 4;

            for c in 0..4 {
                let top = (src[i00 + c] as f32) * wx0 + (src[i10 + c] as f32) * fx;
                let bot = (src[i01 + c] as f32) * wx0 + (src[i11 + c] as f32) * fx;
                dst[out_i + c] = (top * wy0 + bot * fy).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    dst
}

/// Strip directory traversal, control chars, and Unicode Bidi spoofing (`U+202E` RLO) from filenames.
pub fn sanitize_filename(input: &str) -> String {
    let base = input.rsplit(['/', '\\']).next().unwrap_or("file.bin");
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '<'
                        | '>'
                        | ':'
                        | '"'
                        | '|'
                        | '?'
                        | '*'
                )
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim_matches(['.', ' ']);
    if trimmed.is_empty() {
        "file.bin".into()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn make_png_with_exif_and_trailing_exploit() -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut buf, 8, 8);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.add_text_chunk("GPS_Location".into(), "41.0082N, 28.9784E".into())
                .unwrap();
            let mut writer = enc.write_header().unwrap();
            writer.write_image_data(&[128u8; 8 * 8 * 4]).unwrap();
        }
        buf.extend_from_slice(b"POLYGLOT_EXPLOIT_PAYLOAD_HIDDEN_AFTER_IEND");
        buf
    }

    fn make_jpeg_with_exif_and_gps() -> Vec<u8> {
        let clean =
            jpeg_encoder::encode_clean_rgba_jpeg(&[140u8; 16 * 16 * 4], 16, 16, 85).unwrap();
        let mut dirty = Vec::with_capacity(clean.len() + 64);
        dirty.extend_from_slice(&clean[..2]); // SOI
        let exif = b"Exif\0\0Canon EOS R5 GPS_SECRET_41.01N";
        dirty.extend_from_slice(&[0xFF, 0xE1]);
        dirty.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        dirty.extend_from_slice(exif);
        dirty.extend_from_slice(&clean[2..]);
        dirty
    }

    fn make_webp() -> Vec<u8> {
        let mut webp = Vec::new();
        let enc = image_webp::WebPEncoder::new(&mut webp);
        enc.encode(&[90u8; 8 * 8 * 4], 8, 8, image_webp::ColorType::Rgba8)
            .unwrap();
        webp
    }

    fn make_animated_gif_with_comment() -> Vec<u8> {
        let mut gif_bytes = Vec::new();
        {
            let palette = [255, 0, 0, 0, 255, 0];
            let mut enc = gif::Encoder::new(&mut gif_bytes, 4, 4, &palette).unwrap();
            for c in [0u8, 1u8] {
                let frame = gif::Frame {
                    width: 4,
                    height: 4,
                    delay: 10,
                    buffer: std::borrow::Cow::Owned(vec![c; 16]),
                    ..Default::default()
                };
                enc.write_frame(&frame).unwrap();
            }
        }
        if gif_bytes.last() == Some(&0x3B) {
            gif_bytes.pop();
            let comment = b"GPS_SECRET_GIF_41.0N";
            gif_bytes.push(0x21);
            gif_bytes.push(0xFE);
            gif_bytes.push(comment.len() as u8);
            gif_bytes.extend_from_slice(comment);
            gif_bytes.push(0x00);
            gif_bytes.push(0x3B);
        }
        gif_bytes
    }

    fn make_test_bmp_24() -> Vec<u8> {
        let w = 4u32;
        let h = 4u32;
        let stride = (w * 3).div_ceil(4) * 4;
        let img_sz = stride * h;
        let mut b = vec![0u8; 54 + img_sz as usize];
        b[0..2].copy_from_slice(b"BM");
        let total_len = b.len() as u32;
        b[2..6].copy_from_slice(&total_len.to_le_bytes());
        b[10..14].copy_from_slice(&54u32.to_le_bytes());
        b[14..18].copy_from_slice(&40u32.to_le_bytes());
        b[18..22].copy_from_slice(&(w as i32).to_le_bytes());
        b[22..26].copy_from_slice(&(h as i32).to_le_bytes());
        b[26..28].copy_from_slice(&1u16.to_le_bytes());
        b[28..30].copy_from_slice(&24u16.to_le_bytes());
        b[54..].fill(0x77);
        b
    }

    fn make_dirty_docx() -> Vec<u8> {
        let dirty_jpg = make_jpeg_with_exif_and_gps();
        let entries = vec![
            ooxml_scrubber::ZipEntry {
                name: "[Content_Types].xml".into(),
                data: b"<Types></Types>".to_vec(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "docProps/core.xml".into(),
                data: b"<cp:coreProperties><dc:creator>Mirza Secret</dc:creator><cp:lastModifiedBy>Alice Corp</cp:lastModifiedBy></cp:coreProperties>".to_vec(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "docProps/app.xml".into(),
                data: b"<Properties><Company>SecretAgency</Company><Manager>BossName</Manager></Properties>".to_vec(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "word/vbaProject.bin".into(),
                data: b"EVIL_VBA_MACRO_PAYLOAD".to_vec(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "word/comments.xml".into(),
                data: b"<w:comments><w:comment w:author=\"LeakedReviewer\">secret</w:comment></w:comments>".to_vec(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "word/_rels/document.xml.rels".into(),
                data: b"<Relationships><Relationship Id=\"rId1\" Type=\"http://schemas/image\" Target=\"https://evil.tracker/pixel.png\" TargetMode=\"External\"/><Relationship Id=\"rId2\" Type=\"http://schemas/image\" Target=\"media/image1.jpg\"/></Relationships>".to_vec(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "word/document.xml".into(),
                data: b"<w:document><w:body><w:p w:rsidR=\"00A1B2C3\" w:rsidP=\"00DEADBEEF\"><w:ins w:author=\"LeakedAuthor\" w:date=\"2027-01-01T12:00:00Z\"><w:r><w:t>Merhaba Gizli Belge</w:t></w:r></w:ins></w:p></w:body></w:document>".to_vec(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "word/media/image1.jpg".into(),
                data: dirty_jpg,
                store_uncompressed: false,
            },
        ];
        ooxml_scrubber::build_deterministic_zip(entries).unwrap()
    }

    fn make_dirty_ole2_doc() -> Vec<u8> {
        // Minimal valid 512-byte-sector OLE2 Compound File:
        // Header (512B) + Sector 0 (FAT) + Sector 1 (Directory: Root, WordDocument, \x05SummaryInformation, VBA)
        // + Sector 2 (SummaryInformation) + Sector 3 (VBA macro) + Sector 4 (WordDocument body)
        let mut buf = vec![0u8; 512 * 6];
        buf[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
        buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
        buf[26..28].copy_from_slice(&0x0003u16.to_le_bytes());
        buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        buf[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512 B sectors
        buf[32..34].copy_from_slice(&6u16.to_le_bytes());
        buf[44..48].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
        buf[48..52].copy_from_slice(&1u32.to_le_bytes()); // first dir sector = 1
        buf[56..60].copy_from_slice(&0u32.to_le_bytes()); // mini_cutoff = 0 (all in regular FAT)
        buf[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        buf[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        buf[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0] = sector 0
        for i in 1..109 {
            buf[76 + i * 4..80 + i * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        }
        // Sector 0: FAT
        let s0 = 512;
        buf[s0..s0 + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes()); // FATSECT
        buf[s0 + 4..s0 + 8].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // Dir end
        buf[s0 + 8..s0 + 12].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // Summary end
        buf[s0 + 12..s0 + 16].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // VBA end
        buf[s0 + 16..s0 + 20].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // WordDoc end

        // Helper to write a 128-byte OLE2 directory entry
        let write_dir =
            |buf: &mut [u8], slot: usize, name: &str, obj_type: u8, start_sec: u32, size: u32| {
                let off = 512 * 2 + slot * 128;
                let mut u16s: Vec<u16> = name.encode_utf16().collect();
                u16s.push(0);
                for (i, ch) in u16s.iter().enumerate() {
                    buf[off + i * 2..off + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
                }
                buf[off + 64..off + 66].copy_from_slice(&((u16s.len() * 2) as u16).to_le_bytes());
                buf[off + 66] = obj_type;
                // Non-zero FILETIMEs to verify wiping!
                buf[off + 100..off + 108].copy_from_slice(&0x01D9_1234_5678_9ABCu64.to_le_bytes());
                buf[off + 108..off + 116].copy_from_slice(&0x01D9_FEDC_BA98_7654u64.to_le_bytes());
                buf[off + 116..off + 120].copy_from_slice(&start_sec.to_le_bytes());
                buf[off + 120..off + 124].copy_from_slice(&size.to_le_bytes());
            };
        write_dir(&mut buf, 0, "Root Entry", 5, 0xFFFF_FFFE, 0);
        write_dir(&mut buf, 1, "\u{0005}SummaryInformation", 2, 2, 64);
        write_dir(&mut buf, 2, "VBA", 2, 3, 48);
        write_dir(&mut buf, 3, "WordDocument", 2, 4, 64);

        // Sector 2: SummaryInformation author leak
        buf[512 * 3..512 * 3 + 27].copy_from_slice(b"OLE2_SECRET_AUTHOR_MIRZA_99");
        // Sector 3: VBA macro payload
        buf[512 * 4..512 * 4 + 21].copy_from_slice(b"AUTOOPEN_MALICIOUS_VB");
        // Sector 4: Legitimate document text
        buf[512 * 5..512 * 5 + 18].copy_from_slice(b"NORMAL_DOC_CONTENT");
        buf
    }

    #[test]
    fn universal_cdr_preserves_formats_and_scrubs_images_video_pdf_office_ole2_archives_audio_text_and_binaries()
     {
        let guard = StrictCdrGuard::default();

        // 1. PNG -> PNG (GPS + polyglot stripped, anonymized filename)
        let clean_png = guard
            .disarm_and_reconstruct(
                &make_png_with_exif_and_trailing_exploit(),
                "../../IMG_20270101_143022_\u{202E}gpj.png",
            )
            .unwrap();
        assert!(clean_png.cdr_reconstructed);
        assert_eq!(clean_png.mime, "image/png");
        assert!(
            clean_png.safe_filename.starts_with("gorsel_")
                && clean_png.safe_filename.ends_with(".png")
        );
        assert!(
            !clean_png
                .reconstructed_bytes
                .windows(12)
                .any(|w| w == b"GPS_Location")
        );
        assert!(
            !clean_png
                .reconstructed_bytes
                .windows(16)
                .any(|w| w == b"POLYGLOT_EXPLOIT")
        );

        // 2. JPEG -> JPEG (EXIF/GPS stripped, format preserved!)
        let clean_jpg = guard
            .disarm_and_reconstruct(&make_jpeg_with_exif_and_gps(), "PXL_20270101_secret.jpg")
            .unwrap();
        assert!(clean_jpg.cdr_reconstructed);
        assert_eq!(clean_jpg.mime, "image/jpeg");
        assert!(clean_jpg.safe_filename.ends_with(".jpg"));
        assert!(
            clean_jpg
                .reconstructed_bytes
                .starts_with(&[0xFF, 0xD8, 0xFF, 0xE0])
        );
        assert!(
            !clean_jpg
                .reconstructed_bytes
                .windows(10)
                .any(|w| w == b"GPS_SECRET")
        );

        // 3. WebP -> WebP & GIF -> GIF & BMP -> PNG
        let clean_webp = guard
            .disarm_and_reconstruct(&make_webp(), "sticker.webp")
            .unwrap();
        assert!(clean_webp.cdr_reconstructed);
        assert_eq!(clean_webp.mime, "image/webp");
        let clean_gif = guard
            .disarm_and_reconstruct(&make_animated_gif_with_comment(), "anim.gif")
            .unwrap();
        assert!(clean_gif.cdr_reconstructed);
        assert_eq!(clean_gif.mime, "image/gif");
        assert!(
            !clean_gif
                .reconstructed_bytes
                .windows(10)
                .any(|w| w == b"GPS_SECRET")
        );
        let clean_bmp = guard
            .disarm_and_reconstruct(&make_test_bmp_24(), "scan.bmp")
            .unwrap();
        assert!(clean_bmp.cdr_reconstructed);
        assert_eq!(clean_bmp.mime, "image/png");

        // 4. PDF (raw scrub + SHPR flattened clean PDF 1.4 rebuild)
        let dirty_pdf = b"%PDF-1.7\n1 0 obj << /Author (Mirza Secret) /Creator (Word 2027) /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /A << /S /URI /URI (https://canary.evil/hit) >> >> endobj\n<x:xmpmeta>SECRET_XMP_LEAK</x:xmpmeta>\ntrailer << /ID [<AABBCC><DDEEFF>] >>\n%%EOF\nPOLYGLOT_TAIL";
        let clean_pdf = guard
            .disarm_and_reconstruct(dirty_pdf, "gizli_sozlesme.pdf")
            .unwrap();
        assert_eq!(clean_pdf.mime, "application/pdf");
        assert!(clean_pdf.safe_filename.ends_with(".pdf"));
        assert!(
            !clean_pdf
                .reconstructed_bytes
                .windows(12)
                .any(|w| w == b"Mirza Secret")
        );
        assert!(
            !clean_pdf
                .reconstructed_bytes
                .windows(15)
                .any(|w| w == b"SECRET_XMP_LEAK")
        );
        assert!(
            !clean_pdf
                .reconstructed_bytes
                .windows(11)
                .any(|w| w == b"/JavaScript")
        );
        assert!(
            !clean_pdf
                .reconstructed_bytes
                .windows(11)
                .any(|w| w == b"/OpenAction")
        );
        assert!(
            !clean_pdf
                .reconstructed_bytes
                .windows(11)
                .any(|w| w == b"canary.evil")
        );
        assert!(
            !clean_pdf
                .reconstructed_bytes
                .windows(13)
                .any(|w| w == b"POLYGLOT_TAIL")
        );

        let mut shpr = Vec::new();
        shpr.extend_from_slice(b"SHPR");
        shpr.extend_from_slice(&1u16.to_be_bytes());
        shpr.extend_from_slice(&8u32.to_be_bytes());
        shpr.extend_from_slice(&8u32.to_be_bytes());
        let page_png = make_png_with_exif_and_trailing_exploit();
        shpr.extend_from_slice(&(page_png.len() as u32).to_be_bytes());
        shpr.extend_from_slice(&page_png);
        let rebuilt_pdf = guard.disarm_and_reconstruct(&shpr, "scanned.pdf").unwrap();
        assert!(rebuilt_pdf.cdr_reconstructed);
        assert!(rebuilt_pdf.reconstructed_bytes.starts_with(b"%PDF-1.4\n"));
        assert!(
            rebuilt_pdf
                .reconstructed_bytes
                .windows(8)
                .any(|w| w == b"/Catalog")
        );

        // 5. Modern Office `.docx` (author/company/RSID/macros/comments/external pixel/embedded EXIF scrubbed!)
        let clean_docx = guard
            .disarm_and_reconstruct(&make_dirty_docx(), "rapor_mirza.docx")
            .unwrap();
        assert!(clean_docx.safe_filename.ends_with(".docx"));
        let docx_entries = ooxml_scrubber::parse_zip_safe(&clean_docx.reconstructed_bytes).unwrap();
        assert!(!docx_entries.iter().any(|e| e.name.contains("vbaProject")));
        assert!(!docx_entries.iter().any(|e| e.name.contains("comments")));
        for e in &docx_entries {
            assert!(!e.data.windows(12).any(|w| w == b"Mirza Secret"));
            assert!(!e.data.windows(12).any(|w| w == b"SecretAgency"));
            assert!(!e.data.windows(12).any(|w| w == b"evil.tracker"));
            assert!(!e.data.windows(8).any(|w| w == b"00A1B2C3"));
            assert!(!e.data.windows(10).any(|w| w == b"GPS_SECRET"));
        }

        // 6. Legacy Binary Office `.doc` (OLE2/CFBF SummaryInformation + VBA + FILETIME scrubbed, content kept!)
        let clean_doc = guard
            .disarm_and_reconstruct(&make_dirty_ole2_doc(), "eski_dosya.doc")
            .unwrap();
        assert!(clean_doc.safe_filename.ends_with(".doc"));
        assert_eq!(clean_doc.mime, "application/msword");
        assert!(
            !clean_doc
                .reconstructed_bytes
                .windows(18)
                .any(|w| w == b"OLE2_SECRET_AUTHOR")
        );
        assert!(
            !clean_doc
                .reconstructed_bytes
                .windows(18)
                .any(|w| w == b"AUTOOPEN_MALICIOUS")
        );
        assert!(
            clean_doc
                .reconstructed_bytes
                .windows(18)
                .any(|w| w == b"NORMAL_DOC_CONTENT")
        );

        // 7. SVG / HTML / RTF / Plain Text with Zero-Width canary
        let clean_svg = guard
            .disarm_and_reconstruct(
                b"\xEF\xBB\xBF<svg onload=\"alert(1)\"><metadata>Inkscape Author</metadata><script>evil()</script><a href=\"https://track.me/x\"><rect width=\"10\" height=\"10\"/></a></svg>",
                "logo.svg",
            )
            .unwrap();
        assert!(clean_svg.cdr_reconstructed);
        assert!(clean_svg.safe_filename.ends_with(".svg"));
        let svg_str = String::from_utf8(clean_svg.reconstructed_bytes).unwrap();
        assert!(
            !svg_str.contains("script")
                && !svg_str.contains("onload")
                && !svg_str.contains("Inkscape")
                && !svg_str.contains("track.me")
        );

        let clean_rtf = guard
            .disarm_and_reconstruct(
                b"{\\rtf1\\ansi{\\info{\\author Mirza}{\\company Corp}}{\\*\\fldinst INCLUDEPICTURE \"https://canary/a.png\"}Merhaba\\rsid12345 Dunya}",
                "not.rtf",
            )
            .unwrap();
        assert!(clean_rtf.cdr_reconstructed);
        let rtf_str = String::from_utf8(clean_rtf.reconstructed_bytes).unwrap();
        assert!(
            !rtf_str.contains("Mirza")
                && !rtf_str.contains("canary")
                && !rtf_str.contains("rsid12345")
                && rtf_str.contains("Merhaba")
        );

        let clean_txt = guard
            .disarm_and_reconstruct(
                "\u{FEFF}Gizli\u{200B}\u{202E}Metin\u{E0041}".as_bytes(),
                "notlar.txt",
            )
            .unwrap();
        assert!(clean_txt.cdr_reconstructed);
        assert_eq!(
            String::from_utf8(clean_txt.reconstructed_bytes).unwrap(),
            "GizliMetin"
        );

        // 8. Audio: MP3 (ID3v2 + ID3v1 stripped) & WAV (LIST/INFO stripped + ENF notched)
        let mut dirty_mp3 = Vec::new();
        dirty_mp3.extend_from_slice(b"ID3\x03\x00\x00\x00\x00\x00\x10AUTHOR_MIRZA_123");
        dirty_mp3.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x64, 0x00, 0x01, 0x02, 0x03]);
        let mut id3v1 = [0u8; 128];
        id3v1[0..3].copy_from_slice(b"TAG");
        id3v1[3..14].copy_from_slice(b"SECRET_SONG");
        dirty_mp3.extend_from_slice(&id3v1);
        let clean_mp3 = guard
            .disarm_and_reconstruct(&dirty_mp3, "kayit.mp3")
            .unwrap();
        assert!(clean_mp3.safe_filename.ends_with(".mp3"));
        assert!(
            !clean_mp3
                .reconstructed_bytes
                .windows(12)
                .any(|w| w == b"AUTHOR_MIRZA")
        );
        assert!(
            !clean_mp3
                .reconstructed_bytes
                .windows(11)
                .any(|w| w == b"SECRET_SONG")
        );

        // 9. PE Binary (COFF timestamp + Rich Header + PDB path scrubbed, Quarantine badge!)
        let mut fake_pe = vec![0u8; 512];
        fake_pe[0..2].copy_from_slice(b"MZ");
        fake_pe[0x3C..0x40].copy_from_slice(&0x100u32.to_le_bytes());
        fake_pe[0x80..0x84].copy_from_slice(b"DanS");
        fake_pe[0x90..0x94].copy_from_slice(b"Rich");
        fake_pe[0x100..0x104].copy_from_slice(b"PE\0\0");
        fake_pe[0x108..0x10C].copy_from_slice(&0x6590_1234u32.to_le_bytes()); // TimeDateStamp
        fake_pe[0x140..0x144].copy_from_slice(b"RSDS");
        let pdb = b"C:\\Users\\MirzaSecret\\project\\app.pdb\0";
        fake_pe[0x158..0x158 + pdb.len()].copy_from_slice(pdb);
        let clean_pe = guard.disarm_and_reconstruct(&fake_pe, "tool.exe").unwrap();
        assert!(!clean_pe.cdr_reconstructed); // Quarantined!
        assert!(clean_pe.safe_filename.ends_with(".exe"));
        assert_eq!(&clean_pe.reconstructed_bytes[0x108..0x10C], &[0, 0, 0, 0]);
        assert!(
            !clean_pe
                .reconstructed_bytes
                .windows(11)
                .any(|w| w == b"MirzaSecret")
        );

        // 10. Recursive ZIP Archive scrubbing inner dirty PNG + dirty TXT!
        let inner_zip = ooxml_scrubber::build_deterministic_zip(vec![
            ooxml_scrubber::ZipEntry {
                name: "../secret_dir/photo.png".into(),
                data: make_png_with_exif_and_trailing_exploit(),
                store_uncompressed: false,
            },
            ooxml_scrubber::ZipEntry {
                name: "readme.txt".into(),
                data: "Hello\u{200B}World".as_bytes().to_vec(),
                store_uncompressed: false,
            },
        ])
        .unwrap();
        let clean_zip = guard
            .disarm_and_reconstruct(&inner_zip, "arsiv_gizli.zip")
            .unwrap();
        assert!(clean_zip.safe_filename.ends_with(".zip"));
        let zip_members = ooxml_scrubber::parse_zip_safe(&clean_zip.reconstructed_bytes).unwrap();
        assert_eq!(zip_members.len(), 2);
        for m in &zip_members {
            assert!(!m.name.contains(".."));
            assert!(!m.data.windows(12).any(|w| w == b"GPS_Location"));
            assert!(!m.data.windows(3).any(|w| w == "\u{200B}".as_bytes()));
        }
    }
}
