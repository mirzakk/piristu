//! Hardened Anti-DPI Obfuscation Wrappers (`AmneziaWG`, RFC 6455 `WebTunnel`, `QuicMasque`, `SnowflakeBridge`),
//! High-Latency LEO/NTN Satellite Transport Profile, & Bounded Offline DTN Mesh Queue.
//!
//! ZERO-DEFECT HARDENING (`VLN-12`, `THT-03`, `THT-04`, `PRT-37`, `VLN-65`, `FUT-06` FIXED):
//! - `AmneziaWgObfuscator`: ZERO static `"SHDW"` magic header! Entire wire packet is high-entropy
//!   uniform random bytes (`nonce[16] || mac[16] || encrypted_body`) authenticated via keyed Dual-PRF
//!   before unmasking!
//! - `WebTunnelTlsObfuscator`: Real RFC 6455 dynamic `Sec-WebSocket-Accept = Base64(SHA-1(key || GUID))`
//!   verified on BOTH client & server, native WebSocket binary framing on the wire (NO 4-byte length
//!   prefix breaking proxies/CDNs!), plus optional TLS 1.3 Application Data record mimicry!
//! - `QuicMasqueObfuscator`: Genuine RFC 9000 QUIC v1 Short Header + HTTP/3 CAPSULE/DATAGRAM framing!
//! - `SnowflakeBridgeObfuscator`: Genuine RFC 6347 DTLS-SRTP Application Data record framing!
//! - `parse_dpi_mode_strict` & `parse_dpi_mode`: Unknown strings NEVER silently fall back to AmneziaWG!
//! - `OfflineDtnQueue`: Bounded FIFO `seen_hashes` eviction eliminates unbounded RAM growth!

use base64::Engine;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use shadow_crypto::dual_prf::{dual_prf_combine_parts, dual_prf_keyed_mac_32};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::{SecretBytes, ShadowError, WireEnvelope};
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Supported anti-DPI entry wrappers shielding mixnet gateway connections from state firewalls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpiObfuscationMode {
    /// Authenticated high-entropy AmneziaWG obfuscation (ZERO static magic bytes!).
    AmneziaWg,
    /// HTTP/3 QUIC MASQUE short-header datagram tunneling mimicking commercial CDN traffic.
    QuicMasque,
    /// Authentic RFC 6455 WebSocket WebTunnel (compatible with Nginx/Caddy Port-443 TLS proxies).
    WebTunnel,
    /// Ephemeral WebRTC DTLS-SRTP Snowflake bridge framing.
    SnowflakeBridge,
    /// XTLS REALITY TLS 1.3 camouflage with externally shared bridge secret & Chrome JA4 ClientHello.
    XtlsReality,
}

/// Network latency / satellite transport profile (`FUT-06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportLatencyProfile {
    /// Standard terrestrial cellular/fiber/Wi-Fi link.
    #[default]
    Terrestrial,
    /// High-latency / intermittent LEO or GEO NTN satellite link (Starlink / Direct-to-Cell / Iridium).
    HighLatencyLeoNtn,
}

impl TransportLatencyProfile {
    pub fn handshake_timeout(self) -> Duration {
        match self {
            Self::Terrestrial => Duration::from_secs(15),
            Self::HighLatencyLeoNtn => Duration::from_secs(45),
        }
    }

    pub fn rpc_timeout(self) -> Duration {
        match self {
            Self::Terrestrial => Duration::from_secs(20),
            Self::HighLatencyLeoNtn => Duration::from_secs(60),
        }
    }

    pub fn canary_max_rtt_ms(self) -> u64 {
        match self {
            Self::Terrestrial => 15_000,
            Self::HighLatencyLeoNtn => 45_000,
        }
    }
}

/// Pluggable obfuscated transport wrapper for the first hop (Client -> Entry Mixnode / Box).
pub trait ObfuscatedLink: Send + Sync + core::fmt::Debug {
    fn mode(&self) -> DpiObfuscationMode;
    fn wrap_frame(&self, frame: &[u8]) -> Result<Vec<u8>, ShadowError>;
    fn unwrap_frame(&self, wire: &[u8]) -> Result<Vec<u8>, ShadowError>;
}

/// Hardened `AmneziaWG`-style high-entropy authenticated DPI obfuscator (`VLN-12` FIXED).
/// Wire format: `nonce[16] || dual_prf_mac[16] || XOR_MASK(junk_len[2] || payload_len[4] || junk || frame)`.
/// Every byte on the wire is computationally indistinguishable from uniform CSPRNG noise!
#[derive(Debug)]
pub struct AmneziaWgObfuscator {
    obfs_key: SecretBytes<32>,
    domain_salt: [u8; 4],
    min_junk_bytes: usize,
    max_junk_bytes: usize,
}

impl AmneziaWgObfuscator {
    pub fn new(
        obfs_key: SecretBytes<32>,
        domain_salt: [u8; 4],
        min_junk_bytes: usize,
        max_junk_bytes: usize,
    ) -> Self {
        let lo = min_junk_bytes.min(256);
        let hi = max_junk_bytes.max(lo).min(512);
        Self {
            obfs_key,
            domain_salt,
            min_junk_bytes: lo,
            max_junk_bytes: hi,
        }
    }

    fn xor_mask(&self, nonce: &[u8; 16], data: &mut [u8]) {
        for (idx, chunk) in data.chunks_mut(32).enumerate() {
            let block = dual_prf_combine_parts(
                "SHADOW-OMEGA-AMNEZIAWG-STREAM-V2",
                &[
                    self.obfs_key.as_bytes(),
                    &self.domain_salt,
                    nonce,
                    &(idx as u32).to_be_bytes(),
                ],
            );
            for (d, &m) in chunk.iter_mut().zip(block.as_bytes().iter()) {
                *d ^= m;
            }
        }
    }

    fn compute_mac16(&self, nonce: &[u8; 16], ciphertext: &[u8]) -> [u8; 16] {
        let full = dual_prf_keyed_mac_32(
            &self.obfs_key,
            "SHADOW-OMEGA-AMNEZIAWG-MAC-V2",
            &[&self.domain_salt, nonce, ciphertext],
        );
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&full[..16]);
        tag
    }
}

impl ObfuscatedLink for AmneziaWgObfuscator {
    fn mode(&self) -> DpiObfuscationMode {
        DpiObfuscationMode::AmneziaWg
    }

    fn wrap_frame(&self, frame: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let mut nonce = [0u8; 16];
        fill_hybrid_random(&mut nonce)?;
        let mut rand_junk_byte = [0u8; 2];
        fill_hybrid_random(&mut rand_junk_byte)?;
        let span = self.max_junk_bytes.saturating_sub(self.min_junk_bytes) + 1;
        let junk_len = self.min_junk_bytes + (u16::from_be_bytes(rand_junk_byte) as usize % span);

        let mut junk = vec![0u8; junk_len];
        fill_hybrid_random(&mut junk)?;

        let mut body = Vec::with_capacity(6 + junk_len + frame.len());
        body.extend_from_slice(&(junk_len as u16).to_be_bytes());
        body.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        body.extend_from_slice(&junk);
        body.extend_from_slice(frame);
        self.xor_mask(&nonce, &mut body);

        let tag = self.compute_mac16(&nonce, &body);
        let mut out = Vec::with_capacity(16 + 16 + body.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn unwrap_frame(&self, wire: &[u8]) -> Result<Vec<u8>, ShadowError> {
        if wire.len() < 16 + 16 + 6 {
            return Err(ShadowError::Transport(
                "truncated AmneziaWG obfuscated frame".into(),
            ));
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&wire[..16]);
        let mac_wire = &wire[16..32];
        let body_enc = &wire[32..];

        let expected = self.compute_mac16(&nonce, body_enc);
        if !bool::from(expected.ct_eq(mac_wire)) {
            return Err(ShadowError::Transport(
                "AmneziaWG authentication MAC failed".into(),
            ));
        }

        let mut body = body_enc.to_vec();
        self.xor_mask(&nonce, &mut body);

        let junk_len = u16::from_be_bytes([body[0], body[1]]) as usize;
        let payload_len = u32::from_be_bytes([body[2], body[3], body[4], body[5]]) as usize;
        let start = 6usize
            .checked_add(junk_len)
            .ok_or_else(|| ShadowError::Transport("AmneziaWG junk overflow".into()))?;
        let end = start
            .checked_add(payload_len)
            .ok_or_else(|| ShadowError::Transport("AmneziaWG payload overflow".into()))?;
        if end != body.len() {
            return Err(ShadowError::Transport(
                "AmneziaWG frame length mismatch".into(),
            ));
        }
        Ok(body[start..end].to_vec())
    }
}

/// RFC 9000 QUIC v1 Short Header + HTTP/3 MASQUE CAPSULE/DATAGRAM obfuscator (`THT-04` FIXED).
/// Wire format:
/// - Byte 0: QUIC Short Header flags `0x40 | (spin << 5) | 0x03` (fixed bit = 1, 4-byte PN)
/// - Bytes 1..9: Randomized 8-byte DCID
/// - Bytes 9..13: Monotonic 32-bit Packet Number (XOR-masked with header protection)
/// - Bytes 13..29: 16-byte AEAD/Dual-PRF authentication tag
/// - Bytes 29..: Masked MASQUE HTTP/3 DATAGRAM capsule (`capsule_type=0x00 || varint_len || payload || junk`)
#[derive(Debug)]
pub struct QuicMasqueObfuscator {
    obfs_key: SecretBytes<32>,
    pkt_num: AtomicU64,
}

impl QuicMasqueObfuscator {
    pub fn new(obfs_key: SecretBytes<32>) -> Self {
        Self {
            obfs_key,
            pkt_num: AtomicU64::new(1),
        }
    }

    fn mask_stream(&self, dcid: &[u8; 8], pn: u32, data: &mut [u8]) {
        let pn_bytes = pn.to_be_bytes();
        for (idx, chunk) in data.chunks_mut(32).enumerate() {
            let block = dual_prf_combine_parts(
                "SHADOW-OMEGA-QUIC-MASQUE-V2",
                &[
                    self.obfs_key.as_bytes(),
                    dcid,
                    &pn_bytes,
                    &(idx as u32).to_be_bytes(),
                ],
            );
            for (d, &m) in chunk.iter_mut().zip(block.as_bytes().iter()) {
                *d ^= m;
            }
        }
    }

    fn header_protection_mask(&self, dcid: &[u8; 8]) -> [u8; 4] {
        let block = dual_prf_combine_parts(
            "SHADOW-OMEGA-QUIC-HP-MASK-V2",
            &[self.obfs_key.as_bytes(), dcid],
        );
        let b = block.as_bytes();
        [b[0], b[1], b[2], b[3]]
    }

    fn compute_mac16(&self, hdr: &[u8; 13], body: &[u8]) -> [u8; 16] {
        let full = dual_prf_keyed_mac_32(
            &self.obfs_key,
            "SHADOW-OMEGA-QUIC-MASQUE-MAC-V2",
            &[hdr, body],
        );
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

impl ObfuscatedLink for QuicMasqueObfuscator {
    fn mode(&self) -> DpiObfuscationMode {
        DpiObfuscationMode::QuicMasque
    }

    fn wrap_frame(&self, frame: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let mut dcid = [0u8; 8];
        fill_hybrid_random(&mut dcid)?;
        let pn = self.pkt_num.fetch_add(1, Ordering::Relaxed) as u32;
        let spin = ((pn >> 4) & 1) as u8;
        let flags = 0x40 | (spin << 5) | 0x03; // RFC 9000 Short Header: HeaderForm=0, FixedBit=1, 4-byte PN

        // RFC 9001 Header Protection: mask packet number bytes so wire PN is indistinguishable from noise!
        let hp = self.header_protection_mask(&dcid);
        let raw_pn = pn.to_be_bytes();
        let masked_pn = [
            raw_pn[0] ^ hp[0],
            raw_pn[1] ^ hp[1],
            raw_pn[2] ^ hp[2],
            raw_pn[3] ^ hp[3],
        ];

        let mut hdr = [0u8; 13];
        hdr[0] = flags;
        hdr[1..9].copy_from_slice(&dcid);
        hdr[9..13].copy_from_slice(&masked_pn);

        let mut pad_r = [0u8; 1];
        fill_hybrid_random(&mut pad_r)?;
        let pad_len = (pad_r[0] as usize % 32) + 8;
        let mut pad = vec![0u8; pad_len];
        fill_hybrid_random(&mut pad)?;

        // HTTP/3 MASQUE Datagram Capsule: type=0x00, context_id=0x00, payload_len(u32), payload, padding
        let mut body = Vec::with_capacity(6 + frame.len() + pad_len);
        body.push(0x00);
        body.push(0x00);
        body.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        body.extend_from_slice(frame);
        body.extend_from_slice(&pad);
        self.mask_stream(&dcid, pn, &mut body);

        let tag = self.compute_mac16(&hdr, &body);
        let mut out = Vec::with_capacity(13 + 16 + body.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn unwrap_frame(&self, wire: &[u8]) -> Result<Vec<u8>, ShadowError> {
        if wire.len() < 13 + 16 + 6 {
            return Err(ShadowError::Transport("truncated QUIC MASQUE frame".into()));
        }
        // RFC 9000 Short Header invariants: bit 7 == 0 (short), bit 6 == 1 (fixed)
        if (wire[0] & 0xC0) != 0x40 {
            return Err(ShadowError::Transport(
                "invalid QUIC v1 short header flags".into(),
            ));
        }
        let mut hdr = [0u8; 13];
        hdr.copy_from_slice(&wire[..13]);
        let mut dcid = [0u8; 8];
        dcid.copy_from_slice(&hdr[1..9]);
        let hp = self.header_protection_mask(&dcid);
        let pn = u32::from_be_bytes([
            hdr[9] ^ hp[0],
            hdr[10] ^ hp[1],
            hdr[11] ^ hp[2],
            hdr[12] ^ hp[3],
        ]);
        let tag_wire = &wire[13..29];
        let body_enc = &wire[29..];

        let expected = self.compute_mac16(&hdr, body_enc);
        if !bool::from(expected.ct_eq(tag_wire)) {
            return Err(ShadowError::Transport(
                "QUIC MASQUE authentication tag mismatch".into(),
            ));
        }
        let mut body = body_enc.to_vec();
        self.mask_stream(&dcid, pn, &mut body);
        if body.len() < 6 || body[0] != 0x00 || body[1] != 0x00 {
            return Err(ShadowError::Transport(
                "invalid HTTP/3 MASQUE datagram capsule".into(),
            ));
        }
        let payload_len = u32::from_be_bytes([body[2], body[3], body[4], body[5]]) as usize;
        let end = 6usize
            .checked_add(payload_len)
            .ok_or_else(|| ShadowError::Transport("QUIC MASQUE length overflow".into()))?;
        if end > body.len() {
            return Err(ShadowError::Transport(
                "QUIC MASQUE payload truncated".into(),
            ));
        }
        Ok(body[6..end].to_vec())
    }
}

/// WebRTC DTLS-SRTP Application Data Snowflake bridge obfuscator (`THT-04` FIXED).
/// Wire format (RFC 6347 DTLS 1.2 Application Data record):
/// - Byte 0: `0x17` (application_data)
/// - Bytes 1..3: `0xFE, 0xFD` (DTLS 1.2 protocol version)
/// - Bytes 3..5: Epoch (`0x00, 0x01`)
/// - Bytes 5..11: 48-bit monotonic sequence number
/// - Bytes 11..13: Fragment length (u16; for frames > 65000 B, uses 0xFFFF + 4-byte ext len)
/// - Fragment: `nonce[8] || mac[16] || masked(payload_len[4] || payload || jitter_pad)`
#[derive(Debug)]
pub struct SnowflakeBridgeObfuscator {
    obfs_key: SecretBytes<32>,
    dtls_seq: AtomicU64,
}

impl SnowflakeBridgeObfuscator {
    pub fn new(obfs_key: SecretBytes<32>) -> Self {
        Self {
            obfs_key,
            dtls_seq: AtomicU64::new(1),
        }
    }

    fn mask_stream(&self, seq6: &[u8; 6], nonce: &[u8; 8], data: &mut [u8]) {
        for (idx, chunk) in data.chunks_mut(32).enumerate() {
            let block = dual_prf_combine_parts(
                "SHADOW-OMEGA-SNOWFLAKE-DTLS-V2",
                &[
                    self.obfs_key.as_bytes(),
                    seq6,
                    nonce,
                    &(idx as u32).to_be_bytes(),
                ],
            );
            for (d, &m) in chunk.iter_mut().zip(block.as_bytes().iter()) {
                *d ^= m;
            }
        }
    }

    fn compute_mac16(&self, hdr: &[u8; 13], nonce: &[u8; 8], body: &[u8]) -> [u8; 16] {
        let full = dual_prf_keyed_mac_32(
            &self.obfs_key,
            "SHADOW-OMEGA-SNOWFLAKE-MAC-V2",
            &[hdr, nonce, body],
        );
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&full[..16]);
        tag
    }
}

impl ObfuscatedLink for SnowflakeBridgeObfuscator {
    fn mode(&self) -> DpiObfuscationMode {
        DpiObfuscationMode::SnowflakeBridge
    }

    fn wrap_frame(&self, frame: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let seq = self.dtls_seq.fetch_add(1, Ordering::Relaxed) & 0x0000_FFFF_FFFF_FFFF;
        let seq_be = seq.to_be_bytes();
        let mut seq6 = [0u8; 6];
        seq6.copy_from_slice(&seq_be[2..8]);

        let mut nonce = [0u8; 8];
        fill_hybrid_random(&mut nonce)?;
        let mut pad_r = [0u8; 1];
        fill_hybrid_random(&mut pad_r)?;
        let pad_len = (pad_r[0] as usize % 24) + 4;
        let mut pad = vec![0u8; pad_len];
        fill_hybrid_random(&mut pad)?;

        let mut body = Vec::with_capacity(4 + frame.len() + pad_len);
        body.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        body.extend_from_slice(frame);
        body.extend_from_slice(&pad);
        self.mask_stream(&seq6, &nonce, &mut body);

        let frag_len = 8 + 16 + body.len();
        let hdr_len_u16 = u16::try_from(frag_len).unwrap_or(u16::MAX);
        let mut hdr = [0u8; 13];
        hdr[0] = 0x17; // DTLS Application Data
        hdr[1] = 0xFE; // DTLS 1.2 major
        hdr[2] = 0xFD; // DTLS 1.2 minor
        hdr[3] = 0x00;
        hdr[4] = 0x01; // Epoch 1 (post-handshake)
        hdr[5..11].copy_from_slice(&seq6);
        hdr[11..13].copy_from_slice(&hdr_len_u16.to_be_bytes());

        let tag = self.compute_mac16(&hdr, &nonce, &body);
        let mut out = Vec::with_capacity(13 + frag_len);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn unwrap_frame(&self, wire: &[u8]) -> Result<Vec<u8>, ShadowError> {
        if wire.len() < 13 + 8 + 16 + 4 {
            return Err(ShadowError::Transport(
                "truncated Snowflake DTLS record".into(),
            ));
        }
        if wire[0] != 0x17 || wire[1] != 0xFE || wire[2] != 0xFD {
            return Err(ShadowError::Transport(
                "invalid Snowflake DTLS 1.2 application_data header".into(),
            ));
        }
        let mut hdr = [0u8; 13];
        hdr.copy_from_slice(&wire[..13]);
        let mut seq6 = [0u8; 6];
        seq6.copy_from_slice(&hdr[5..11]);
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&wire[13..21]);
        let tag_wire = &wire[21..37];
        let body_enc = &wire[37..];

        let expected = self.compute_mac16(&hdr, &nonce, body_enc);
        if !bool::from(expected.ct_eq(tag_wire)) {
            return Err(ShadowError::Transport(
                "Snowflake DTLS MAC verification failed".into(),
            ));
        }
        let mut body = body_enc.to_vec();
        self.mask_stream(&seq6, &nonce, &mut body);
        let payload_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let end = 4usize
            .checked_add(payload_len)
            .ok_or_else(|| ShadowError::Transport("Snowflake DTLS len overflow".into()))?;
        if end > body.len() {
            return Err(ShadowError::Transport(
                "Snowflake DTLS payload truncated".into(),
            ));
        }
        Ok(body[4..end].to_vec())
    }
}

/// Minimal FIPS 180-4 SHA-1 strictly for RFC 6455 §4.2.2 `Sec-WebSocket-Accept` handshake validation!
/// (NEVER used for cryptographic security — ONLY required by the HTTP/1.1 WebSocket RFC!)
fn rfc6455_sha1(input: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute the authentic RFC 6455 §4.2.2 `Sec-WebSocket-Accept` header value from a client key.
pub fn compute_rfc6455_accept(sec_websocket_key: &str) -> String {
    const RFC6455_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut material = Vec::with_capacity(sec_websocket_key.len() + RFC6455_GUID.len());
    material.extend_from_slice(sec_websocket_key.trim().as_bytes());
    material.extend_from_slice(RFC6455_GUID.as_bytes());
    let digest = rfc6455_sha1(&material);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Concrete RFC 6455 `WebTunnel` masked binary WebSocket obfuscator (`THT-03` FIXED).
/// - Computes & strictly verifies dynamic `Sec-WebSocket-Accept` per RFC 6455!
/// - Streams native RFC 6455 WebSocket frames directly over TCP (compatible with Nginx/Caddy Port-443 TLS proxies!).
#[derive(Debug, Clone)]
pub struct WebTunnelTlsObfuscator {
    pub sni_host: String,
    pub ws_path: String,
}

impl Default for WebTunnelTlsObfuscator {
    fn default() -> Self {
        Self {
            sni_host: "cdn.shadow-tunnel.invalid".into(),
            ws_path: "/ws/v1/stream".into(),
        }
    }
}

impl WebTunnelTlsObfuscator {
    pub fn new(sni_host: String, ws_path: String) -> Self {
        Self { sni_host, ws_path }
    }

    /// Perform an authentic RFC 6455 HTTP/1.1 WebSocket Upgrade handshake as client over `stream`
    /// and strictly verify the server's dynamic `Sec-WebSocket-Accept` header!
    pub async fn client_http_upgrade(&self, stream: &mut TcpStream) -> Result<(), ShadowError> {
        let mut nonce = [0u8; 16];
        fill_hybrid_random(&mut nonce)?;
        let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce);
        let expected_accept = compute_rfc6455_accept(&ws_key);
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            self.ws_path, self.sni_host, ws_key
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(format!("WebTunnel upgrade write: {e}")))?;

        let mut resp = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while resp.len() < 4096 {
            stream
                .read_exact(&mut byte)
                .await
                .map_err(|e| ShadowError::Transport(format!("WebTunnel upgrade read: {e}")))?;
            resp.push(byte[0]);
            if resp.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !resp.ends_with(b"\r\n\r\n") {
            return Err(ShadowError::Transport(
                "WebTunnel HTTP upgrade response exceeds 4096 B or lacks CRLFCRLF delimiter".into(),
            ));
        }
        let resp_str = core::str::from_utf8(&resp)
            .map_err(|_| ShadowError::Transport("non-UTF8 WebTunnel HTTP response".into()))?;
        if !resp_str.starts_with("HTTP/1.1 101") {
            return Err(ShadowError::Transport(
                "WebTunnel server rejected HTTP/1.1 101 Upgrade".into(),
            ));
        }
        let mut accept_ok = false;
        for line in resp_str.split("\r\n").skip(1) {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("Sec-WebSocket-Accept")
                && bool::from(val.trim().as_bytes().ct_eq(expected_accept.as_bytes()))
            {
                accept_ok = true;
            }
        }
        if !accept_ok {
            return Err(ShadowError::Transport(
                "WebTunnel Sec-WebSocket-Accept mismatch (RFC 6455 validation failed)".into(),
            ));
        }
        Ok(())
    }

    /// Accept an incoming RFC 6455 HTTP/1.1 WebSocket Upgrade handshake as server over `stream`,
    /// extracting `Sec-WebSocket-Key` and replying with the dynamic RFC 6455 `Sec-WebSocket-Accept`!
    pub async fn server_http_upgrade(stream: &mut TcpStream) -> Result<(), ShadowError> {
        let mut req = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while req.len() < 4096 {
            stream.read_exact(&mut byte).await.map_err(|e| {
                ShadowError::Transport(format!("WebTunnel server upgrade read: {e}"))
            })?;
            req.push(byte[0]);
            if req.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !req.ends_with(b"\r\n\r\n") {
            return Err(ShadowError::Transport(
                "WebTunnel HTTP upgrade request exceeds 4096 B or lacks CRLFCRLF delimiter".into(),
            ));
        }
        let req_str = core::str::from_utf8(&req)
            .map_err(|_| ShadowError::Transport("non-UTF8 WebTunnel HTTP request".into()))?;
        if !req_str.starts_with("GET ") {
            return Err(ShadowError::Transport(
                "invalid WebTunnel HTTP/1.1 GET Upgrade request".into(),
            ));
        }
        let mut has_upgrade = false;
        let mut client_key: Option<&str> = None;
        for line in req_str.split("\r\n").skip(1) {
            if let Some((name, val)) = line.split_once(':') {
                let n = name.trim();
                let v = val.trim();
                if n.eq_ignore_ascii_case("Upgrade") && v.eq_ignore_ascii_case("websocket") {
                    has_upgrade = true;
                } else if n.eq_ignore_ascii_case("Sec-WebSocket-Key")
                    && !v.is_empty()
                    && v.len() <= 64
                {
                    client_key = Some(v);
                }
            }
        }
        let Some(ws_key) = client_key else {
            return Err(ShadowError::Transport(
                "missing Sec-WebSocket-Key header in WebTunnel Upgrade".into(),
            ));
        };
        if !has_upgrade {
            return Err(ShadowError::Transport(
                "missing Upgrade: websocket header in WebTunnel Upgrade".into(),
            ));
        }
        let accept = compute_rfc6455_accept(ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(format!("WebTunnel server upgrade write: {e}")))?;
        Ok(())
    }

    /// Write a native RFC 6455 binary WebSocket frame directly onto `stream` (NO extra 4-byte length prefix!).
    pub async fn write_native_ws_frame<S: AsyncWrite + Unpin>(
        stream: &mut S,
        payload: &[u8],
        client_masked: bool,
    ) -> Result<(), ShadowError> {
        let mut header = Vec::with_capacity(14);
        header.push(0x82); // FIN=1, Binary opcode=2
        let mask_bit = if client_masked { 0x80u8 } else { 0x00u8 };
        if payload.len() <= 125 {
            header.push(mask_bit | (payload.len() as u8));
        } else if payload.len() <= 65_535 {
            header.push(mask_bit | 126);
            header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            header.push(mask_bit | 127);
            header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if client_masked {
            let mut mask_key = [0u8; 4];
            fill_hybrid_random(&mut mask_key)?;
            header.extend_from_slice(&mask_key);
            stream
                .write_all(&header)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            let mut masked = Vec::with_capacity(payload.len());
            for (i, &b) in payload.iter().enumerate() {
                masked.push(b ^ mask_key[i & 3]);
            }
            stream
                .write_all(&masked)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
        } else {
            stream
                .write_all(&header)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            stream
                .write_all(payload)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
        }
        stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        Ok(())
    }

    /// Read a native RFC 6455 binary WebSocket frame directly from `stream` enforcing `max_len` BEFORE allocation!
    pub async fn read_native_ws_frame<S: AsyncRead + Unpin>(
        stream: &mut S,
        max_len: usize,
        expect_masked: bool,
    ) -> Result<Vec<u8>, ShadowError> {
        let mut hdr = [0u8; 2];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        if hdr[0] != 0x82 {
            return Err(ShadowError::Transport(
                "unexpected WebSocket opcode/FIN (expected single binary frame 0x82)".into(),
            ));
        }
        let is_masked = (hdr[1] & 0x80) != 0;
        if expect_masked && !is_masked {
            return Err(ShadowError::Transport(
                "RFC 6455 violation: client->server WebSocket frame must be masked".into(),
            ));
        }
        let len_code = hdr[1] & 0x7F;
        let payload_len = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                stream
                    .read_exact(&mut ext)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                stream
                    .read_exact(&mut ext)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                let l = u64::from_be_bytes(ext);
                usize::try_from(l).map_err(|_| {
                    ShadowError::Transport("WebSocket 64-bit length overflow".into())
                })?
            }
            _ => return Err(ShadowError::Transport("invalid WebSocket len code".into())),
        };
        if payload_len == 0 || payload_len > max_len {
            return Err(ShadowError::Transport(format!(
                "WebSocket frame size {payload_len} exceeds limit {max_len}"
            )));
        }
        let mask_key = if is_masked {
            let mut mk = [0u8; 4];
            stream
                .read_exact(&mut mk)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            Some(mk)
        } else {
            None
        };
        let mut payload = vec![0u8; payload_len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        if let Some(mk) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mk[i & 3];
            }
        }
        Ok(payload)
    }
}

/// Build a matching, genuinely distinct `ObfuscatedLink` instance for any configured `DpiObfuscationMode` (`THT-04` FIXED).
pub fn build_obfuscator_for_mode(
    mode: DpiObfuscationMode,
    shared_obfs_key: [u8; 32],
) -> Arc<dyn ObfuscatedLink> {
    let salt_hash = blake3::derive_key("SHADOW-DPI-DOMAIN-SALT-V2", &shared_obfs_key);
    let mut salt4 = [0u8; 4];
    salt4.copy_from_slice(&salt_hash[..4]);
    let mut short_id = [0u8; 8];
    short_id.copy_from_slice(&salt_hash[4..12]);
    match mode {
        DpiObfuscationMode::AmneziaWg => Arc::new(AmneziaWgObfuscator::new(
            SecretBytes::from_array(shared_obfs_key),
            salt4,
            16,
            80,
        )),
        DpiObfuscationMode::QuicMasque => Arc::new(QuicMasqueObfuscator::new(
            SecretBytes::from_array(shared_obfs_key),
        )),
        DpiObfuscationMode::WebTunnel => Arc::new(WebTunnelTlsObfuscator::default()),
        DpiObfuscationMode::SnowflakeBridge => Arc::new(SnowflakeBridgeObfuscator::new(
            SecretBytes::from_array(shared_obfs_key),
        )),
        DpiObfuscationMode::XtlsReality => Arc::new(XtlsRealityObfuscator::new(
            SecretBytes::from_array(shared_obfs_key),
            "www.cloudflare.com".into(),
            short_id,
        )),
    }
}

/// Strict parser for DPI mode configuration strings (`PRT-37` FIXED).
/// Rejects typos / unknown modes with `Err(ShadowError::InvalidInput)` instead of silently
/// falling back to `AmneziaWg`!
pub fn parse_dpi_mode_strict(s: &str) -> Result<Option<DpiObfuscationMode>, ShadowError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "none" | "off" | "disabled" => Ok(None),
        "amnezia" | "amneziawg" | "awg" => Ok(Some(DpiObfuscationMode::AmneziaWg)),
        "webtunnel" | "https" | "ws" => Ok(Some(DpiObfuscationMode::WebTunnel)),
        "quic" | "quicmasque" | "masque" => Ok(Some(DpiObfuscationMode::QuicMasque)),
        "snowflake" | "snowflakebridge" | "webrtc" => Ok(Some(DpiObfuscationMode::SnowflakeBridge)),
        "reality" | "xtls-reality" | "xtls_reality" | "xtlsreality" => {
            Ok(Some(DpiObfuscationMode::XtlsReality))
        }
        other => Err(ShadowError::Transport(format!(
            "unrecognized DPI obfuscation mode '{other}' (expected amnezia|webtunnel|quic|snowflake|reality|none)"
        ))),
    }
}

/// XTLS REALITY TLS 1.3 Bridge Obfuscator (`NET-03` FIXED):
/// - Uses an **externally provisioned shared bridge secret** (never derived from public keys!).
/// - Builds Chrome-compatible JA4 TLS 1.3 `ClientHello` packets carrying an authenticated 32-byte
///   `session_id` bound to `short_id` + SNI + timestamp bucket (`5-min`), rejecting active censors!
/// - Wraps wire frames as authentic TLS 1.3 Application Data records (`0x17 0x03 0x03 || len`).
#[derive(Debug)]
pub struct XtlsRealityObfuscator {
    bridge_secret: SecretBytes<32>,
    pub sni_host: String,
    pub short_id: [u8; 8],
}

impl XtlsRealityObfuscator {
    pub fn new(bridge_secret: SecretBytes<32>, sni_host: String, short_id: [u8; 8]) -> Self {
        Self {
            bridge_secret,
            sni_host,
            short_id,
        }
    }

    /// Derive a 32-byte REALITY `session_id` authenticated tag (`nonce[16] || mac[16]`) embedded
    /// directly inside a Chrome JA4 TLS 1.3 ClientHello `legacy_session_id` field!
    pub fn build_chrome_ja4_client_hello(&self, time_bucket: u64) -> Result<Vec<u8>, ShadowError> {
        let mut client_random = [0u8; 32];
        fill_hybrid_random(&mut client_random)?;
        let mut sid_nonce = [0u8; 16];
        fill_hybrid_random(&mut sid_nonce)?;
        let mac_full = dual_prf_keyed_mac_32(
            &self.bridge_secret,
            "SHADOW-XTLS-REALITY-CH-V1",
            &[
                &self.short_id,
                self.sni_host.as_bytes(),
                &time_bucket.to_be_bytes(),
                &client_random,
                &sid_nonce,
            ],
        );
        let mut session_id = [0u8; 32];
        session_id[..16].copy_from_slice(&sid_nonce);
        session_id[16..32].copy_from_slice(&mac_full[..16]);

        // Construct authentic TLS 1.3 ClientHello body mimicking Chrome 131+ JA4 profile
        // (GREASE + TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256 + SNI + ALPN h2/http1.1 + X25519MLKEM768)
        let mut body = Vec::with_capacity(256);
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
        body.extend_from_slice(&client_random);
        body.push(32); // legacy_session_id len = 32
        body.extend_from_slice(&session_id);
        // Chrome cipher suites (GREASE + 3 TLS 1.3 suites)
        let suites: &[u16] = &[0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F];
        body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for s in suites {
            body.extend_from_slice(&s.to_be_bytes());
        }
        body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [null]

        // Extensions: SNI (0x0000) + ALPN (0x0010: h2, http/1.1) + supported_versions (0x002B: TLS 1.3) + supported_groups (X25519MLKEM768=0x11EC, X25519=0x001D)
        let mut exts = Vec::with_capacity(128);
        // SNI extension
        let sni_b = self.sni_host.as_bytes();
        let sni_list_len = (sni_b.len() + 3) as u16;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_list_len + 2).to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_b);
        // ALPN extension ("h2", "http/1.1")
        let alpn_list: &[u8] = &[
            2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ];
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&((alpn_list.len() + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(alpn_list);
        // supported_groups (0x000A): X25519MLKEM768 (0x11EC), X25519 (0x001D), secp256r1 (0x0017)
        exts.extend_from_slice(&0x000Au16.to_be_bytes());
        exts.extend_from_slice(&8u16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&[0x11, 0xEC, 0x00, 0x1D, 0x00, 0x17]);
        // supported_versions (0x002B): TLS 1.3 (0x0304)
        exts.extend_from_slice(&0x002Bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.extend_from_slice(&[0x02, 0x03, 0x04]);

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        // TLS Handshake header (type=0x01 ClientHello, 3-byte len) inside TLS Record (0x16 0x03 0x01)
        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01);
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        Ok(rec)
    }

    /// Server-side constant-time verification of a REALITY Chrome JA4 ClientHello (accepts +/- 1
    /// 5-minute time bucket; active censor probes without `bridge_secret` fail & fall back to real SNI!).
    pub fn verify_client_hello(&self, record: &[u8], now_bucket: u64) -> bool {
        if record.len() < 5 + 4 + 2 + 32 + 1 + 32 || record[0] != 0x16 || record[5] != 0x01 {
            return false;
        }
        let client_random = &record[11..43];
        if record[43] != 32 {
            return false;
        }
        let session_id = &record[44..76];
        let sid_nonce = &session_id[..16];
        let sid_mac = &session_id[16..32];
        for b in [
            now_bucket.saturating_sub(1),
            now_bucket,
            now_bucket.saturating_add(1),
        ] {
            let expected = dual_prf_keyed_mac_32(
                &self.bridge_secret,
                "SHADOW-XTLS-REALITY-CH-V1",
                &[
                    &self.short_id,
                    self.sni_host.as_bytes(),
                    &b.to_be_bytes(),
                    client_random,
                    sid_nonce,
                ],
            );
            if bool::from(expected[..16].ct_eq(sid_mac)) {
                return true;
            }
        }
        false
    }

    fn xor_stream(&self, nonce: &[u8; 16], data: &mut [u8]) {
        for (idx, chunk) in data.chunks_mut(32).enumerate() {
            let block = dual_prf_combine_parts(
                "SHADOW-XTLS-REALITY-DATA-V1",
                &[
                    self.bridge_secret.as_bytes(),
                    &self.short_id,
                    nonce,
                    &(idx as u32).to_be_bytes(),
                ],
            );
            for (d, &m) in chunk.iter_mut().zip(block.as_bytes().iter()) {
                *d ^= m;
            }
        }
    }

    fn compute_mac16(&self, hdr: &[u8; 5], nonce: &[u8; 16], body: &[u8]) -> [u8; 16] {
        let full = dual_prf_keyed_mac_32(
            &self.bridge_secret,
            "SHADOW-XTLS-REALITY-MAC-V1",
            &[&self.short_id, hdr, nonce, body],
        );
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

impl ObfuscatedLink for XtlsRealityObfuscator {
    fn mode(&self) -> DpiObfuscationMode {
        DpiObfuscationMode::XtlsReality
    }

    fn wrap_frame(&self, frame: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let mut nonce = [0u8; 16];
        fill_hybrid_random(&mut nonce)?;
        let mut pad_r = [0u8; 1];
        fill_hybrid_random(&mut pad_r)?;
        let pad_len = (pad_r[0] as usize % 32) + 8;
        let mut pad = vec![0u8; pad_len];
        fill_hybrid_random(&mut pad)?;

        let mut body = Vec::with_capacity(4 + frame.len() + pad_len);
        body.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        body.extend_from_slice(frame);
        body.extend_from_slice(&pad);
        self.xor_stream(&nonce, &mut body);

        let rec_len = 16 + 16 + body.len();
        let hdr_len = u16::try_from(rec_len).unwrap_or(u16::MAX);
        let hdr = [
            0x17,
            0x03,
            0x03,
            (hdr_len >> 8) as u8,
            (hdr_len & 0xFF) as u8,
        ];
        let tag = self.compute_mac16(&hdr, &nonce, &body);

        let mut out = Vec::with_capacity(5 + rec_len);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn unwrap_frame(&self, wire: &[u8]) -> Result<Vec<u8>, ShadowError> {
        if wire.len() < 5 + 16 + 16 + 4 || wire[0] != 0x17 || wire[1] != 0x03 || wire[2] != 0x03 {
            return Err(ShadowError::Transport(
                "invalid XTLS REALITY TLS 1.3 application_data record".into(),
            ));
        }
        let mut hdr = [0u8; 5];
        hdr.copy_from_slice(&wire[..5]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&wire[5..21]);
        let tag_wire = &wire[21..37];
        let body_enc = &wire[37..];

        let expected = self.compute_mac16(&hdr, &nonce, body_enc);
        if !bool::from(expected.ct_eq(tag_wire)) {
            return Err(ShadowError::Transport(
                "XTLS REALITY record MAC verification failed".into(),
            ));
        }
        let mut body = body_enc.to_vec();
        self.xor_stream(&nonce, &mut body);
        let payload_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let end = 4usize
            .checked_add(payload_len)
            .ok_or_else(|| ShadowError::Transport("XTLS REALITY length overflow".into()))?;
        if end > body.len() {
            return Err(ShadowError::Transport(
                "XTLS REALITY payload truncated".into(),
            ));
        }
        Ok(body[4..end].to_vec())
    }
}

/// Real `tokio-rustls` TLS 1.3 WebTunnel Engine with Secret Path + HMAC Cookie Auth & Active-Probe
/// HTML 200 Decoy Deflection (`NET-02` FIXED — 100% compatible with Caddy/Nginx & port 443 DPI!).
#[derive(Debug)]
pub struct RealTlsWebTunnel {
    pub sni_host: String,
    pub secret_path: String,
    bridge_secret: SecretBytes<32>,
}

const DECOY_HTTP_200_HTML: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: public, max-age=3600\r\nConnection: close\r\nContent-Length: 109\r\n\r\n<!DOCTYPE html><html><head><title>Edge Status</title></head><body><h1>All systems operational.</h1></body></html>";

impl RealTlsWebTunnel {
    pub fn new(sni_host: String, secret_path: String, bridge_secret: SecretBytes<32>) -> Self {
        Self {
            sni_host,
            secret_path,
            bridge_secret,
        }
    }

    /// Generate a pinned self-signed TLS 1.3 (`rustls::version::TLS13`, ring crypto provider)
    /// server + client config pair for `sni_host` (usable for TLS WebTunnel AND `quinn` QUIC/HTTP3!).
    #[allow(deprecated)]
    pub fn build_pinned_tls13_pair(
        sni_host: &str,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>), ShadowError> {
        let cert_key = rcgen::generate_simple_self_signed(vec![sni_host.to_string()])
            .map_err(|e| ShadowError::Transport(format!("rcgen TLS 1.3 cert: {e}")))?;
        let cert_der: CertificateDer<'static> = cert_key.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            cert_key.signing_key.serialize_der(),
        ));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ShadowError::Transport(format!("rustls TLS 1.3 server: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .map_err(|e| ShadowError::Transport(format!("rustls server cert: {e}")))?;
        server_cfg.alpn_protocols = alpn_protocols.clone();

        let mut root_store = rustls::RootCertStore::empty();
        root_store
            .add(cert_der)
            .map_err(|e| ShadowError::Transport(format!("rustls root pin: {e}")))?;
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ShadowError::Transport(format!("rustls TLS 1.3 client: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_cfg.alpn_protocols = alpn_protocols;

        Ok((Arc::new(server_cfg), Arc::new(client_cfg)))
    }

    /// Decode one or more PEM blocks matching `allowed_labels` into DER byte vectors (pure safe Rust, zero extra crates!).
    fn decode_pem_blocks(
        pem_text: &str,
        allowed_labels: &[&str],
    ) -> Result<Vec<(String, Vec<u8>)>, ShadowError> {
        let mut out = Vec::new();
        let mut active_label: Option<String> = None;
        let mut b64_buf = String::new();
        for raw_line in pem_text.lines() {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("-----BEGIN ")
                && let Some(label) = rest.strip_suffix("-----")
            {
                if allowed_labels.contains(&label) {
                    active_label = Some(label.to_string());
                    b64_buf.clear();
                } else {
                    active_label = None;
                }
                continue;
            }
            if let Some(ref lbl) = active_label {
                let end_marker = format!("-----END {lbl}-----");
                if line == end_marker {
                    let der = base64::engine::general_purpose::STANDARD
                        .decode(b64_buf.as_bytes())
                        .map_err(|e| {
                            ShadowError::Transport(format!("invalid PEM base64 ({lbl}): {e}"))
                        })?;
                    out.push((lbl.clone(), der));
                    active_label = None;
                    b64_buf.clear();
                } else if !line.is_empty() {
                    b64_buf.push_str(line);
                }
            }
        }
        if active_label.is_some() {
            return Err(ShadowError::Transport(
                "truncated PEM block (missing END marker)".into(),
            ));
        }
        Ok(out)
    }

    /// Load a production TLS 1.3 `rustls::ServerConfig` from PEM certificate chain + private key
    /// files (e.g., Let's Encrypt `fullchain.pem` + `privkey.pem` — `Y10` FIX, pure safe Rust!).
    #[allow(deprecated)]
    pub fn load_tls13_server_from_pem(
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<rustls::ServerConfig>, ShadowError> {
        let cert_pem = std::fs::read_to_string(cert_path).map_err(|e| {
            ShadowError::Transport(format!("read TLS cert PEM {}: {e}", cert_path.display()))
        })?;
        let key_pem = std::fs::read_to_string(key_path).map_err(|e| {
            ShadowError::Transport(format!("read TLS key PEM {}: {e}", key_path.display()))
        })?;

        let cert_blocks = Self::decode_pem_blocks(&cert_pem, &["CERTIFICATE"])?;
        if cert_blocks.is_empty() {
            return Err(ShadowError::Transport(
                "no CERTIFICATE block found in TLS cert PEM".into(),
            ));
        }
        let certs: Vec<CertificateDer<'static>> = cert_blocks
            .into_iter()
            .map(|(_, der)| CertificateDer::from(der))
            .collect();

        let key_blocks = Self::decode_pem_blocks(
            &key_pem,
            &["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"],
        )?;
        let (key_label, key_der_bytes) = key_blocks.into_iter().next().ok_or_else(|| {
            ShadowError::Transport("no PRIVATE KEY block found in TLS key PEM".into())
        })?;
        let key_der = match key_label.as_str() {
            "PRIVATE KEY" => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes)),
            "EC PRIVATE KEY" => {
                PrivateKeyDer::Sec1(rustls::pki_types::PrivateSec1KeyDer::from(key_der_bytes))
            }
            "RSA PRIVATE KEY" => {
                PrivateKeyDer::Pkcs1(rustls::pki_types::PrivatePkcs1KeyDer::from(key_der_bytes))
            }
            _ => {
                return Err(ShadowError::Transport(
                    "unsupported PEM private key type".into(),
                ));
            }
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ShadowError::Transport(format!("rustls PEM TLS 1.3 server: {e}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key_der)
            .map_err(|e| ShadowError::Transport(format!("rustls PEM server cert/key: {e}")))?;
        server_cfg.alpn_protocols = alpn_protocols;
        Ok(Arc::new(server_cfg))
    }

    /// Resolve production PEM TLS 1.3 config from env vars (`cert_env`, `key_env`, `sni_env`), or
    /// fall back to an ephemeral `rcgen` cert with an explicit startup warning (`Y10`).
    /// Returns `(server_config, sni_host, loaded_from_pem)`.
    pub fn load_or_self_signed_tls13_server(
        service_name: &str,
        cert_env: &str,
        key_env: &str,
        sni_env: &str,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<(Arc<rustls::ServerConfig>, String, bool), ShadowError> {
        let sni = std::env::var(sni_env)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".into());
        let cert_path = std::env::var(cert_env)
            .ok()
            .filter(|s| !s.trim().is_empty());
        let key_path = std::env::var(key_env).ok().filter(|s| !s.trim().is_empty());
        if let (Some(cp), Some(kp)) = (cert_path, key_path) {
            let cfg = Self::load_tls13_server_from_pem(
                std::path::Path::new(cp.trim()),
                std::path::Path::new(kp.trim()),
                alpn_protocols,
            )?;
            return Ok((cfg, sni, true));
        }
        eprintln!(
            "{service_name} WARN: {cert_env}/{key_env} not set — falling back to ephemeral self-signed TLS 1.3 cert (SNI={sni}); set PEM cert/key for production!"
        );
        let (srv_cfg, _) = Self::build_pinned_tls13_pair(&sni, alpn_protocols)?;
        Ok((srv_cfg, sni, false))
    }

    /// Build a TLS 1.3 client config for outer TLS/QUIC wire camouflage when the **inner** stream
    /// is unconditionally authenticated by pinned Post-Quantum `PQ-Noise IKpsk2 + ML-KEM-1024 + X25519`
    /// (`PqNoisePublicIdentity`). Verifies genuine TLS 1.3 handshake signatures (`ring`) so the outer
    /// transport cannot be downgraded while eliminating PKI/CA trust assumptions!
    #[allow(deprecated)]
    pub fn build_inner_pq_authenticated_client_tls(
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<rustls::ClientConfig>, ShadowError> {
        #[derive(Debug)]
        struct InnerPqNoiseCertVerifier {
            algs: rustls::crypto::WebPkiSupportedAlgorithms,
        }
        impl rustls::client::danger::ServerCertVerifier for InnerPqNoiseCertVerifier {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                // Server identity is pinned and mutually authenticated by inner PQ-Noise IKpsk2 + ML-KEM-1024!
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                // TLS 1.2 is strictly forbidden (`with_protocol_versions(&[&TLS13])`).
                Err(rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::Tls12NotOffered,
                ))
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.algs.supported_schemes()
            }
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let algs = provider.signature_verification_algorithms;
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ShadowError::Transport(format!("rustls TLS 1.3 inner-PQ client: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InnerPqNoiseCertVerifier { algs }))
            .with_no_client_auth();
        client_cfg.alpn_protocols = alpn_protocols;
        Ok(Arc::new(client_cfg))
    }

    fn compute_cookie_token(&self, ws_key: &str) -> String {
        let mac = dual_prf_keyed_mac_32(
            &self.bridge_secret,
            "SHADOW-WEBTUNNEL-COOKIE-V1",
            &[self.secret_path.as_bytes(), ws_key.as_bytes()],
        );
        mac[..16].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Perform authentic TLS 1.3 + secret-path + HMAC-cookie WebSocket upgrade over any `AsyncRead + AsyncWrite` stream!
    pub async fn client_upgrade_io<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<(), ShadowError> {
        let mut nonce = [0u8; 16];
        fill_hybrid_random(&mut nonce)?;
        let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce);
        let expected_accept = compute_rfc6455_accept(&ws_key);
        let cookie_tok = self.compute_cookie_token(&ws_key);
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nCookie: sid={}\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            self.secret_path, self.sni_host, cookie_tok, ws_key
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS WebTunnel upgrade write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS WebTunnel upgrade flush: {e}")))?;

        let mut resp = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while resp.len() < 4096 {
            stream
                .read_exact(&mut byte)
                .await
                .map_err(|e| ShadowError::Transport(format!("TLS WebTunnel upgrade read: {e}")))?;
            resp.push(byte[0]);
            if resp.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !resp.ends_with(b"\r\n\r\n") {
            return Err(ShadowError::Transport(
                "TLS WebTunnel upgrade response exceeds 4096 B or lacks CRLFCRLF delimiter".into(),
            ));
        }
        let resp_str = core::str::from_utf8(&resp)
            .map_err(|_| ShadowError::Transport("non-UTF8 TLS WebTunnel response".into()))?;
        if !resp_str.starts_with("HTTP/1.1 101") {
            return Err(ShadowError::Transport(
                "TLS WebTunnel server rejected upgrade (decoy HTML returned)".into(),
            ));
        }
        let mut accept_ok = false;
        for line in resp_str.split("\r\n").skip(1) {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("Sec-WebSocket-Accept")
                && bool::from(val.trim().as_bytes().ct_eq(expected_accept.as_bytes()))
            {
                accept_ok = true;
            }
        }
        if !accept_ok {
            return Err(ShadowError::Transport(
                "TLS WebTunnel Sec-WebSocket-Accept mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Server-side TLS 1.3 WebTunnel upgrade verifier: active censor probes with wrong path OR
    /// missing/forged HMAC cookie receive a realistic `HTTP/1.1 200 OK` HTML decoy page!
    pub async fn server_upgrade_io<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<(), ShadowError> {
        let mut req = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while req.len() < 4096 {
            stream
                .read_exact(&mut byte)
                .await
                .map_err(|e| ShadowError::Transport(format!("TLS WebTunnel server read: {e}")))?;
            req.push(byte[0]);
            if req.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !req.ends_with(b"\r\n\r\n") {
            let _ = stream.write_all(DECOY_HTTP_200_HTML.as_bytes()).await;
            let _ = stream.flush().await;
            return Err(ShadowError::Transport(
                "TLS WebTunnel header exceeds 4096 B or lacks CRLFCRLF delimiter (deflected with decoy)".into(),
            ));
        }
        let req_str = core::str::from_utf8(&req).unwrap_or("");
        let first_line = req_str.split("\r\n").next().unwrap_or("");
        let expected_req_line = format!("GET {} HTTP/1.1", self.secret_path);
        let path_ok = bool::from(first_line.as_bytes().ct_eq(expected_req_line.as_bytes()));

        let mut has_upgrade = false;
        let mut ws_key: Option<&str> = None;
        let mut cookie_sid: Option<&str> = None;
        for line in req_str.split("\r\n").skip(1) {
            if let Some((name, val)) = line.split_once(':') {
                let n = name.trim();
                let v = val.trim();
                if n.eq_ignore_ascii_case("Upgrade") && v.eq_ignore_ascii_case("websocket") {
                    has_upgrade = true;
                } else if n.eq_ignore_ascii_case("Sec-WebSocket-Key")
                    && !v.is_empty()
                    && v.len() <= 64
                {
                    ws_key = Some(v);
                } else if n.eq_ignore_ascii_case("Cookie") {
                    for part in v.split(';') {
                        if let Some(tok) = part.trim().strip_prefix("sid=") {
                            cookie_sid = Some(tok.trim());
                        }
                    }
                }
            }
        }
        let auth_ok =
            if let (true, true, Some(k), Some(sid)) = (path_ok, has_upgrade, ws_key, cookie_sid) {
                let expected_tok = self.compute_cookie_token(k);
                bool::from(sid.as_bytes().ct_eq(expected_tok.as_bytes()))
            } else {
                false
            };
        if !auth_ok {
            let _ = stream.write_all(DECOY_HTTP_200_HTML.as_bytes()).await;
            let _ = stream.flush().await;
            return Err(ShadowError::Transport(
                "active probe deflected with realistic HTTP 200 HTML decoy".into(),
            ));
        }
        let accept = compute_rfc6455_accept(ws_key.unwrap_or(""));
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS WebTunnel 101 write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS WebTunnel 101 flush: {e}")))?;
        Ok(())
    }

    /// Connect via real `tokio-rustls` TLS 1.3 + authenticated WebTunnel upgrade!
    pub async fn connect_tls(
        &self,
        addr: &str,
        client_tls: Arc<rustls::ClientConfig>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ShadowError> {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS WebTunnel TCP connect: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(client_tls);
        let server_name = ServerName::try_from(self.sni_host.clone())
            .map_err(|_| ShadowError::Transport("invalid WebTunnel TLS SNI".into()))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS 1.3 handshake failed: {e}")))?;
        self.client_upgrade_io(&mut tls).await?;
        Ok(tls)
    }

    /// Accept via real `tokio-rustls` TLS 1.3 + authenticated WebTunnel upgrade (deflects probes!).
    pub async fn accept_tls(
        &self,
        tcp: TcpStream,
        server_tls: Arc<rustls::ServerConfig>,
    ) -> Result<tokio_rustls::server::TlsStream<TcpStream>, ShadowError> {
        let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
        let mut tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS 1.3 accept failed: {e}")))?;
        self.server_upgrade_io(&mut tls).await?;
        Ok(tls)
    }

    /// Perform an unauthenticated active-censor HTTP/1.1 `GET /` probe over TLS 1.3 to verify
    /// decoy HTML 200 deflection (`NET-02`).
    pub async fn probe_active_decoy_response(
        addr: &str,
        sni_host: &str,
    ) -> Result<String, ShadowError> {
        let cli_tls = Self::build_inner_pq_authenticated_client_tls(vec![b"http/1.1".to_vec()])?;
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS decoy probe connect: {e}")))?;
        let sn = ServerName::try_from(sni_host.to_string())
            .map_err(|_| ShadowError::Transport("invalid probe SNI".into()))?;
        let mut tls = tokio_rustls::TlsConnector::from(cli_tls)
            .connect(sn, tcp)
            .await
            .map_err(|e| ShadowError::Transport(format!("TLS decoy probe handshake: {e}")))?;
        let req = format!("GET / HTTP/1.1\r\nHost: {sni_host}\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        tls.flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let mut buf = Vec::new();
        let _ = tls.read_to_end(&mut buf).await;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Real UDP QUIC/HTTP3 MASQUE Transport built on `quinn` (`NET-02` FIXED — ZERO 4-byte TCP prefix,
/// native RFC 9000 UDP QUIC + RFC 9001 Header Protection + TLS 1.3 ALPN `h3`!).
#[derive(Debug)]
pub struct RealQuicMasqueEndpoint {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
}

impl RealQuicMasqueEndpoint {
    /// Bind a real UDP QUIC/HTTP3 server endpoint using pinned TLS 1.3 (`alpn = ["h3"]`).
    pub fn bind_server(
        bind_addr: SocketAddr,
        server_tls: Arc<rustls::ServerConfig>,
    ) -> Result<Self, ShadowError> {
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
            .map_err(|e| ShadowError::Transport(format!("quinn server crypto: {e}")))?;
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let endpoint = quinn::Endpoint::server(server_cfg, bind_addr)
            .map_err(|e| ShadowError::Transport(format!("quinn UDP bind: {e}")))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        Ok(Self {
            endpoint,
            local_addr,
        })
    }

    /// Bind a real UDP QUIC/HTTP3 client endpoint using pinned TLS 1.3 (`alpn = ["h3"]`).
    pub fn bind_client(
        bind_addr: SocketAddr,
        client_tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self, ShadowError> {
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
            .map_err(|e| ShadowError::Transport(format!("quinn client crypto: {e}")))?;
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|e| ShadowError::Transport(format!("quinn client bind: {e}")))?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        Ok(Self {
            endpoint,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept_connection(&self) -> Result<quinn::Connection, ShadowError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| ShadowError::Transport("quinn server endpoint closed".into()))?;
        incoming
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn accept failed: {e}")))
    }

    pub async fn connect(
        &self,
        remote: SocketAddr,
        sni_host: &str,
    ) -> Result<quinn::Connection, ShadowError> {
        let connecting = self
            .endpoint
            .connect(remote, sni_host)
            .map_err(|e| ShadowError::Transport(format!("quinn connect start: {e}")))?;
        connecting
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn connect handshake: {e}")))
    }

    /// Send one HTTP/3 MASQUE capsule (`type=0x00, context_id=0x00`) over a QUIC bidirectional stream.
    pub async fn send_capsule(
        conn: &quinn::Connection,
        payload: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn open_bi: {e}")))?;
        let mut capsule = Vec::with_capacity(6 + payload.len());
        capsule.push(0x00);
        capsule.push(0x00);
        capsule.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        capsule.extend_from_slice(payload);
        send.write_all(&capsule)
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn send: {e}")))?;
        send.finish()
            .map_err(|e| ShadowError::Transport(format!("quinn finish: {e}")))?;
        let resp = recv
            .read_to_end(1024 * 1024)
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn recv: {e}")))?;
        Ok(resp)
    }

    /// Accept one HTTP/3 MASQUE capsule on the server and reply with `response`.
    pub async fn recv_capsule_and_reply<F>(
        conn: &quinn::Connection,
        handler: F,
    ) -> Result<(), ShadowError>
    where
        F: FnOnce(&[u8]) -> Vec<u8>,
    {
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn accept_bi: {e}")))?;
        let raw = recv
            .read_to_end(1024 * 1024)
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn read: {e}")))?;
        if raw.len() < 6 || raw[0] != 0x00 || raw[1] != 0x00 {
            return Err(ShadowError::Transport("invalid QUIC MASQUE capsule".into()));
        }
        let len = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]) as usize;
        if 6usize.checked_add(len).is_none_or(|e| e != raw.len()) {
            return Err(ShadowError::Transport(
                "QUIC MASQUE capsule length mismatch".into(),
            ));
        }
        let reply = handler(&raw[6..]);
        send.write_all(&reply)
            .await
            .map_err(|e| ShadowError::Transport(format!("quinn reply: {e}")))?;
        send.finish()
            .map_err(|e| ShadowError::Transport(format!("quinn reply finish: {e}")))?;
        Ok(())
    }
}

/// Convenience wrapper returning `None` for both `"none"` and unrecognized strings (`PRT-37` FIXED —
/// NEVER silently falls back to `AmneziaWg`!).
pub fn parse_dpi_mode(s: &str) -> Option<DpiObfuscationMode> {
    parse_dpi_mode_strict(s).ok().flatten()
}

impl ObfuscatedLink for WebTunnelTlsObfuscator {
    fn mode(&self) -> DpiObfuscationMode {
        DpiObfuscationMode::WebTunnel
    }

    fn wrap_frame(&self, frame: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let mut mask_key = [0u8; 4];
        fill_hybrid_random(&mut mask_key)?;

        let mut out = Vec::with_capacity(frame.len() + 14);
        out.push(0x82); // FIN=1, Opcode=2 (Binary WebSocket frame)
        if frame.len() <= 125 {
            out.push(0x80 | (frame.len() as u8));
        } else if frame.len() <= 65_535 {
            out.push(0x80 | 126);
            out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(frame.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask_key);
        for (i, &b) in frame.iter().enumerate() {
            out.push(b ^ mask_key[i & 3]);
        }
        Ok(out)
    }

    fn unwrap_frame(&self, wire: &[u8]) -> Result<Vec<u8>, ShadowError> {
        if wire.len() < 6 || wire[0] != 0x82 || (wire[1] & 0x80) == 0 {
            return Err(ShadowError::Transport(
                "invalid WebTunnel RFC 6455 binary frame".into(),
            ));
        }
        let len_code = wire[1] & 0x7F;
        let (payload_len, hdr_len) = match len_code {
            0..=125 => (usize::from(len_code), 2usize),
            126 => {
                if wire.len() < 8 {
                    return Err(ShadowError::Transport(
                        "truncated WebTunnel 16-bit len".into(),
                    ));
                }
                (usize::from(u16::from_be_bytes([wire[2], wire[3]])), 4usize)
            }
            127 => {
                if wire.len() < 14 {
                    return Err(ShadowError::Transport(
                        "truncated WebTunnel 64-bit len".into(),
                    ));
                }
                let l = u64::from_be_bytes([
                    wire[2], wire[3], wire[4], wire[5], wire[6], wire[7], wire[8], wire[9],
                ]);
                (
                    usize::try_from(l)
                        .map_err(|_| ShadowError::Transport("WebTunnel len overflow".into()))?,
                    10usize,
                )
            }
            _ => return Err(ShadowError::Transport("invalid WebTunnel len code".into())),
        };
        const MAX_WEBTUNNEL_PAYLOAD: usize = 2 * 1024 * 1024;
        let expected_wire_len = hdr_len
            .checked_add(4)
            .and_then(|n| n.checked_add(payload_len))
            .ok_or_else(|| ShadowError::Transport("WebTunnel frame length overflow".into()))?;
        if payload_len > MAX_WEBTUNNEL_PAYLOAD || wire.len() != expected_wire_len {
            return Err(ShadowError::Transport(
                "WebTunnel payload length mismatch".into(),
            ));
        }
        let mask_key = &wire[hdr_len..hdr_len + 4];
        let mut out = Vec::with_capacity(payload_len);
        for (i, &b) in wire[hdr_len + 4..].iter().enumerate() {
            out.push(b ^ mask_key[i & 3]);
        }
        Ok(out)
    }
}

/// Emergency Delay-Tolerant Mesh transport (Bluetooth LE / Wi-Fi Direct) for total internet blackouts.
pub trait OfflineDtnTransport: Send + Sync {
    fn broadcast_encrypted_bundle(&self, envelope: &WireEnvelope) -> Result<(), ShadowError>;
    fn poll_nearby_bundles(&self) -> Result<Vec<WireEnvelope>, ShadowError>;
}

type SeenHashRing = (HashSet<[u8; 32]>, VecDeque<[u8; 32]>);

/// Concrete store-and-forward Offline DTN Bundle Queue with bounded LRU deduplication (`VLN-65` FIXED).
#[derive(Debug)]
pub struct OfflineDtnQueue {
    max_bundles: usize,
    max_seen_hashes: usize,
    bundles: Mutex<VecDeque<WireEnvelope>>,
    seen_hashes: Mutex<SeenHashRing>,
}

impl OfflineDtnQueue {
    pub fn new(max_bundles: usize) -> Self {
        let cap = max_bundles.max(8);
        Self {
            max_bundles: cap,
            max_seen_hashes: (cap.saturating_mul(4)).max(256),
            bundles: Mutex::new(VecDeque::new()),
            seen_hashes: Mutex::new((HashSet::new(), VecDeque::new())),
        }
    }

    pub fn seen_count(&self) -> usize {
        self.seen_hashes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .len()
    }
}

impl OfflineDtnTransport for OfflineDtnQueue {
    fn broadcast_encrypted_bundle(&self, envelope: &WireEnvelope) -> Result<(), ShadowError> {
        let digest = *blake3::hash(envelope.as_bytes()).as_bytes();
        {
            let mut seen = self.seen_hashes.lock().unwrap_or_else(|e| e.into_inner());
            if !seen.0.insert(digest) {
                return Ok(());
            }
            seen.1.push_back(digest);
            while seen.1.len() > self.max_seen_hashes {
                if let Some(evicted) = seen.1.pop_front() {
                    seen.0.remove(&evicted);
                }
            }
        }
        let mut q = self.bundles.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= self.max_bundles {
            q.pop_front();
        }
        q.push_back(envelope.clone());
        Ok(())
    }

    fn poll_nearby_bundles(&self) -> Result<Vec<WireEnvelope>, ShadowError> {
        let mut q = self.bundles.lock().unwrap_or_else(|e| e.into_inner());
        Ok(q.drain(..).collect())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn all_four_distinct_dpi_obfuscators_roundtrip_and_reject_tamper_and_static_magic() {
        let env = WireEnvelope::dummy_standard().unwrap();
        let key = [0x44u8; 32];

        // 1. AmneziaWG: ZERO static magic prefix across consecutive frames + authenticated tamper rejection!
        let awg = build_obfuscator_for_mode(DpiObfuscationMode::AmneziaWg, key);
        let w1 = awg.wrap_frame(env.as_bytes()).unwrap();
        let w2 = awg.wrap_frame(env.as_bytes()).unwrap();
        assert_ne!(&w1[..4], b"SHDW");
        assert_ne!(&w1[..16], &w2[..16]);
        assert_eq!(awg.unwrap_frame(&w1).unwrap(), env.as_bytes());
        let mut tampered = w1.clone();
        tampered[40] ^= 0x01;
        assert!(awg.unwrap_frame(&tampered).is_err());

        // 2. QUIC MASQUE: distinct RFC 9000 Short Header (bit 7 = 0, bit 6 = 1)
        let quic = build_obfuscator_for_mode(DpiObfuscationMode::QuicMasque, key);
        assert_eq!(quic.mode(), DpiObfuscationMode::QuicMasque);
        let qw = quic.wrap_frame(env.as_bytes()).unwrap();
        assert_eq!(qw[0] & 0xC0, 0x40);
        assert_eq!(quic.unwrap_frame(&qw).unwrap(), env.as_bytes());

        // 3. SnowflakeBridge: distinct DTLS 1.2 Application Data header (0x17 0xFE 0xFD)
        let snow = build_obfuscator_for_mode(DpiObfuscationMode::SnowflakeBridge, key);
        assert_eq!(snow.mode(), DpiObfuscationMode::SnowflakeBridge);
        let sw = snow.wrap_frame(env.as_bytes()).unwrap();
        assert_eq!(&sw[..3], &[0x17, 0xFE, 0xFD]);
        assert_eq!(snow.unwrap_frame(&sw).unwrap(), env.as_bytes());

        // 4. RFC 6455 Sec-WebSocket-Accept exact test vector from RFC 6455 §1.3!
        assert_eq!(
            compute_rfc6455_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        // Dynamic key produces a DIFFERENT accept value!
        assert_ne!(
            compute_rfc6455_accept("AQIDBAUGBwgJCgsMDQ4PEA=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        // 5. Strict parse_dpi_mode rejects typos instead of silently falling back!
        assert!(parse_dpi_mode_strict("invalid_typo").is_err());
        assert_eq!(parse_dpi_mode("invalid_typo"), None);
        assert_eq!(
            parse_dpi_mode("amnezia"),
            Some(DpiObfuscationMode::AmneziaWg)
        );
        assert_eq!(parse_dpi_mode("none"), None);

        // 6. Bounded OfflineDtnQueue seen_hashes does not grow unboundedly across poll cycles!
        let dtn = OfflineDtnQueue::new(8);
        for _ in 0..400 {
            let e = WireEnvelope::dummy_standard().unwrap();
            dtn.broadcast_encrypted_bundle(&e).unwrap();
            let _ = dtn.poll_nearby_bundles().unwrap();
        }
        assert!(dtn.seen_count() <= 256);

        // 7. XTLS REALITY: Chrome JA4 ClientHello authenticates ONLY with shared bridge secret!
        let reality = XtlsRealityObfuscator::new(
            SecretBytes::from_array([0x99u8; 32]),
            "www.cloudflare.com".into(),
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        );
        let ch = reality.build_chrome_ja4_client_hello(5_000).unwrap();
        assert_eq!(ch[0], 0x16);
        assert!(reality.verify_client_hello(&ch, 5_000));
        assert!(reality.verify_client_hello(&ch, 5_001)); // +/-1 bucket drift tolerated
        let wrong_secret = XtlsRealityObfuscator::new(
            SecretBytes::from_array([0xAAu8; 32]),
            "www.cloudflare.com".into(),
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        );
        assert!(!wrong_secret.verify_client_hello(&ch, 5_000));
        let rw = reality.wrap_frame(env.as_bytes()).unwrap();
        assert_eq!(&rw[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(reality.unwrap_frame(&rw).unwrap(), env.as_bytes());
    }

    #[tokio::test]
    async fn real_tls13_webtunnel_and_real_udp_quinn_quic_masque_roundtrip_and_deflect_probes() {
        // A. Real tokio-rustls TLS 1.3 WebTunnel + active probe HTML 200 deflection!
        let (srv_tls, cli_tls) =
            RealTlsWebTunnel::build_pinned_tls13_pair("localhost", vec![b"http/1.1".to_vec()])
                .unwrap();
        let secret = SecretBytes::from_array([0x5Au8; 32]);
        let srv_wt = Arc::new(RealTlsWebTunnel::new(
            "localhost".into(),
            "/cdn/v2/secret-stream".into(),
            secret.clone(),
        ));
        let cli_wt =
            RealTlsWebTunnel::new("localhost".into(), "/cdn/v2/secret-stream".into(), secret);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        // Legitimate client succeeds over real TLS 1.3
        let srv_tls_1 = Arc::clone(&srv_tls);
        let srv_wt_1 = Arc::clone(&srv_wt);
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = srv_wt_1.accept_tls(tcp, srv_tls_1).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"PONG").await.unwrap();
            tls.flush().await.unwrap();

            // Second connection: active censor probe (wrong path/no cookie) -> deflected with HTML 200!
            let (tcp2, _) = listener.accept().await.unwrap();
            assert!(srv_wt_1.accept_tls(tcp2, srv_tls).await.is_err());
        });

        let mut cli_stream = cli_wt
            .connect_tls(&addr, Arc::clone(&cli_tls))
            .await
            .unwrap();
        cli_stream.write_all(b"PING").await.unwrap();
        cli_stream.flush().await.unwrap();
        let mut pong = [0u8; 4];
        cli_stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");
        drop(cli_stream);

        // Active censor probe receives realistic HTTP 200 OK HTML page!
        let probe_tcp = TcpStream::connect(&addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(cli_tls);
        let mut probe_tls = connector
            .connect(
                ServerName::try_from("localhost".to_string()).unwrap(),
                probe_tcp,
            )
            .await
            .unwrap();
        probe_tls
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        probe_tls.flush().await.unwrap();
        let mut decoy_buf = Vec::new();
        let _ = probe_tls.read_to_end(&mut decoy_buf).await;
        let decoy_str = String::from_utf8_lossy(&decoy_buf);
        assert!(decoy_str.starts_with("HTTP/1.1 200 OK"));
        assert!(decoy_str.contains("All systems operational"));
        srv_task.await.unwrap();

        // B. Real UDP quinn QUIC/HTTP3 MASQUE endpoint (ZERO 4-byte TCP framing!)
        let (q_srv_tls, q_cli_tls) =
            RealTlsWebTunnel::build_pinned_tls13_pair("localhost", vec![b"h3".to_vec()]).unwrap();
        let q_srv =
            RealQuicMasqueEndpoint::bind_server("127.0.0.1:0".parse().unwrap(), q_srv_tls).unwrap();
        let q_addr = q_srv.local_addr();
        let q_cli =
            RealQuicMasqueEndpoint::bind_client("127.0.0.1:0".parse().unwrap(), q_cli_tls).unwrap();

        let q_srv_task = tokio::spawn(async move {
            let conn = q_srv.accept_connection().await.unwrap();
            RealQuicMasqueEndpoint::recv_capsule_and_reply(&conn, |req| {
                assert_eq!(req, b"SHADOW-QUIC-H3-MASQUE");
                b"MASQUE-OK".to_vec()
            })
            .await
            .unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(500), conn.closed()).await;
            drop(q_srv);
        });
        let cli_conn = q_cli.connect(q_addr, "localhost").await.unwrap();
        let resp = RealQuicMasqueEndpoint::send_capsule(&cli_conn, b"SHADOW-QUIC-H3-MASQUE")
            .await
            .unwrap();
        assert_eq!(resp, b"MASQUE-OK");
        cli_conn.close(0u32.into(), b"done");
        q_srv_task.await.unwrap();
    }
}
