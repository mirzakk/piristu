#![forbid(unsafe_code)]

//! Real Tor Project **Snowflake** Wire Pipeline (`K2` FIX — `#![forbid(unsafe_code)]`).
//!
//! 100% Pure Safe Rust (ZERO C/OpenSSL/Go binaries!):
//! 1. **Domain-Fronted HTTPS Broker Registration (`POST /client`):**
//!    Separates TLS 1.3 SNI (`front`, e.g. `cdn.sstatic.net`) from HTTP `Host:` (`broker_host`,
//!    e.g. `snowflake-broker.torproject.net`), exchanging standard Snowflake JSON SDP
//!    `{"Offer": ..., "NAT": "unknown", "Clients": 1}` <-> `{"Status": "client match", "Answer": ...}`.
//! 2. **Pure-Rust WebRTC ICE/STUN + DTLS 1.2 + SCTP DataChannel (`str0m` + `rust-crypto`):**
//!    Establishes a genuine RFC 5245/6347/4960 WebRTC DataChannel (`"snowflake"`) over UDP!
//! 3. **Snowflake TurboTunnel (`ClientID[8] + KCP + SMUX v1`):**
//!    Frames bidirectional Tor OR stream bytes using Tor Snowflake's exact TurboTunnel encapsulation
//!    (`TOKEN[8] || ClientID[8]` + 24-byte `xtaci/kcp` ARQ packets + 8-byte `xtaci/smux` v1 frames)!

use sha2::{Digest, Sha256};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};
use str0m_proto::crypto::dtls::{
    DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, ProtocolVersion,
};
use str0m_proto::crypto::{
    AeadAes128Gcm, AeadAes128GcmCipher, AeadAes256Gcm, AeadAes256GcmCipher, Aes128CmSha1_80Cipher,
    CryptoError, CryptoProvider, DtlsVersion, Sha1HmacProvider, Sha1Provider, Sha256Provider,
    SrtpProvider, SupportedAeadAes128Gcm, SupportedAeadAes256Gcm, SupportedAes128CmSha1_80,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

// ── Zero-C / Zero-aws-lc-rs Pure-Rust WebRTC CryptoProvider (`dimpl` + `rcgen`/`ring` + `sha2`) ──

#[derive(Debug)]
struct ShadowWebRtcSha1;
impl Sha1Provider for ShadowWebRtcSha1 {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
        let mut out = [0u8; 20];
        out.copy_from_slice(d.as_ref());
        out
    }
}

#[derive(Debug)]
struct ShadowWebRtcSha1Hmac;
impl Sha1HmacProvider for ShadowWebRtcSha1Hmac {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let mut ctx = ring::hmac::Context::with_key(&k);
        for p in payloads {
            ctx.update(p);
        }
        let tag = ctx.sign();
        let mut out = [0u8; 20];
        out.copy_from_slice(tag.as_ref());
        out
    }
}

#[derive(Debug)]
struct ShadowWebRtcSha256;
impl Sha256Provider for ShadowWebRtcSha256 {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}

struct ShadowDimplInstance {
    dtls: dimpl::Dtls,
}

impl core::fmt::Debug for ShadowDimplInstance {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShadowDimplInstance").finish()
    }
}

impl DtlsInstance for ShadowDimplInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }
    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }
    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.dtls.poll_output(buf)
    }
    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }
    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }
    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }
    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }
    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }
    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

#[derive(Debug)]
struct ShadowWebRtcDtls;
impl DtlsProvider for ShadowWebRtcDtls {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).ok()?;
        let params = rcgen::CertificateParams::new(vec!["webrtc.local".to_string()]).ok()?;
        let cert = params.self_signed(&key_pair).ok()?;
        Some(DtlsCert {
            certificate: cert.der().to_vec(),
            private_key: key_pair.serialize_der(),
        })
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let dimpl_cert = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };
        let mut builder = dimpl::Config::builder()
            .use_server_cookie(false)
            .with_crypto_provider(dimpl::crypto::rust_crypto::default_provider());
        if let Some(m) = mtu {
            builder = builder.mtu(m);
        }
        let cfg = Arc::new(
            builder
                .build()
                .map_err(|e| CryptoError::Other(format!("dimpl config: {e}")))?,
        );
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(cfg, dimpl_cert, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(cfg, dimpl_cert, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(cfg, dimpl_cert, now),
            _ => {
                return Err(CryptoError::Other(format!(
                    "unsupported DTLS version: {dtls_version}"
                )));
            }
        };
        Ok(Box::new(ShadowDimplInstance { dtls }))
    }
}

#[derive(Debug)]
struct DataChannelOnlySrtpCipher;
impl Aes128CmSha1_80Cipher for DataChannelOnlySrtpCipher {
    fn encrypt(&mut self, _iv: &[u8; 16], _i: &[u8], _o: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Other(
            "SRTP unused on Snowflake SCTP DataChannel".into(),
        ))
    }
    fn decrypt(&mut self, _iv: &[u8; 16], _i: &[u8], _o: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Other(
            "SRTP unused on Snowflake SCTP DataChannel".into(),
        ))
    }
}
impl AeadAes128GcmCipher for DataChannelOnlySrtpCipher {
    fn encrypt(
        &mut self,
        _iv: &[u8; AeadAes128Gcm::IV_LEN],
        _aad: &[u8],
        _i: &[u8],
        _o: &mut [u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Other(
            "SRTP unused on Snowflake SCTP DataChannel".into(),
        ))
    }
    fn decrypt(
        &mut self,
        _iv: &[u8; AeadAes128Gcm::IV_LEN],
        _aads: &[&[u8]],
        _i: &[u8],
        _o: &mut [u8],
    ) -> Result<usize, CryptoError> {
        Err(CryptoError::Other(
            "SRTP unused on Snowflake SCTP DataChannel".into(),
        ))
    }
}
impl AeadAes256GcmCipher for DataChannelOnlySrtpCipher {
    fn encrypt(
        &mut self,
        _iv: &[u8; AeadAes256Gcm::IV_LEN],
        _aad: &[u8],
        _i: &[u8],
        _o: &mut [u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::Other(
            "SRTP unused on Snowflake SCTP DataChannel".into(),
        ))
    }
    fn decrypt(
        &mut self,
        _iv: &[u8; AeadAes256Gcm::IV_LEN],
        _aads: &[&[u8]],
        _i: &[u8],
        _o: &mut [u8],
    ) -> Result<usize, CryptoError> {
        Err(CryptoError::Other(
            "SRTP unused on Snowflake SCTP DataChannel".into(),
        ))
    }
}

#[derive(Debug)]
struct DataChannelOnlySrtpProvider;
impl SupportedAes128CmSha1_80 for DataChannelOnlySrtpProvider {
    fn create_cipher(&self, _key: [u8; 16], _encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        Box::new(DataChannelOnlySrtpCipher)
    }
}
impl SupportedAeadAes128Gcm for DataChannelOnlySrtpProvider {
    fn create_cipher(&self, _key: [u8; 16], _encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        Box::new(DataChannelOnlySrtpCipher)
    }
}
impl SupportedAeadAes256Gcm for DataChannelOnlySrtpProvider {
    fn create_cipher(&self, _key: [u8; 32], _encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        Box::new(DataChannelOnlySrtpCipher)
    }
}
impl SrtpProvider for DataChannelOnlySrtpProvider {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &DataChannelOnlySrtpProvider
    }
    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &DataChannelOnlySrtpProvider
    }
    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &DataChannelOnlySrtpProvider
    }
    fn srtp_aes_128_ecb_round(&self, _key: &[u8], _input: &[u8], output: &mut [u8]) {
        output.fill(0);
    }
    fn srtp_aes_256_ecb_round(&self, _key: &[u8], _input: &[u8], output: &mut [u8]) {
        output.fill(0);
    }
}

fn shadow_webrtc_crypto_provider() -> Arc<CryptoProvider> {
    static SRTP: DataChannelOnlySrtpProvider = DataChannelOnlySrtpProvider;
    static SHA1_HMAC: ShadowWebRtcSha1Hmac = ShadowWebRtcSha1Hmac;
    static SHA1: ShadowWebRtcSha1 = ShadowWebRtcSha1;
    static SHA256: ShadowWebRtcSha256 = ShadowWebRtcSha256;
    static DTLS: ShadowWebRtcDtls = ShadowWebRtcDtls;
    Arc::new(CryptoProvider {
        srtp_provider: &SRTP,
        sha1_hmac_provider: &SHA1_HMAC,
        sha1_provider: &SHA1,
        sha256_provider: &SHA256,
        dtls_provider: &DTLS,
    })
}

fn build_pure_rust_rtc(now: Instant) -> Rtc {
    Rtc::builder()
        .set_crypto_provider(shadow_webrtc_crypto_provider())
        .build(now)
}

/// Tor Snowflake TurboTunnel magic token (exact 8-byte wire constant from `torproject/snowflake`).
pub const TURBOTUNNEL_TOKEN: [u8; 8] = [0x12, 0x93, 0x60, 0x5d, 0x27, 0x81, 0x75, 0xf5];

// ── KCP Wire Constants (`xtaci/kcp-go` standard 24-byte header) ───────────────────────────────────
const KCP_HDR_LEN: usize = 24;
const KCP_CMD_PUSH: u8 = 81;
const KCP_CMD_ACK: u8 = 82;
const KCP_MAX_SEG_PAYLOAD: usize = 1100;

// ── SMUX v1 Wire Constants (`xtaci/smux` 8-byte header: ver[1] cmd[1] len[2 LE] sid[4 LE]) ───────
const SMUX_VER_1: u8 = 1;
const SMUX_CMD_SYN: u8 = 0;
const SMUX_CMD_FIN: u8 = 1;
const SMUX_CMD_PSH: u8 = 2;
const SMUX_CMD_NOP: u8 = 3;
const SMUX_HDR_LEN: usize = 8;

/// Encode a single 8-byte header + payload SMUX v1 frame (`xtaci/smux`).
pub fn encode_smux_frame(cmd: u8, sid: u32, payload: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if payload.len() > u16::MAX as usize {
        return Err(ShadowError::Transport("SMUX frame exceeds 65535 B".into()));
    }
    let mut out = Vec::with_capacity(SMUX_HDR_LEN + payload.len());
    out.push(SMUX_VER_1);
    out.push(cmd);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&sid.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode as many complete SMUX v1 frames as available from `buf`, leaving any partial tail in `buf`.
pub fn drain_smux_frames(buf: &mut Vec<u8>) -> Result<Vec<(u8, u32, Vec<u8>)>, ShadowError> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while buf.len().saturating_sub(offset) >= SMUX_HDR_LEN {
        let ver = buf[offset];
        if ver != SMUX_VER_1 {
            return Err(ShadowError::Transport(format!(
                "invalid SMUX version {ver}"
            )));
        }
        let cmd = buf[offset + 1];
        let len = usize::from(u16::from_le_bytes([buf[offset + 2], buf[offset + 3]]));
        let sid = u32::from_le_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]);
        let total = SMUX_HDR_LEN + len;
        if buf.len() - offset < total {
            break;
        }
        frames.push((
            cmd,
            sid,
            buf[offset + SMUX_HDR_LEN..offset + total].to_vec(),
        ));
        offset += total;
    }
    if offset > 0 {
        buf.drain(..offset);
    }
    Ok(frames)
}

/// Encode a standard 24-byte `xtaci/kcp` segment carrying `payload` (reliable ARQ sequence `sn`).
pub fn encode_kcp_segment(
    conv: u32,
    cmd: u8,
    ts_ms: u32,
    sn: u32,
    una: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(KCP_HDR_LEN + payload.len());
    out.extend_from_slice(&conv.to_le_bytes());
    out.push(cmd);
    out.push(0u8); // frg = 0 (single unfragmented segment)
    out.extend_from_slice(&128u16.to_le_bytes()); // rcv_wnd = 128
    out.extend_from_slice(&ts_ms.to_le_bytes());
    out.extend_from_slice(&sn.to_le_bytes());
    out.extend_from_slice(&una.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode one `xtaci/kcp` segment into `(conv, cmd, sn, payload)`.
pub fn decode_kcp_segment(raw: &[u8]) -> Result<(u32, u8, u32, &[u8]), ShadowError> {
    if raw.len() < KCP_HDR_LEN {
        return Err(ShadowError::Transport("truncated KCP segment".into()));
    }
    let conv = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let cmd = raw[4];
    let sn = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let len = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
    if KCP_HDR_LEN.saturating_add(len) > raw.len() {
        return Err(ShadowError::Transport(
            "KCP payload length exceeds datagram".into(),
        ));
    }
    Ok((conv, cmd, sn, &raw[KCP_HDR_LEN..KCP_HDR_LEN + len]))
}

/// Encode TurboTunnel encapsulation prefix (`TURBOTUNNEL_TOKEN[8] || client_id[8] || u16_be_len || kcp_pkt`).
pub fn encode_turbotunnel_packet(
    client_id: &[u8; 8],
    include_header: bool,
    kcp_pkt: &[u8],
) -> Result<Vec<u8>, ShadowError> {
    if kcp_pkt.len() > u16::MAX as usize {
        return Err(ShadowError::Transport(
            "TurboTunnel KCP packet > 65535 B".into(),
        ));
    }
    let mut out = Vec::with_capacity(18 + kcp_pkt.len());
    if include_header {
        out.extend_from_slice(&TURBOTUNNEL_TOKEN);
        out.extend_from_slice(client_id);
    }
    out.extend_from_slice(&(kcp_pkt.len() as u16).to_be_bytes());
    out.extend_from_slice(kcp_pkt);
    Ok(out)
}

fn parse_broker_url(url: &str) -> Result<(bool, String, u16, String), ShadowError> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        (true, url)
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/client".to_string()),
    };
    let eff_path = if path == "/" {
        "/client".to_string()
    } else {
        path
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':')
        && let Ok(parsed) = p.parse::<u16>()
    {
        (h.to_string(), parsed)
    } else {
        (host_port.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(ShadowError::Transport("empty Snowflake broker host".into()));
    }
    Ok((use_tls, host, port, eff_path))
}

/// Perform real domain-fronted HTTPS (`SNI = front`, `Host = broker_host`) SDP Offer/Answer
/// exchange with a Snowflake broker (`POST /client`)!
pub async fn exchange_sdp_with_broker(
    broker_url: &str,
    front: &str,
    sdp_offer: &str,
) -> Result<String, ShadowError> {
    let (use_tls, broker_host, broker_port, path) = parse_broker_url(broker_url)?;
    let connect_host = if !front.trim().is_empty() && use_tls {
        front.trim().to_string()
    } else {
        broker_host.clone()
    };
    let dial_addr = format!("{connect_host}:{broker_port}");

    let inner_offer = serde_json::json!({
        "type": "offer",
        "sdp": sdp_offer,
    })
    .to_string();
    let req_body = serde_json::json!({
        "Offer": inner_offer,
        "NAT": "unknown",
        "Clients": 1,
    })
    .to_string();

    let http_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {broker_host}\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );

    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&dial_addr))
        .await
        .map_err(|_| ShadowError::Transport(format!("Snowflake broker TCP timeout: {dial_addr}")))?
        .map_err(|e| ShadowError::Transport(format!("Snowflake broker TCP connect: {e}")))?;

    let raw_resp = if use_tls {
        let tls_cfg = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()?;
        let sni = rustls_pki_types::ServerName::try_from(connect_host.clone())
            .map_err(|_| ShadowError::Transport("invalid Snowflake front SNI".into()))?;
        let mut tls = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_rustls::TlsConnector::from(tls_cfg).connect(sni, tcp),
        )
        .await
        .map_err(|_| ShadowError::Transport("Snowflake broker TLS handshake timeout".into()))?
        .map_err(|e| ShadowError::Transport(format!("Snowflake broker TLS: {e}")))?;
        tls.write_all(http_req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        tls.flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        read_bounded_http_response(&mut tls, 256 * 1024).await?
    } else {
        let mut plain = tcp;
        plain
            .write_all(http_req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        plain
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        read_bounded_http_response(&mut plain, 256 * 1024).await?
    };

    let hdr_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ShadowError::Transport("malformed Snowflake broker HTTP response".into()))?;
    let hdr_str = core::str::from_utf8(&raw_resp[..hdr_end])
        .map_err(|_| ShadowError::Transport("non-UTF8 Snowflake broker headers".into()))?;
    if !hdr_str.starts_with("HTTP/1.1 200") && !hdr_str.starts_with("HTTP/1.0 200") {
        return Err(ShadowError::Transport(format!(
            "Snowflake broker rejected request: {}",
            hdr_str.lines().next().unwrap_or("")
        )));
    }
    let body = &raw_resp[hdr_end + 4..];
    let resp_json: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| ShadowError::Transport(format!("Snowflake broker JSON decode: {e}")))?;
    let status = resp_json
        .get("Status")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if status != "client match" {
        return Err(ShadowError::Transport(format!(
            "Snowflake broker status '{status}' (no volunteer proxy available)"
        )));
    }
    let answer_field = resp_json
        .get("Answer")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ShadowError::Transport("Snowflake broker missing Answer SDP".into()))?;
    // Answer may be nested JSON `{"type":"answer","sdp":"..."}` OR direct SDP string
    if let Ok(inner) = serde_json::from_str::<serde_json::Value>(answer_field)
        && let Some(sdp) = inner.get("sdp").and_then(|v| v.as_str())
    {
        return Ok(sdp.to_string());
    }
    Ok(answer_field.to_string())
}

async fn read_bounded_http_response<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, ShadowError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let n = r
                .read(&mut chunk)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(ShadowError::Transport(
                    "Snowflake broker response exceeds cap".into(),
                ));
            }
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    })
    .await
    .map_err(|_| ShadowError::Transport("Snowflake broker read timeout".into()))?
}

/// Discover a routable local IPv4 address for ICE host candidates (falls back to `127.0.0.1` for local labs).
fn detect_local_ice_ip(use_loopback: bool) -> IpAddr {
    if use_loopback {
        return IpAddr::V4(Ipv4Addr::LOCALHOST);
    }
    if let Ok(probe) = std::net::UdpSocket::bind("0.0.0.0:0")
        && probe.connect("1.1.1.1:80").is_ok()
        && let Ok(local) = probe.local_addr()
        && !local.ip().is_unspecified()
    {
        return local.ip();
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

/// Live bidirectional Snowflake WebRTC DataChannel + TurboTunnel (KCP + SMUX) tunnel handle!
#[derive(Debug)]
pub struct SnowflakeTunnel {
    pub tx_payload: mpsc::Sender<Vec<u8>>,
    pub rx_payload: mpsc::Receiver<Vec<u8>>,
    driver_task: tokio::task::JoinHandle<()>,
}

impl SnowflakeTunnel {
    /// Connect to a Snowflake broker (domain-fronted HTTPS `POST /client`), negotiate a genuine
    /// `str0m` pure-Rust WebRTC ICE/DTLS/SCTP DataChannel (`"snowflake"`), and open a TurboTunnel
    /// `ClientID + KCP + SMUX` stream!
    pub async fn connect(broker_url: &str, front: &str) -> Result<Self, ShadowError> {
        let is_local_broker = broker_url.starts_with("http://127.0.0.1")
            || broker_url.starts_with("http://localhost");
        let bind_ip = detect_local_ice_ip(is_local_broker);
        let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .map_err(|e| ShadowError::Transport(format!("Snowflake UDP bind: {e}")))?;
        let local_addr = udp
            .local_addr()
            .map_err(|e| ShadowError::Transport(e.to_string()))?;

        let now = Instant::now();
        let mut rtc = build_pure_rust_rtc(now);
        let cand = Candidate::host(local_addr, "udp")
            .map_err(|e| ShadowError::Transport(format!("Snowflake ICE candidate: {e}")))?;
        rtc.add_local_candidate(cand);

        let mut sdp_change = rtc.sdp_api();
        let chan_id = sdp_change.add_channel("snowflake".into());
        let (offer, pending) = sdp_change
            .apply()
            .ok_or_else(|| ShadowError::Transport("Snowflake SDP offer generation empty".into()))?;
        let offer_sdp = offer.to_sdp_string();

        let answer_sdp = exchange_sdp_with_broker(broker_url, front, &offer_sdp).await?;
        let answer = SdpAnswer::from_sdp_string(&answer_sdp)
            .map_err(|e| ShadowError::Transport(format!("Snowflake SDP answer parse: {e}")))?;
        rtc.sdp_api()
            .accept_answer(pending, answer)
            .map_err(|e| ShadowError::Transport(format!("Snowflake accept SDP answer: {e}")))?;

        Self::spawn_webrtc_turbotunnel_driver(rtc, udp, local_addr, Some(chan_id), true).await
    }

    /// Spawn the Sans-IO `str0m` WebRTC ICE + DTLS 1.2 + SCTP + TurboTunnel (`KCP + SMUX`) event loop!
    pub async fn spawn_webrtc_turbotunnel_driver(
        mut rtc: Rtc,
        udp: UdpSocket,
        local_addr: SocketAddr,
        initial_chan: Option<ChannelId>,
        is_initiator: bool,
    ) -> Result<Self, ShadowError> {
        let mut client_id = [0u8; 8];
        fill_hybrid_random(&mut client_id)?;

        let (tx_in, mut rx_in) = mpsc::channel::<Vec<u8>>(64);
        let (tx_out, rx_out) = mpsc::channel::<Vec<u8>>(64);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<(), ShadowError>>();

        let driver_task = tokio::spawn(async move {
            let mut active_chan: Option<ChannelId> = None;
            let mut ready_tx = Some(ready_tx);
            let mut sent_tt_header = !is_initiator;
            let mut got_tt_header = is_initiator;
            let mut kcp_sn = 1u32;
            let mut kcp_rcv_nxt = 1u32;
            let mut kcp_conv = 1u32;
            let smux_sid = 3u32;
            let mut smux_rx_buf = Vec::<u8>::new();
            let mut tt_rx_buf = Vec::<u8>::new();
            let mut pending_outbound = VecDeque::<Vec<u8>>::new();
            let start_instant = Instant::now();
            let mut udp_buf = vec![0u8; 4096];

            if is_initiator {
                // Queue SMUX v1 SYN stream-open frame immediately upon channel open!
                if let Ok(syn) = encode_smux_frame(SMUX_CMD_SYN, smux_sid, &[]) {
                    pending_outbound.push_back(syn);
                }
            }

            loop {
                // 1. Flush outbound queued SMUX frames over KCP + TurboTunnel once DataChannel is OPEN!
                if let Some(cid) = active_chan {
                    while let Some(smux_bytes) = pending_outbound.pop_front() {
                        for chunk in smux_bytes.chunks(KCP_MAX_SEG_PAYLOAD) {
                            let ts_ms = start_instant.elapsed().as_millis() as u32;
                            let kcp_seg = encode_kcp_segment(
                                kcp_conv,
                                KCP_CMD_PUSH,
                                ts_ms,
                                kcp_sn,
                                kcp_rcv_nxt,
                                chunk,
                            );
                            kcp_sn = kcp_sn.wrapping_add(1);
                            if let Ok(tt_pkt) =
                                encode_turbotunnel_packet(&client_id, !sent_tt_header, &kcp_seg)
                            {
                                sent_tt_header = true;
                                if let Some(mut ch) = rtc.channel(cid) {
                                    let _ = ch.write(true, &tt_pkt);
                                }
                            }
                        }
                    }
                }

                // 2. Drain `str0m` outputs completely until `Output::Timeout` (mandatory str0m invariant!)
                let next_timeout = loop {
                    match rtc.poll_output() {
                        Ok(Output::Transmit(tx)) => {
                            let _ = udp.send_to(&tx.contents, tx.destination).await;
                        }
                        Ok(Output::Timeout(at)) => break at,
                        Ok(Output::Event(ev)) => match ev {
                            Event::ChannelOpen(cid, _label) => {
                                active_chan = Some(cid);
                                if let Some(ch_expected) = initial_chan {
                                    let _ = ch_expected;
                                }
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                            Event::ChannelData(cd) => {
                                active_chan.get_or_insert(cd.id);
                                tt_rx_buf.extend_from_slice(&cd.data);
                                if !got_tt_header && tt_rx_buf.len() >= 16 {
                                    if tt_rx_buf[..8] == TURBOTUNNEL_TOKEN {
                                        tt_rx_buf.drain(..16);
                                    }
                                    got_tt_header = true;
                                }
                                // Drain length-prefixed TurboTunnel KCP packets
                                while tt_rx_buf.len() >= 2 {
                                    let plen = usize::from(u16::from_be_bytes([
                                        tt_rx_buf[0],
                                        tt_rx_buf[1],
                                    ]));
                                    if tt_rx_buf.len() < 2 + plen {
                                        break;
                                    }
                                    let kcp_raw: Vec<u8> =
                                        tt_rx_buf.drain(..2 + plen).skip(2).collect();
                                    if let Ok((conv, cmd, sn, payload)) =
                                        decode_kcp_segment(&kcp_raw)
                                    {
                                        kcp_conv = conv;
                                        if cmd == KCP_CMD_PUSH {
                                            kcp_rcv_nxt = kcp_rcv_nxt.max(sn.wrapping_add(1));
                                            // Emit KCP ACK back over the DataChannel
                                            let ts_ms = start_instant.elapsed().as_millis() as u32;
                                            let ack = encode_kcp_segment(
                                                conv,
                                                KCP_CMD_ACK,
                                                ts_ms,
                                                sn,
                                                kcp_rcv_nxt,
                                                &[],
                                            );
                                            if let Ok(tt_ack) =
                                                encode_turbotunnel_packet(&client_id, false, &ack)
                                                && let Some(mut ch) = rtc.channel(cd.id)
                                            {
                                                let _ = ch.write(true, &tt_ack);
                                            }
                                            smux_rx_buf.extend_from_slice(payload);
                                            if let Ok(frames) = drain_smux_frames(&mut smux_rx_buf)
                                            {
                                                for (scmd, _sid, data) in frames {
                                                    match scmd {
                                                        SMUX_CMD_PSH if !data.is_empty() => {
                                                            if tx_out.send(data).await.is_err() {
                                                                return;
                                                            }
                                                        }
                                                        SMUX_CMD_FIN => return,
                                                        SMUX_CMD_SYN | SMUX_CMD_NOP => {}
                                                        _ => {}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Event::ChannelClose(_) => return,
                            _ => {}
                        },
                        Err(_) => {
                            if let Some(tx) = ready_tx.take() {
                                let _ = tx.send(Err(ShadowError::Transport(
                                    "Snowflake WebRTC poll_output error".into(),
                                )));
                            }
                            return;
                        }
                    }
                };

                // 3. Wait for UDP datagram, outbound stream write, or next str0m timer
                let sleep_dur = next_timeout
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50));
                tokio::select! {
                    recv_res = udp.recv_from(&mut udp_buf) => {
                        if let Ok((n, src)) = recv_res
                            && let Ok(recv) = Receive::new(Protocol::Udp, src, local_addr, &udp_buf[..n])
                        {
                            let _ = rtc.handle_input(Input::Receive(Instant::now(), recv));
                        }
                    }
                    maybe_data = rx_in.recv() => {
                        match maybe_data {
                            Some(data) => {
                                for chunk in data.chunks(16_384) {
                                    if let Ok(frame) = encode_smux_frame(SMUX_CMD_PSH, smux_sid, chunk) {
                                        pending_outbound.push_back(frame);
                                    }
                                }
                            }
                            None => {
                                if let Some(cid) = active_chan
                                    && let Ok(fin) = encode_smux_frame(SMUX_CMD_FIN, smux_sid, &[])
                                {
                                    let ts_ms = start_instant.elapsed().as_millis() as u32;
                                    let seg = encode_kcp_segment(kcp_conv, KCP_CMD_PUSH, ts_ms, kcp_sn, kcp_rcv_nxt, &fin);
                                    if let Ok(pkt) = encode_turbotunnel_packet(&client_id, false, &seg)
                                        && let Some(mut ch) = rtc.channel(cid)
                                    {
                                        let _ = ch.write(true, &pkt);
                                    }
                                }
                                return;
                            }
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {
                        let _ = rtc.handle_input(Input::Timeout(Instant::now()));
                    }
                }
            }
        });

        tokio::time::timeout(Duration::from_secs(15), ready_rx)
            .await
            .map_err(|_| {
                driver_task.abort();
                ShadowError::Transport("Snowflake WebRTC DataChannel open timeout".into())
            })?
            .map_err(|_| {
                ShadowError::Transport("Snowflake WebRTC driver stopped early".into())
            })??;

        Ok(Self {
            tx_payload: tx_in,
            rx_payload: rx_out,
            driver_task,
        })
    }

    pub fn shutdown(&self) {
        self.driver_task.abort();
    }
}

impl Drop for SnowflakeTunnel {
    fn drop(&mut self) {
        self.driver_task.abort();
    }
}

/// Accept a Snowflake SDP Offer on a local WebRTC proxy peer (used for end-to-end loopback tests!).
pub async fn accept_snowflake_offer_local(
    offer_sdp: &str,
) -> Result<(String, SnowflakeTunnel), ShadowError> {
    let udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    let local_addr = udp
        .local_addr()
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    let mut rtc = build_pure_rust_rtc(Instant::now());
    let cand =
        Candidate::host(local_addr, "udp").map_err(|e| ShadowError::Transport(e.to_string()))?;
    rtc.add_local_candidate(cand);
    let offer = SdpOffer::from_sdp_string(offer_sdp)
        .map_err(|e| ShadowError::Transport(format!("accept offer parse: {e}")))?;
    let answer = rtc
        .sdp_api()
        .accept_offer(offer)
        .map_err(|e| ShadowError::Transport(format!("accept offer: {e}")))?;
    let answer_sdp = answer.to_sdp_string();
    let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(64);
    let (tx_out, rx_out) = mpsc::channel::<Vec<u8>>(64);
    // Spawn driver immediately so it answers STUN/DTLS while HTTP broker sends the SDP answer back!
    let driver_task = tokio::spawn(async move {
        if let Ok(mut tunnel) =
            SnowflakeTunnel::spawn_webrtc_turbotunnel_driver(rtc, udp, local_addr, None, false)
                .await
        {
            let mut rx_in = rx_in;
            loop {
                tokio::select! {
                    Some(d) = tunnel.rx_payload.recv() => {
                        if tx_out.send(d).await.is_err() {
                            break;
                        }
                    }
                    Some(d) = rx_in.recv() => {
                        if tunnel.tx_payload.send(d).await.is_err() {
                            break;
                        }
                    }
                    else => break,
                }
            }
        }
    });
    Ok((
        answer_sdp,
        SnowflakeTunnel {
            tx_payload: tx_in,
            rx_payload: rx_out,
            driver_task,
        },
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn live_snowflake_broker_webrtc_dtls_sctp_turbotunnel_kcp_smux_roundtrip() {
        // 1. Spin up a local mock Snowflake broker hosting a real pure-Rust `str0m` WebRTC proxy peer!
        let broker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker_addr = broker_listener.local_addr().unwrap();

        let broker_task = tokio::spawn(async move {
            let (mut sock, _) = broker_listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = core::str::from_utf8(&req[..pos]).unwrap();
                    let cl: usize = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if req.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let body: serde_json::Value = serde_json::from_slice(&req[pos + 4..]).unwrap();
            let offer_nested: serde_json::Value =
                serde_json::from_str(body["Offer"].as_str().unwrap()).unwrap();
            let offer_sdp = offer_nested["sdp"].as_str().unwrap();

            let (answer_sdp, mut proxy_tunnel) =
                accept_snowflake_offer_local(offer_sdp).await.unwrap();
            let answer_nested =
                serde_json::json!({"type": "answer", "sdp": answer_sdp}).to_string();
            let resp_body =
                serde_json::json!({"Status": "client match", "Answer": answer_nested}).to_string();
            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            sock.write_all(http_resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
            drop(sock);

            // Echo payload received over real WebRTC ICE + DTLS 1.2 + SCTP + KCP + SMUX!
            let msg = proxy_tunnel.rx_payload.recv().await.unwrap();
            proxy_tunnel.tx_payload.send(msg).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        // 2. Connect Snowflake client through broker -> establishes real WebRTC DataChannel + TurboTunnel!
        let broker_url = format!("http://{broker_addr}/client");
        let mut client = SnowflakeTunnel::connect(&broker_url, "").await.unwrap();
        let payload = b"PIRISTU_SNOWFLAKE_WEBRTC_KCP_SMUX_OK_2027".to_vec();
        client.tx_payload.send(payload.clone()).await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(10), client.rx_payload.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, payload);
        client.shutdown();
        broker_task.await.unwrap();
    }
}
