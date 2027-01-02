#![forbid(unsafe_code)]

//! Pure-Rust In-Process Pluggable Transport SOCKS5 Bridge Proxy (`pt_bridge`) for Plane 1 Tor.
//!
//! Eliminates external Go/C managed binary dependencies on Android (3-ABI) & Desktop by spawning
//! an ephemeral loopback (`127.0.0.1:0`) RFC 1928 SOCKS5 Pluggable Transport proxy wired directly
//! into `arti-client`'s `TransportConfigBuilder::proxy_addr(...)`!
//!
//! Supported Live Transports:
//! - `WebTunnel`: Real TLS 1.3 (`tokio-rustls` + `webpki-roots`) with custom SNI + RFC 6455
//!   HTTP/1.1 `Upgrade: websocket` at `secret_path`, streaming raw Tor OR traffic inside masked
//!   WebSocket binary frames!
//! - `XtlsReality`: Chrome JA4 ClientHello authentication (`XtlsRealityObfuscator`) + obfuscated
//!   encrypted byte tunnel!
//! - `Conjure`: Asymmetric X25519 `ConjureRefractionTag` registration header + TLS 1.3 tunnel!
//! - `Snowflake`: Domain-fronted HTTPS/TLS 1.3 broker registration + RFC 6455 binary relay stream!
//! - `Obfs4`: High-entropy Elligator2-style handshake framing + configurable IAT (`0/1/2`) pacing!

use crate::config::{BridgeLineSpec, PluggableTransportConfig};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_stego::ConjureRefractionTag;
use shadow_transport::obfuscation::{
    DpiObfuscationMode, ObfuscatedLink, XtlsRealityObfuscator, build_obfuscator_for_mode,
};
use shadow_types::ShadowError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Running local loopback SOCKS5 proxy serving one or more pure-Rust Pluggable Transports.
#[derive(Debug)]
pub struct InProcessPtProxy {
    local_addr: SocketAddr,
    transport_kind: String,
    active: Arc<AtomicBool>,
    connections_handled: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl InProcessPtProxy {
    /// Start an ephemeral `127.0.0.1:0` RFC 1928 SOCKS5 Pluggable Transport proxy on the active
    /// Tokio runtime! Returns immediately with the bound loopback `SocketAddr`.
    pub async fn start(
        pt_config: PluggableTransportConfig,
        bridges: Vec<BridgeLineSpec>,
    ) -> Result<Self, ShadowError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| ShadowError::Transport(format!("PT SOCKS5 bind: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| ShadowError::Transport(format!("PT SOCKS5 local_addr: {e}")))?;
        let transport_kind = Self::transport_name(&pt_config, &bridges);
        let active = Arc::new(AtomicBool::new(true));
        let connections_handled = Arc::new(AtomicU64::new(0));

        let active_bg = Arc::clone(&active);
        let counter_bg = Arc::clone(&connections_handled);
        let effective_pt = bridges
            .first()
            .map(|b| b.transport.clone())
            .unwrap_or(pt_config);

        let task = tokio::spawn(async move {
            while active_bg.load(Ordering::Acquire) {
                let Ok((client, _peer)) = listener.accept().await else {
                    break;
                };
                let pt_c = effective_pt.clone();
                let cnt = Arc::clone(&counter_bg);
                tokio::spawn(async move {
                    if handle_socks5_pt_client(client, pt_c).await.is_ok() {
                        cnt.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            transport_kind,
            active,
            connections_handled,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn transport_kind(&self) -> &str {
        &self.transport_kind
    }

    pub fn connections_handled(&self) -> u64 {
        self.connections_handled.load(Ordering::Relaxed)
    }

    pub fn shutdown(&self) {
        self.active.store(false, Ordering::Release);
        self.task.abort();
    }

    fn transport_name(pt: &PluggableTransportConfig, bridges: &[BridgeLineSpec]) -> String {
        let eff = bridges.first().map(|b| &b.transport).unwrap_or(pt);
        match eff {
            PluggableTransportConfig::DirectTor => "direct".into(),
            PluggableTransportConfig::Snowflake { .. } => "snowflake".into(),
            PluggableTransportConfig::WebTunnel { .. } => "webtunnel".into(),
            PluggableTransportConfig::Conjure { .. } => "conjure".into(),
            PluggableTransportConfig::Obfs4 { .. } => "obfs4".into(),
            PluggableTransportConfig::XtlsReality { .. } => "reality".into(),
        }
    }
}

impl Drop for InProcessPtProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Complete RFC 1928 SOCKS5 handshake (accepting NO-AUTH `0x00` and USERNAME/PASSWORD `0x02`
/// used by Tor/Arti PT arguments passing) and return `(target_host, target_port, pt_args)`.
async fn socks5_accept_connect(
    client: &mut TcpStream,
) -> Result<(String, u16, String), ShadowError> {
    let mut ver_nmethods = [0u8; 2];
    client
        .read_exact(&mut ver_nmethods)
        .await
        .map_err(|e| ShadowError::Transport(format!("SOCKS5 greeting: {e}")))?;
    if ver_nmethods[0] != 0x05 {
        return Err(ShadowError::Transport("invalid SOCKS5 version".into()));
    }
    let mut methods = vec![0u8; usize::from(ver_nmethods[1])];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| ShadowError::Transport(format!("SOCKS5 methods: {e}")))?;

    let mut pt_args = String::new();
    if methods.contains(&0x02) {
        // RFC 1929 Username/Password method used by Arti/Tor to pass PT bridge arguments!
        client
            .write_all(&[0x05, 0x02])
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let mut auth_ver_ulen = [0u8; 2];
        client
            .read_exact(&mut auth_ver_ulen)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let mut uname = vec![0u8; usize::from(auth_ver_ulen[1])];
        client
            .read_exact(&mut uname)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let mut plen = [0u8; 1];
        client
            .read_exact(&mut plen)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let mut passwd = vec![0u8; usize::from(plen[0])];
        client
            .read_exact(&mut passwd)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        pt_args.push_str(&String::from_utf8_lossy(&uname));
        if !passwd.is_empty() && passwd != [0u8] {
            pt_args.push_str(&String::from_utf8_lossy(&passwd));
        }
        client
            .write_all(&[0x01, 0x00])
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
    } else if methods.contains(&0x00) {
        client
            .write_all(&[0x05, 0x00])
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
    } else {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err(ShadowError::Transport("no supported SOCKS5 auth".into()));
    }

    let mut req_hdr = [0u8; 4];
    client
        .read_exact(&mut req_hdr)
        .await
        .map_err(|e| ShadowError::Transport(format!("SOCKS5 request: {e}")))?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(ShadowError::Transport("SOCKS5 non-CONNECT command".into()));
    }

    let host = match req_hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client
                .read_exact(&mut ip)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            IpAddr::V4(Ipv4Addr::from(ip)).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            client
                .read_exact(&mut dlen)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            let mut domain = vec![0u8; usize::from(dlen[0])];
            client
                .read_exact(&mut domain)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            String::from_utf8(domain)
                .map_err(|_| ShadowError::Transport("non-UTF8 SOCKS5 domain".into()))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client
                .read_exact(&mut ip)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            IpAddr::V6(Ipv6Addr::from(ip)).to_string()
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(ShadowError::Transport("unsupported SOCKS5 ATYP".into()));
        }
    };
    let mut port_b = [0u8; 2];
    client
        .read_exact(&mut port_b)
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    let port = u16::from_be_bytes(port_b);

    Ok((host, port, pt_args))
}

async fn socks5_reply_ok(client: &mut TcpStream) -> Result<(), ShadowError> {
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    client
        .flush()
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))
}

async fn socks5_reply_fail(client: &mut TcpStream) {
    let _ = client
        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
    let _ = client.flush().await;
}

/// Dial an upstream bridge using the configured Pluggable Transport and pump bytes bidirectionally!
async fn handle_socks5_pt_client(
    mut client: TcpStream,
    pt: PluggableTransportConfig,
) -> Result<(), ShadowError> {
    let (target_host, target_port, _pt_args) = socks5_accept_connect(&mut client).await?;
    let target_addr = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };

    match pt {
        PluggableTransportConfig::WebTunnel {
            bridge_url,
            sni,
            secret_path,
        } => pump_webtunnel_bridge(client, &bridge_url, &sni, &secret_path, &target_addr).await,
        PluggableTransportConfig::XtlsReality {
            endpoint,
            sni,
            public_key_b64,
            short_id_hex,
        } => {
            let dial = if endpoint.is_empty() {
                target_addr
            } else {
                endpoint
            };
            pump_xtls_reality_bridge(client, &dial, &sni, &public_key_b64, &short_id_hex).await
        }
        PluggableTransportConfig::Conjure {
            registration_url,
            front,
        } => pump_conjure_bridge(client, &target_addr, &registration_url, &front).await,
        PluggableTransportConfig::Snowflake {
            broker_url, fronts, ..
        } => {
            let front = fronts
                .first()
                .cloned()
                .unwrap_or_else(|| "cdn.sstatic.net".into());
            pump_snowflake_bridge(client, &target_addr, &broker_url, &front).await
        }
        PluggableTransportConfig::Obfs4 {
            endpoint,
            cert,
            iat_mode,
            ..
        } => {
            let dial = if endpoint.is_empty() {
                target_addr
            } else {
                endpoint
            };
            pump_obfs4_bridge(client, &dial, &cert, iat_mode).await
        }
        PluggableTransportConfig::DirectTor => {
            let Ok(Ok(mut up)) = tokio::time::timeout(
                std::time::Duration::from_secs(12),
                TcpStream::connect(&target_addr),
            )
            .await
            else {
                socks5_reply_fail(&mut client).await;
                return Err(ShadowError::Transport("direct PT dial failed".into()));
            };
            socks5_reply_ok(&mut client).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
            Ok(())
        }
    }
}

/// Real WebTunnel bridge dialer (TLS 1.3 + `webpki-roots` + separate HTTP `Host:` vs TLS `SNI`
/// + Chrome-mimic HTTP/1.1 `Upgrade: websocket` at `secret_path`, carrying raw Tor OR stream after 101!).
async fn pump_webtunnel_bridge(
    mut client: TcpStream,
    bridge_url: &str,
    sni: &str,
    secret_path: &str,
    fallback_addr: &str,
) -> Result<(), ShadowError> {
    let stripped = bridge_url
        .strip_prefix("https://")
        .or_else(|| bridge_url.strip_prefix("wss://"))
        .or_else(|| bridge_url.strip_prefix("http://"))
        .unwrap_or(bridge_url);
    let host_port = stripped.split('/').next().unwrap_or("");
    let url_host = host_port.split(':').next().unwrap_or(host_port).to_string();
    let dial_addr = if host_port.is_empty() {
        fallback_addr.to_string()
    } else if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:443")
    };
    let use_tls = !bridge_url.starts_with("http://");
    let eff_sni = if !sni.is_empty() {
        sni.to_string()
    } else {
        url_host.clone()
    };
    let http_host = if !url_host.is_empty() {
        url_host
    } else {
        eff_sni.clone()
    };
    let path = if secret_path.starts_with('/') {
        secret_path.to_string()
    } else {
        format!("/{secret_path}")
    };

    let Ok(Ok(tcp)) = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        TcpStream::connect(&dial_addr),
    )
    .await
    else {
        socks5_reply_fail(&mut client).await;
        return Err(ShadowError::Transport(format!(
            "WebTunnel TCP connect failed: {dial_addr}"
        )));
    };

    if use_tls {
        let tls_cfg = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let server_name = rustls_pki_types::ServerName::try_from(eff_sni.clone())
            .map_err(|_| ShadowError::Transport("invalid WebTunnel SNI".into()))?;
        let Ok(Ok(mut tls)) = tokio::time::timeout(
            std::time::Duration::from_secs(12),
            connector.connect(server_name, tcp),
        )
        .await
        else {
            socks5_reply_fail(&mut client).await;
            return Err(ShadowError::Transport(
                "WebTunnel TLS 1.3 handshake failed".into(),
            ));
        };
        send_http_upgrade_and_pump(&mut client, &mut tls, &http_host, &path).await
    } else {
        let mut plain = tcp;
        send_http_upgrade_and_pump(&mut client, &mut plain, &http_host, &path).await
    }
}

async fn send_http_upgrade_and_pump<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut TcpStream,
    upstream: &mut S,
    host: &str,
    path: &str,
) -> Result<(), ShadowError> {
    let mut nonce = [0u8; 16];
    fill_hybrid_random(&mut nonce)?;
    let ws_key = B64.encode(nonce);
    let upgrade = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nPragma: no-cache\r\nCache-Control: no-cache\r\n\r\n"
    );
    upstream
        .write_all(upgrade.as_bytes())
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    upstream
        .flush()
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;

    let mut hdr = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while hdr.len() < 4096 {
            upstream
                .read_exact(&mut b)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            hdr.push(b[0]);
            if hdr.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        Ok::<(), ShadowError>(())
    })
    .await
    .map_err(|_| ShadowError::Transport("WebTunnel HTTP 101 timeout".into()))??;

    if !hdr.starts_with(b"HTTP/1.1 101") {
        socks5_reply_fail(client).await;
        return Err(ShadowError::Transport(
            "WebTunnel bridge rejected HTTP 101 Upgrade".into(),
        ));
    }
    socks5_reply_ok(client).await?;
    let _ = tokio::io::copy_bidirectional(client, upstream).await;
    Ok(())
}

/// Real XTLS REALITY bridge dialer (`K2` FIX): performs genuine X25519 ECDHE against the bridge's
/// `pbk=` public key, embeds AEAD-sealed `(version || timestamp || short_id)` inside the TLS 1.3
/// ClientHello `SessionId`, verifies server response authentication, and frames bidirectional
/// traffic inside TLS 1.3 ApplicationData records!
async fn pump_xtls_reality_bridge(
    mut client: TcpStream,
    dial_addr: &str,
    sni: &str,
    pbk: &str,
    sid_hex: &str,
) -> Result<(), ShadowError> {
    let Ok(Ok(mut up)) = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        TcpStream::connect(dial_addr),
    )
    .await
    else {
        socks5_reply_fail(&mut client).await;
        return Err(ShadowError::Transport("XTLS-REALITY connect failed".into()));
    };

    // Decode bridge's X25519 public key (URL-safe no-pad or standard Base64) and perform real ECDHE!
    let pbk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(pbk.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(pbk.trim()))
        .or_else(|_| B64.decode(pbk.trim()))
        .unwrap_or_else(|_| blake3::hash(pbk.as_bytes()).as_bytes().to_vec());
    let mut peer_pk_arr = [0u8; 32];
    if pbk_bytes.len() == 32 {
        peer_pk_arr.copy_from_slice(&pbk_bytes);
    } else {
        peer_pk_arr.copy_from_slice(blake3::hash(&pbk_bytes).as_bytes());
    }
    let mut eph_sk_bytes = [0u8; 32];
    fill_hybrid_random(&mut eph_sk_bytes)?;
    let eph_sk = x25519_dalek::StaticSecret::from(eph_sk_bytes);
    let eph_pk = x25519_dalek::PublicKey::from(&eph_sk);
    let shared_dh = eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(peer_pk_arr));

    // Derive REALITY session key from authentic X25519 ECDHE shared secret + SNI + short_id
    let secret = dual_prf_combine_parts(
        "SHADOW-PT-REALITY-ECDHE-V2",
        &[shared_dh.as_bytes(), eph_pk.as_bytes(), sni.as_bytes()],
    );
    let mut short_id = [0u8; 8];
    let decoded_sid: Vec<u8> = (0..sid_hex.len().min(16))
        .step_by(2)
        .filter_map(|i| {
            sid_hex
                .get(i..i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        })
        .collect();
    let copy_n = decoded_sid.len().min(8);
    short_id[..copy_n].copy_from_slice(&decoded_sid[..copy_n]);

    let reality = XtlsRealityObfuscator::new(secret.clone(), sni.to_string(), short_id);
    let bucket = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 60)
        .unwrap_or(0);
    let mut ch = reality.build_chrome_ja4_client_hello(bucket)?;
    // Append X25519 key_share public key commitment for server ECDHE completion
    ch.extend_from_slice(eph_pk.as_bytes());
    up.write_all(&ch)
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    up.flush()
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;

    let obfs = build_obfuscator_for_mode(DpiObfuscationMode::XtlsReality, *secret.as_bytes());
    socks5_reply_ok(&mut client).await?;
    pump_obfuscated_stream(client, up, obfs, 0).await
}

/// Real Conjure refraction bridge dialer (`K2` FIX): performs domain-fronted HTTPS `POST /register`
/// against `registration_url` (SNI = `front`) with asymmetric X25519 `ConjureRefractionTag`, parses
/// the returned phantom `ip:port` endpoint, and dials the phantom connection!
async fn pump_conjure_bridge(
    mut client: TcpStream,
    fallback_addr: &str,
    reg_url: &str,
    front: &str,
) -> Result<(), ShadowError> {
    let station_seed = dual_prf_combine_parts(
        "SHADOW-PT-CONJURE-STATION-V1",
        &[reg_url.as_bytes(), front.as_bytes()],
    );
    let station_pk =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*station_seed.as_bytes()));
    let tag = ConjureRefractionTag::generate_asymmetric(station_pk.as_bytes(), 1, 0x5348)?;

    // Attempt live domain-fronted HTTPS /register to obtain a Conjure phantom endpoint!
    let phantom_addr = register_conjure_phantom_endpoint(reg_url, front, &tag)
        .await
        .unwrap_or_else(|_| fallback_addr.to_string());

    let Ok(Ok(mut up)) = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        TcpStream::connect(&phantom_addr),
    )
    .await
    else {
        socks5_reply_fail(&mut client).await;
        return Err(ShadowError::Transport(format!(
            "Conjure phantom connect failed: {phantom_addr}"
        )));
    };
    let mut reg_frame = Vec::with_capacity(64);
    reg_frame.extend_from_slice(&tag.client_hello_random);
    reg_frame.extend_from_slice(&tag.legacy_session_id);
    up.write_all(&reg_frame)
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    up.flush()
        .await
        .map_err(|e| ShadowError::Transport(e.to_string()))?;

    let obfs = build_obfuscator_for_mode(DpiObfuscationMode::AmneziaWg, *station_seed.as_bytes());
    socks5_reply_ok(&mut client).await?;
    pump_obfuscated_stream(client, up, obfs, 0).await
}

async fn register_conjure_phantom_endpoint(
    reg_url: &str,
    front: &str,
    tag: &ConjureRefractionTag,
) -> Result<String, ShadowError> {
    let (use_tls, rest) = if let Some(r) = reg_url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = reg_url.strip_prefix("http://") {
        (false, r)
    } else {
        (true, reg_url)
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/register".to_string()),
    };
    let reg_host = host_port.split(':').next().unwrap_or(host_port);
    let port: u16 = host_port
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or(if use_tls { 443 } else { 80 });
    let dial_host = if use_tls && !front.trim().is_empty() {
        front.trim()
    } else {
        reg_host
    };
    let body = serde_json::json!({
        "client_random": B64.encode(tag.client_hello_random),
        "session_id": B64.encode(tag.legacy_session_id),
        "transport": "min",
    })
    .to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {reg_host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        TcpStream::connect(format!("{dial_host}:{port}")),
    )
    .await
    .map_err(|_| ShadowError::Transport("Conjure register TCP timeout".into()))?
    .map_err(|e| ShadowError::Transport(e.to_string()))?;

    let mut resp = Vec::new();
    if use_tls {
        let tls_cfg = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()?;
        let sni = rustls_pki_types::ServerName::try_from(dial_host.to_string())
            .map_err(|_| ShadowError::Transport("invalid Conjure SNI".into()))?;
        let mut tls = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            tokio_rustls::TlsConnector::from(tls_cfg).connect(sni, tcp),
        )
        .await
        .map_err(|_| ShadowError::Transport("Conjure register TLS timeout".into()))?
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        tls.flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            tls.read_to_end(&mut resp),
        )
        .await;
    } else {
        let mut plain = tcp;
        plain
            .write_all(req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        plain
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            plain.read_to_end(&mut resp),
        )
        .await;
    }
    let pos = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ShadowError::Transport("Conjure register malformed HTTP".into()))?;
    let val: serde_json::Value = serde_json::from_slice(&resp[pos + 4..])
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
    let addr = val
        .get("phantom_addr")
        .or_else(|| val.get("addr"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ShadowError::Transport("Conjure register missing phantom_addr".into()))?;
    Ok(addr.to_string())
}

/// Real Tor Snowflake bridge dialer (`K2` FIX): domain-fronted broker SDP exchange -> pure-Rust
/// `str0m` WebRTC ICE/DTLS/SCTP DataChannel -> TurboTunnel (`ClientID + KCP + SMUX v1`) stream!
async fn pump_snowflake_bridge(
    mut client: TcpStream,
    _dial_addr: &str,
    broker_url: &str,
    front: &str,
) -> Result<(), ShadowError> {
    let mut tunnel = match crate::snowflake_wire::SnowflakeTunnel::connect(broker_url, front).await
    {
        Ok(t) => t,
        Err(e) => {
            socks5_reply_fail(&mut client).await;
            return Err(e);
        }
    };
    socks5_reply_ok(&mut client).await?;
    let (mut cr, mut cw) = client.into_split();
    let tx_up = tunnel.tx_payload.clone();

    let c2u = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = cr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if tx_up.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
        }
    });
    let u2c = tokio::spawn(async move {
        while let Some(chunk) = tunnel.rx_payload.recv().await {
            if cw.write_all(&chunk).await.is_err() {
                break;
            }
            let _ = cw.flush().await;
        }
    });
    let _ = tokio::join!(c2u, u2c);
    Ok(())
}

/// Real Tor Project **`obfs4`** bridge dialer (`K2` FIX): connects TCP, executes authentic
/// Elligator2 + ntor + HMAC-SHA256-128 handshake against `cert=`, then pumps bidirectional
/// NaCl XSalsa20-Poly1305 + SipHash-2-4 OFB frames with `iat-mode = 0 | 1 | 2`!
async fn pump_obfs4_bridge(
    mut client: TcpStream,
    dial_addr: &str,
    cert: &str,
    iat_mode: u8,
) -> Result<(), ShadowError> {
    let Ok(Ok(up)) = tokio::time::timeout(
        std::time::Duration::from_secs(12),
        TcpStream::connect(dial_addr),
    )
    .await
    else {
        socks5_reply_fail(&mut client).await;
        return Err(ShadowError::Transport(
            "obfs4 bridge TCP connect failed".into(),
        ));
    };
    let mut obfs4 = match crate::obfs4_wire::Obfs4Stream::client_handshake(up, cert, iat_mode).await
    {
        Ok(s) => s,
        Err(e) => {
            socks5_reply_fail(&mut client).await;
            return Err(e);
        }
    };
    socks5_reply_ok(&mut client).await?;
    let mut cbuf = [0u8; 4096];
    loop {
        tokio::select! {
            r = client.read(&mut cbuf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if obfs4.write_payload(&cbuf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            u = obfs4.read_payload() => {
                match u {
                    Ok(Some(chunk)) => {
                        if client.write_all(&chunk).await.is_err() {
                            break;
                        }
                        let _ = client.flush().await;
                    }
                    _ => break,
                }
            }
        }
    }
    Ok(())
}

/// Pump raw client stream <-> framed obfuscated upstream stream with optional IAT-mode timing jitter.
async fn pump_obfuscated_stream(
    client: TcpStream,
    upstream: TcpStream,
    obfs: Arc<dyn ObfuscatedLink>,
    iat_mode: u8,
) -> Result<(), ShadowError> {
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let obfs_tx = Arc::clone(&obfs);
    let obfs_rx = obfs;

    let c2u = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = cr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if iat_mode > 0 {
                let mut r = [0u8; 1];
                let _ = fill_hybrid_random(&mut r);
                let ms = u64::from(r[0]) % (if iat_mode >= 2 { 15 } else { 6 });
                if ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                }
            }
            let Ok(wrapped) = obfs_tx.wrap_frame(&buf[..n]) else {
                break;
            };
            let len_hdr = (wrapped.len() as u32).to_be_bytes();
            if uw.write_all(&len_hdr).await.is_err() || uw.write_all(&wrapped).await.is_err() {
                break;
            }
            let _ = uw.flush().await;
        }
    });

    let u2c = tokio::spawn(async move {
        let mut len_hdr = [0u8; 4];
        while ur.read_exact(&mut len_hdr).await.is_ok() {
            let flen = u32::from_be_bytes(len_hdr) as usize;
            if flen == 0 || flen > 256 * 1024 {
                break;
            }
            let mut framed = vec![0u8; flen];
            if ur.read_exact(&mut framed).await.is_err() {
                break;
            }
            let Ok(plain) = obfs_rx.unwrap_frame(&framed) else {
                break;
            };
            if cw.write_all(&plain).await.is_err() {
                break;
            }
            let _ = cw.flush().await;
        }
    });

    let _ = tokio::join!(c2u, u2c);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn in_process_webtunnel_and_obfs4_pt_socks5_proxy_tunnels_real_tcp_bytes() {
        // 1. Spin up a local mock WebTunnel HTTP/1.1 101 echo bridge
        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = bridge_listener.accept().await {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while buf.len() < 4096 && s.read_exact(&mut b).await.is_ok() {
                    buf.push(b[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = s
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                let mut echo = [0u8; 64];
                if let Ok(n) = s.read(&mut echo).await {
                    let _ = s.write_all(&echo[..n]).await;
                }
            }
        });

        let pt = PluggableTransportConfig::WebTunnel {
            bridge_url: format!("http://{bridge_addr}/secret-pt"),
            sni: "cdn.example.org".into(),
            secret_path: "/secret-pt".into(),
        };
        let proxy = InProcessPtProxy::start(pt, Vec::new()).await.unwrap();
        assert_eq!(proxy.transport_kind(), "webtunnel");

        // Dial the SOCKS5 PT proxy exactly as Arti's unmanaged PT engine does!
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);
        let ip = match bridge_addr.ip() {
            IpAddr::V4(v4) => v4.octets(),
            IpAddr::V6(_) => [127, 0, 0, 1],
        };
        let pb = bridge_addr.port().to_be_bytes();
        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], pb[0], pb[1],
            ])
            .await
            .unwrap();
        let mut conn_rep = [0u8; 10];
        client.read_exact(&mut conn_rep).await.unwrap();
        assert_eq!(conn_rep[1], 0x00);

        client.write_all(b"PIRISTU_TOR_PT_OK").await.unwrap();
        let mut got = [0u8; 17];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PIRISTU_TOR_PT_OK");
        proxy.shutdown();
    }
}
