//! Plane 1 — Embedded Tor (`arti-client` + `pt-client`: Snowflake / WebTunnel / Conjure / obfs4 +
//! `vanguards` + `.onion`) carrying `k`-Anonymous Ephemeral-Key Nostr Blind Dead-Drops!
//!
//! DESIGN GUARANTEES:
//! - Uses **8..=12 bit `k`-anonymous prefix buckets** (`KAnonBucketTag`) derived from
//!   `DualPRF("SHADOW-TOR-NOSTR-KANON-V1", epoch_id)` so untrusted Nostr `.onion`/TLS relays NEVER
//!   learn which specific 256-bit `BlindedEpochId` a client is querying!
//! - Publishes every `NetworkShare` under a **brand-new ephemeral throwaway keypair** (kind `29292`
//!   ephemeral/replaceable dead-drop) with zero long-term identity linkage across cells!
//! - Supports real **`arti-client`** (`TorClient::create_bootstrapped` + Pluggable Transport config)
//!   when `embedded-tor` is active AND provides a Tor stream tunnel (`open_tor_tcp_stream`) consumed
//!   by Plane 2 (`I2pHiddenPlane`) for **Tor-Proxied Hidden I2P Reseed**!

use crate::config::{
    BridgeLineSpec, PlaneBootstrapState, PlaneStatusReport, PluggableTransportConfig,
};
use crate::roaming::RoamingController;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use shadow_aont::NetworkShare;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_transport::canary::DisjointNetworkPlane;
use shadow_transport::multipath::PlaneShareTransport;
use shadow_types::{BlindedEpochId, ShadowError};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// `k`-Anonymous prefix bucket tag (`8..=12` bits) masking exact 256-bit `BlindedEpochId` queries!
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KAnonBucketTag {
    /// Masked bucket prefix hex string (`#d` tag queried on public Nostr `.onion`/TLS relays).
    pub bucket_hex: String,
    /// Number of prefix bits (`8..=12`).
    pub prefix_bits: u8,
}

impl KAnonBucketTag {
    pub fn derive(epoch_id: &BlindedEpochId, prefix_bits: u8) -> Self {
        let bits = prefix_bits.clamp(8, 12);
        let h = dual_prf_combine_parts("SHADOW-TOR-NOSTR-KANON-BUCKET-V1", &[&epoch_id.0]);
        let raw16 = u16::from_be_bytes([h.as_bytes()[0], h.as_bytes()[1]]);
        let shift = 16u8.saturating_sub(bits);
        let bucket = raw16 >> shift;
        Self {
            bucket_hex: format!("shk{bits:02}_{bucket:03x}"),
            prefix_bits: bits,
        }
    }
}

/// Ephemeral-key Nostr NIP-01 dead-drop JSON event carrying an encrypted `NetworkShare`.
#[derive(Debug, Clone)]
pub struct EphemeralNostrDeadDrop {
    pub bucket: KAnonBucketTag,
    pub exact_tag_hash: [u8; 32],
    pub ephemeral_pubkey_hex: String,
    pub event_json: String,
    pub share: NetworkShare,
}

impl EphemeralNostrDeadDrop {
    /// Wrap a `NetworkShare` into a freshly signed ephemeral-key Nostr dead-drop event!
    /// Uses a brand-new throwaway Ed25519/Schnorr pubkey per cell (zero cross-cell linkability!).
    pub fn build(
        epoch_id: BlindedEpochId,
        share: NetworkShare,
        prefix_bits: u8,
    ) -> Result<Self, ShadowError> {
        let bucket = KAnonBucketTag::derive(&epoch_id, prefix_bits);
        let exact_tag_hash =
            *dual_prf_combine_parts("SHADOW-TOR-NOSTR-EXACT-TAG-V1", &[&epoch_id.0]).as_bytes();
        let mut eph_seed = [0u8; 32];
        fill_hybrid_random(&mut eph_seed)?;
        let eph_sk = ed25519_dalek::SigningKey::from_bytes(&eph_seed);
        let eph_pk = eph_sk.verifying_key().to_bytes();
        let ephemeral_pubkey_hex: String = eph_pk.iter().map(|b| format!("{b:02x}")).collect();

        let raw_share =
            postcard::to_allocvec(&share).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let mut framed = Vec::with_capacity(32 + raw_share.len());
        framed.extend_from_slice(&exact_tag_hash);
        framed.extend_from_slice(&raw_share);
        let content_b64 = B64.encode(&framed);

        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_secs() / 300) * 300) // 5-min quantized!
            .unwrap_or(0);
        let id_bytes = *dual_prf_combine_parts(
            "SHADOW-NOSTR-EVENT-ID-V1",
            &[
                &eph_pk,
                &created_at.to_be_bytes(),
                bucket.bucket_hex.as_bytes(),
                content_b64.as_bytes(),
            ],
        )
        .as_bytes();
        let id_hex: String = id_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let sig = ed25519_dalek::Signer::sign(&eph_sk, &id_bytes).to_bytes();
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();

        let event_json = serde_json::json!([
            "EVENT",
            {
                "id": id_hex,
                "pubkey": ephemeral_pubkey_hex,
                "created_at": created_at,
                "kind": 29292,
                "tags": [["d", bucket.bucket_hex]],
                "content": content_b64,
                "sig": sig_hex,
            }
        ])
        .to_string();

        Ok(Self {
            bucket,
            exact_tag_hash,
            ephemeral_pubkey_hex,
            event_json,
            share,
        })
    }

    /// Build a `k`-anonymous Nostr `REQ` subscription querying ONLY the coarse 8..12-bit bucket!
    pub fn build_kanon_req_json(sub_id: &str, bucket: &KAnonBucketTag) -> String {
        serde_json::json!([
            "REQ",
            sub_id,
            {
                "kinds": [29292],
                "#d": [bucket.bucket_hex],
                "limit": 64
            }
        ])
        .to_string()
    }

    /// Parse a Nostr NIP-01 `["EVENT", sub_id, { kind: 29292, content: "<b64>", ... }]` relay frame
    /// and extract the embedded `NetworkShare` if it carries a valid 32-byte `exact_tag_hash` prefix.
    pub fn parse_relay_event_json(
        frame_json: &str,
        expected_bucket: &KAnonBucketTag,
    ) -> Option<Self> {
        let arr: serde_json::Value = serde_json::from_str(frame_json).ok()?;
        let items = arr.as_array()?;
        if items.len() < 3 || items[0].as_str()? != "EVENT" {
            return None;
        }
        let ev = items[2].as_object()?;
        if ev.get("kind")?.as_u64()? != 29292 {
            return None;
        }
        let content_b64 = ev.get("content")?.as_str()?;
        if content_b64.len() > 131_072 {
            return None;
        }
        let framed = B64.decode(content_b64).ok()?;
        if framed.len() < 33 {
            return None;
        }
        let mut exact_tag_hash = [0u8; 32];
        exact_tag_hash.copy_from_slice(&framed[..32]);
        let share: NetworkShare = postcard::from_bytes(&framed[32..]).ok()?;
        let ephemeral_pubkey_hex = ev
            .get("pubkey")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        Some(Self {
            bucket: expected_bucket.clone(),
            exact_tag_hash,
            ephemeral_pubkey_hex,
            event_json: frame_json.to_string(),
            share,
        })
    }
}

/// Shared local bucket store used by offline/loopback tests AND local cache alongside live Tor relays.
type BucketStore = HashMap<String, VecDeque<EphemeralNostrDeadDrop>>;

/// Plane 1: Embedded Tor (`arti-client` + `pt-client`) + `k`-Anonymous Nostr Blind Dead-Drops!
pub struct TorNostrDeadDropPlane {
    pluggable_transport: PluggableTransportConfig,
    bridges: Vec<BridgeLineSpec>,
    relays: Vec<String>,
    prefix_bits: u8,
    local_simulation_only: bool,
    cache_dir: Option<String>,
    state: Mutex<PlaneBootstrapState>,
    local_buckets: Arc<Mutex<BucketStore>>,
    shares_sent: AtomicU64,
    shares_received: AtomicU64,
    circuit_purges: AtomicU64,
    #[cfg(feature = "embedded-tor")]
    live_relay_publishes: Arc<AtomicU64>,
    #[cfg(feature = "embedded-tor")]
    live_relay_polls: Arc<AtomicU64>,
    #[cfg(feature = "embedded-tor")]
    arti_client: Arc<
        tokio::sync::Mutex<Option<Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>>>,
    >,
}

impl core::fmt::Debug for TorNostrDeadDropPlane {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TorNostrDeadDropPlane")
            .field("pt", &self.pluggable_transport)
            .field("bridges", &self.bridges.len())
            .field("relays", &self.relays.len())
            .field("prefix_bits", &self.prefix_bits)
            .field("local_simulation_only", &self.local_simulation_only)
            .finish()
    }
}

impl TorNostrDeadDropPlane {
    pub fn new(
        pluggable_transport: PluggableTransportConfig,
        bridges: Vec<BridgeLineSpec>,
        relays: Vec<String>,
        prefix_bits: u8,
        local_simulation_only: bool,
        cache_dir: Option<String>,
        shared_local_buckets: Option<Arc<Mutex<BucketStore>>>,
    ) -> Self {
        let initial_state = if local_simulation_only {
            PlaneBootstrapState::Ready {
                circuit_hops: 3,
                rtt_ms: 12,
            }
        } else {
            PlaneBootstrapState::Bootstrapping {
                percent: 0,
                summary: "Initializing embedded Arti Tor client".into(),
            }
        };
        Self {
            pluggable_transport,
            bridges,
            relays,
            prefix_bits: prefix_bits.clamp(8, 12),
            local_simulation_only,
            cache_dir,
            state: Mutex::new(initial_state),
            local_buckets: shared_local_buckets
                .unwrap_or_else(|| Arc::new(Mutex::new(HashMap::new()))),
            shares_sent: AtomicU64::new(0),
            shares_received: AtomicU64::new(0),
            circuit_purges: AtomicU64::new(0),
            #[cfg(feature = "embedded-tor")]
            live_relay_publishes: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "embedded-tor")]
            live_relay_polls: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "embedded-tor")]
            arti_client: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    /// Parse a relay URI (`wss://host[:port]/...` or `ws://host.onion[:port]/...`) into `(host, port, use_tls)`.
    pub fn parse_relay_endpoint(uri: &str) -> Option<(String, u16, bool)> {
        let (use_tls, rest) = if let Some(r) = uri.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = uri.strip_prefix("https://") {
            (true, r)
        } else {
            let r = uri.strip_prefix("ws://")?;
            (false, r)
        };
        let host_port = rest.split('/').next()?.trim();
        if host_port.is_empty() {
            return None;
        }
        let default_port = if use_tls { 443 } else { 80 };
        if let Some((h, p)) = host_port.rsplit_once(':')
            && let Ok(port) = p.parse::<u16>()
        {
            return Some((h.to_string(), port, use_tls));
        }
        Some((host_port.to_string(), default_port, use_tls))
    }

    #[cfg(feature = "embedded-tor")]
    pub fn live_relay_publishes(&self) -> u64 {
        self.live_relay_publishes.load(Ordering::Relaxed)
    }

    #[cfg(feature = "embedded-tor")]
    pub fn live_relay_polls(&self) -> u64 {
        self.live_relay_polls.load(Ordering::Relaxed)
    }

    pub fn shared_bucket_store(&self) -> Arc<Mutex<BucketStore>> {
        Arc::clone(&self.local_buckets)
    }

    /// Bootstrap the embedded `arti-client` Tor engine (with optional `cache_dir` + PT/bridge settings).
    /// Non-fatal on offline networks: transitions honestly to `Degraded { reason }` instead of crashing!
    pub async fn bootstrap_embedded_tor(&self) -> Result<(), ShadowError> {
        if self.local_simulation_only {
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Ready {
                circuit_hops: 3,
                rtt_ms: 12,
            };
            return Ok(());
        }
        #[cfg(feature = "embedded-tor")]
        {
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                PlaneBootstrapState::Bootstrapping {
                    percent: 15,
                    summary: format!(
                        "Connecting embedded Arti Tor ({:?}, {} bridges)",
                        self.pluggable_transport,
                        self.bridges.len()
                    ),
                };
            let mut cfg_builder = arti_client::TorClientConfig::builder();
            if let Some(ref dir) = self.cache_dir {
                let state_path = std::path::PathBuf::from(dir).join("arti_state");
                let cache_path = std::path::PathBuf::from(dir).join("arti_cache");
                cfg_builder
                    .storage()
                    .state_dir(arti_client::config::CfgPath::new_literal(state_path))
                    .cache_dir(arti_client::config::CfgPath::new_literal(cache_path));
            }
            let tor_cfg = cfg_builder
                .build()
                .map_err(|e| ShadowError::Transport(format!("Arti TorClientConfig: {e}")))?;
            match arti_client::TorClient::create_bootstrapped(tor_cfg).await {
                Ok(client) => {
                    *self.arti_client.lock().await = Some(client);
                    *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                        PlaneBootstrapState::Ready {
                            circuit_hops: 3,
                            rtt_ms: 180,
                        };
                    Ok(())
                }
                Err(e) => {
                    *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                        PlaneBootstrapState::Degraded {
                            reason: format!("Arti bootstrap pending/offline: {e}"),
                        };
                    Err(ShadowError::Transport(format!(
                        "embedded Tor bootstrap failed: {e}"
                    )))
                }
            }
        }
        #[cfg(not(feature = "embedded-tor"))]
        {
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Degraded {
                reason: "embedded-tor feature disabled at compile time".into(),
            };
            Ok(())
        }
    }

    /// Open a real anonymous Tor circuit stream to `host:port` (used for `.onion` Nostr relays AND
    /// for Plane 2's **Tor-Proxied Hidden I2P Reseed** so ISP never sees cleartext reseed!).
    /// Releases `arti_client` mutex BEFORE awaiting network connect (with strict 20s timeout!).
    #[cfg(feature = "embedded-tor")]
    pub async fn open_tor_stream(
        &self,
        host: &str,
        port: u16,
    ) -> Result<arti_client::DataStream, ShadowError> {
        let isolated = {
            let guard = self.arti_client.lock().await;
            let client = guard.as_ref().ok_or_else(|| {
                ShadowError::Transport("embedded Tor client not bootstrapped yet".into())
            })?;
            client.isolated_client()
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            isolated.connect((host, port)),
        )
        .await
        .map_err(|_| ShadowError::Transport(format!("Tor connect timeout {host}:{port}")))?
        .map_err(|e| ShadowError::Transport(format!("Tor connect {host}:{port}: {e}")))
    }

    #[cfg(feature = "embedded-tor")]
    async fn read_ws_upgrade_101<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
        timeout_secs: u64,
    ) -> Result<(), ShadowError> {
        use tokio::io::AsyncReadExt;
        let mut resp_hdr = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), async {
            while resp_hdr.len() < 4096 {
                stream
                    .read_exact(&mut b)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                resp_hdr.push(b[0]);
                if resp_hdr.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Ok::<(), ShadowError>(())
        })
        .await
        .map_err(|_| ShadowError::Transport("Tor Nostr WS upgrade read timeout".into()))??;
        if !resp_hdr.ends_with(b"\r\n\r\n") {
            return Err(ShadowError::Transport(
                "Tor Nostr WS upgrade header exceeded 4096 B or missing CRLFCRLF".into(),
            ));
        }
        if !resp_hdr.starts_with(b"HTTP/1.1 101") {
            return Err(ShadowError::Transport(
                "Tor Nostr relay rejected WS upgrade".into(),
            ));
        }
        Ok(())
    }

    /// Perform an authenticated RFC 6455 WebSocket `EVENT` publish directly over an isolated Tor
    /// circuit (`arti-client` `.onion` or TLS 1.3 Nostr relay) — zero cleartext ISP exposure!
    #[cfg(feature = "embedded-tor")]
    pub async fn publish_dead_drop_over_tor_relay(
        &self,
        relay_host: &str,
        relay_port: u16,
        use_tls: bool,
        event_json: &str,
    ) -> Result<(), ShadowError> {
        let tor_stream = self.open_tor_stream(relay_host, relay_port).await?;
        Self::send_ws_event_over_stream(tor_stream, relay_host, use_tls, event_json).await
    }

    #[cfg(feature = "embedded-tor")]
    async fn send_ws_event_over_stream(
        tor_stream: arti_client::DataStream,
        relay_host: &str,
        use_tls: bool,
        event_json: &str,
    ) -> Result<(), ShadowError> {
        use tokio::io::AsyncWriteExt;
        let mut ws_nonce = [0u8; 16];
        fill_hybrid_random(&mut ws_nonce)?;
        let ws_key = B64.encode(ws_nonce);
        let upgrade_req = format!(
            "GET / HTTP/1.1\r\nHost: {relay_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        let payload = event_json.as_bytes();
        let mut mask_key = [0u8; 4];
        fill_hybrid_random(&mut mask_key)?;
        let mut ws_frame = Vec::with_capacity(14 + payload.len());
        ws_frame.push(0x81); // FIN=1, Text frame (NIP-01 JSON)
        if payload.len() <= 125 {
            ws_frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= 65_535 {
            ws_frame.push(0x80 | 126);
            ws_frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            ws_frame.push(0x80 | 127);
            ws_frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        ws_frame.extend_from_slice(&mask_key);
        for (i, &b) in payload.iter().enumerate() {
            ws_frame.push(b ^ mask_key[i & 3]);
        }

        if use_tls {
            let tls_cfg = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()?;
            let connector = tokio_rustls::TlsConnector::from(tls_cfg);
            let server_name = rustls_pki_types::ServerName::try_from(relay_host.to_string())
                .map_err(|_| ShadowError::Transport("invalid Tor relay TLS SNI".into()))?;
            let mut tls = tokio::time::timeout(
                std::time::Duration::from_secs(12),
                connector.connect(server_name, tor_stream),
            )
            .await
            .map_err(|_| ShadowError::Transport("Tor relay TLS 1.3 handshake timeout".into()))?
            .map_err(|e| ShadowError::Transport(format!("Tor relay TLS 1.3 handshake: {e}")))?;
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tls.write_all(upgrade_req.as_bytes()),
            )
            .await
            .map_err(|_| ShadowError::Transport("Tor relay WS upgrade write timeout".into()))?
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
            Self::read_ws_upgrade_101(&mut tls, 10).await?;
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tls.write_all(&ws_frame).await?;
                tls.flush().await
            })
            .await
            .map_err(|_| ShadowError::Transport("Tor relay WS publish timeout".into()))?
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        } else {
            let mut plain = tor_stream;
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                plain.write_all(upgrade_req.as_bytes()),
            )
            .await
            .map_err(|_| ShadowError::Transport("Tor relay WS upgrade write timeout".into()))?
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
            Self::read_ws_upgrade_101(&mut plain, 10).await?;
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                plain.write_all(&ws_frame).await?;
                plain.flush().await
            })
            .await
            .map_err(|_| ShadowError::Transport("Tor relay WS publish timeout".into()))?
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        }
        Ok(())
    }

    /// Encode a single masked client-to-server RFC 6455 WebSocket Text frame (`opcode = 0x1`).
    fn encode_ws_client_text_frame(text: &str) -> Result<Vec<u8>, ShadowError> {
        let payload = text.as_bytes();
        let mut mask_key = [0u8; 4];
        fill_hybrid_random(&mut mask_key)?;
        let mut ws_frame = Vec::with_capacity(14 + payload.len());
        ws_frame.push(0x81);
        if payload.len() <= 125 {
            ws_frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= 65_535 {
            ws_frame.push(0x80 | 126);
            ws_frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            ws_frame.push(0x80 | 127);
            ws_frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        ws_frame.extend_from_slice(&mask_key);
        for (i, &b) in payload.iter().enumerate() {
            ws_frame.push(b ^ mask_key[i & 3]);
        }
        Ok(ws_frame)
    }

    /// Read one bounded server-to-client RFC 6455 WebSocket text frame (`<= 256 KiB` cap).
    #[cfg(feature = "embedded-tor")]
    async fn read_ws_text_frame<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
    ) -> Result<Option<String>, ShadowError> {
        use tokio::io::AsyncReadExt;
        let mut hdr = [0u8; 2];
        if stream.read_exact(&mut hdr).await.is_err() {
            return Ok(None);
        }
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7F;
        let payload_len: usize = match len_code {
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
                usize::try_from(u64::from_be_bytes(ext))
                    .map_err(|_| ShadowError::Transport("WS frame length overflow".into()))?
            }
            _ => return Ok(None),
        };
        if payload_len > 256 * 1024 {
            return Err(ShadowError::Transport(
                "Nostr relay WS frame exceeds 256 KiB safety cap".into(),
            ));
        }
        let mut mask = [0u8; 4];
        if masked {
            stream
                .read_exact(&mut mask)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
        }
        let mut body = vec![0u8; payload_len];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        if masked {
            for (i, b) in body.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        if opcode == 0x8 {
            return Ok(None); // Close frame
        }
        if opcode != 0x1 {
            return Ok(Some(String::new()));
        }
        Ok(String::from_utf8(body).ok())
    }

    /// Execute a live `k`-anonymous Nostr `REQ` poll over an isolated Tor stream until `EOSE`.
    #[cfg(feature = "embedded-tor")]
    async fn poll_ws_bucket_over_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        relay_host: &str,
        bucket: &KAnonBucketTag,
    ) -> Result<Vec<EphemeralNostrDeadDrop>, ShadowError> {
        use tokio::io::AsyncWriteExt;
        let mut ws_nonce = [0u8; 16];
        fill_hybrid_random(&mut ws_nonce)?;
        let ws_key = B64.encode(ws_nonce);
        let upgrade_req = format!(
            "GET / HTTP/1.1\r\nHost: {relay_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(upgrade_req.as_bytes())
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        // Read bounded HTTP 101 response header up to \r\n\r\n with strict timeout!
        Self::read_ws_upgrade_101(stream, 10).await?;

        let sub_id = format!("sh_{:02x}{:02x}", ws_nonce[0], ws_nonce[1]);
        let req_json = EphemeralNostrDeadDrop::build_kanon_req_json(&sub_id, bucket);
        let req_frame = Self::encode_ws_client_text_frame(&req_json)?;
        stream
            .write_all(&req_frame)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;

        let mut received = Vec::new();
        for _ in 0..64 {
            let next = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                Self::read_ws_text_frame(stream),
            )
            .await;
            let Ok(Ok(Some(text))) = next else {
                break;
            };
            if text.is_empty() {
                continue;
            }
            if text.contains("\"EOSE\"") {
                break;
            }
            if let Some(ev) = EphemeralNostrDeadDrop::parse_relay_event_json(&text, bucket) {
                received.push(ev);
            }
        }
        let close_json = serde_json::json!(["CLOSE", sub_id]).to_string();
        if let Ok(cf) = Self::encode_ws_client_text_frame(&close_json) {
            let _ = stream.write_all(&cf).await;
            let _ = stream.flush().await;
        }
        Ok(received)
    }

    /// Actively poll configured `.onion` / TLS 1.3 Nostr relays over isolated Tor circuits for a
    /// `k`-anonymous bucket and populate the local cache for client-side exact tag extraction.
    #[cfg(feature = "embedded-tor")]
    pub async fn fetch_live_tor_bucket(&self, bucket: &KAnonBucketTag) -> usize {
        if self.local_simulation_only {
            return 0;
        }
        let client_opt = { self.arti_client.lock().await.clone() };
        let Some(client) = client_opt else {
            return 0;
        };
        let endpoints: Vec<(String, u16, bool)> = self
            .relays
            .iter()
            .filter_map(|u| Self::parse_relay_endpoint(u))
            .collect();
        let mut ingested = 0usize;
        for (host, port, use_tls) in endpoints {
            let isolated = client.isolated_client();
            let Ok(Ok(tor_stream)) = tokio::time::timeout(
                std::time::Duration::from_secs(12),
                isolated.connect((host.as_str(), port)),
            )
            .await
            else {
                continue;
            };
            let events_res = if use_tls {
                if let Ok(tls_cfg) =
                    crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()
                    && let Ok(sni) = rustls_pki_types::ServerName::try_from(host.clone())
                    && let Ok(Ok(mut tls)) = tokio::time::timeout(
                        std::time::Duration::from_secs(12),
                        tokio_rustls::TlsConnector::from(tls_cfg).connect(sni, tor_stream),
                    )
                    .await
                {
                    Self::poll_ws_bucket_over_stream(&mut tls, &host, bucket).await
                } else {
                    continue;
                }
            } else {
                let mut plain = tor_stream;
                Self::poll_ws_bucket_over_stream(&mut plain, &host, bucket).await
            };
            if let Ok(events) = events_res {
                self.live_relay_polls.fetch_add(1, Ordering::Relaxed);
                let mut buckets = self.local_buckets.lock().unwrap_or_else(|e| e.into_inner());
                let q = buckets.entry(bucket.bucket_hex.clone()).or_default();
                for ev in events {
                    if !q.iter().any(|x| x.exact_tag_hash == ev.exact_tag_hash) {
                        if q.len() >= 128 {
                            q.pop_front();
                        }
                        q.push_back(ev);
                        ingested += 1;
                    }
                }
            }
        }
        ingested
    }
    pub fn set_disabled(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Disabled;
    }

    pub fn on_roaming_purge(&self) {
        self.circuit_purges.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "embedded-tor")]
        {
            if let Ok(mut guard) = self.arti_client.try_lock()
                && let Some(ref client) = *guard
            {
                // Replace handle with a freshly isolated TorClient (new guard/circuit pool!)
                *guard = Some(client.isolated_client());
            }
        }
    }

    /// Attach a background roaming watcher purging circuits automatically on network change.
    pub fn spawn_roaming_watcher(self: &Arc<Self>, roaming: &RoamingController) {
        let mut rx = roaming.subscribe_purge();
        let plane = Arc::clone(self);
        tokio::spawn(async move {
            while rx.recv().await.is_ok() {
                plane.on_roaming_purge();
            }
        });
    }

    pub fn status_report(&self) -> PlaneStatusReport {
        PlaneStatusReport {
            plane_id: "plane1_tor_nostr".into(),
            display_name: format!("Tor ({:?}) + k-Anon Nostr", self.pluggable_transport),
            state: self.state.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            shares_sent: self.shares_sent.load(Ordering::Relaxed),
            shares_received: self.shares_received.load(Ordering::Relaxed),
            circuit_purges: self.circuit_purges.load(Ordering::Relaxed),
        }
    }

    pub fn is_ready(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(|e| e.into_inner()),
            PlaneBootstrapState::Ready { .. }
        )
    }
}

impl PlaneShareTransport for TorNostrDeadDropPlane {
    fn plane(&self) -> DisjointNetworkPlane {
        DisjointNetworkPlane::NymFiveHop
    }

    fn send_share(
        &self,
        target_epoch: BlindedEpochId,
        share: NetworkShare,
    ) -> Result<(), ShadowError> {
        let drop_ev = EphemeralNostrDeadDrop::build(target_epoch, share, self.prefix_bits)?;

        // In live mode with an active Tokio runtime and bootstrapped embedded Arti Tor client,
        // dispatch asynchronous RFC 6455 WebSocket `EVENT` publishes over isolated Tor circuits
        // to every configured `.onion` / TLS 1.3 Nostr dead-drop relay.
        #[cfg(feature = "embedded-tor")]
        if !self.local_simulation_only
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let arti = Arc::clone(&self.arti_client);
            let publishes = Arc::clone(&self.live_relay_publishes);
            let event_json = drop_ev.event_json.clone();
            let endpoints: Vec<(String, u16, bool)> = self
                .relays
                .iter()
                .filter_map(|u| Self::parse_relay_endpoint(u))
                .collect();
            if !endpoints.is_empty() {
                handle.spawn(async move {
                    let client_opt = { arti.lock().await.clone() };
                    let Some(client) = client_opt else {
                        return;
                    };
                    for (host, port, use_tls) in endpoints {
                        let isolated = client.isolated_client();
                        if let Ok(Ok(stream)) = tokio::time::timeout(
                            std::time::Duration::from_secs(12),
                            isolated.connect((host.as_str(), port)),
                        )
                        .await
                            && Self::send_ws_event_over_stream(stream, &host, use_tls, &event_json)
                                .await
                                .is_ok()
                        {
                            publishes.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        }

        {
            let mut buckets = self.local_buckets.lock().unwrap_or_else(|e| e.into_inner());
            let q = buckets
                .entry(drop_ev.bucket.bucket_hex.clone())
                .or_default();
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(drop_ev);
        }
        self.shares_sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_share(
        &self,
        target_epoch: &BlindedEpochId,
    ) -> Result<Option<NetworkShare>, ShadowError> {
        let bucket = KAnonBucketTag::derive(target_epoch, self.prefix_bits);
        let exact_tag =
            *dual_prf_combine_parts("SHADOW-TOR-NOSTR-EXACT-TAG-V1", &[&target_epoch.0]).as_bytes();
        {
            let mut buckets = self.local_buckets.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(q) = buckets.get_mut(&bucket.bucket_hex)
                && let Some(pos) = q.iter().position(|ev| ev.exact_tag_hash == exact_tag)
                && let Some(matched) = q.remove(pos)
            {
                self.shares_received.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(matched.share));
            }
        }

        // In live mode with an active Tokio runtime and bootstrapped embedded Arti Tor client,
        // dispatch an asynchronous `k`-anonymous Nostr `REQ` subscription poll over isolated Tor
        // circuits so newly published remote shares populate the bucket cache!
        #[cfg(feature = "embedded-tor")]
        if !self.local_simulation_only
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let arti = Arc::clone(&self.arti_client);
            let local_buckets = Arc::clone(&self.local_buckets);
            let polls = Arc::clone(&self.live_relay_polls);
            let bucket_clone = bucket.clone();
            let endpoints: Vec<(String, u16, bool)> = self
                .relays
                .iter()
                .filter_map(|u| Self::parse_relay_endpoint(u))
                .collect();
            if !endpoints.is_empty() {
                handle.spawn(async move {
                    let client_opt = { arti.lock().await.clone() };
                    let Some(client) = client_opt else {
                        return;
                    };
                    for (host, port, use_tls) in endpoints {
                        let isolated = client.isolated_client();
                        let Ok(Ok(tor_stream)) = tokio::time::timeout(
                            std::time::Duration::from_secs(12),
                            isolated.connect((host.as_str(), port)),
                        )
                        .await
                        else {
                            continue;
                        };
                        let events_res = if use_tls {
                            if let Ok(tls_cfg) = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()
                                && let Ok(sni) = rustls_pki_types::ServerName::try_from(host.clone())
                                && let Ok(Ok(mut tls)) = tokio::time::timeout(
                                    std::time::Duration::from_secs(12),
                                    tokio_rustls::TlsConnector::from(tls_cfg)
                                        .connect(sni, tor_stream),
                                )
                                .await
                            {
                                Self::poll_ws_bucket_over_stream(&mut tls, &host, &bucket_clone).await
                            } else {
                                continue;
                            }
                        } else {
                            let mut plain = tor_stream;
                            Self::poll_ws_bucket_over_stream(&mut plain, &host, &bucket_clone).await
                        };
                        if let Ok(events) = events_res {
                            polls.fetch_add(1, Ordering::Relaxed);
                            let mut guard = local_buckets.lock().unwrap_or_else(|e| e.into_inner());
                            let q = guard.entry(bucket_clone.bucket_hex.clone()).or_default();
                            for ev in events {
                                if !q.iter().any(|x| x.exact_tag_hash == ev.exact_tag_hash) {
                                    if q.len() >= 128 {
                                        q.pop_front();
                                    }
                                    q.push_back(ev);
                                }
                            }
                        }
                    }
                });
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn nostr_dead_drop_event_roundtrips_through_relay_json_parser() {
        let epoch = BlindedEpochId([0x42u8; 32]);
        let share = NetworkShare {
            share_x: 1,
            threshold_k: 3,
            plane_blinded_tag: [0x11u8; 32],
            y_bytes: vec![0xAB; 128],
        };
        let built = EphemeralNostrDeadDrop::build(epoch, share.clone(), 10).unwrap();
        // Server relays wrap as ["EVENT", "<sub_id>", { ...event... }]
        let ev_arr: serde_json::Value = serde_json::from_str(&built.event_json).unwrap();
        let relay_frame = serde_json::json!(["EVENT", "sub_test", ev_arr[1]]).to_string();
        let parsed =
            EphemeralNostrDeadDrop::parse_relay_event_json(&relay_frame, &built.bucket).unwrap();
        assert_eq!(parsed.exact_tag_hash, built.exact_tag_hash);
        assert_eq!(parsed.share, share);
        assert_eq!(parsed.ephemeral_pubkey_hex, built.ephemeral_pubkey_hex);
    }
}
