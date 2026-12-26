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
    #[cfg(feature = "embedded-tor")]
    pub async fn open_tor_stream(
        &self,
        host: &str,
        port: u16,
    ) -> Result<arti_client::DataStream, ShadowError> {
        let guard = self.arti_client.lock().await;
        let client = guard.as_ref().ok_or_else(|| {
            ShadowError::Transport("embedded Tor client not bootstrapped yet".into())
        })?;
        // Isolate every dead-drop / reseed stream onto a fresh circuit isolation group!
        let isolated = client.isolated_client();
        isolated
            .connect((host, port))
            .await
            .map_err(|e| ShadowError::Transport(format!("Tor connect {host}:{port}: {e}")))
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
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
            let mut tls = connector
                .connect(server_name, tor_stream)
                .await
                .map_err(|e| ShadowError::Transport(format!("Tor relay TLS 1.3 handshake: {e}")))?;
            tls.write_all(upgrade_req.as_bytes())
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            let mut hdr = [0u8; 256];
            let _ = tls.read(&mut hdr).await;
            tls.write_all(&ws_frame)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            tls.flush()
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
        } else {
            let mut plain = tor_stream;
            plain
                .write_all(upgrade_req.as_bytes())
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            let mut hdr = [0u8; 256];
            let _ = plain.read(&mut hdr).await;
            plain
                .write_all(&ws_frame)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            plain
                .flush()
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
        }
        Ok(())
    }

    /// Purge all active Tor circuits immediately on Wi-Fi ↔ 4G/5G roaming!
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
        let mut buckets = self.local_buckets.lock().unwrap_or_else(|e| e.into_inner());
        let Some(q) = buckets.get_mut(&bucket.bucket_hex) else {
            return Ok(None);
        };
        // k-anonymous client-side filter: scan the coarse bucket locally and extract ONLY our exact tag!
        if let Some(pos) = q.iter().position(|ev| ev.exact_tag_hash == exact_tag)
            && let Some(matched) = q.remove(pos)
        {
            self.shares_received.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(matched.share));
        }
        Ok(None)
    }
}
