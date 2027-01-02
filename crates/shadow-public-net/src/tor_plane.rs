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
use k256::schnorr::SigningKey as Bip340SigningKey;
use sha2::{Digest, Sha256};
use shadow_aont::NetworkShare;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_transport::canary::DisjointNetworkPlane;
use shadow_transport::multipath::PlaneShareTransport;
use shadow_types::{BlindedEpochId, ShadowError};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// NIP-78 Application-Specific Data event kind (`30078`) — stored by public Nostr relays so
/// asynchronous `REQ` polling retrieves dead-drop cells (unlike ephemeral `20000..29999`!).
pub const NOSTR_DEAD_DROP_KIND: u64 = 30_078;

const MAX_CONSUMED_NOSTR_IDS: usize = 4_096;
/// K6 FIX: Raised from 256 -> 20,000 so `> 1.5 MB` (400..16,000+ cell) attachments NEVER drop cells!
pub const MAX_PENDING_LIVE_PUBLISHES: usize = 20_000;
const LIVE_BUCKET_POLL_MIN_INTERVAL_MS: u64 = 2_000;
const MAX_NIP13_AUTO_POW_BITS: u8 = 20;

fn sha256_leading_zero_bits(digest: &[u8; 32]) -> u8 {
    let mut bits = 0u8;
    for &b in digest {
        if b == 0 {
            bits = bits.saturating_add(8);
        } else {
            bits = bits.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    bits
}

/// Parse a Nostr relay NIP-13 PoW rejection message (`"pow: difficulty 16 is less than 20"` / `"pow: difficulty 12 required"`).
pub fn parse_nip13_pow_requirement(msg: &str) -> Option<u8> {
    let lower = msg.to_ascii_lowercase();
    if !lower.contains("pow") {
        return None;
    }
    let mut found_nums = Vec::new();
    for tok in lower.split(|c: char| !c.is_ascii_digit()) {
        if !tok.is_empty()
            && let Ok(n) = tok.parse::<u8>()
            && (1..=32).contains(&n)
        {
            found_nums.push(n);
        }
    }
    found_nums
        .into_iter()
        .max()
        .map(|n| n.min(MAX_NIP13_AUTO_POW_BITS))
}

/// Re-mine an existing `["EVENT", { ... }]` Nostr dead-drop JSON with NIP-13 `["nonce", "<n>", "<target>"]`
/// using a fresh throwaway BIP-340 secp256k1 keypair (`K6` FIX — zero user identity linkage!).
pub fn remine_event_json_with_nip13_pow(
    event_json: &str,
    target_bits: u8,
) -> Result<String, ShadowError> {
    let bits = target_bits.min(MAX_NIP13_AUTO_POW_BITS);
    let val: serde_json::Value =
        serde_json::from_str(event_json).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let arr = val
        .as_array()
        .filter(|a| a.len() >= 2)
        .ok_or_else(|| ShadowError::Serialization("invalid Nostr EVENT frame".into()))?;
    let ev = arr[1]
        .as_object()
        .ok_or_else(|| ShadowError::Serialization("invalid Nostr EVENT object".into()))?;
    let created_at = ev.get("created_at").and_then(|v| v.as_u64()).unwrap_or(0);
    let kind = ev
        .get("kind")
        .and_then(|v| v.as_u64())
        .unwrap_or(NOSTR_DEAD_DROP_KIND);
    let content = ev
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut base_tags: Vec<serde_json::Value> = ev
        .get("tags")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    base_tags.retain(|t| {
        t.as_array()
            .and_then(|a| a.first())
            .and_then(|s| s.as_str())
            != Some("nonce")
    });

    let mut eph_seed = [0u8; 32];
    let eph_sk = loop {
        fill_hybrid_random(&mut eph_seed)?;
        if let Ok(sk) = Bip340SigningKey::from_bytes(&eph_seed) {
            break sk;
        }
    };
    let pub_hex = encode_hex_lower(&eph_sk.verifying_key().to_bytes());
    let bits_str = bits.to_string();

    let mut nonce = 0u64;
    let (id_bytes, final_tags) = loop {
        let mut tags = base_tags.clone();
        tags.push(serde_json::json!(["nonce", nonce.to_string(), bits_str]));
        let canonical =
            serde_json::json!([0, pub_hex, created_at, kind, tags, content]).to_string();
        let digest = Sha256::digest(canonical.as_bytes());
        let mut arr32 = [0u8; 32];
        arr32.copy_from_slice(&digest);
        if sha256_leading_zero_bits(&arr32) >= bits {
            break (arr32, tags);
        }
        nonce = nonce.wrapping_add(1);
    };

    let id_hex = encode_hex_lower(&id_bytes);
    let mut aux_rand = [0u8; 32];
    fill_hybrid_random(&mut aux_rand)?;
    let sig = eph_sk
        .sign_raw(&id_bytes, &aux_rand)
        .map_err(|_| ShadowError::Crypto("BIP-340 NIP-13 re-sign failed"))?;
    let sig_hex = encode_hex_lower(&sig.to_bytes());

    Ok(serde_json::json!([
        "EVENT",
        {
            "id": id_hex,
            "pubkey": pub_hex,
            "created_at": created_at,
            "kind": kind,
            "tags": final_tags,
            "content": content,
            "sig": sig_hex,
        }
    ])
    .to_string())
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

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

/// Ephemeral-key Nostr NIP-01 + BIP-340 Schnorr dead-drop JSON event carrying an encrypted `NetworkShare`.
#[derive(Debug, Clone)]
pub struct EphemeralNostrDeadDrop {
    pub event_id: String,
    pub bucket: KAnonBucketTag,
    pub exact_tag_hash: [u8; 32],
    pub ephemeral_pubkey_hex: String,
    pub event_json: String,
    pub share: NetworkShare,
}

impl EphemeralNostrDeadDrop {
    /// Wrap a `NetworkShare` into a genuinely NIP-01 / BIP-340 secp256k1 Schnorr-signed Nostr
    /// `kind: 30078` stored dead-drop event!
    /// Uses a brand-new throwaway secp256k1 keypair + random `d` tag per cell (zero linkability,
    /// zero multi-cell overwrite inside the same `k`-anonymous `#t` bucket!).
    pub fn build(
        epoch_id: BlindedEpochId,
        share: NetworkShare,
        prefix_bits: u8,
    ) -> Result<Self, ShadowError> {
        let bucket = KAnonBucketTag::derive(&epoch_id, prefix_bits);
        let exact_tag_hash =
            *dual_prf_combine_parts("SHADOW-TOR-NOSTR-EXACT-TAG-V1", &[&epoch_id.0]).as_bytes();

        // Generate a throwaway secp256k1 BIP-340 keypair for this single dead-drop cell.
        let mut eph_seed = [0u8; 32];
        let eph_sk = loop {
            fill_hybrid_random(&mut eph_seed)?;
            if let Ok(sk) = Bip340SigningKey::from_bytes(&eph_seed) {
                break sk;
            }
        };
        let eph_pk_bytes = eph_sk.verifying_key().to_bytes();
        let ephemeral_pubkey_hex = encode_hex_lower(&eph_pk_bytes);

        let mut unique_d_bytes = [0u8; 16];
        fill_hybrid_random(&mut unique_d_bytes)?;
        let unique_d_hex = encode_hex_lower(&unique_d_bytes);

        let raw_share =
            postcard::to_allocvec(&share).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let mut framed = Vec::with_capacity(32 + raw_share.len());
        framed.extend_from_slice(&exact_tag_hash);
        framed.extend_from_slice(&raw_share);
        let content_b64 = B64.encode(&framed);

        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_secs() / 300) * 300) // 5-min quantized, within every relay's skew window!
            .unwrap_or(0);
        let tags = serde_json::json!([["d", unique_d_hex], ["t", bucket.bucket_hex]]);

        // Canonical NIP-01 event ID: SHA-256([0, pubkey_hex, created_at, kind, tags, content])
        let canonical = serde_json::json!([
            0,
            ephemeral_pubkey_hex,
            created_at,
            NOSTR_DEAD_DROP_KIND,
            tags,
            content_b64
        ])
        .to_string();
        let id_digest = Sha256::digest(canonical.as_bytes());
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&id_digest);
        let id_hex = encode_hex_lower(&id_bytes);

        let mut aux_rand = [0u8; 32];
        fill_hybrid_random(&mut aux_rand)?;
        let sig = eph_sk
            .sign_raw(&id_bytes, &aux_rand)
            .map_err(|_| ShadowError::Crypto("BIP-340 Nostr signing failed"))?;
        let sig_hex = encode_hex_lower(&sig.to_bytes());

        let event_json = serde_json::json!([
            "EVENT",
            {
                "id": id_hex,
                "pubkey": ephemeral_pubkey_hex,
                "created_at": created_at,
                "kind": NOSTR_DEAD_DROP_KIND,
                "tags": tags,
                "content": content_b64,
                "sig": sig_hex,
            }
        ])
        .to_string();

        Ok(Self {
            event_id: id_hex,
            bucket,
            exact_tag_hash,
            ephemeral_pubkey_hex,
            event_json,
            share,
        })
    }

    /// Build a `k`-anonymous Nostr `REQ` subscription querying ONLY the coarse 8..12-bit `#t` bucket!
    pub fn build_kanon_req_json(sub_id: &str, bucket: &KAnonBucketTag) -> String {
        Self::build_kanon_multi_bucket_req_json(
            sub_id,
            std::slice::from_ref(&bucket.bucket_hex),
            None,
        )
    }

    /// Y5 FIX: Build a single batched multi-bucket `k`-anonymous Nostr `REQ` subscription querying
    /// ALL active `#t` buckets in ONE filter (with optional `since` cursor) over persistent Tor WS!
    pub fn build_kanon_multi_bucket_req_json(
        sub_id: &str,
        buckets: &[String],
        since: Option<u64>,
    ) -> String {
        let mut filter = serde_json::json!({
            "kinds": [NOSTR_DEAD_DROP_KIND],
            "#t": buckets,
            "limit": 512,
        });
        if let Some(s) = since
            && let Some(obj) = filter.as_object_mut()
        {
            obj.insert("since".into(), serde_json::json!(s));
        }
        serde_json::json!(["REQ", sub_id, filter]).to_string()
    }

    /// Parse a Nostr NIP-01 `["EVENT", sub_id, { kind: 30078, content: "<b64>", ... }]` relay frame
    /// and extract the embedded `NetworkShare` (resolving bucket from `#t` tag when multi-bucket polling!).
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
        let kind = ev.get("kind")?.as_u64()?;
        if kind != NOSTR_DEAD_DROP_KIND && kind != 29292 {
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
        let event_id = ev
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| encode_hex_lower(&Sha256::digest(framed)));
        let ephemeral_pubkey_hex = ev
            .get("pubkey")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let resolved_bucket_hex = ev
            .get("tags")
            .and_then(|t| t.as_array())
            .and_then(|tags| {
                tags.iter().find_map(|tag| {
                    let pair = tag.as_array()?;
                    if pair.len() >= 2 && pair[0].as_str() == Some("t") {
                        pair[1].as_str().map(str::to_string)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_else(|| expected_bucket.bucket_hex.clone());
        Some(Self {
            event_id,
            bucket: KAnonBucketTag {
                bucket_hex: resolved_bucket_hex,
                prefix_bits: expected_bucket.prefix_bits,
            },
            exact_tag_hash,
            ephemeral_pubkey_hex,
            event_json: frame_json.to_string(),
            share,
        })
    }
}

/// Persistent single-socket Tor+TLS1.3+WS connection per Nostr relay (`Y5` FIX — eliminates
/// 50 Tor circuits/2s churn down to <= 5 persistent circuits with instant roaming teardown!).
#[cfg(feature = "embedded-tor")]
enum PersistentRelayStream {
    Tls(Box<tokio_rustls::client::TlsStream<arti_client::DataStream>>),
    Plain(Box<arti_client::DataStream>),
}

#[cfg(feature = "embedded-tor")]
struct PersistentRelayEntry {
    stream: PersistentRelayStream,
    last_since_secs: Option<u64>,
}

#[cfg(feature = "embedded-tor")]
type PersistentRelayMap = HashMap<String, Arc<tokio::sync::Mutex<Option<PersistentRelayEntry>>>>;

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
    consumed_ids: Arc<Mutex<(VecDeque<String>, HashSet<String>)>>,
    pending_live_publishes: Arc<Mutex<VecDeque<String>>>,
    publish_worker_active: Arc<AtomicBool>,
    registered_poll_buckets: Arc<Mutex<HashSet<String>>>,
    poll_worker_active: Arc<AtomicBool>,
    last_batched_poll_ms: Arc<AtomicU64>,
    runtime_handle: Mutex<Option<tokio::runtime::Handle>>,
    shares_sent: AtomicU64,
    shares_received: AtomicU64,
    circuit_purges: AtomicU64,
    #[cfg(feature = "embedded-tor")]
    persistent_pool: Arc<Mutex<PersistentRelayMap>>,
    #[cfg(feature = "embedded-tor")]
    live_relay_publishes: Arc<AtomicU64>,
    #[cfg(feature = "embedded-tor")]
    live_relay_polls: Arc<AtomicU64>,
    #[cfg(feature = "embedded-tor")]
    arti_client: Arc<
        tokio::sync::Mutex<Option<Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>>>,
    >,
    pt_proxy: Arc<tokio::sync::Mutex<Option<crate::pt_bridge::InProcessPtProxy>>>,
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
            consumed_ids: Arc::new(Mutex::new((VecDeque::new(), HashSet::new()))),
            pending_live_publishes: Arc::new(Mutex::new(VecDeque::new())),
            publish_worker_active: Arc::new(AtomicBool::new(false)),
            registered_poll_buckets: Arc::new(Mutex::new(HashSet::new())),
            poll_worker_active: Arc::new(AtomicBool::new(false)),
            last_batched_poll_ms: Arc::new(AtomicU64::new(0)),
            runtime_handle: Mutex::new(None),
            shares_sent: AtomicU64::new(0),
            shares_received: AtomicU64::new(0),
            circuit_purges: AtomicU64::new(0),
            #[cfg(feature = "embedded-tor")]
            persistent_pool: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(feature = "embedded-tor")]
            live_relay_publishes: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "embedded-tor")]
            live_relay_polls: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "embedded-tor")]
            arti_client: Arc::new(tokio::sync::Mutex::new(None)),
            pt_proxy: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub async fn pt_proxy_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.pt_proxy
            .lock()
            .await
            .as_ref()
            .map(crate::pt_bridge::InProcessPtProxy::local_addr)
    }

    /// Attach a dedicated Tokio runtime handle so synchronous JNI callers still execute live Tor
    /// WebSocket publishing and polling without requiring a thread-local Tokio runtime!
    pub fn set_runtime_handle(&self, handle: tokio::runtime::Handle) {
        *self
            .runtime_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    fn resolve_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
    }

    fn record_consumed_event_id(
        consumed_lock: &Arc<Mutex<(VecDeque<String>, HashSet<String>)>>,
        event_id: &str,
    ) {
        let mut guard = consumed_lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.1.insert(event_id.to_string()) {
            guard.0.push_back(event_id.to_string());
            while guard.0.len() > MAX_CONSUMED_NOSTR_IDS {
                if let Some(old) = guard.0.pop_front() {
                    guard.1.remove(&old);
                }
            }
        }
    }

    fn is_consumed_event_id(
        consumed_lock: &Arc<Mutex<(VecDeque<String>, HashSet<String>)>>,
        event_id: &str,
    ) -> bool {
        consumed_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .contains(event_id)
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
            let use_pt = !matches!(
                self.pluggable_transport,
                PluggableTransportConfig::DirectTor
            ) || !self.bridges.is_empty();

            let mut cfg_builder = arti_client::TorClientConfig::builder();
            if use_pt {
                // Launch pure-Rust in-process SOCKS5 Pluggable Transport proxy (ZERO external Go binaries!)
                let proxy = crate::pt_bridge::InProcessPtProxy::start(
                    self.pluggable_transport.clone(),
                    self.bridges.clone(),
                )
                .await?;
                let proxy_addr = proxy.local_addr();
                let proto_name = proxy.transport_kind().to_string();
                *self.pt_proxy.lock().await = Some(proxy);

                let mut configured_arti_bridges = 0usize;
                for spec in &self.bridges {
                    if let Ok(bcfg) = spec
                        .raw_line
                        .parse::<arti_client::config::BridgeConfigBuilder>()
                    {
                        cfg_builder.bridges().bridges().push(bcfg);
                        configured_arti_bridges += 1;
                    }
                }
                if configured_arti_bridges > 0
                    && let Ok(pt_name) = proto_name.parse()
                {
                    let mut tc = arti_client::config::pt::TransportConfigBuilder::default();
                    tc.protocols(vec![pt_name]).proxy_addr(proxy_addr);
                    cfg_builder.bridges().transports().push(tc);
                    cfg_builder
                        .bridges()
                        .enabled(arti_client::config::BoolOrAuto::Explicit(true));
                }

                *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                    PlaneBootstrapState::Bootstrapping {
                        percent: 20,
                        summary: format!(
                            "Connecting Arti Tor via in-process {proto_name} PT ({proxy_addr})"
                        ),
                    };
            } else {
                *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                    PlaneBootstrapState::Bootstrapping {
                        percent: 15,
                        summary: "Connecting embedded Arti Tor (Direct 3-Hop Circuit)".into(),
                    };
            }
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
                    // Flush any invite/handshake cells queued while Tor was bootstrapping!
                    self.flush_pending_live_publishes().await;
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
        Self::send_ws_event_over_stream(tor_stream, relay_host, relay_port, use_tls, event_json)
            .await
    }

    /// Encode a single masked client-to-server RFC 6455 control frame (e.g. PONG `opcode = 0xA`).
    #[cfg(feature = "embedded-tor")]
    fn encode_ws_client_control_frame(opcode: u8, payload: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let len = payload.len().min(125);
        let mut mask_key = [0u8; 4];
        fill_hybrid_random(&mut mask_key)?;
        let mut ws_frame = Vec::with_capacity(6 + len);
        ws_frame.push(0x80 | (opcode & 0x0F));
        ws_frame.push(0x80 | (len as u8));
        ws_frame.extend_from_slice(&mask_key);
        for (i, &b) in payload[..len].iter().enumerate() {
            ws_frame.push(b ^ mask_key[i & 3]);
        }
        Ok(ws_frame)
    }

    /// Build a zero-identity throwaway NIP-42 `["AUTH", { kind: 22242, ... }]` frame signed with a
    /// brand-new ephemeral BIP-340 secp256k1 keypair (never linked to user identity!).
    #[cfg(feature = "embedded-tor")]
    fn build_ephemeral_nip42_auth_frame(
        relay_url: &str,
        challenge: &str,
    ) -> Result<(String, String), ShadowError> {
        let mut eph_seed = [0u8; 32];
        let eph_sk = loop {
            fill_hybrid_random(&mut eph_seed)?;
            if let Ok(sk) = Bip340SigningKey::from_bytes(&eph_seed) {
                break sk;
            }
        };
        let pub_hex = encode_hex_lower(&eph_sk.verifying_key().to_bytes());
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let tags = serde_json::json!([["relay", relay_url], ["challenge", challenge]]);
        let canonical =
            serde_json::json!([0, pub_hex, created_at, 22_242u64, tags, ""]).to_string();
        let id_digest = Sha256::digest(canonical.as_bytes());
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&id_digest);
        let id_hex = encode_hex_lower(&id_bytes);
        let mut aux_rand = [0u8; 32];
        fill_hybrid_random(&mut aux_rand)?;
        let sig = eph_sk
            .sign_raw(&id_bytes, &aux_rand)
            .map_err(|_| ShadowError::Crypto("BIP-340 NIP-42 AUTH signing failed"))?;
        let sig_hex = encode_hex_lower(&sig.to_bytes());
        let frame = serde_json::json!([
            "AUTH",
            {
                "id": id_hex,
                "pubkey": pub_hex,
                "created_at": created_at,
                "kind": 22_242u64,
                "tags": tags,
                "content": "",
                "sig": sig_hex,
            }
        ])
        .to_string();
        Ok((id_hex, frame))
    }

    #[cfg(feature = "embedded-tor")]
    fn parse_nostr_auth_challenge(frame: &str) -> Option<String> {
        let v: serde_json::Value = serde_json::from_str(frame).ok()?;
        let arr = v.as_array()?;
        if arr.len() >= 2 && arr[0].as_str() == Some("AUTH") {
            arr[1].as_str().map(str::to_string)
        } else {
            None
        }
    }

    #[cfg(feature = "embedded-tor")]
    fn parse_nostr_ok_ack_with_msg(frame: &str) -> Option<(String, bool, String)> {
        let v: serde_json::Value = serde_json::from_str(frame).ok()?;
        let arr = v.as_array()?;
        if arr.len() >= 3 && arr[0].as_str() == Some("OK") {
            let msg = arr
                .get(3)
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            Some((arr[1].as_str()?.to_string(), arr[2].as_bool()?, msg))
        } else {
            None
        }
    }

    #[cfg(feature = "embedded-tor")]
    fn parse_nostr_ok_ack(frame: &str) -> Option<(String, bool)> {
        Self::parse_nostr_ok_ack_with_msg(frame).map(|(id, ok, _)| (id, ok))
    }

    #[cfg(feature = "embedded-tor")]
    async fn answer_nip42_auth_if_challenged<
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    >(
        stream: &mut S,
        relay_url: &str,
        challenge: &str,
    ) -> Result<(), ShadowError> {
        use tokio::io::AsyncWriteExt;
        let (auth_id, auth_json) = Self::build_ephemeral_nip42_auth_frame(relay_url, challenge)?;
        let ws_frame = Self::encode_ws_client_text_frame(&auth_json)?;
        tokio::time::timeout(std::time::Duration::from_secs(6), async {
            stream.write_all(&ws_frame).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| ShadowError::Transport("NIP-42 AUTH write timeout".into()))?
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
        // Wait briefly (cancel-safe on byte 0) for relay OK ack on our ephemeral NIP-42 AUTH event
        for _ in 0..3 {
            match Self::read_ws_text_frame_with_timeout(
                stream,
                Some(std::time::Duration::from_millis(900)),
            )
            .await
            {
                Ok(Some(msg)) => {
                    if let Some((ok_id, _)) = Self::parse_nostr_ok_ack(&msg)
                        && ok_id == auth_id
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    #[cfg(feature = "embedded-tor")]
    fn canonical_relay_url(host: &str, port: u16, use_tls: bool) -> String {
        match (use_tls, port) {
            (true, 443) => format!("wss://{host}"),
            (false, 80) => format!("ws://{host}"),
            (true, p) => format!("wss://{host}:{p}"),
            (false, p) => format!("ws://{host}:{p}"),
        }
    }

    #[cfg(feature = "embedded-tor")]
    async fn send_ws_events_batch_over_stream<
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    >(
        stream: &mut S,
        relay_host: &str,
        relay_url: &str,
        events: &[String],
    ) -> Result<Vec<bool>, ShadowError> {
        use tokio::io::AsyncWriteExt;
        let mut ws_nonce = [0u8; 16];
        fill_hybrid_random(&mut ws_nonce)?;
        let ws_key = B64.encode(ws_nonce);
        let upgrade_req = format!(
            "GET / HTTP/1.1\r\nHost: {relay_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            stream.write_all(upgrade_req.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| ShadowError::Transport("Tor relay WS upgrade write timeout".into()))?
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
        Self::read_ws_upgrade_101(stream, 10).await?;

        // Peek briefly (350ms, cancel-safe on byte 0 only!) for an immediate NIP-42 `["AUTH", challenge]` greeting!
        if let Ok(Some(greeting)) = Self::read_ws_text_frame_with_timeout(
            stream,
            Some(std::time::Duration::from_millis(350)),
        )
        .await
            && let Some(challenge) = Self::parse_nostr_auth_challenge(&greeting)
        {
            let _ = Self::answer_nip42_auth_if_challenged(stream, relay_url, &challenge).await;
        }

        let mut accepted_mask = vec![false; events.len()];
        for (idx, event_json) in events.iter().enumerate() {
            if idx > 0 {
                // Gentle 60ms pacing prevents public Nostr relay rate-limits on 19-cell PQ invites!
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            }
            let mut active_event = event_json.clone();
            for attempt in 0..3 {
                if attempt > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                }
                let ws_frame = Self::encode_ws_client_text_frame(&active_event)?;
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    stream.write_all(&ws_frame).await?;
                    stream.flush().await
                })
                .await
                .map_err(|_| ShadowError::Transport("Tor relay WS publish timeout".into()))?
                .map_err(|e| ShadowError::Transport(e.to_string()))?;

                for _ in 0..6 {
                    match Self::read_ws_text_frame_with_timeout(
                        stream,
                        Some(std::time::Duration::from_secs(3)),
                    )
                    .await
                    {
                        Ok(Some(ack)) if !ack.is_empty() => {
                            if let Some(challenge) = Self::parse_nostr_auth_challenge(&ack) {
                                let _ = Self::answer_nip42_auth_if_challenged(
                                    stream, relay_url, &challenge,
                                )
                                .await;
                                break;
                            }
                            if let Some((_id, ok, msg)) = Self::parse_nostr_ok_ack_with_msg(&ack) {
                                if ok {
                                    accepted_mask[idx] = true;
                                } else if let Some(req_pow) = parse_nip13_pow_requirement(&msg)
                                    && let Ok(mined) =
                                        remine_event_json_with_nip13_pow(&active_event, req_pow)
                                {
                                    // K6 FIX: Relay demanded NIP-13 PoW -> mine & retry cleanly!
                                    active_event = mined;
                                }
                                break;
                            }
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => return Ok(accepted_mask),
                        Err(_) => {
                            // Do NOT falsely mark timed-out/unacknowledged writes as accepted!
                            break;
                        }
                    }
                }
                if accepted_mask[idx] {
                    break;
                }
            }
        }
        Ok(accepted_mask)
    }

    /// Y5 FIX: Open or reuse a persistent authenticated Tor+TLS1.3+WS connection for a relay!
    #[cfg(feature = "embedded-tor")]
    async fn open_authenticated_relay_stream(
        client: &Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>,
        host: &str,
        port: u16,
        use_tls: bool,
    ) -> Result<PersistentRelayStream, ShadowError> {
        use tokio::io::AsyncWriteExt;
        let isolated = client.isolated_client();
        let tor_stream = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            isolated.connect((host, port)),
        )
        .await
        .map_err(|_| ShadowError::Transport("Tor persistent relay connect timeout".into()))?
        .map_err(|e| ShadowError::Transport(e.to_string()))?;

        let relay_url = Self::canonical_relay_url(host, port, use_tls);
        let mut ws_nonce = [0u8; 16];
        fill_hybrid_random(&mut ws_nonce)?;
        let ws_key = B64.encode(ws_nonce);
        let upgrade_req = format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );

        if use_tls {
            let tls_cfg = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()?;
            let sni = rustls_pki_types::ServerName::try_from(host.to_string())
                .map_err(|_| ShadowError::Transport("invalid Tor relay SNI".into()))?;
            let mut tls = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                tokio_rustls::TlsConnector::from(tls_cfg).connect(sni, tor_stream),
            )
            .await
            .map_err(|_| ShadowError::Transport("Tor persistent relay TLS timeout".into()))?
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
            tls.write_all(upgrade_req.as_bytes())
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            tls.flush()
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            Self::read_ws_upgrade_101(&mut tls, 10).await?;
            if let Ok(Some(g)) = Self::read_ws_text_frame_with_timeout(
                &mut tls,
                Some(std::time::Duration::from_millis(300)),
            )
            .await
                && let Some(ch) = Self::parse_nostr_auth_challenge(&g)
            {
                let _ = Self::answer_nip42_auth_if_challenged(&mut tls, &relay_url, &ch).await;
            }
            Ok(PersistentRelayStream::Tls(Box::new(tls)))
        } else {
            let mut plain = tor_stream;
            plain
                .write_all(upgrade_req.as_bytes())
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            plain
                .flush()
                .await
                .map_err(|e| ShadowError::Transport(e.to_string()))?;
            Self::read_ws_upgrade_101(&mut plain, 10).await?;
            if let Ok(Some(g)) = Self::read_ws_text_frame_with_timeout(
                &mut plain,
                Some(std::time::Duration::from_millis(300)),
            )
            .await
                && let Some(ch) = Self::parse_nostr_auth_challenge(&g)
            {
                let _ = Self::answer_nip42_auth_if_challenged(&mut plain, &relay_url, &ch).await;
            }
            Ok(PersistentRelayStream::Plain(Box::new(plain)))
        }
    }

    #[cfg(feature = "embedded-tor")]
    async fn send_events_on_existing_ws<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        relay_url: &str,
        events: &[String],
    ) -> Result<Vec<bool>, ShadowError> {
        use tokio::io::AsyncWriteExt;
        let mut accepted = vec![false; events.len()];
        for (idx, ev_json) in events.iter().enumerate() {
            if idx > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(45)).await;
            }
            let mut active = ev_json.clone();
            for attempt in 0..3 {
                if attempt > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
                let frame = Self::encode_ws_client_text_frame(&active)?;
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    stream.write_all(&frame).await?;
                    stream.flush().await
                })
                .await
                .map_err(|_| ShadowError::Transport("persistent WS write timeout".into()))?
                .map_err(|e| ShadowError::Transport(e.to_string()))?;

                for _ in 0..6 {
                    match Self::read_ws_text_frame_with_timeout(
                        stream,
                        Some(std::time::Duration::from_secs(3)),
                    )
                    .await
                    {
                        Ok(Some(ack)) if !ack.is_empty() => {
                            if let Some(ch) = Self::parse_nostr_auth_challenge(&ack) {
                                let _ =
                                    Self::answer_nip42_auth_if_challenged(stream, relay_url, &ch)
                                        .await;
                                break;
                            }
                            if let Some((_id, ok, msg)) = Self::parse_nostr_ok_ack_with_msg(&ack) {
                                if ok {
                                    accepted[idx] = true;
                                } else if let Some(req_pow) = parse_nip13_pow_requirement(&msg)
                                    && let Ok(mined) =
                                        remine_event_json_with_nip13_pow(&active, req_pow)
                                {
                                    active = mined;
                                }
                                break;
                            }
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => {
                            return Err(ShadowError::Transport("persistent WS closed".into()));
                        }
                        Err(e) => return Err(e),
                    }
                }
                if accepted[idx] {
                    break;
                }
            }
        }
        Ok(accepted)
    }

    #[cfg(feature = "embedded-tor")]
    async fn poll_buckets_on_existing_ws<
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    >(
        stream: &mut S,
        relay_url: &str,
        buckets: &[String],
        prefix_bits: u8,
        since: Option<u64>,
    ) -> Result<Vec<EphemeralNostrDeadDrop>, ShadowError> {
        use tokio::io::AsyncWriteExt;
        let mut r = [0u8; 2];
        let _ = fill_hybrid_random(&mut r);
        let sub_id = format!("shm_{:02x}{:02x}", r[0], r[1]);
        let req_json =
            EphemeralNostrDeadDrop::build_kanon_multi_bucket_req_json(&sub_id, buckets, since);
        let req_frame = Self::encode_ws_client_text_frame(&req_json)?;
        stream
            .write_all(&req_frame)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;

        let fallback_bucket = KAnonBucketTag {
            bucket_hex: buckets.first().cloned().unwrap_or_default(),
            prefix_bits,
        };
        let mut received = Vec::new();
        let mut re_sent = false;
        for _ in 0..512 {
            match Self::read_ws_text_frame_with_timeout(
                stream,
                Some(std::time::Duration::from_secs(6)),
            )
            .await
            {
                Ok(Some(text)) if !text.is_empty() => {
                    if let Some(ch) = Self::parse_nostr_auth_challenge(&text) {
                        let _ = Self::answer_nip42_auth_if_challenged(stream, relay_url, &ch).await;
                        if !re_sent {
                            re_sent = true;
                            if let Ok(fr) = Self::encode_ws_client_text_frame(&req_json) {
                                let _ = stream.write_all(&fr).await;
                                let _ = stream.flush().await;
                            }
                        }
                        continue;
                    }
                    if text.contains("\"EOSE\"") {
                        break;
                    }
                    if let Some(ev) =
                        EphemeralNostrDeadDrop::parse_relay_event_json(&text, &fallback_bucket)
                    {
                        received.push(ev);
                    }
                }
                Ok(Some(_)) => continue,
                Ok(None) => {
                    return Err(ShadowError::Transport(
                        "persistent WS closed on poll".into(),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        let close_json = serde_json::json!(["CLOSE", sub_id]).to_string();
        if let Ok(cf) = Self::encode_ws_client_text_frame(&close_json) {
            let _ = stream.write_all(&cf).await;
            let _ = stream.flush().await;
        }
        Ok(received)
    }

    #[cfg(feature = "embedded-tor")]
    fn relay_pool_slot(
        pool: &Arc<Mutex<PersistentRelayMap>>,
        relay_key: &str,
    ) -> Arc<tokio::sync::Mutex<Option<PersistentRelayEntry>>> {
        let mut g = pool.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            g.entry(relay_key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None))),
        )
    }

    #[cfg(feature = "embedded-tor")]
    async fn send_ws_event_over_stream(
        tor_stream: arti_client::DataStream,
        relay_host: &str,
        relay_port: u16,
        use_tls: bool,
        event_json: &str,
    ) -> Result<(), ShadowError> {
        let batch = [event_json.to_string()];
        let mask =
            Self::send_ws_batch_with_tls(tor_stream, relay_host, relay_port, use_tls, &batch)
                .await?;
        if !mask.iter().any(|&ok| ok) {
            return Err(ShadowError::Transport("Nostr relay rejected EVENT".into()));
        }
        Ok(())
    }

    #[cfg(feature = "embedded-tor")]
    async fn send_ws_batch_with_tls(
        tor_stream: arti_client::DataStream,
        relay_host: &str,
        relay_port: u16,
        use_tls: bool,
        events: &[String],
    ) -> Result<Vec<bool>, ShadowError> {
        let relay_url = Self::canonical_relay_url(relay_host, relay_port, use_tls);
        if use_tls {
            let tls_cfg = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()?;
            let connector = tokio_rustls::TlsConnector::from(tls_cfg);
            let server_name = rustls_pki_types::ServerName::try_from(relay_host.to_string())
                .map_err(|_| ShadowError::Transport("invalid Tor relay TLS SNI".into()))?;
            let mut tls = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                connector.connect(server_name, tor_stream),
            )
            .await
            .map_err(|_| ShadowError::Transport("Tor relay TLS 1.3 handshake timeout".into()))?
            .map_err(|e| ShadowError::Transport(format!("Tor relay TLS 1.3 handshake: {e}")))?;
            Self::send_ws_events_batch_over_stream(&mut tls, relay_host, &relay_url, events).await
        } else {
            let mut plain = tor_stream;
            Self::send_ws_events_batch_over_stream(&mut plain, relay_host, &relay_url, events).await
        }
    }

    #[cfg(feature = "embedded-tor")]
    async fn flush_pending_live_publishes(&self) {
        Self::drain_publish_queue(
            &self.arti_client,
            &self.persistent_pool,
            &self.pending_live_publishes,
            &self.live_relay_publishes,
            &self.relays,
        )
        .await;
    }

    #[cfg(feature = "embedded-tor")]
    async fn drain_publish_queue(
        arti: &Arc<
            tokio::sync::Mutex<Option<Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>>>,
        >,
        pool: &Arc<Mutex<PersistentRelayMap>>,
        pending_q: &Arc<Mutex<VecDeque<String>>>,
        publishes: &Arc<AtomicU64>,
        relays: &[String],
    ) {
        let client_opt = { arti.lock().await.clone() };
        let Some(client) = client_opt else {
            return;
        };
        let endpoints: Vec<(String, u16, bool)> = relays
            .iter()
            .filter_map(|u| Self::parse_relay_endpoint(u))
            .take(5)
            .collect();
        if endpoints.is_empty() {
            return;
        }
        // K6 FIX: Require quorum = min(2, relays.len()) independent relay `OK: true` acks!
        let quorum = endpoints.len().clamp(1, 2);
        loop {
            let batch: Vec<String> = {
                let mut q = pending_q.lock().unwrap_or_else(|e| e.into_inner());
                let take_n = q.len().min(48);
                q.drain(..take_n).collect()
            };
            if batch.is_empty() {
                break;
            }
            let batch_arc = Arc::new(batch);
            let mut join_set = tokio::task::JoinSet::new();
            for (host, port, use_tls) in &endpoints {
                let cli_c = Arc::clone(&client);
                let pool_c = Arc::clone(pool);
                let host_c = host.clone();
                let port_c = *port;
                let tls_c = *use_tls;
                let batch_c = Arc::clone(&batch_arc);
                join_set.spawn(async move {
                    let relay_url = Self::canonical_relay_url(&host_c, port_c, tls_c);
                    let slot = Self::relay_pool_slot(&pool_c, &relay_url);
                    let mut guard = slot.lock().await;
                    for reconnect in 0..2 {
                        if guard.is_none() {
                            match Self::open_authenticated_relay_stream(
                                &cli_c, &host_c, port_c, tls_c,
                            )
                            .await
                            {
                                Ok(stream) => {
                                    *guard = Some(PersistentRelayEntry {
                                        stream,
                                        last_since_secs: None,
                                    });
                                }
                                Err(_) => return Vec::new(),
                            }
                        }
                        if let Some(ref mut entry) = *guard {
                            let res = match &mut entry.stream {
                                PersistentRelayStream::Tls(t) => {
                                    Self::send_events_on_existing_ws(
                                        t.as_mut(),
                                        &relay_url,
                                        &batch_c,
                                    )
                                    .await
                                }
                                PersistentRelayStream::Plain(p) => {
                                    Self::send_events_on_existing_ws(p, &relay_url, &batch_c).await
                                }
                            };
                            match res {
                                Ok(mask) => return mask,
                                Err(_) => {
                                    *guard = None;
                                    if reconnect == 1 {
                                        return Vec::new();
                                    }
                                }
                            }
                        }
                    }
                    Vec::new()
                });
            }
            let mut ok_counts = vec![0usize; batch_arc.len()];
            let mut total_relay_acks = 0usize;
            while let Some(res) = join_set.join_next().await {
                if let Ok(mask) = res {
                    for (i, &ok) in mask.iter().enumerate() {
                        if ok && i < ok_counts.len() {
                            ok_counts[i] += 1;
                            total_relay_acks += 1;
                        }
                    }
                }
            }
            if total_relay_acks > 0 {
                publishes.fetch_add(total_relay_acks as u64, Ordering::Relaxed);
            }
            let mut requeued_any = false;
            {
                let mut q = pending_q.lock().unwrap_or_else(|e| e.into_inner());
                for (i, ev) in batch_arc.iter().enumerate() {
                    if ok_counts[i] < quorum && q.len() < MAX_PENDING_LIVE_PUBLISHES {
                        q.push_back(ev.clone());
                        requeued_any = true;
                    }
                }
            }
            if requeued_any && total_relay_acks == 0 {
                break;
            }
        }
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

    /// Read one bounded server-to-client RFC 6455 WebSocket text message (`<= 256 KiB` cap),
    /// handling fragmented continuation frames and replying to server PING frames with masked PONG!
    /// Cancel-safe on `first_byte_timeout`: timeout applies ONLY before consuming byte 0 so slow
    /// Tor circuits can NEVER desynchronize WebSocket framing!
    #[cfg(feature = "embedded-tor")]
    async fn read_ws_text_frame_with_timeout<
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    >(
        stream: &mut S,
        first_byte_timeout: Option<std::time::Duration>,
    ) -> Result<Option<String>, ShadowError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut assembled = Vec::new();
        let mut collecting_text = false;
        for frame_i in 0..32 {
            let mut b0 = [0u8; 1];
            let read_b0_res = if frame_i == 0
                && let Some(t) = first_byte_timeout
            {
                match tokio::time::timeout(t, stream.read_exact(&mut b0)).await {
                    Ok(r) => r,
                    Err(_) => {
                        return Err(ShadowError::Transport("WS frame first-byte timeout".into()));
                    }
                }
            } else {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(8),
                    stream.read_exact(&mut b0),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        return Err(ShadowError::Transport(
                            "WS frame continuation timeout".into(),
                        ));
                    }
                }
            };
            if read_b0_res.is_err() {
                return Ok(None);
            }
            let mut b1 = [0u8; 1];
            if tokio::time::timeout(
                std::time::Duration::from_secs(8),
                stream.read_exact(&mut b1),
            )
            .await
            .map_err(|_| ShadowError::Transport("WS header byte 2 timeout".into()))?
            .is_err()
            {
                return Ok(None);
            }
            let hdr = [b0[0], b1[0]];
            let fin = (hdr[0] & 0x80) != 0;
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
            if payload_len > 256 * 1024 || assembled.len().saturating_add(payload_len) > 256 * 1024
            {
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
            match opcode {
                0x8 => return Ok(None), // Close frame
                0x9 => {
                    // Server PING -> reply masked PONG and keep reading!
                    if let Ok(pong) = Self::encode_ws_client_control_frame(0xA, &body) {
                        let _ = stream.write_all(&pong).await;
                        let _ = stream.flush().await;
                    }
                    continue;
                }
                0xA => continue, // PONG -> ignore
                0x1 => {
                    assembled.clear();
                    assembled.extend_from_slice(&body);
                    collecting_text = true;
                    if fin {
                        return Ok(String::from_utf8(assembled).ok());
                    }
                }
                0x0 if collecting_text => {
                    assembled.extend_from_slice(&body);
                    if fin {
                        return Ok(String::from_utf8(assembled).ok());
                    }
                }
                _ => {
                    if !collecting_text {
                        return Ok(Some(String::new()));
                    }
                }
            }
        }
        Ok(Some(String::new()))
    }

    /// Execute a live `k`-anonymous Nostr `REQ` poll over an isolated Tor stream until `EOSE`,
    /// automatically answering zero-identity ephemeral NIP-42 `["AUTH", challenge]` if requested!
    #[cfg(feature = "embedded-tor")]
    async fn poll_ws_bucket_over_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        relay_host: &str,
        relay_url: &str,
        bucket: &KAnonBucketTag,
    ) -> Result<Vec<EphemeralNostrDeadDrop>, ShadowError> {
        use tokio::io::AsyncWriteExt;
        let mut ws_nonce = [0u8; 16];
        fill_hybrid_random(&mut ws_nonce)?;
        let ws_key = B64.encode(ws_nonce);
        let upgrade_req = format!(
            "GET / HTTP/1.1\r\nHost: {relay_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            stream.write_all(upgrade_req.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| ShadowError::Transport("Tor relay WS upgrade write timeout".into()))?
        .map_err(|e| ShadowError::Transport(e.to_string()))?;
        // Read bounded HTTP 101 response header up to \r\n\r\n with strict timeout!
        Self::read_ws_upgrade_101(stream, 10).await?;

        // Peek briefly (350ms, cancel-safe on byte 0 only!) for an immediate NIP-42 `["AUTH", challenge]` greeting!
        if let Ok(Some(greeting)) = Self::read_ws_text_frame_with_timeout(
            stream,
            Some(std::time::Duration::from_millis(350)),
        )
        .await
            && let Some(challenge) = Self::parse_nostr_auth_challenge(&greeting)
        {
            let _ = Self::answer_nip42_auth_if_challenged(stream, relay_url, &challenge).await;
        }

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
        let mut re_sent_after_auth = false;
        for _ in 0..300 {
            let Ok(Some(text)) = Self::read_ws_text_frame_with_timeout(
                stream,
                Some(std::time::Duration::from_secs(6)),
            )
            .await
            else {
                break;
            };
            if text.is_empty() {
                continue;
            }
            if let Some(challenge) = Self::parse_nostr_auth_challenge(&text) {
                let _ = Self::answer_nip42_auth_if_challenged(stream, relay_url, &challenge).await;
                if !re_sent_after_auth {
                    re_sent_after_auth = true;
                    if let Ok(retry_frame) = Self::encode_ws_client_text_frame(&req_json) {
                        let _ = stream.write_all(&retry_frame).await;
                        let _ = stream.flush().await;
                    }
                }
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

    #[cfg(feature = "embedded-tor")]
    async fn poll_all_relays_parallel(
        client: &Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>,
        endpoints: &[(String, u16, bool)],
        bucket: &KAnonBucketTag,
        local_buckets: &Arc<Mutex<BucketStore>>,
        consumed_ids: &Arc<Mutex<(VecDeque<String>, HashSet<String>)>>,
        polls: &Arc<AtomicU64>,
    ) -> usize {
        let mut join_set = tokio::task::JoinSet::new();
        for (host, port, use_tls) in endpoints {
            let isolated = client.isolated_client();
            let host_c = host.clone();
            let port_c = *port;
            let tls_c = *use_tls;
            let bucket_c = bucket.clone();
            let relay_url = Self::canonical_relay_url(&host_c, port_c, tls_c);
            join_set.spawn(async move {
                let Ok(Ok(tor_stream)) = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    isolated.connect((host_c.as_str(), port_c)),
                )
                .await
                else {
                    return None;
                };
                if tls_c {
                    let Ok(tls_cfg) =
                        crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()
                    else {
                        return None;
                    };
                    let Ok(sni) = rustls_pki_types::ServerName::try_from(host_c.clone()) else {
                        return None;
                    };
                    let Ok(Ok(mut tls)) = tokio::time::timeout(
                        std::time::Duration::from_secs(15),
                        tokio_rustls::TlsConnector::from(tls_cfg).connect(sni, tor_stream),
                    )
                    .await
                    else {
                        return None;
                    };
                    Self::poll_ws_bucket_over_stream(&mut tls, &host_c, &relay_url, &bucket_c)
                        .await
                        .ok()
                } else {
                    let mut plain = tor_stream;
                    Self::poll_ws_bucket_over_stream(&mut plain, &host_c, &relay_url, &bucket_c)
                        .await
                        .ok()
                }
            });
        }
        let mut ingested = 0usize;
        while let Some(res) = join_set.join_next().await {
            if let Ok(Some(events)) = res {
                polls.fetch_add(1, Ordering::Relaxed);
                let mut guard = local_buckets.lock().unwrap_or_else(|e| e.into_inner());
                let q = guard.entry(bucket.bucket_hex.clone()).or_default();
                for ev in events {
                    if Self::is_consumed_event_id(consumed_ids, &ev.event_id) {
                        continue;
                    }
                    if !q.iter().any(|x| x.event_id == ev.event_id) {
                        if q.len() >= 512 {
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

    /// Actively poll configured `.onion` / TLS 1.3 Nostr relays in parallel over isolated Tor circuits
    /// for a `k`-anonymous bucket and populate the local cache for client-side exact tag extraction.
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
        if endpoints.is_empty() {
            return 0;
        }
        Self::poll_all_relays_parallel(
            &client,
            &endpoints,
            bucket,
            &self.local_buckets,
            &self.consumed_ids,
            &self.live_relay_polls,
        )
        .await
    }
    pub fn set_disabled(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Disabled;
    }

    /// Y5 FIX: Poll ALL registered `k`-anonymous `#t` buckets in ONE combined multi-bucket `REQ`
    /// over our persistent Tor+TLS1.3+WS relay pool (50 Tor circuits/2s -> <= 5 persistent circuits)!
    #[cfg(feature = "embedded-tor")]
    #[allow(clippy::too_many_arguments)]
    async fn poll_all_relays_batched_persistent(
        client: &Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>,
        pool: &Arc<Mutex<PersistentRelayMap>>,
        endpoints: &[(String, u16, bool)],
        buckets: &[String],
        prefix_bits: u8,
        local_buckets: &Arc<Mutex<BucketStore>>,
        consumed_ids: &Arc<Mutex<(VecDeque<String>, HashSet<String>)>>,
        polls: &Arc<AtomicU64>,
    ) -> usize {
        if buckets.is_empty() {
            return 0;
        }
        let buckets_arc = Arc::new(buckets.to_vec());
        let mut join_set = tokio::task::JoinSet::new();
        for (host, port, use_tls) in endpoints.iter().take(5) {
            let cli_c = Arc::clone(client);
            let pool_c = Arc::clone(pool);
            let host_c = host.clone();
            let port_c = *port;
            let tls_c = *use_tls;
            let buckets_c = Arc::clone(&buckets_arc);
            join_set.spawn(async move {
                let relay_url = Self::canonical_relay_url(&host_c, port_c, tls_c);
                let slot = Self::relay_pool_slot(&pool_c, &relay_url);
                let mut guard = slot.lock().await;
                for reconnect in 0..2 {
                    if guard.is_none() {
                        match Self::open_authenticated_relay_stream(&cli_c, &host_c, port_c, tls_c)
                            .await
                        {
                            Ok(stream) => {
                                *guard = Some(PersistentRelayEntry {
                                    stream,
                                    last_since_secs: None,
                                });
                            }
                            Err(_) => return None,
                        }
                    }
                    if let Some(ref mut entry) = *guard {
                        // Look back 360s before cursor so 5-min quantized `created_at` events are never missed!
                        let since = entry.last_since_secs.map(|s| s.saturating_sub(360));
                        let res = match &mut entry.stream {
                            PersistentRelayStream::Tls(t) => {
                                Self::poll_buckets_on_existing_ws(
                                    t.as_mut(),
                                    &relay_url,
                                    &buckets_c,
                                    prefix_bits,
                                    since,
                                )
                                .await
                            }
                            PersistentRelayStream::Plain(p) => {
                                Self::poll_buckets_on_existing_ws(
                                    p,
                                    &relay_url,
                                    &buckets_c,
                                    prefix_bits,
                                    since,
                                )
                                .await
                            }
                        };
                        match res {
                            Ok(events) => {
                                entry.last_since_secs = Some(now_epoch_ms() / 1000);
                                return Some(events);
                            }
                            Err(_) => {
                                *guard = None;
                                if reconnect == 1 {
                                    return None;
                                }
                            }
                        }
                    }
                }
                None
            });
        }
        let mut ingested = 0usize;
        while let Some(res) = join_set.join_next().await {
            if let Ok(Some(events)) = res {
                polls.fetch_add(1, Ordering::Relaxed);
                let mut guard = local_buckets.lock().unwrap_or_else(|e| e.into_inner());
                for ev in events {
                    if Self::is_consumed_event_id(consumed_ids, &ev.event_id) {
                        continue;
                    }
                    let q = guard.entry(ev.bucket.bucket_hex.clone()).or_default();
                    if !q.iter().any(|x| x.event_id == ev.event_id) {
                        if q.len() >= 1024 {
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

    pub fn on_roaming_purge(&self) {
        self.circuit_purges.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "embedded-tor")]
        {
            // Y5 FIX: Immediately sever ALL persistent Tor relay sockets on Wi-Fi <-> Cellular roaming!
            {
                let mut pool_map = self
                    .persistent_pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                pool_map.clear();
            }
            if let Ok(mut guard) = self.arti_client.try_lock() {
                if let Some(ref client) = *guard {
                    *guard = Some(client.isolated_client());
                }
            } else if let Some(handle) = self.resolve_runtime_handle() {
                let arti = Arc::clone(&self.arti_client);
                handle.spawn(async move {
                    let mut guard = arti.lock().await;
                    if let Some(ref client) = *guard {
                        *guard = Some(client.isolated_client());
                    }
                });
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

        // K6 FIX: Coalesce multi-cell bursts up to MAX_PENDING_LIVE_PUBLISHES (20,000) with ZERO
        // silent `pop_front()` data loss — return explicit backpressure error if queue is full!
        #[cfg(feature = "embedded-tor")]
        if !self.local_simulation_only && !self.relays.is_empty() {
            {
                let mut q = self
                    .pending_live_publishes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !q.iter().any(|existing| existing == &drop_ev.event_json) {
                    if q.len() >= MAX_PENDING_LIVE_PUBLISHES {
                        return Err(ShadowError::Transport(
                            "Tor Nostr publish queue full (20,000 cells backpressure — zero silent drops)"
                                .into(),
                        ));
                    }
                    q.push_back(drop_ev.event_json.clone());
                }
            }
            if let Some(handle) = self.resolve_runtime_handle()
                && !self.publish_worker_active.swap(true, Ordering::AcqRel)
            {
                let arti = Arc::clone(&self.arti_client);
                let pool = Arc::clone(&self.persistent_pool);
                let pending_q = Arc::clone(&self.pending_live_publishes);
                let publishes = Arc::clone(&self.live_relay_publishes);
                let worker_flag = Arc::clone(&self.publish_worker_active);
                let relays = self.relays.clone();
                handle.spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    Self::drain_publish_queue(&arti, &pool, &pending_q, &publishes, &relays).await;
                    worker_flag.store(false, Ordering::Release);
                    let has_more = !pending_q
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_empty();
                    if has_more && !worker_flag.swap(true, Ordering::AcqRel) {
                        Self::drain_publish_queue(&arti, &pool, &pending_q, &publishes, &relays)
                            .await;
                        worker_flag.store(false, Ordering::Release);
                    }
                });
            }
        }

        if self.local_simulation_only {
            let mut buckets = self.local_buckets.lock().unwrap_or_else(|e| e.into_inner());
            let q = buckets
                .entry(drop_ev.bucket.bucket_hex.clone())
                .or_default();
            if q.len() >= 512 {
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
                Self::record_consumed_event_id(&self.consumed_ids, &matched.event_id);
                self.shares_received.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(matched.share));
            }
        }

        // Y5 FIX: Register this bucket into the coalesced multi-bucket set and trigger at most ONE
        // combined batched `REQ` over the persistent Tor relay pool every `LIVE_BUCKET_POLL_MIN_INTERVAL_MS`!
        #[cfg(feature = "embedded-tor")]
        if !self.local_simulation_only
            && let Some(handle) = self.resolve_runtime_handle()
        {
            {
                let mut reg = self
                    .registered_poll_buckets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if reg.len() >= 256 && !reg.contains(&bucket.bucket_hex) {
                    reg.clear();
                }
                reg.insert(bucket.bucket_hex.clone());
            }
            let now_ms = now_epoch_ms();
            let prev = self.last_batched_poll_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(prev) >= LIVE_BUCKET_POLL_MIN_INTERVAL_MS
                && !self.poll_worker_active.swap(true, Ordering::AcqRel)
            {
                self.last_batched_poll_ms.store(now_ms, Ordering::Relaxed);
                let arti = Arc::clone(&self.arti_client);
                let pool = Arc::clone(&self.persistent_pool);
                let reg_buckets = Arc::clone(&self.registered_poll_buckets);
                let local_buckets = Arc::clone(&self.local_buckets);
                let consumed_ids = Arc::clone(&self.consumed_ids);
                let polls = Arc::clone(&self.live_relay_polls);
                let poll_flag = Arc::clone(&self.poll_worker_active);
                let prefix_bits = self.prefix_bits;
                let endpoints: Vec<(String, u16, bool)> = self
                    .relays
                    .iter()
                    .filter_map(|u| Self::parse_relay_endpoint(u))
                    .collect();
                if !endpoints.is_empty() {
                    handle.spawn(async move {
                        // Brief 120ms window collects all contact buckets polled in the current cycle!
                        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                        let all_buckets: Vec<String> = {
                            let g = reg_buckets.lock().unwrap_or_else(|e| e.into_inner());
                            g.iter().cloned().collect()
                        };
                        let client_opt = { arti.lock().await.clone() };
                        if let Some(client) = client_opt {
                            let _ = Self::poll_all_relays_batched_persistent(
                                &client,
                                &pool,
                                &endpoints,
                                &all_buckets,
                                prefix_bits,
                                &local_buckets,
                                &consumed_ids,
                                &polls,
                            )
                            .await;
                        }
                        poll_flag.store(false, Ordering::Release);
                    });
                } else {
                    self.poll_worker_active.store(false, Ordering::Release);
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use k256::schnorr::{Signature as Bip340Signature, VerifyingKey as Bip340VerifyingKey};

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn nostr_dead_drop_event_has_valid_nip01_id_and_bip340_schnorr_signature_and_multi_cell_dedup()
    {
        let epoch = BlindedEpochId([0x42u8; 32]);
        let share1 = NetworkShare {
            share_x: 1,
            threshold_k: 1,
            plane_blinded_tag: [0x11u8; 32],
            y_bytes: vec![0xAB; 128],
        };
        let share2 = NetworkShare {
            share_x: 1,
            threshold_k: 1,
            plane_blinded_tag: [0x11u8; 32],
            y_bytes: vec![0xCD; 128],
        };
        let built1 = EphemeralNostrDeadDrop::build(epoch, share1.clone(), 10).unwrap();
        let built2 = EphemeralNostrDeadDrop::build(epoch, share2.clone(), 10).unwrap();
        assert_ne!(built1.event_id, built2.event_id);

        let ev_arr: serde_json::Value = serde_json::from_str(&built1.event_json).unwrap();
        let ev = ev_arr[1].as_object().unwrap();
        assert_eq!(ev["kind"].as_u64().unwrap(), NOSTR_DEAD_DROP_KIND);

        // Verify canonical NIP-01 SHA-256 event ID
        let canonical = serde_json::json!([
            0,
            ev["pubkey"].as_str().unwrap(),
            ev["created_at"].as_u64().unwrap(),
            ev["kind"].as_u64().unwrap(),
            ev["tags"],
            ev["content"].as_str().unwrap()
        ])
        .to_string();
        let expected_id = encode_hex_lower(&Sha256::digest(canonical.as_bytes()));
        assert_eq!(ev["id"].as_str().unwrap(), expected_id);

        // Verify genuine BIP-340 secp256k1 Schnorr signature!
        let pk_bytes = decode_hex(ev["pubkey"].as_str().unwrap());
        let id_bytes = decode_hex(ev["id"].as_str().unwrap());
        let sig_bytes = decode_hex(ev["sig"].as_str().unwrap());
        let vk = Bip340VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig = Bip340Signature::try_from(sig_bytes.as_slice()).unwrap();
        assert!(vk.verify_raw(&id_bytes, &sig).is_ok());

        // Verify multi-cell roundtrip under the exact same BlindedEpochId!
        let relay_frame1 = serde_json::json!(["EVENT", "sub_test", ev_arr[1]]).to_string();
        let ev_arr2: serde_json::Value = serde_json::from_str(&built2.event_json).unwrap();
        let relay_frame2 = serde_json::json!(["EVENT", "sub_test", ev_arr2[1]]).to_string();
        let p1 =
            EphemeralNostrDeadDrop::parse_relay_event_json(&relay_frame1, &built1.bucket).unwrap();
        let p2 =
            EphemeralNostrDeadDrop::parse_relay_event_json(&relay_frame2, &built2.bucket).unwrap();
        assert_eq!(p1.share, share1);
        assert_eq!(p2.share, share2);
        assert_ne!(p1.event_id, p2.event_id);
    }

    #[cfg(feature = "embedded-tor")]
    #[tokio::test]
    async fn real_tcp_websocket_nostr_relay_publishes_20_cells_handles_ping_and_rate_limit_retry_and_polls_all()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn read_masked_client_frame<S: tokio::io::AsyncRead + Unpin>(
            s: &mut S,
        ) -> Option<(u8, Vec<u8>)> {
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.ok()?;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let len_code = hdr[1] & 0x7F;
            let len: usize = match len_code {
                0..=125 => usize::from(len_code),
                126 => {
                    let mut b = [0u8; 2];
                    s.read_exact(&mut b).await.ok()?;
                    usize::from(u16::from_be_bytes(b))
                }
                127 => {
                    let mut b = [0u8; 8];
                    s.read_exact(&mut b).await.ok()?;
                    usize::try_from(u64::from_be_bytes(b)).ok()?
                }
                _ => return None,
            };
            let mut mask = [0u8; 4];
            if masked {
                s.read_exact(&mut mask).await.ok()?;
            }
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).await.ok()?;
            if masked {
                for (i, b) in body.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }
            Some((opcode, body))
        }

        async fn write_server_frame<S: tokio::io::AsyncWrite + Unpin>(
            s: &mut S,
            opcode: u8,
            payload: &[u8],
        ) {
            let mut f = Vec::with_capacity(10 + payload.len());
            f.push(0x80 | (opcode & 0x0F));
            if payload.len() <= 125 {
                f.push(payload.len() as u8);
            } else {
                f.push(126);
                f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            f.extend_from_slice(payload);
            let _ = s.write_all(&f).await;
            let _ = s.flush().await;
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stored_events: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let stored_srv = Arc::clone(&stored_events);
        let rate_limited_once = Arc::new(AtomicBool::new(false));
        let rl_srv = Arc::clone(&rate_limited_once);

        // Spawn a real RFC 6455 WebSocket NIP-01 Nostr relay verifying BIP-340 Schnorr signatures!
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                // Read HTTP Upgrade request
                let mut req_buf = Vec::new();
                let mut byte = [0u8; 1];
                while !req_buf.ends_with(b"\r\n\r\n") {
                    sock.read_exact(&mut byte).await.unwrap();
                    req_buf.push(byte[0]);
                }
                sock.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
                sock.flush().await.unwrap();

                // Enforce strict NIP-42 AUTH challenge just like live `nos.lol` / `nostr.mom` / `offchain.pub`!
                let challenge = "piristu-nip42-live-challenge";
                let auth_req = serde_json::json!(["AUTH", challenge]).to_string();
                write_server_frame(&mut sock, 0x1, auth_req.as_bytes()).await;
                let mut authed = false;

                let mut sent_ping = false;
                while let Some((op, body)) = read_masked_client_frame(&mut sock).await {
                    if op == 0xA {
                        // Client PONG received!
                        continue;
                    }
                    if op == 0x8 {
                        break;
                    }
                    if op != 0x1 {
                        continue;
                    }
                    let txt = String::from_utf8(body).unwrap();
                    let arr: serde_json::Value = serde_json::from_str(&txt).unwrap();
                    match arr[0].as_str().unwrap() {
                        "AUTH" => {
                            let ev = &arr[1];
                            assert_eq!(ev["kind"].as_u64(), Some(22_242));
                            let pk = decode_hex(ev["pubkey"].as_str().unwrap());
                            let id = decode_hex(ev["id"].as_str().unwrap());
                            let sig = decode_hex(ev["sig"].as_str().unwrap());
                            let vk = Bip340VerifyingKey::from_bytes(&pk).unwrap();
                            let s = Bip340Signature::try_from(sig.as_slice()).unwrap();
                            assert!(vk.verify_raw(&id, &s).is_ok());
                            authed = true;
                            let ok = serde_json::json!(["OK", ev["id"], true, ""]).to_string();
                            write_server_frame(&mut sock, 0x1, ok.as_bytes()).await;
                        }
                        "EVENT" => {
                            assert!(authed, "relay requires NIP-42 AUTH before EVENT");
                            let ev = &arr[1];
                            // Verify real BIP-340 Schnorr signature on relay side!
                            let pk = decode_hex(ev["pubkey"].as_str().unwrap());
                            let id = decode_hex(ev["id"].as_str().unwrap());
                            let sig = decode_hex(ev["sig"].as_str().unwrap());
                            let vk = Bip340VerifyingKey::from_bytes(&pk).unwrap();
                            let s = Bip340Signature::try_from(sig.as_slice()).unwrap();
                            assert!(vk.verify_raw(&id, &s).is_ok());

                            // Simulate a transient rate-limit rejection on event #5 to prove retry!
                            if stored_srv.lock().unwrap().len() == 5
                                && !rl_srv.swap(true, Ordering::AcqRel)
                            {
                                let rej =
                                    serde_json::json!(["OK", ev["id"], false, "rate-limited"])
                                        .to_string();
                                write_server_frame(&mut sock, 0x1, rej.as_bytes()).await;
                                continue;
                            }
                            if !sent_ping && stored_srv.lock().unwrap().len() == 3 {
                                sent_ping = true;
                                write_server_frame(&mut sock, 0x9, b"ping-check").await;
                            }
                            stored_srv.lock().unwrap().push(ev.clone());
                            let ok = serde_json::json!(["OK", ev["id"], true, ""]).to_string();
                            write_server_frame(&mut sock, 0x1, ok.as_bytes()).await;
                        }
                        "REQ" => {
                            assert!(authed, "relay requires NIP-42 AUTH before REQ");
                            let sub_id = arr[1].as_str().unwrap();
                            let snapshot = stored_srv.lock().unwrap().clone();
                            for ev in snapshot {
                                let frame = serde_json::json!(["EVENT", sub_id, ev]).to_string();
                                write_server_frame(&mut sock, 0x1, frame.as_bytes()).await;
                            }
                            let eose = serde_json::json!(["EOSE", sub_id]).to_string();
                            write_server_frame(&mut sock, 0x1, eose.as_bytes()).await;
                        }
                        "CLOSE" => break,
                        _ => {}
                    }
                }
            }
        });

        // Build a 20-cell PQ invite burst on the exact same BlindedEpochId!
        let epoch = BlindedEpochId([0x99u8; 32]);
        let bucket = KAnonBucketTag::derive(&epoch, 10);
        let mut events_json = Vec::with_capacity(20);
        for i in 0u8..20 {
            let share = NetworkShare {
                share_x: 1,
                threshold_k: 1,
                plane_blinded_tag: epoch.0,
                y_bytes: vec![i; 512],
            };
            let ev = EphemeralNostrDeadDrop::build(epoch, share, 10).unwrap();
            events_json.push(ev.event_json);
        }

        // Connection 1: Batch publish all 20 cells (verifying NIP-42 AUTH + PING/PONG + rate-limit retry!)
        let relay_url = format!("ws://127.0.0.1:{}", addr.port());
        let mut pub_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mask = TorNostrDeadDropPlane::send_ws_events_batch_over_stream(
            &mut pub_stream,
            "127.0.0.1",
            &relay_url,
            &events_json,
        )
        .await
        .unwrap();
        assert_eq!(mask.len(), 20);
        assert!(
            mask.iter().all(|&ok| ok),
            "every single one of 20 cells must succeed even after NIP-42 AUTH, transient rate-limit & PING"
        );
        drop(pub_stream);

        // Connection 2: Poll bucket (verifying NIP-42 AUTH) & confirm ALL 20 distinct cells arrive before EOSE!
        let mut poll_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let polled = TorNostrDeadDropPlane::poll_ws_bucket_over_stream(
            &mut poll_stream,
            "127.0.0.1",
            &relay_url,
            &bucket,
        )
        .await
        .unwrap();
        assert_eq!(
            polled.len(),
            20,
            "all 20 multi-cell invite shares must poll cleanly"
        );
        for (i, ev) in polled.iter().enumerate() {
            assert_eq!(ev.share.y_bytes, vec![i as u8; 512]);
        }
        srv.await.unwrap();
    }
}
