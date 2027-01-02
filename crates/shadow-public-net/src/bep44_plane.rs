//! Plane 4 — Real BitTorrent Mainline DHT BEP-44 (`mainline` Crate) 1 KB Mutable Dead-Drop Slots!
//!
//! Splits every `~4.2 KiB` encrypted `NetworkShare` across `5` deterministic Ed25519-signed
//! BEP-44 mutable DHT slots (`<= 960 B` each — strictly under the 1,000-byte BEP-44 hard limit!)
//! whose Ed25519 keys are derived solely from `DualPRF(epoch_id, "SHADOW-BEP44-SLOT-i")`!
//!
//! ZERO centralized server required: rides on the ~20-million-node global BitTorrent Mainline DHT!

use crate::config::{PlaneBootstrapState, PlaneStatusReport};
use crate::roaming::RoamingController;
use crate::socks5_udp::{
    Socks5UdpTunnel, encode_bep44_krpc_get, encode_bep44_krpc_put, encode_bep44_signable_payload,
    extract_bep44_bencode_bytes,
};
use ed25519_dalek::Signer;
use shadow_aont::NetworkShare;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_transport::canary::DisjointNetworkPlane;
use shadow_transport::multipath::PlaneShareTransport;
use shadow_types::{BlindedEpochId, ShadowError};
use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Maximum payload per BEP-44 DHT mutable item (`<= 960 B`, safely below BEP-44's 1000-byte cap).
pub const BEP44_SLOT_CHUNK_MAX: usize = 920;
/// Maximum BEP-44 sub-slots per single `NetworkShare` (6 * 920 = 5,520 B > 4,200 B share!).
pub const BEP44_SLOTS_PER_SHARE: u8 = 6;

/// One deterministic BEP-44 signed mutable slot item (`<= 960 B` payload).
#[derive(Debug, Clone)]
pub struct Bep44SignedChunk {
    pub ed25519_pk: [u8; 32],
    pub seq: i64,
    pub salt: [u8; 8],
    pub value: Vec<u8>,
}

/// Derive the deterministic Ed25519 signing key & salt for `(epoch_id, slot_index)` on Mainline DHT.
pub fn derive_bep44_slot_keypair(
    epoch_id: &BlindedEpochId,
    slot_idx: u8,
) -> (ed25519_dalek::SigningKey, [u8; 8]) {
    let seed =
        *dual_prf_combine_parts("SHADOW-BEP44-SLOT-KEY-V1", &[&epoch_id.0, &[slot_idx]]).as_bytes();
    let salt_full =
        *dual_prf_combine_parts("SHADOW-BEP44-SLOT-SALT-V1", &[&epoch_id.0, &[slot_idx]])
            .as_bytes();
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&salt_full[..8]);
    (ed25519_dalek::SigningKey::from_bytes(&seed), salt)
}

/// Split an arbitrary serialized `NetworkShare` into `<= BEP44_SLOTS_PER_SHARE` chunks each `<= 960 B`.
pub fn split_share_to_bep44_chunks(
    epoch_id: &BlindedEpochId,
    share: &NetworkShare,
    seq: i64,
) -> Result<Vec<Bep44SignedChunk>, ShadowError> {
    let raw =
        postcard::to_allocvec(share).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    // Prefix with 4-byte total length + 1-byte total chunk count
    let total_chunks = raw.len().div_ceil(BEP44_SLOT_CHUNK_MAX).max(1);
    if total_chunks > usize::from(BEP44_SLOTS_PER_SHARE) {
        return Err(ShadowError::Transport(format!(
            "NetworkShare ({} B) exceeds {BEP44_SLOTS_PER_SHARE} BEP-44 slots",
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(total_chunks);
    for (idx, chunk) in raw.chunks(BEP44_SLOT_CHUNK_MAX).enumerate() {
        let (sk, salt) = derive_bep44_slot_keypair(epoch_id, idx as u8);
        let mut val = Vec::with_capacity(6 + chunk.len());
        val.push(idx as u8);
        val.push(total_chunks as u8);
        val.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        val.extend_from_slice(chunk);
        out.push(Bep44SignedChunk {
            ed25519_pk: sk.verifying_key().to_bytes(),
            seq,
            salt,
            value: val,
        });
    }
    Ok(out)
}

/// Reassemble a `NetworkShare` from BEP-44 mutable DHT chunk values!
pub fn reassemble_bep44_chunks(chunks: &[Vec<u8>]) -> Result<NetworkShare, ShadowError> {
    if chunks.is_empty() || chunks[0].len() < 6 {
        return Err(ShadowError::Transport(
            "empty or truncated BEP-44 chunk".into(),
        ));
    }
    let total_chunks = usize::from(chunks[0][1]);
    let total_len =
        u32::from_be_bytes([chunks[0][2], chunks[0][3], chunks[0][4], chunks[0][5]]) as usize;
    let max_reassembled_bytes = usize::from(BEP44_SLOTS_PER_SHARE) * BEP44_SLOT_CHUNK_MAX;
    if total_chunks == 0
        || total_chunks > usize::from(BEP44_SLOTS_PER_SHARE)
        || total_len == 0
        || total_len > max_reassembled_bytes
        || total_len.div_ceil(BEP44_SLOT_CHUNK_MAX) != total_chunks
        || chunks.len() < total_chunks
    {
        return Err(ShadowError::Transport(
            "invalid or incomplete BEP-44 chunk set".into(),
        ));
    }
    let mut ordered: Vec<Option<&[u8]>> = vec![None; total_chunks];
    for c in chunks {
        if c.len() < 6 {
            return Err(ShadowError::Transport("truncated BEP-44 chunk".into()));
        }
        let c_total = usize::from(c[1]);
        let c_len = u32::from_be_bytes([c[2], c[3], c[4], c[5]]) as usize;
        if c_total != total_chunks || c_len != total_len {
            return Err(ShadowError::Transport(
                "inconsistent BEP-44 chunk header metadata".into(),
            ));
        }
        let idx = usize::from(c[0]);
        if idx >= total_chunks {
            return Err(ShadowError::Transport(
                "out-of-range BEP-44 chunk index".into(),
            ));
        }
        if ordered[idx].is_some() {
            return Err(ShadowError::Transport(
                "duplicate BEP-44 chunk index".into(),
            ));
        }
        ordered[idx] = Some(&c[6..]);
    }
    let mut assembled = Vec::with_capacity(total_len);
    for part in ordered {
        let slice = part.ok_or_else(|| ShadowError::Transport("missing BEP-44 sub-slot".into()))?;
        if assembled.len().saturating_add(slice.len()) > max_reassembled_bytes {
            return Err(ShadowError::Transport(
                "BEP-44 reassembled payload exceeds cap".into(),
            ));
        }
        assembled.extend_from_slice(slice);
    }
    if assembled.len() != total_len {
        return Err(ShadowError::Transport(
            "BEP-44 reassembled length mismatch".into(),
        ));
    }
    postcard::from_bytes(&assembled).map_err(|e| ShadowError::Serialization(e.to_string()))
}

type LocalBep44Dht = HashMap<([u8; 32], [u8; 8]), Vec<u8>>;

const MAX_LOCAL_DHT_ENTRIES: usize = 8_192;
const MAX_MULTI_CELLS_PER_EPOCH: u8 = 32;

fn bep44_cell_epoch(epoch_id: &BlindedEpochId, cell_idx: u8) -> BlindedEpochId {
    if cell_idx == 0 {
        *epoch_id
    } else {
        BlindedEpochId(
            *dual_prf_combine_parts("SHADOW-BEP44-CELL-IDX-V1", &[&epoch_id.0, &[cell_idx]])
                .as_bytes(),
        )
    }
}

/// Plane 4: BitTorrent Mainline DHT BEP-44 Decentralized Zero-Server Plane (`mainline` crate).
pub struct Bep44MainlinePlane {
    bootstrap_nodes: Vec<String>,
    cache_dir: Option<String>,
    socks5_udp_proxy: Option<String>,
    local_simulation_only: bool,
    state: Mutex<PlaneBootstrapState>,
    local_dht: Arc<Mutex<LocalBep44Dht>>,
    send_cell_cursors: Mutex<HashMap<BlindedEpochId, u8>>,
    poll_cell_cursors: Mutex<HashMap<BlindedEpochId, u8>>,
    seen_sent_cell_hashes: Mutex<HashMap<BlindedEpochId, HashMap<[u8; 32], u8>>>,
    runtime_handle: Mutex<Option<tokio::runtime::Handle>>,
    socks5_tunnel: Arc<tokio::sync::Mutex<Option<Arc<Socks5UdpTunnel>>>>,
    #[cfg(feature = "embedded-bep44")]
    live_dht: Mutex<Option<Arc<mainline::Dht>>>,
    seq_counter: AtomicU64,
    shares_sent: AtomicU64,
    shares_received: AtomicU64,
    circuit_purges: AtomicU64,
}

impl core::fmt::Debug for Bep44MainlinePlane {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bep44MainlinePlane")
            .field("bootstraps", &self.bootstrap_nodes.len())
            .field("local_simulation_only", &self.local_simulation_only)
            .finish()
    }
}

impl Bep44MainlinePlane {
    pub fn new(
        bootstrap_nodes: Vec<String>,
        local_simulation_only: bool,
        shared_local_dht: Option<Arc<Mutex<LocalBep44Dht>>>,
    ) -> Self {
        Self::new_with_cache(
            bootstrap_nodes,
            None,
            None,
            local_simulation_only,
            shared_local_dht,
        )
    }

    pub fn new_with_cache(
        mut bootstrap_nodes: Vec<String>,
        cache_dir: Option<String>,
        socks5_udp_proxy: Option<String>,
        local_simulation_only: bool,
        shared_local_dht: Option<Arc<Mutex<LocalBep44Dht>>>,
    ) -> Self {
        if let Some(ref dir) = cache_dir {
            let cache_file = std::path::PathBuf::from(dir).join("bep44_nodes.txt");
            if let Ok(text) = std::fs::read_to_string(&cache_file) {
                for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    if !bootstrap_nodes.iter().any(|b| b == line) {
                        bootstrap_nodes.push(line.to_string());
                    }
                }
            }
        }
        let state = if local_simulation_only {
            PlaneBootstrapState::Ready {
                circuit_hops: 1,
                rtt_ms: 10,
            }
        } else {
            PlaneBootstrapState::Bootstrapping {
                percent: 0,
                summary: "Bootstrapping BitTorrent Mainline BEP-44 DHT".into(),
            }
        };
        Self {
            bootstrap_nodes,
            cache_dir,
            socks5_udp_proxy,
            local_simulation_only,
            state: Mutex::new(state),
            local_dht: shared_local_dht.unwrap_or_else(|| Arc::new(Mutex::new(HashMap::new()))),
            send_cell_cursors: Mutex::new(HashMap::new()),
            poll_cell_cursors: Mutex::new(HashMap::new()),
            seen_sent_cell_hashes: Mutex::new(HashMap::new()),
            runtime_handle: Mutex::new(None),
            socks5_tunnel: Arc::new(tokio::sync::Mutex::new(None)),
            #[cfg(feature = "embedded-bep44")]
            live_dht: Mutex::new(None),
            seq_counter: AtomicU64::new(1),
            shares_sent: AtomicU64::new(0),
            shares_received: AtomicU64::new(0),
            circuit_purges: AtomicU64::new(0),
        }
    }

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

    pub fn shared_local_dht(&self) -> Arc<Mutex<LocalBep44Dht>> {
        Arc::clone(&self.local_dht)
    }

    /// Resolve bootstrap `SocketAddr`s (supporting hostnames & raw `ip:port` entries).
    fn resolve_bootstrap_addrs(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for entry in &self.bootstrap_nodes {
            if let Ok(iter) = entry.to_socket_addrs() {
                for sa in iter {
                    if !out.contains(&sa) {
                        out.push(sa);
                    }
                    if out.len() >= 16 {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// Persist real learned Mainline routing-table / bootstrap peer addresses to `bep44_nodes.txt` (`Y4`).
    fn persist_learned_nodes(&self, extra_addrs: &[SocketAddr]) {
        let Some(ref dir) = self.cache_dir else {
            return;
        };
        let _ = std::fs::create_dir_all(dir);
        let cache_file = std::path::PathBuf::from(dir).join("bep44_nodes.txt");
        let mut lines: Vec<String> = extra_addrs.iter().map(ToString::to_string).collect();
        for b in &self.bootstrap_nodes {
            if !lines.iter().any(|x| x == b) {
                lines.push(b.clone());
            }
        }
        lines.truncate(128);
        let _ = std::fs::write(cache_file, lines.join("\n"));
    }

    /// Start the real `mainline::Dht` client OR fail-closed RFC 1928 `SOCKS5 UDP ASSOCIATE` tunnel (`Y4` FIX)!
    /// PRIVACY INVARIANT: When `socks5_udp_proxy.is_some()`, NEVER falls back to direct raw UDP!
    pub fn start_live_mainline_dht(&self) -> Result<(), ShadowError> {
        if self.local_simulation_only {
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Ready {
                circuit_hops: 1,
                rtt_ms: 10,
            };
            return Ok(());
        }

        // Y4 FIX: Strict fail-closed SOCKS5 UDP ASSOCIATE path when `socks5_udp_proxy` is set!
        if let Some(ref proxy_addr) = self.socks5_udp_proxy {
            let proxy_c = proxy_addr.clone();
            let establish_res = if let Some(rt) = self.resolve_runtime_handle() {
                tokio::task::block_in_place(|| rt.block_on(Socks5UdpTunnel::establish(&proxy_c)))
            } else {
                Err(ShadowError::Transport(
                    "SOCKS5 UDP proxy requires active Tokio runtime".into(),
                ))
            };
            return match establish_res {
                Ok(tunnel) => {
                    if let Ok(mut guard) = self.socks5_tunnel.try_lock() {
                        *guard = Some(Arc::new(tunnel));
                    }
                    *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                        PlaneBootstrapState::Ready {
                            circuit_hops: 2,
                            rtt_ms: 80,
                        };
                    Ok(())
                }
                Err(e) => {
                    *self.state.lock().unwrap_or_else(|e2| e2.into_inner()) =
                        PlaneBootstrapState::Degraded {
                            reason: format!(
                                "SOCKS5 UDP proxy unreachable (fail-closed — raw UDP blocked): {e}"
                            ),
                        };
                    Err(e)
                }
            };
        }

        #[cfg(feature = "embedded-bep44")]
        #[allow(deprecated)]
        {
            let dht_res = if self.bootstrap_nodes.is_empty() {
                mainline::Dht::client()
            } else {
                let mut builder = mainline::Dht::builder();
                builder.extra_bootstrap(&self.bootstrap_nodes);
                builder.build()
            };
            match dht_res {
                Ok(dht) => {
                    let dht_arc = Arc::new(dht);
                    let learned: Vec<SocketAddr> = self.resolve_bootstrap_addrs();
                    self.persist_learned_nodes(&learned);
                    // Background routing-table refresh persists freshly discovered live DHT peers!
                    if let Some(rt) = self.resolve_runtime_handle()
                        && let Some(ref dir) = self.cache_dir
                    {
                        let dir_c = dir.clone();
                        let boot_c = self.bootstrap_nodes.clone();
                        let dht_bg = Arc::clone(&dht_arc);
                        rt.spawn_blocking(move || {
                            let _ = dht_bg.bootstrapped();
                            let info = dht_bg.info();
                            let mut saved = Vec::new();
                            if let Some(pub_addr) = info.public_address() {
                                saved.push(pub_addr.to_string());
                            }
                            for b in &boot_c {
                                if !saved.iter().any(|x| x == b) {
                                    saved.push(b.clone());
                                }
                            }
                            let _ = std::fs::create_dir_all(&dir_c);
                            let _ = std::fs::write(
                                std::path::PathBuf::from(&dir_c).join("bep44_nodes.txt"),
                                saved.join("\n"),
                            );
                        });
                    }
                    *self.live_dht.lock().unwrap_or_else(|e| e.into_inner()) = Some(dht_arc);
                    *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                        PlaneBootstrapState::Ready {
                            circuit_hops: 1,
                            rtt_ms: 95,
                        };
                    Ok(())
                }
                Err(e) => {
                    *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                        PlaneBootstrapState::Degraded {
                            reason: format!("Mainline DHT bind failed: {e}"),
                        };
                    Err(ShadowError::Transport(format!("Mainline DHT init: {e}")))
                }
            }
        }
        #[cfg(not(feature = "embedded-bep44"))]
        {
            Ok(())
        }
    }

    pub fn set_disabled(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Disabled;
    }

    pub fn on_roaming_purge(&self) {
        self.circuit_purges.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "embedded-bep44")]
        #[allow(deprecated)]
        {
            // Check & drop old socket outside blocking rebind so live_dht Mutex is NEVER held across network init!
            let was_active = {
                let mut g = self.live_dht.lock().unwrap_or_else(|e| e.into_inner());
                g.take().is_some()
            };
            if was_active && let Ok(fresh) = mainline::Dht::client() {
                *self.live_dht.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(fresh));
            }
        }
    }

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
            plane_id: "plane4_bep44_dht".into(),
            display_name: "BitTorrent Mainline DHT (BEP-44 · 6x920B)".into(),
            state: self.state.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            shares_sent: self.shares_sent.load(Ordering::Relaxed),
            shares_received: self.shares_received.load(Ordering::Relaxed),
            circuit_purges: self.circuit_purges.load(Ordering::Relaxed),
        }
    }
}

impl PlaneShareTransport for Bep44MainlinePlane {
    fn plane(&self) -> DisjointNetworkPlane {
        DisjointNetworkPlane::StegozoaWebRtc
    }

    fn send_share(
        &self,
        target_epoch: BlindedEpochId,
        share: NetworkShare,
    ) -> Result<(), ShadowError> {
        // Stable content-hash slot assignment: republishing an existing cell (e.g. every 30s)
        // reuses its exact original `cell_idx` instead of advancing cursors and corrupting slots 0..1!
        let cell_hash = *blake3::hash(&share.y_bytes).as_bytes();
        let cell_idx = {
            let mut seen = self
                .seen_sent_cell_hashes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if seen.len() >= 1024 && !seen.contains_key(&target_epoch) {
                seen.clear();
            }
            let ep_map = seen.entry(target_epoch).or_default();
            if let Some(&existing_idx) = ep_map.get(&cell_hash) {
                existing_idx
            } else {
                let mut cursors = self
                    .send_cell_cursors
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if cursors.len() >= 1024 && !cursors.contains_key(&target_epoch) {
                    cursors.clear();
                }
                let entry = cursors.entry(target_epoch).or_insert(0);
                let cur = *entry;
                *entry = cur.wrapping_add(1) % MAX_MULTI_CELLS_PER_EPOCH;
                if ep_map.len() >= usize::from(MAX_MULTI_CELLS_PER_EPOCH) {
                    ep_map.clear();
                }
                ep_map.insert(cell_hash, cur);
                cur
            }
        };
        let cell_epoch = bep44_cell_epoch(&target_epoch, cell_idx);
        let seq = self.seq_counter.fetch_add(1, Ordering::Relaxed) as i64;
        let chunks = split_share_to_bep44_chunks(&cell_epoch, &share, seq)?;

        // Y4 FIX: If SOCKS5 UDP proxy is configured, route BEP-44 KRPC strictly over RFC 1928 SOCKS5 UDP!
        if !self.local_simulation_only && self.socks5_udp_proxy.is_some() {
            if let Some(handle) = self.resolve_runtime_handle() {
                let s5_lock = Arc::clone(&self.socks5_tunnel);
                let targets = self.resolve_bootstrap_addrs();
                let chunks_bg = chunks.clone();
                handle.spawn(async move {
                    let tunnel_opt = { s5_lock.lock().await.clone() };
                    let Some(tunnel) = tunnel_opt else {
                        return;
                    };
                    let mut node_id = [0u8; 20];
                    let _ = fill_hybrid_random(&mut node_id);
                    for (idx, chunk) in chunks_bg.iter().enumerate() {
                        let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx as u8);
                        let pk = sk.verifying_key().to_bytes();
                        let signable =
                            encode_bep44_signable_payload(&salt, chunk.seq, &chunk.value);
                        let sig = sk.sign(&signable).to_bytes();
                        let target_hash = *blake3::hash(&[&pk[..], &salt[..]].concat()).as_bytes();
                        let mut target20 = [0u8; 20];
                        target20.copy_from_slice(&target_hash[..20]);
                        for &addr in targets.iter().take(4) {
                            let get_pkt = encode_bep44_krpc_get(b"g1", &node_id, &target20);
                            if tunnel.send_to(addr, &get_pkt).await.is_ok()
                                && let Ok((_, resp)) =
                                    tunnel.recv_from(Duration::from_secs(2)).await
                                && let Some(tok) = extract_bep44_bencode_bytes(&resp, b"token")
                            {
                                let put_pkt = encode_bep44_krpc_put(
                                    b"p1",
                                    &node_id,
                                    tok,
                                    &pk,
                                    &salt,
                                    chunk.seq,
                                    &sig,
                                    &chunk.value,
                                );
                                let _ = tunnel.send_to(addr, &put_pkt).await;
                            }
                        }
                    }
                });
            }
            self.shares_sent.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        // Write to live Mainline DHT OFF the caller/JNI thread via `spawn_blocking` (zero UI ANR!).
        #[cfg(feature = "embedded-bep44")]
        #[allow(deprecated)]
        if !self.local_simulation_only {
            let dht_opt = self
                .live_dht
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(dht) = dht_opt {
                let chunks_bg = chunks.clone();
                if let Some(handle) = self.resolve_runtime_handle() {
                    handle.spawn_blocking(move || {
                        for (idx, chunk) in chunks_bg.iter().enumerate() {
                            let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx as u8);
                            let item = mainline::MutableItem::new(
                                sk,
                                &chunk.value,
                                chunk.seq,
                                Some(&salt),
                            );
                            let _ = dht.put_mutable(item, None);
                        }
                    });
                } else {
                    for (idx, chunk) in chunks_bg.iter().enumerate() {
                        let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx as u8);
                        let item =
                            mainline::MutableItem::new(sk, &chunk.value, chunk.seq, Some(&salt));
                        let _ = dht.put_mutable(item, None);
                    }
                }
            }
        }

        if self.local_simulation_only {
            let mut dht = self.local_dht.lock().unwrap_or_else(|e| e.into_inner());
            for chunk in chunks {
                if dht.len() >= MAX_LOCAL_DHT_ENTRIES
                    && !dht.contains_key(&(chunk.ed25519_pk, chunk.salt))
                    && let Some(evict_k) = dht.keys().next().copied()
                {
                    dht.remove(&evict_k);
                }
                dht.insert((chunk.ed25519_pk, chunk.salt), chunk.value);
            }
        }
        self.shares_sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_share(
        &self,
        target_epoch: &BlindedEpochId,
    ) -> Result<Option<NetworkShare>, ShadowError> {
        let cell_idx = {
            let cursors = self
                .poll_cell_cursors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cursors.get(target_epoch).copied().unwrap_or(0)
        };
        let cell_epoch = bep44_cell_epoch(target_epoch, cell_idx);
        let mut found_chunks = Vec::new();
        {
            let dht = self.local_dht.lock().unwrap_or_else(|e| e.into_inner());
            for idx in 0..BEP44_SLOTS_PER_SHARE {
                let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx);
                let key = (sk.verifying_key().to_bytes(), salt);
                if let Some(val) = dht.get(&key) {
                    found_chunks.push(val.clone());
                } else {
                    break;
                }
            }
        }

        // Y4 FIX: If SOCKS5 UDP proxy is configured, poll BEP-44 KRPC strictly over RFC 1928 SOCKS5 UDP!
        if found_chunks.is_empty() && !self.local_simulation_only && self.socks5_udp_proxy.is_some()
        {
            if let Some(handle) = self.resolve_runtime_handle() {
                let s5_lock = Arc::clone(&self.socks5_tunnel);
                let targets = self.resolve_bootstrap_addrs();
                let local_cache = Arc::clone(&self.local_dht);
                handle.spawn(async move {
                    let tunnel_opt = { s5_lock.lock().await.clone() };
                    let Some(tunnel) = tunnel_opt else {
                        return;
                    };
                    let mut node_id = [0u8; 20];
                    let _ = fill_hybrid_random(&mut node_id);
                    for idx in 0..BEP44_SLOTS_PER_SHARE {
                        let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx);
                        let pk = sk.verifying_key().to_bytes();
                        let target_hash = *blake3::hash(&[&pk[..], &salt[..]].concat()).as_bytes();
                        let mut target20 = [0u8; 20];
                        target20.copy_from_slice(&target_hash[..20]);
                        let get_pkt = encode_bep44_krpc_get(b"q1", &node_id, &target20);
                        for &addr in targets.iter().take(4) {
                            if tunnel.send_to(addr, &get_pkt).await.is_ok()
                                && let Ok((_, resp)) =
                                    tunnel.recv_from(Duration::from_secs(2)).await
                                && let Some(v) = extract_bep44_bencode_bytes(&resp, b"v")
                            {
                                let mut cache =
                                    local_cache.lock().unwrap_or_else(|e| e.into_inner());
                                cache.insert((pk, salt), v.to_vec());
                                break;
                            }
                        }
                    }
                });
            }
            return Ok(None);
        }

        // Non-blocking background live Mainline DHT poll (populates `local_dht` without blocking JNI!)
        #[cfg(feature = "embedded-bep44")]
        #[allow(deprecated)]
        if found_chunks.is_empty() && !self.local_simulation_only {
            let dht_opt = self
                .live_dht
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(dht) = dht_opt {
                if let Some(handle) = self.resolve_runtime_handle() {
                    let local_cache = Arc::clone(&self.local_dht);
                    handle.spawn_blocking(move || {
                        let mut pulled = Vec::new();
                        for idx in 0..BEP44_SLOTS_PER_SHARE {
                            let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx);
                            let pk = sk.verifying_key().to_bytes();
                            if let Some(item) = dht.get_mutable_most_recent(&pk, Some(&salt)) {
                                pulled.push(((pk, salt), item.value().to_vec()));
                            } else {
                                break;
                            }
                        }
                        if !pulled.is_empty() {
                            let mut cache = local_cache.lock().unwrap_or_else(|e| e.into_inner());
                            for (k, v) in pulled {
                                if cache.len() >= MAX_LOCAL_DHT_ENTRIES
                                    && !cache.contains_key(&k)
                                    && let Some(evict_k) = cache.keys().next().copied()
                                {
                                    cache.remove(&evict_k);
                                }
                                cache.insert(k, v);
                            }
                        }
                    });
                } else {
                    for idx in 0..BEP44_SLOTS_PER_SHARE {
                        let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx);
                        let pk = sk.verifying_key().to_bytes();
                        if let Some(item) = dht.get_mutable_most_recent(&pk, Some(&salt)) {
                            found_chunks.push(item.value().to_vec());
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        if found_chunks.is_empty() {
            return Ok(None);
        }
        let share = reassemble_bep44_chunks(&found_chunks)?;
        // Remove consumed local entries and advance cursor to next multi-cell slot
        {
            let mut dht = self.local_dht.lock().unwrap_or_else(|e| e.into_inner());
            for idx in 0..BEP44_SLOTS_PER_SHARE {
                let (sk, salt) = derive_bep44_slot_keypair(&cell_epoch, idx);
                dht.remove(&(sk.verifying_key().to_bytes(), salt));
            }
        }
        {
            let mut cursors = self
                .poll_cell_cursors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cursors.len() >= 1024 && !cursors.contains_key(target_epoch) {
                cursors.clear();
            }
            cursors.insert(
                *target_epoch,
                cell_idx.wrapping_add(1) % MAX_MULTI_CELLS_PER_EPOCH,
            );
        }
        self.shares_received.fetch_add(1, Ordering::Relaxed);
        Ok(Some(share))
    }
}
