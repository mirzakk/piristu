#![forbid(unsafe_code)]

//! `shadow-mixnode` — Real Constant-Size 5-Hop Hybrid Post-Quantum Sphinx Mixnet Relay Daemon (`MIS-01`, `VLN-01`, `MIS-02` FIXED).
//!
//! Each `shadow-mixnode` instance:
//! 1. Terminates `PQ-Noise` (`Noise_IKpsk2 + ML-KEM-1024`) + optional Anti-DPI (`AmneziaWG`, `WebTunnel`,
//!    `QuicMasque`, `SnowflakeBridge`) with pre-auth 8 KiB cap, per-IP rate limiting, and session timeouts.
//! 2. Peels EXACTLY ONE layer of a constant-size (`13,248 B`) `PqSphinxPacket` using its `HybridKemKeypair`,
//!    verifies the full-packet Dual-PRF MAC in constant time, and rejects replays via bounded `SphinxReplayCache`.
//! 3. Applies an independent CSPRNG exponential Poisson mixing delay (`mean_mix_delay_ms`) to break
//!    end-to-end timing correlation across global passive adversaries.
//! 4. Forwards the padding-restored `13,248 B` packet to the next `shadow-mixnode`, OR executes exit
//!    delivery (`BoxRequest::Put` to `shadow-box` or `DelegateRequest::BufferIncoming` to `shadow-delegate`)!
//! 5. Optionally serves threshold-signed `ConsensusDirectory` snapshots (`DirectoryFetchRequest`)!

use serde::{Deserialize, Serialize};
use shadow_box::{BoxRequest, BoxResponse, PerIpRateLimiter, ProofOfWorkStamp};
use shadow_crypto::aead::{open as aead_open, seal as aead_seal};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_delegate::{DelegateRequest, DelegateResponse};
use shadow_directory::{
    ConsensusDirectory, DirectoryFetchRequest, DirectoryFetchResponse, KeyTransparencyEntry,
};
use shadow_transport::adapters::{
    PersistentPqNoiseClient, PqNoiseEndpointIdentity, PqNoisePublicIdentity, PqNoiseStream,
    PqSphinxPacket, PqSphinxPeelOutcome, SphinxFinalInstruction, SphinxReplayCache,
    write_secret_file_atomic,
};
use shadow_transport::obfuscation::{
    DpiObfuscationMode, ObfuscatedLink, RealQuicMasqueEndpoint, RealTlsWebTunnel,
    build_obfuscator_for_mode,
};
use shadow_types::{BlindedEpochId, SecretBytes, ShadowError};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use zeroize::Zeroizing;

pub const MIXNODE_MAX_CONCURRENT_CONNS: usize = 1024;
pub const MIXNODE_MAX_INFLIGHT_PACKETS: usize = 4096;
pub const MIXNODE_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const MIXNODE_MAX_SESSION_LIFETIME: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MixNodeRequest {
    RelaySphinx { packet: PqSphinxPacket },
    FetchDirectory(DirectoryFetchRequest),
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MixNodeResponse {
    Accepted,
    Pong,
    Directory(DirectoryFetchResponse),
    Error(String),
}

const MIXNODE_PEER_POOL_LANES: usize = 4;

/// Pinned downstream peer (next `shadow-mixnode`, exit `shadow-box`, or `shadow-delegate`) with
/// a 4-lane persistent PQ-Noise connection pool eliminating Head-of-Line (HoL) mutex contention!
#[derive(Debug)]
pub struct MixPeerEndpoint {
    pub addr: String,
    pub public_identity: PqNoisePublicIdentity,
    pub dpi_mode: Option<DpiObfuscationMode>,
    pub dpi_domain: String,
    lanes: Vec<PersistentPqNoiseClient>,
    next_lane: AtomicUsize,
}

impl MixPeerEndpoint {
    pub fn new(
        addr: String,
        public_identity: PqNoisePublicIdentity,
        dpi_mode: Option<DpiObfuscationMode>,
        dpi_domain: &str,
    ) -> Self {
        let mut lanes = Vec::with_capacity(MIXNODE_PEER_POOL_LANES);
        for _ in 0..MIXNODE_PEER_POOL_LANES {
            let obfs = dpi_mode.map(|m| {
                let k = public_identity.derive_dpi_key(dpi_domain);
                build_obfuscator_for_mode(m, k)
            });
            lanes.push(PersistentPqNoiseClient::new(
                addr.clone(),
                public_identity.clone(),
                obfs,
            ));
        }
        Self {
            addr,
            public_identity,
            dpi_mode,
            dpi_domain: dpi_domain.to_string(),
            lanes,
            next_lane: AtomicUsize::new(0),
        }
    }

    pub fn next_pool_lane(&self) -> &PersistentPqNoiseClient {
        let idx = self.next_lane.fetch_add(1, Ordering::Relaxed) % self.lanes.len();
        &self.lanes[idx]
    }
}

/// Optional live directory payload served by this mixnode (`MIS-02`).
#[derive(Debug, Clone)]
pub struct DirectoryServingState {
    pub directory: ConsensusDirectory,
    pub kt_entries: Vec<KeyTransparencyEntry>,
}

/// Core stateful PQ-Sphinx mixnode engine.
#[derive(Debug)]
pub struct MixNodeEngine {
    pub node_id: String,
    pub identity: Arc<PqNoiseEndpointIdentity>,
    pub mean_mix_delay_ms: u64,
    replay_cache: Mutex<SphinxReplayCache>,
    replay_db_path: Option<PathBuf>,
    replay_storage_key: SecretBytes<32>,
    replay_flush_lock: Mutex<()>,
    peers: RwLock<HashMap<String, Arc<MixPeerEndpoint>>>,
    directory_state: RwLock<Option<DirectoryServingState>>,
    inflight_sem: Arc<Semaphore>,
    relayed_count: AtomicU64,
    exit_delivered_count: AtomicU64,
}

const REPLAY_DB_MAGIC: &[u8; 8] = b"SHMXRPL1";
const REPLAY_CACHE_CAPACITY: usize = 65_536;

fn load_persisted_replay_cache(
    path: &Path,
    storage_key: &SecretBytes<32>,
) -> Result<SphinxReplayCache, ShadowError> {
    if !path.exists() {
        return Ok(SphinxReplayCache::new(REPLAY_CACHE_CAPACITY));
    }
    let raw = std::fs::read(path)
        .map_err(|e| ShadowError::Storage(format!("read mixnode replay db: {e}")))?;
    if !raw.starts_with(REPLAY_DB_MAGIC) {
        return Err(ShadowError::Storage(
            "mixnode replay db missing SHMXRPL1 encrypted header (fail-closed)".into(),
        ));
    }
    let plain = Zeroizing::new(aead_open(
        storage_key,
        b"SHADOW-MIXNODE-REPLAY-DB-V1",
        &raw[REPLAY_DB_MAGIC.len()..],
    )?);
    let tags: Vec<[u8; 32]> =
        postcard::from_bytes(&plain).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    Ok(SphinxReplayCache::from_tags(REPLAY_CACHE_CAPACITY, &tags))
}

impl MixNodeEngine {
    pub fn new(
        node_id: String,
        identity: Arc<PqNoiseEndpointIdentity>,
        mean_mix_delay_ms: u64,
    ) -> Arc<Self> {
        Self::new_with_persistence(
            node_id.clone(),
            Arc::clone(&identity),
            mean_mix_delay_ms,
            None,
        )
        .unwrap_or_else(|_| {
            let replay_storage_key = SecretBytes::from_array(
                identity.derive_storage_encryption_key("SHADOW-MIXNODE-REPLAY-DB-KEY-V1"),
            );
            Arc::new(Self {
                node_id,
                identity,
                mean_mix_delay_ms: mean_mix_delay_ms.min(10_000),
                replay_cache: Mutex::new(SphinxReplayCache::new(REPLAY_CACHE_CAPACITY)),
                replay_db_path: None,
                replay_storage_key,
                replay_flush_lock: Mutex::new(()),
                peers: RwLock::new(HashMap::new()),
                directory_state: RwLock::new(None),
                inflight_sem: Arc::new(Semaphore::new(MIXNODE_MAX_INFLIGHT_PACKETS)),
                relayed_count: AtomicU64::new(0),
                exit_delivered_count: AtomicU64::new(0),
            })
        })
    }

    pub fn new_with_persistence(
        node_id: String,
        identity: Arc<PqNoiseEndpointIdentity>,
        mean_mix_delay_ms: u64,
        replay_db_path: Option<PathBuf>,
    ) -> Result<Arc<Self>, ShadowError> {
        let replay_storage_key = SecretBytes::from_array(
            identity.derive_storage_encryption_key("SHADOW-MIXNODE-REPLAY-DB-KEY-V1"),
        );
        let cache = match replay_db_path.as_deref() {
            Some(path) => load_persisted_replay_cache(path, &replay_storage_key)?,
            None => SphinxReplayCache::new(REPLAY_CACHE_CAPACITY),
        };
        Ok(Arc::new(Self {
            node_id,
            identity,
            mean_mix_delay_ms: mean_mix_delay_ms.min(10_000),
            replay_cache: Mutex::new(cache),
            replay_db_path,
            replay_storage_key,
            replay_flush_lock: Mutex::new(()),
            peers: RwLock::new(HashMap::new()),
            directory_state: RwLock::new(None),
            inflight_sem: Arc::new(Semaphore::new(MIXNODE_MAX_INFLIGHT_PACKETS)),
            relayed_count: AtomicU64::new(0),
            exit_delivered_count: AtomicU64::new(0),
        }))
    }

    /// Atomically persist the encrypted PQ-Sphinx replay cache to disk (`SHADOW_MIXNODE_REPLAY_DB`).
    pub async fn flush_replay_cache(&self) -> Result<(), ShadowError> {
        let Some(ref path) = self.replay_db_path else {
            return Ok(());
        };
        let _guard = self.replay_flush_lock.lock().await;
        let tags = self.replay_cache.lock().await.export_tags();
        let path_clone = path.clone();
        let key_clone = self.replay_storage_key.clone();
        tokio::task::spawn_blocking(move || -> Result<(), ShadowError> {
            let plain = Zeroizing::new(
                postcard::to_allocvec(&tags)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?,
            );
            let mut wire = REPLAY_DB_MAGIC.to_vec();
            let ct = aead_seal(&key_clone, b"SHADOW-MIXNODE-REPLAY-DB-V1", &plain)?;
            wire.extend_from_slice(&ct);
            write_secret_file_atomic(&path_clone, &wire)
        })
        .await
        .map_err(|e| ShadowError::Storage(format!("mixnode replay flush join: {e}")))?
    }

    pub async fn register_peer(&self, peer: MixPeerEndpoint) {
        self.peers
            .write()
            .await
            .insert(peer.addr.clone(), Arc::new(peer));
    }

    pub async fn set_directory_state(&self, dir_state: DirectoryServingState) {
        *self.directory_state.write().await = Some(dir_state);
    }

    pub fn telemetry(&self) -> (u64, u64) {
        (
            self.relayed_count.load(Ordering::Relaxed),
            self.exit_delivered_count.load(Ordering::Relaxed),
        )
    }

    fn sample_mix_delay(&self) -> Duration {
        if self.mean_mix_delay_ms == 0 {
            return Duration::ZERO;
        }
        let mut bytes = [0u8; 8];
        if fill_hybrid_random(&mut bytes).is_err() {
            return Duration::from_millis(self.mean_mix_delay_ms);
        }
        let u = ((u64::from_be_bytes(bytes) >> 11) as f64 + 1.0) / ((1u64 << 53) as f64);
        let ms = (-(u.ln()) * (self.mean_mix_delay_ms as f64)).clamp(1.0, 15_000.0);
        Duration::from_millis(ms as u64)
    }

    pub async fn handle_request(self: &Arc<Self>, req: MixNodeRequest) -> MixNodeResponse {
        match req {
            MixNodeRequest::Ping => MixNodeResponse::Pong,
            MixNodeRequest::FetchDirectory(dreq) => {
                let guard = self.directory_state.read().await;
                let Some(ref st) = *guard else {
                    return MixNodeResponse::Directory(DirectoryFetchResponse::Rejected(
                        "consensus directory not configured on this mixnode".into(),
                    ));
                };
                match dreq {
                    DirectoryFetchRequest::FetchLatestConsensus { since_epoch } => {
                        if st.directory.body.epoch <= since_epoch {
                            MixNodeResponse::Directory(DirectoryFetchResponse::UpToDate {
                                latest_epoch: st.directory.body.epoch,
                            })
                        } else {
                            MixNodeResponse::Directory(DirectoryFetchResponse::Consensus(Box::new(
                                st.directory.clone(),
                            )))
                        }
                    }
                }
            }
            MixNodeRequest::RelaySphinx { packet } => {
                // 1. Peel ONE PQ-Sphinx layer & check MAC synchronously
                let outcome = match packet.peel_hop(&self.node_id, self.identity.kem_keypair()) {
                    Ok(o) => o,
                    Err(e) => return MixNodeResponse::Error(e.to_string()),
                };

                // 2. Check & record replay tag synchronously (blocks replays immediately!)
                let replay_tag = match &outcome {
                    PqSphinxPeelOutcome::Forward { replay_tag, .. }
                    | PqSphinxPeelOutcome::FinalDeliver { replay_tag, .. } => *replay_tag,
                };
                {
                    let mut cache = self.replay_cache.lock().await;
                    if let Err(e) = cache.check_and_insert(replay_tag) {
                        return MixNodeResponse::Error(e.to_string());
                    }
                }

                // 3. Acquire bounded in-flight mixing permit & spawn Poisson-delayed forward/exit!
                let Ok(permit) = Arc::clone(&self.inflight_sem).try_acquire_owned() else {
                    return MixNodeResponse::Error("mixnode inflight mixing queue full".into());
                };
                let delay = self.sample_mix_delay();
                let engine = Arc::clone(self);
                tokio::spawn(async move {
                    let _permit = permit;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    match outcome {
                        PqSphinxPeelOutcome::Forward {
                            next_hop_addr,
                            next_packet,
                            ..
                        } => {
                            let peer_opt = engine.peers.read().await.get(&next_hop_addr).cloned();
                            if let Some(peer) = peer_opt {
                                let fwd = MixNodeRequest::RelaySphinx {
                                    packet: *next_packet,
                                };
                                if let Ok(bytes) = postcard::to_allocvec(&fwd)
                                    && let Ok(Ok(resp_raw)) = tokio::time::timeout(
                                        Duration::from_secs(10),
                                        peer.next_pool_lane().roundtrip(&bytes),
                                    )
                                    .await
                                    && matches!(
                                        postcard::from_bytes::<MixNodeResponse>(&resp_raw),
                                        Ok(MixNodeResponse::Accepted)
                                    )
                                {
                                    engine.relayed_count.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        PqSphinxPeelOutcome::FinalDeliver {
                            instruction,
                            envelope,
                            ..
                        } => match instruction {
                            SphinxFinalInstruction::BoxPut {
                                box_addr,
                                epoch_id,
                                fanout,
                                ttl_secs,
                                write_auth_token,
                                pow_nonce,
                                pow_bits,
                            } => {
                                let peer_opt = engine.peers.read().await.get(&box_addr).cloned();
                                if let Some(peer) = peer_opt {
                                    let pow = if pow_bits > 0 {
                                        Some(ProofOfWorkStamp {
                                            nonce: pow_nonce,
                                            difficulty_bits: pow_bits,
                                            challenge_nonce: [0u8; 16],
                                        })
                                    } else {
                                        None
                                    };
                                    let req = BoxRequest::Put {
                                        epoch_id: BlindedEpochId(epoch_id),
                                        envelope,
                                        fanout,
                                        ttl_secs: u64::from(ttl_secs),
                                        write_auth_token,
                                        pow,
                                        is_replicated: false,
                                        quota_token: None,
                                    };
                                    if let Ok(raw) = postcard::to_allocvec(&req)
                                        && let Ok(Ok(resp_raw)) = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            peer.next_pool_lane().roundtrip(&raw),
                                        )
                                        .await
                                        && matches!(
                                            postcard::from_bytes::<BoxResponse>(&resp_raw),
                                            Ok(BoxResponse::Ok)
                                        )
                                    {
                                        engine.exit_delivered_count.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            SphinxFinalInstruction::DelegateBuffer {
                                delegate_addr,
                                client_epoch,
                                pow_nonce,
                                pow_bits,
                            } => {
                                let peer_opt =
                                    engine.peers.read().await.get(&delegate_addr).cloned();
                                if let Some(peer) = peer_opt {
                                    let pow = (pow_bits > 0).then_some(ProofOfWorkStamp {
                                        nonce: pow_nonce,
                                        difficulty_bits: pow_bits,
                                        challenge_nonce: [0u8; 16],
                                    });
                                    let req = DelegateRequest::BufferIncoming {
                                        client_epoch: BlindedEpochId(client_epoch),
                                        envelope,
                                        pow,
                                    };
                                    if let Ok(raw) = postcard::to_allocvec(&req)
                                        && let Ok(Ok(resp_raw)) = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            peer.next_pool_lane().roundtrip(&raw),
                                        )
                                        .await
                                        && matches!(
                                            postcard::from_bytes::<DelegateResponse>(&resp_raw),
                                            Ok(DelegateResponse::Ok)
                                        )
                                    {
                                        engine.exit_delivered_count.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            SphinxFinalInstruction::DirectRouteTag { .. } => {
                                engine.exit_delivered_count.fetch_add(1, Ordering::Relaxed);
                            }
                        },
                    }
                });

                MixNodeResponse::Accepted
            }
        }
    }
}

pub async fn serve_mixnode_stream(
    mut tunnel: PqNoiseStream,
    peer_ip: Option<std::net::IpAddr>,
    engine: Arc<MixNodeEngine>,
    rate_limiter: Option<Arc<Mutex<PerIpRateLimiter>>>,
) -> Result<(), ShadowError> {
    let session_start = Instant::now();
    loop {
        if session_start.elapsed() >= MIXNODE_MAX_SESSION_LIFETIME {
            break;
        }
        let req_bytes =
            match tokio::time::timeout(MIXNODE_IO_TIMEOUT, tunnel.recv_encrypted()).await {
                Ok(Ok(b)) => b,
                _ => break,
            };
        if let (Some(ip), Some(rl)) = (peer_ip, rate_limiter.as_ref())
            && !rl.lock().await.check_allow(ip)
        {
            let err_b = postcard::to_allocvec(&MixNodeResponse::Error(
                "mixnode rate limit exceeded".into(),
            ))
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let _ = tokio::time::timeout(MIXNODE_IO_TIMEOUT, tunnel.send_encrypted(&err_b)).await;
            break;
        }
        let resp = match postcard::from_bytes::<MixNodeRequest>(&req_bytes) {
            Ok(req) => engine.handle_request(req).await,
            Err(e) => MixNodeResponse::Error(e.to_string()),
        };
        let resp_bytes =
            postcard::to_allocvec(&resp).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if tokio::time::timeout(MIXNODE_IO_TIMEOUT, tunnel.send_encrypted(&resp_bytes))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

pub async fn serve_mixnode_connection(
    stream: TcpStream,
    engine: Arc<MixNodeEngine>,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    rate_limiter: Option<Arc<Mutex<PerIpRateLimiter>>>,
) -> Result<(), ShadowError> {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let tunnel = tokio::time::timeout(
        MIXNODE_IO_TIMEOUT,
        PqNoiseStream::accept(stream, &engine.identity, obfuscator),
    )
    .await
    .map_err(|_| ShadowError::Transport("mixnode PQ-Noise handshake timeout".into()))??;
    serve_mixnode_stream(tunnel, peer_ip, engine, rate_limiter).await
}

/// Spawn a native `tokio-rustls` TLS 1.3 WebTunnel mixnode listener (active-probe HTML 200 deflection!).
pub async fn spawn_mixnode_tls_webtunnel_listener(
    bind_addr: &str,
    engine: Arc<MixNodeEngine>,
    webtunnel: Arc<RealTlsWebTunnel>,
    server_tls: Arc<rustls::ServerConfig>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        ShadowError::Transport(format!(
            "bind shadow-mixnode TLS-WebTunnel {bind_addr}: {e}"
        ))
    })?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| ShadowError::Transport(e.to_string()))?
        .to_string();
    let conn_limit = Arc::new(Semaphore::new(MIXNODE_MAX_CONCURRENT_CONNS));
    let rate_limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((stream, addr)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let eng = Arc::clone(&engine);
                let wt = Arc::clone(&webtunnel);
                let tls_cfg = Arc::clone(&server_tls);
                let rl = Arc::clone(&rate_limiter);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(tunnel)) = tokio::time::timeout(
                        MIXNODE_IO_TIMEOUT,
                        PqNoiseStream::accept_tls_webtunnel(stream, &eng.identity, &wt, tls_cfg),
                    )
                    .await
                    {
                        let _ = serve_mixnode_stream(tunnel, Some(addr.ip()), eng, Some(rl)).await;
                    }
                });
            }
        }
    });
    Ok((actual_addr, handle))
}

/// Spawn a native `quinn` RFC 9000 UDP QUIC/HTTP3 MASQUE mixnode listener!
pub async fn spawn_mixnode_quic_masque_listener(
    bind_addr: std::net::SocketAddr,
    engine: Arc<MixNodeEngine>,
    server_tls: Arc<rustls::ServerConfig>,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), ShadowError> {
    let ep = RealQuicMasqueEndpoint::bind_server(bind_addr, server_tls)?;
    let local = ep.local_addr();
    let conn_limit = Arc::new(Semaphore::new(MIXNODE_MAX_CONCURRENT_CONNS));
    let rate_limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        while let Ok(conn) = ep.accept_connection().await {
            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                conn.close(0u32.into(), b"busy");
                continue;
            };
            let peer_ip = conn.remote_address().ip();
            let eng = Arc::clone(&engine);
            let rl = Arc::clone(&rate_limiter);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(Ok(tunnel)) = tokio::time::timeout(
                    MIXNODE_IO_TIMEOUT,
                    PqNoiseStream::accept_quic_masque(conn, &eng.identity),
                )
                .await
                {
                    let _ = serve_mixnode_stream(tunnel, Some(peer_ip), eng, Some(rl)).await;
                }
            });
        }
    });
    Ok((local, handle))
}

pub async fn send_mixnode_request_pq_noise(
    tunnel: &mut PqNoiseStream,
    req: &MixNodeRequest,
) -> Result<MixNodeResponse, ShadowError> {
    let raw = postcard::to_allocvec(req).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    tunnel.send_encrypted(&raw).await?;
    let resp_raw = tunnel.recv_encrypted().await?;
    postcard::from_bytes(&resp_raw).map_err(|e| ShadowError::Serialization(e.to_string()))
}

pub async fn spawn_mixnode_listener(
    bind_addr: &str,
    engine: Arc<MixNodeEngine>,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ShadowError::Transport(format!("bind shadow-mixnode {bind_addr}: {e}")))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| ShadowError::Transport(e.to_string()))?
        .to_string();
    let conn_limit = Arc::new(Semaphore::new(MIXNODE_MAX_CONCURRENT_CONNS));
    let rate_limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let eng = Arc::clone(&engine);
                let ob = obfuscator.clone();
                let rl = Arc::clone(&rate_limiter);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = serve_mixnode_connection(stream, eng, ob, Some(rl)).await;
                });
            }
        }
    });
    Ok((actual_addr, handle))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use shadow_box::{BlindedSlotStore, BoxResponse, spawn_shadow_box_listener};
    use shadow_transport::adapters::SphinxHopTarget;
    use shadow_types::WireEnvelope;

    #[tokio::test]
    async fn live_5hop_shadow_mixnode_cluster_relays_constant_size_sphinx_into_shadow_box() {
        // 1. Boot final exit shadow-box replica with PoW = 6
        let box_store = BlindedSlotStore::with_limits(128, 6);
        let box_id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let box_pub = box_id.public_identity();
        let (box_addr, box_h) =
            spawn_shadow_box_listener("127.0.0.1:0", box_id, Arc::clone(&box_store))
                .await
                .unwrap();

        // 2. Boot 5 independent shadow-mixnode daemons!
        let mut nodes = Vec::new();
        let mut handles = Vec::new();
        for i in 0..5usize {
            let id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
            let eng = MixNodeEngine::new(format!("mix-hop-{i}"), id, 5);
            let (addr, h) = spawn_mixnode_listener("127.0.0.1:0", Arc::clone(&eng), None)
                .await
                .unwrap();
            nodes.push((format!("mix-hop-{i}"), addr, eng));
            handles.push(h);
        }

        // Wire peer topology: hop 0 -> hop 1 -> hop 2 -> hop 3 -> hop 4 -> shadow-box
        for i in 0..4usize {
            let next_addr = nodes[i + 1].1.clone();
            let next_pub = nodes[i + 1].2.identity.public_identity();
            nodes[i]
                .2
                .register_peer(MixPeerEndpoint::new(
                    next_addr,
                    next_pub,
                    None,
                    "SHADOW-MIXNODE-DPI-KEY-V2",
                ))
                .await;
        }
        nodes[4]
            .2
            .register_peer(MixPeerEndpoint::new(
                box_addr.clone(),
                box_pub.clone(),
                None,
                "SHADOW-BOX-DPI-KEY-V2",
            ))
            .await;

        // 3. Wrap a 4096-byte WireEnvelope in a 5-hop constant-size PqSphinxPacket!
        let hop_targets: Vec<SphinxHopTarget> = nodes
            .iter()
            .map(|(nid, addr, eng)| SphinxHopTarget {
                node_id: nid.clone(),
                next_addr: addr.clone(),
                kem_pk: eng.identity.public_identity().hybrid_kem_pk,
            })
            .collect();
        let target_epoch = BlindedEpochId([0x5Au8; 32]);
        let pow = ProofOfWorkStamp::solve(&target_epoch, 6);
        let original_env = WireEnvelope::dummy_standard().unwrap();
        let pkt = PqSphinxPacket::wrap_route(
            &hop_targets,
            SphinxFinalInstruction::BoxPut {
                box_addr: box_addr.clone(),
                epoch_id: target_epoch.0,
                fanout: false,
                ttl_secs: 600,
                write_auth_token: Some([0x33u8; 32]),
                pow_nonce: pow.nonce,
                pow_bits: pow.difficulty_bits,
            },
            &original_env,
        )
        .unwrap();

        // 4. Send to Entry Mixnode (hop 0) over live PQ-Noise TCP!
        let mut entry_cli =
            PqNoiseStream::connect(&nodes[0].1, &nodes[0].2.identity.public_identity(), None)
                .await
                .unwrap();
        let resp = send_mixnode_request_pq_noise(
            &mut entry_cli,
            &MixNodeRequest::RelaySphinx {
                packet: pkt.clone(),
            },
        )
        .await
        .unwrap();
        assert!(matches!(resp, MixNodeResponse::Accepted));

        // 5. Replaying the EXACT same Sphinx packet at Entry Hop 0 MUST be rejected!
        let replay = send_mixnode_request_pq_noise(
            &mut entry_cli,
            &MixNodeRequest::RelaySphinx { packet: pkt },
        )
        .await
        .unwrap();
        assert!(matches!(replay, MixNodeResponse::Error(_)));

        // 6. Wait briefly for all 5 real Poisson-delayed mix hops to deliver into shadow-box!
        let mut delivered = None;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let BoxResponse::Envelope(Some(env)) = box_store
                .handle_request(BoxRequest::TakeOnce {
                    epoch_id: target_epoch,
                    is_replicated: false,
                })
                .await
            {
                delivered = Some(env);
                break;
            }
        }
        assert_eq!(delivered.unwrap(), original_env);

        // Allow TCP BoxResponse::Ok ACK to reach exit mixnode before reading exit telemetry
        tokio::time::sleep(Duration::from_millis(25)).await;
        for node in &nodes[..4] {
            assert_eq!(node.2.telemetry().0, 1);
        }
        assert_eq!(nodes[4].2.telemetry().1, 1);

        for h in handles {
            h.abort();
        }
        box_h.abort();
    }

    #[tokio::test]
    async fn live_mixnode_serves_native_tls13_webtunnel_and_udp_quic_masque() {
        let id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let pub_id = id.public_identity();
        let eng = MixNodeEngine::new("mix-native-wt-quic".into(), id, 0);

        // 1. Native TLS 1.3 WebTunnel listener
        let (srv_tls, cli_tls) =
            RealTlsWebTunnel::build_pinned_tls13_pair("localhost", vec![b"http/1.1".to_vec()])
                .unwrap();
        let secret = SecretBytes::from_array(pub_id.derive_dpi_key("SHADOW-MIXNODE-WT-V1"));
        let wt_srv = Arc::new(RealTlsWebTunnel::new(
            "localhost".into(),
            "/ws/mixnode".into(),
            secret.clone(),
        ));
        let wt_cli = RealTlsWebTunnel::new("localhost".into(), "/ws/mixnode".into(), secret);
        let (wt_addr, wt_h) =
            spawn_mixnode_tls_webtunnel_listener("127.0.0.1:0", Arc::clone(&eng), wt_srv, srv_tls)
                .await
                .unwrap();
        let mut wt_stream =
            PqNoiseStream::connect_tls_webtunnel(&wt_addr, &pub_id, &wt_cli, cli_tls)
                .await
                .unwrap();
        assert!(matches!(
            send_mixnode_request_pq_noise(&mut wt_stream, &MixNodeRequest::Ping)
                .await
                .unwrap(),
            MixNodeResponse::Pong
        ));
        wt_h.abort();

        // 2. Native UDP QUIC/HTTP3 MASQUE listener
        let (q_srv_tls, q_cli_tls) =
            RealTlsWebTunnel::build_pinned_tls13_pair("localhost", vec![b"h3".to_vec()]).unwrap();
        let (q_addr, q_h) = spawn_mixnode_quic_masque_listener(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&eng),
            q_srv_tls,
        )
        .await
        .unwrap();
        let q_cli =
            RealQuicMasqueEndpoint::bind_client("127.0.0.1:0".parse().unwrap(), q_cli_tls).unwrap();
        let mut q_stream = PqNoiseStream::connect_quic_masque(&q_cli, q_addr, "localhost", &pub_id)
            .await
            .unwrap();
        assert!(matches!(
            send_mixnode_request_pq_noise(&mut q_stream, &MixNodeRequest::Ping)
                .await
                .unwrap(),
            MixNodeResponse::Pong
        ));
        q_h.abort();
    }
}
