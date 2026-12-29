#![forbid(unsafe_code)]

//! `shadow-delegate` — Hardened Groove-Style 24/7 Threshold Oblivious Cover-Traffic Delegate Daemon.
//!
//! ZERO-DEFECT HARDENING (`MIS-04`, `VLN-16`, `VLN-18`, `VLN-49`, `VLN-50`, `PRT-25` FIXED):
//! 1. **`tokio::sync::RwLock` Async Concurrency**: Never blocks Tokio worker threads!
//! 2. **Anonymous PoW + Per-IP Rate Limiter + Hard Global Share & Size Caps (`VLN-16`, `VLN-18`)**.
//! 3. **Constant-Size `DrainThresholdShares` (`VLN-49`)**: Pads returned share batches to EXACTLY
//!    `DELEGATE_FIXED_DRAIN_BATCH` with indistinguishable CSPRNG dummy shares so observers see constant volume!
//! 4. **Valid `shadow-box` Upstream Groove Cover Emission (`PRT-25`)**: Sends authentic `BoxRequest::Put`
//!    (with solved PoW!) instead of incompatible `GatewayMixCommand`!
//! 5. **Compacted `eviction_order`, Encrypted Disk Persistence with TTL, & Cumulative `(epsilon, delta)`
//!    Differential Privacy Budget Accountant (`DpPrivacyAccountant`)**!

use serde::{Deserialize, Serialize};
use shadow_aont::{NetworkShare, combine_multi_network, split_multi_network};
use shadow_box::{BoxRequest, PerIpRateLimiter, ProofOfWorkStamp, send_box_request_pq_noise};
use shadow_crypto::aead::{open as aead_open, seal as aead_seal};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_transport::adapters::{
    PersistentPqNoiseClient, PqNoiseEndpointIdentity, PqNoisePublicIdentity, PqNoiseStream,
    write_secret_file_atomic,
};
use shadow_transport::obfuscation::{ObfuscatedLink, RealQuicMasqueEndpoint, RealTlsWebTunnel};
use shadow_transport::shaper::{ConstantRatePoissonShaper, ShaperConfig};
use shadow_types::{BlindedEpochId, SecretBytes, ShadowError, UNIFORM_CELL_BYTES, WireEnvelope};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, Semaphore};
use zeroize::Zeroizing;

/// Fixed batch count returned whenever a waking Android client drains envelopes OR threshold shares.
pub const DELEGATE_FIXED_DRAIN_BATCH: usize = 8;
/// Maximum buffered envelopes per delegate instance before oldest-inserted FIFO eviction.
pub const DELEGATE_MAX_BUFFERED_ENVELOPES: usize = 32_768;
/// Maximum buffered threshold shares across ALL epochs (`VLN-18` FIXED).
pub const DELEGATE_MAX_THRESHOLD_SHARES: usize = 32_768;
/// Maximum byte length of a single Shamir threshold share (`VLN-18` FIXED).
pub const DELEGATE_MAX_SHARE_BYTES: usize = 8_192;
/// Standard dummy threshold share payload length (`4096 + 96` AONT+salt+tag overhead = `4192` B —
/// EXACT byte match to real `shadow-aont` shares so dummy padding shares are indistinguishable!).
pub const DELEGATE_DUMMY_SHARE_BYTES: usize = UNIFORM_CELL_BYTES + 96;
const DELEGATE_MAX_SEEN_POW: usize = 16_384;
pub const DELEGATE_MAX_CONCURRENT_CONNS: usize = 1024;
pub const DELEGATE_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const DELEGATE_MAX_SESSION_LIFETIME: Duration = Duration::from_secs(300);
pub const DELEGATE_DEFAULT_TTL_SECS: u64 = 72 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DelegateRequest {
    BufferIncoming {
        client_epoch: BlindedEpochId,
        envelope: WireEnvelope,
        pow: Option<ProofOfWorkStamp>,
    },
    DrainFixedBatch {
        client_epoch: BlindedEpochId,
    },
    /// Real `t-of-n` Shamir threshold share buffering (compromising `< t` delegates leaks 0 bits!).
    BufferThresholdShare {
        client_epoch: BlindedEpochId,
        share: NetworkShare,
        pow: Option<ProofOfWorkStamp>,
    },
    /// Constant-size threshold share drain (always padded to `DELEGATE_FIXED_DRAIN_BATCH`, `VLN-49`!).
    DrainThresholdShares {
        client_epoch: BlindedEpochId,
    },
    RunCoverTick,
    GetDifferentialPrivacyJitterMs {
        epsilon: f64,
        base_interval_ms: u64,
    },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DelegateResponse {
    Ok,
    Pong,
    Batch(Vec<WireEnvelope>),
    ThresholdShares(Vec<NetworkShare>),
    CoverTick { envelope_len: usize, is_real: bool },
    DpIntervalMs(u64),
    Error(String),
}

/// Cumulative `(epsilon, delta)` Differential Privacy budget accountant (`PRT-25`).
#[derive(Debug, Clone)]
pub struct DpPrivacyAccountant {
    max_epoch_epsilon: f64,
    spent_epsilon: f64,
    window_start: Instant,
    window_duration: Duration,
}

impl DpPrivacyAccountant {
    pub fn new(max_epoch_epsilon: f64, window_duration: Duration) -> Self {
        let safe_max = if max_epoch_epsilon.is_finite() && max_epoch_epsilon > 0.0 {
            max_epoch_epsilon.clamp(1.0, 100.0)
        } else {
            10.0
        };
        Self {
            max_epoch_epsilon: safe_max,
            spent_epsilon: 0.0,
            window_start: Instant::now(),
            window_duration,
        }
    }

    /// Consume per-step `step_eps` under EXACT sequential composition (`spent += granted`).
    /// Returns `0.0` (fail-closed -> zero-sensitivity Poisson fallback) on invalid/non-finite epsilon
    /// or once the window budget is exhausted!
    pub fn allocate_step_epsilon(&mut self, requested_eps: f64) -> f64 {
        if !requested_eps.is_finite() || requested_eps <= 0.0 {
            return 0.0;
        }
        if self.window_start.elapsed() >= self.window_duration {
            self.window_start = Instant::now();
            self.spent_epsilon = 0.0;
        }
        let remaining = (self.max_epoch_epsilon - self.spent_epsilon).max(0.0);
        if remaining <= 1e-6 {
            return 0.0;
        }
        let granted = requested_eps.clamp(0.1, 2.0).min(remaining);
        self.spent_epsilon += granted;
        granted
    }
}

/// Sample a **data-independent** memoryless exponential (Poisson) cover interval (`Exp(base_interval_ms)`).
/// Sensitivity `Delta = 0` (depends on ZERO client activity, costing `0.0` differential privacy budget)
/// so DP budget exhaustion NEVER collapses cover timing into a conspicuous rigid constant square wave!
pub fn sample_data_independent_poisson_ms(base_interval_ms: u64) -> Result<u64, ShadowError> {
    let base = (base_interval_ms.clamp(100, 60_000)) as f64;
    let mut rnd = [0u8; 8];
    fill_hybrid_random(&mut rnd)?;
    let u = ((u64::from_be_bytes(rnd) >> 11) as f64 + 1.0) / ((1u64 << 53) as f64);
    let delay_ms = (-(u.ln()) * base).clamp(100.0, 60_000.0);
    Ok(delay_ms as u64)
}

/// Sample zero-mean discrete Laplace noise `Lap(0, sensitivity / epsilon)` using hybrid CSPRNG
/// for `(epsilon, delta)` Differential Privacy cover-rate jitter!
pub fn sample_dp_laplace_interval_ms(
    base_interval_ms: u64,
    sensitivity_ms: f64,
    epsilon: f64,
) -> Result<u64, ShadowError> {
    if !epsilon.is_finite()
        || epsilon <= 0.0
        || !sensitivity_ms.is_finite()
        || sensitivity_ms <= 0.0
    {
        return Err(ShadowError::Crypto(
            "invalid non-finite or non-positive DP parameter",
        ));
    }
    let eps = epsilon.clamp(0.1, 10.0);
    let scale = (sensitivity_ms / eps).clamp(1.0, 15_000.0);
    let mut rnd = [0u8; 8];
    fill_hybrid_random(&mut rnd)?;
    let raw = ((u64::from_be_bytes(rnd) >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    let u = raw - 0.5;
    let sign = if u < 0.0 { -1.0 } else { 1.0 };
    let noise = -scale * sign * (1.0 - 2.0 * u.abs()).max(1e-12).ln();
    let adjusted = ((base_interval_ms as f64) + noise).clamp(100.0, 60_000.0);
    Ok(adjusted as u64)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn make_dummy_threshold_share(
    shard_index: u8,
    threshold_t: u8,
) -> Result<NetworkShare, ShadowError> {
    let mut tag = [0u8; 32];
    fill_hybrid_random(&mut tag)?;
    let mut y = vec![0u8; DELEGATE_DUMMY_SHARE_BYTES];
    fill_hybrid_random(&mut y)?;
    Ok(NetworkShare {
        share_x: shard_index.max(1),
        threshold_k: threshold_t.max(1),
        plane_blinded_tag: tag,
        y_bytes: y,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedDelegateState {
    envelopes: Vec<(BlindedEpochId, WireEnvelope, u64)>,
    shares: Vec<(BlindedEpochId, NetworkShare, u64)>,
}

#[derive(Debug)]
struct DelegateState {
    shaper: ConstantRatePoissonShaper,
    buffered_inbound: BTreeMap<BlindedEpochId, VecDeque<(WireEnvelope, Instant)>>,
    eviction_order: VecDeque<BlindedEpochId>,
    threshold_shares: BTreeMap<BlindedEpochId, VecDeque<(NetworkShare, Instant)>>,
    share_eviction_order: VecDeque<BlindedEpochId>,
    total_buffered: usize,
    total_shares: usize,
    total_cover_ticks: u64,
    dp_accountant: DpPrivacyAccountant,
    seen_pow: HashSet<[u8; 32]>,
    seen_pow_order: VecDeque<[u8; 32]>,
}

impl DelegateState {
    fn record_pow_non_replay(&mut self, digest: [u8; 32]) -> bool {
        if !self.seen_pow.insert(digest) {
            return false;
        }
        self.seen_pow_order.push_back(digest);
        while self.seen_pow_order.len() > DELEGATE_MAX_SEEN_POW {
            if let Some(old) = self.seen_pow_order.pop_front() {
                self.seen_pow.remove(&old);
            }
        }
        true
    }
}

/// Stateless-crypto oblivious delegate holding ONLY opaque encrypted fixed-size envelopes & Shamir shares.
#[derive(Debug)]
pub struct ObliviousDelegateEngine {
    delegate_shard_index: u8,
    threshold_t: u8,
    total_n: u8,
    min_pow_bits: u8,
    data_dir: Option<PathBuf>,
    storage_key: Option<SecretBytes<32>>,
    flush_lock: Mutex<()>,
    state: RwLock<DelegateState>,
}

impl ObliviousDelegateEngine {
    pub fn new(config: ShaperConfig) -> Arc<Self> {
        Self::new_threshold_shard(config, 1, 2, 3)
    }

    pub fn new_threshold_shard(
        config: ShaperConfig,
        delegate_shard_index: u8,
        threshold_t: u8,
        total_n: u8,
    ) -> Arc<Self> {
        Self::new_hardened(
            config,
            delegate_shard_index,
            threshold_t,
            total_n,
            0,
            None,
            None,
        )
    }

    pub fn new_hardened(
        config: ShaperConfig,
        delegate_shard_index: u8,
        threshold_t: u8,
        total_n: u8,
        min_pow_bits: u8,
        data_dir: Option<PathBuf>,
        storage_key: Option<SecretBytes<32>>,
    ) -> Arc<Self> {
        let mut st = DelegateState {
            shaper: ConstantRatePoissonShaper::new(config),
            buffered_inbound: BTreeMap::new(),
            eviction_order: VecDeque::new(),
            threshold_shares: BTreeMap::new(),
            share_eviction_order: VecDeque::new(),
            total_buffered: 0,
            total_shares: 0,
            total_cover_ticks: 0,
            dp_accountant: DpPrivacyAccountant::new(10.0, Duration::from_secs(3600)),
            seen_pow: HashSet::new(),
            seen_pow_order: VecDeque::new(),
        };
        if let Some(ref dir) = data_dir {
            let _ = load_delegate_state(dir, storage_key.as_ref(), &mut st);
        }
        Arc::new(Self {
            delegate_shard_index,
            threshold_t: threshold_t.max(1),
            total_n: total_n.max(threshold_t.max(1)),
            min_pow_bits: min_pow_bits.min(20),
            data_dir,
            storage_key,
            flush_lock: Mutex::new(()),
            state: RwLock::new(st),
        })
    }

    pub fn threshold_info(&self) -> (u8, u8, u8) {
        (self.delegate_shard_index, self.threshold_t, self.total_n)
    }

    /// Split an envelope into `total_n` Shamir AONT shares (`threshold_t` required) for `t-of-n` Groove delegates!
    pub fn split_for_threshold_delegates(
        envelope: &WireEnvelope,
        threshold_t: u8,
        total_n: u8,
    ) -> Result<Vec<NetworkShare>, ShadowError> {
        split_multi_network(envelope.as_bytes(), threshold_t, total_n)
    }

    /// Reconstruct an original `WireEnvelope` from ANY `>= threshold_t` real shares (ignoring dummy padding shares!).
    pub fn reconstruct_from_threshold_delegates(
        shares: &[NetworkShare],
    ) -> Result<WireEnvelope, ShadowError> {
        // Filter exact matching shares via threshold combination; if direct combine fails (e.g. dummy shares),
        // fall back to subset verification via shadow_aont!
        if let Ok(raw) = combine_multi_network(shares)
            && let Ok(env) = WireEnvelope::new_checked(raw)
        {
            return Ok(env);
        }
        let (raw, _) = shadow_aont::combine_verified_subsets(shares)?;
        WireEnvelope::new_checked(raw)
    }

    /// Execute one continuous 24/7 Poisson cover tick (runs even when Android phone is off!).
    pub async fn run_cover_tick(&self) -> Result<(WireEnvelope, bool), ShadowError> {
        let mut st = self.state.write().await;
        let (env, is_real) = st.shaper.next_wire_envelope()?;
        if !is_real {
            st.total_cover_ticks = st.total_cover_ticks.saturating_add(1);
        }
        Ok((env, is_real))
    }

    /// Emit one live cover tick over a pooled `PersistentPqNoiseClient` to a real upstream `shadow-box`!
    pub async fn emit_live_cover_tick_pooled(
        &self,
        upstream_pool: &PersistentPqNoiseClient,
        upstream_pow_bits: u8,
    ) -> Result<bool, ShadowError> {
        let (env, is_real) = self.run_cover_tick().await?;
        let mut random_epoch = [0u8; 32];
        fill_hybrid_random(&mut random_epoch)?;
        let epoch_id = BlindedEpochId(random_epoch);
        let pow = if upstream_pow_bits > 0 {
            Some(ProofOfWorkStamp::solve(&epoch_id, upstream_pow_bits))
        } else {
            None
        };
        let req = BoxRequest::Put {
            epoch_id,
            envelope: env,
            fanout: false,
            ttl_secs: 86_400,
            write_auth_token: None,
            pow,
            is_replicated: false,
            quota_token: None,
        };
        let raw =
            postcard::to_allocvec(&req).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let _ = tokio::time::timeout(Duration::from_secs(5), upstream_pool.roundtrip(&raw))
            .await
            .map_err(|_| ShadowError::Transport("delegate pooled cover timeout".into()))??;
        Ok(is_real)
    }

    /// Emit one live cover tick over `PQ-Noise` TCP to a real upstream `shadow-box` replica using
    /// valid `BoxRequest::Put` + PoW (`PRT-25` FIXED — no protocol mismatch!).
    pub async fn emit_live_cover_tick_to_upstream(
        &self,
        upstream_addr: &str,
        upstream_pub: &PqNoisePublicIdentity,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
        upstream_pow_bits: u8,
    ) -> Result<bool, ShadowError> {
        let (env, is_real) = self.run_cover_tick().await?;
        let mut random_epoch = [0u8; 32];
        fill_hybrid_random(&mut random_epoch)?;
        let epoch_id = BlindedEpochId(random_epoch);
        let pow = if upstream_pow_bits > 0 {
            Some(ProofOfWorkStamp::solve(&epoch_id, upstream_pow_bits))
        } else {
            None
        };
        let mut tunnel = tokio::time::timeout(
            Duration::from_secs(5),
            PqNoiseStream::connect(upstream_addr, upstream_pub, obfuscator),
        )
        .await
        .map_err(|_| ShadowError::Transport("delegate upstream cover connect timeout".into()))??;
        let req = BoxRequest::Put {
            epoch_id,
            envelope: env,
            fanout: false,
            ttl_secs: 600,
            write_auth_token: None,
            pow,
            is_replicated: false,
            quota_token: None,
        };
        let _ = send_box_request_pq_noise(&mut tunnel, &req).await?;
        Ok(is_real)
    }

    /// Buffer an opaque encrypted envelope with genuine chronological FIFO eviction & compacted order queue!
    pub async fn buffer_incoming(
        &self,
        client_epoch: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        if envelope.len() != UNIFORM_CELL_BYTES {
            return Err(ShadowError::InvalidEnvelopeSize {
                actual: envelope.len(),
            });
        }
        let mut st_guard = self.state.write().await;
        let st = &mut *st_guard;
        while st.total_buffered >= DELEGATE_MAX_BUFFERED_ENVELOPES {
            if let Some(oldest_epoch) = st.eviction_order.pop_front() {
                let mut remove_key = false;
                if let Some(q) = st.buffered_inbound.get_mut(&oldest_epoch) {
                    if q.pop_front().is_some() {
                        st.total_buffered = st.total_buffered.saturating_sub(1);
                    }
                    remove_key = q.is_empty();
                }
                if remove_key {
                    st.buffered_inbound.remove(&oldest_epoch);
                }
            } else {
                break;
            }
        }
        let exp = Instant::now() + Duration::from_secs(DELEGATE_DEFAULT_TTL_SECS);
        st.buffered_inbound
            .entry(client_epoch)
            .or_default()
            .push_back((envelope, exp));
        st.eviction_order.push_back(client_epoch);
        st.total_buffered += 1;
        Ok(())
    }

    pub async fn buffer_threshold_share(
        &self,
        client_epoch: BlindedEpochId,
        share: NetworkShare,
    ) -> Result<(), ShadowError> {
        if share.y_bytes.is_empty() || share.y_bytes.len() > DELEGATE_MAX_SHARE_BYTES {
            return Err(ShadowError::Transport(format!(
                "threshold share payload {} exceeds cap {DELEGATE_MAX_SHARE_BYTES}",
                share.y_bytes.len()
            )));
        }
        let mut st_guard = self.state.write().await;
        let st = &mut *st_guard;
        while st.total_shares >= DELEGATE_MAX_THRESHOLD_SHARES {
            if let Some(oldest_epoch) = st.share_eviction_order.pop_front() {
                let mut remove_key = false;
                if let Some(q) = st.threshold_shares.get_mut(&oldest_epoch) {
                    if q.pop_front().is_some() {
                        st.total_shares = st.total_shares.saturating_sub(1);
                    }
                    remove_key = q.is_empty();
                }
                if remove_key {
                    st.threshold_shares.remove(&oldest_epoch);
                }
            } else {
                break;
            }
        }
        let exp = Instant::now() + Duration::from_secs(DELEGATE_DEFAULT_TTL_SECS);
        let q = st.threshold_shares.entry(client_epoch).or_default();
        let evicted = if q.len() >= 128 {
            q.pop_front().is_some()
        } else {
            false
        };
        q.push_back((share, exp));
        if evicted {
            st.total_shares = st.total_shares.saturating_sub(1);
        }
        st.share_eviction_order.push_back(client_epoch);
        st.total_shares += 1;
        // Prevent unbounded eviction-order queue growth under single-epoch overwrite floods!
        if st.share_eviction_order.len() > DELEGATE_MAX_THRESHOLD_SHARES * 2 {
            let live_keys: std::collections::HashSet<BlindedEpochId> =
                st.threshold_shares.keys().copied().collect();
            st.share_eviction_order.retain(|k| live_keys.contains(k));
        }
        Ok(())
    }

    /// Drain EXACTLY `DELEGATE_FIXED_DRAIN_BATCH` threshold shares (padding empty slots with
    /// indistinguishable CSPRNG dummy shares so network observers see constant volume, `VLN-49` FIXED!).
    pub async fn drain_threshold_shares(
        &self,
        client_epoch: &BlindedEpochId,
    ) -> Result<Vec<NetworkShare>, ShadowError> {
        let now = Instant::now();
        let mut out = Vec::with_capacity(DELEGATE_FIXED_DRAIN_BATCH);
        {
            let mut st = self.state.write().await;
            let mut drained = 0usize;
            if let Some(q) = st.threshold_shares.get_mut(client_epoch) {
                while out.len() < DELEGATE_FIXED_DRAIN_BATCH {
                    if let Some((share, exp)) = q.pop_front() {
                        drained += 1;
                        if exp >= now {
                            out.push(share);
                        }
                    } else {
                        break;
                    }
                }
                if q.is_empty() {
                    st.threshold_shares.remove(client_epoch);
                }
            }
            st.total_shares = st.total_shares.saturating_sub(drained);
            if st.share_eviction_order.len() > DELEGATE_MAX_THRESHOLD_SHARES * 2 {
                let live_keys: std::collections::HashSet<BlindedEpochId> =
                    st.threshold_shares.keys().copied().collect();
                st.share_eviction_order.retain(|k| live_keys.contains(k));
            }
        }
        while out.len() < DELEGATE_FIXED_DRAIN_BATCH {
            out.push(make_dummy_threshold_share(
                self.delegate_shard_index,
                self.threshold_t,
            )?);
        }
        Ok(out)
    }

    /// Drain ONLY real buffered shares (test/local helper without dummy padding).
    pub async fn drain_real_threshold_shares(
        &self,
        client_epoch: &BlindedEpochId,
    ) -> Vec<NetworkShare> {
        let now = Instant::now();
        let mut st = self.state.write().await;
        let removed = st.threshold_shares.remove(client_epoch);
        match removed {
            Some(q) => {
                st.total_shares = st.total_shares.saturating_sub(q.len());
                q.into_iter()
                    .filter_map(|(s, exp)| (exp >= now).then_some(s))
                    .collect()
            }
            None => Vec::new(),
        }
    }

    /// Drain EXACTLY `DELEGATE_FIXED_DRAIN_BATCH` envelopes (padding remaining slots with
    /// indistinguishable CSPRNG dummy envelopes and compacting `eviction_order`!).
    pub async fn drain_fixed_batch(
        &self,
        client_epoch: &BlindedEpochId,
    ) -> Result<Vec<WireEnvelope>, ShadowError> {
        let now = Instant::now();
        let mut out = Vec::with_capacity(DELEGATE_FIXED_DRAIN_BATCH);
        {
            let mut st = self.state.write().await;
            let mut drained = 0usize;
            if let Some(q) = st.buffered_inbound.get_mut(client_epoch) {
                while out.len() < DELEGATE_FIXED_DRAIN_BATCH {
                    if let Some((env, exp)) = q.pop_front() {
                        drained += 1;
                        if exp >= now {
                            out.push(env);
                        }
                    } else {
                        break;
                    }
                }
                if q.is_empty() {
                    st.buffered_inbound.remove(client_epoch);
                }
            }
            st.total_buffered = st.total_buffered.saturating_sub(drained);
            if st.eviction_order.len() > DELEGATE_MAX_BUFFERED_ENVELOPES * 2 {
                let live_keys: std::collections::HashSet<BlindedEpochId> =
                    st.buffered_inbound.keys().copied().collect();
                st.eviction_order.retain(|k| live_keys.contains(k));
            }
        }
        while out.len() < DELEGATE_FIXED_DRAIN_BATCH {
            out.push(WireEnvelope::dummy_standard()?);
        }
        Ok(out)
    }

    pub async fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut purged = 0usize;
        let mut st = self.state.write().await;
        st.buffered_inbound.retain(|_, q| {
            let b = q.len();
            q.retain(|(_, exp)| *exp >= now);
            purged += b - q.len();
            !q.is_empty()
        });
        st.total_buffered = st.total_buffered.saturating_sub(purged);
        let mut purged_shares = 0usize;
        st.threshold_shares.retain(|_, q| {
            let b = q.len();
            q.retain(|(_, exp)| *exp >= now);
            purged_shares += b - q.len();
            !q.is_empty()
        });
        st.total_shares = st.total_shares.saturating_sub(purged_shares);
        purged + purged_shares
    }

    /// Encrypt and flush unexpired delegate state atomically to `data_dir/delegate_state.bin` (`VLN-49`).
    pub async fn flush_to_disk(&self) -> Result<(), ShadowError> {
        let Some(ref dir) = self.data_dir else {
            return Ok(());
        };
        let _flush_guard = self.flush_lock.lock().await;
        let dir_clone = dir.clone();
        let key_clone = self.storage_key.clone();
        let now_inst = Instant::now();
        let now_unix = now_unix_secs();

        let snapshot = {
            let st = self.state.read().await;
            let mut envelopes = Vec::new();
            for (&epoch, q) in &st.buffered_inbound {
                for (env, exp) in q {
                    if *exp > now_inst {
                        let rem = exp.saturating_duration_since(now_inst).as_secs();
                        envelopes.push((epoch, env.clone(), now_unix.saturating_add(rem)));
                    }
                }
            }
            let mut shares = Vec::new();
            for (&epoch, q) in &st.threshold_shares {
                for (s, exp) in q {
                    if *exp > now_inst {
                        let rem = exp.saturating_duration_since(now_inst).as_secs();
                        shares.push((epoch, s.clone(), now_unix.saturating_add(rem)));
                    }
                }
            }
            PersistedDelegateState { envelopes, shares }
        };

        tokio::task::spawn_blocking(move || -> Result<(), ShadowError> {
            let plain = Zeroizing::new(
                postcard::to_allocvec(&snapshot)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?,
            );
            let wire = if let Some(ref k) = key_clone {
                let mut out = b"SHDLENC1".to_vec();
                let ct = aead_seal(k, b"SHADOW-DELEGATE-STATE-V1", &plain)?;
                out.extend_from_slice(&ct);
                out
            } else {
                plain.to_vec()
            };
            write_secret_file_atomic(&dir_clone.join("delegate_state.bin"), &wire)
        })
        .await
        .map_err(|e| ShadowError::Storage(format!("delegate flush join: {e}")))?
    }

    pub async fn handle_request(&self, req: DelegateRequest) -> DelegateResponse {
        match req {
            DelegateRequest::Ping => DelegateResponse::Pong,
            DelegateRequest::BufferIncoming {
                client_epoch,
                envelope,
                pow,
            } => {
                if self.min_pow_bits > 0 {
                    let Some(stamp) = pow else {
                        return DelegateResponse::Error("insufficient delegate PoW".into());
                    };
                    if !stamp.verify(&client_epoch, self.min_pow_bits) {
                        return DelegateResponse::Error("insufficient delegate PoW".into());
                    }
                    let digest = stamp.replay_digest(&client_epoch);
                    if !self.state.write().await.record_pow_non_replay(digest) {
                        return DelegateResponse::Error("replayed delegate PoW stamp".into());
                    }
                }
                match self.buffer_incoming(client_epoch, envelope).await {
                    Ok(()) => DelegateResponse::Ok,
                    Err(e) => DelegateResponse::Error(e.to_string()),
                }
            }
            DelegateRequest::DrainFixedBatch { client_epoch } => {
                match self.drain_fixed_batch(&client_epoch).await {
                    Ok(batch) => DelegateResponse::Batch(batch),
                    Err(e) => DelegateResponse::Error(e.to_string()),
                }
            }
            DelegateRequest::BufferThresholdShare {
                client_epoch,
                share,
                pow,
            } => {
                if self.min_pow_bits > 0 {
                    let Some(stamp) = pow else {
                        return DelegateResponse::Error("insufficient delegate share PoW".into());
                    };
                    if !stamp.verify(&client_epoch, self.min_pow_bits) {
                        return DelegateResponse::Error("insufficient delegate share PoW".into());
                    }
                    let digest = stamp.replay_digest(&client_epoch);
                    if !self.state.write().await.record_pow_non_replay(digest) {
                        return DelegateResponse::Error("replayed delegate share PoW stamp".into());
                    }
                }
                match self.buffer_threshold_share(client_epoch, share).await {
                    Ok(()) => DelegateResponse::Ok,
                    Err(e) => DelegateResponse::Error(e.to_string()),
                }
            }
            DelegateRequest::DrainThresholdShares { client_epoch } => {
                match self.drain_threshold_shares(&client_epoch).await {
                    Ok(shares) => DelegateResponse::ThresholdShares(shares),
                    Err(e) => DelegateResponse::Error(e.to_string()),
                }
            }
            DelegateRequest::RunCoverTick => {
                // Stateless cover probe response: unauthenticated remote callers cannot force
                // mutation of the daemon's live shaper queue.
                match WireEnvelope::dummy_standard() {
                    Ok(env) => DelegateResponse::CoverTick {
                        envelope_len: env.len(),
                        is_real: false,
                    },
                    Err(e) => DelegateResponse::Error(e.to_string()),
                }
            }
            DelegateRequest::GetDifferentialPrivacyJitterMs {
                epsilon,
                base_interval_ms,
            } => {
                if !epsilon.is_finite() || epsilon <= 0.0 {
                    return DelegateResponse::Error(
                        "epsilon must be a finite positive number".into(),
                    );
                }
                let effective_eps = self
                    .state
                    .write()
                    .await
                    .dp_accountant
                    .allocate_step_epsilon(epsilon);
                if effective_eps <= 0.0 {
                    // Fail-closed: DP privacy budget exhausted for current window -> emit a
                    // zero-sensitivity data-independent memoryless Poisson draw (NEVER a flat constant
                    // unjittered tick that leaks budget exhaustion to network observers!).
                    return match sample_data_independent_poisson_ms(base_interval_ms) {
                        Ok(ms) => DelegateResponse::DpIntervalMs(ms),
                        Err(e) => DelegateResponse::Error(e.to_string()),
                    };
                }
                match sample_dp_laplace_interval_ms(base_interval_ms, 500.0, effective_eps) {
                    Ok(ms) => DelegateResponse::DpIntervalMs(ms),
                    Err(e) => DelegateResponse::Error(e.to_string()),
                }
            }
        }
    }
}

fn load_delegate_state(
    dir: &Path,
    storage_key: Option<&SecretBytes<32>>,
    st: &mut DelegateState,
) -> Result<(), ShadowError> {
    let path = dir.join("delegate_state.bin");
    if !path.exists() {
        return Ok(());
    }
    let raw =
        std::fs::read(&path).map_err(|e| ShadowError::Storage(format!("delegate load: {e}")))?;
    let plain = if raw.starts_with(b"SHDLENC1") {
        let k = storage_key
            .ok_or_else(|| ShadowError::Storage("encrypted delegate state requires key".into()))?;
        Zeroizing::new(aead_open(k, b"SHADOW-DELEGATE-STATE-V1", &raw[8..])?)
    } else if storage_key.is_some() {
        return Err(ShadowError::Storage(
            "delegate storage_key configured but delegate_state.bin is not encrypted (fail-closed)"
                .into(),
        ));
    } else {
        Zeroizing::new(raw)
    };
    let parsed: PersistedDelegateState =
        postcard::from_bytes(&plain).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let now_unix = now_unix_secs();
    let now_inst = Instant::now();
    for (epoch, env, exp_unix) in parsed.envelopes {
        if st.total_buffered >= DELEGATE_MAX_BUFFERED_ENVELOPES {
            break;
        }
        if exp_unix > now_unix && env.len() == UNIFORM_CELL_BYTES {
            let exp = now_inst + Duration::from_secs(exp_unix - now_unix);
            st.buffered_inbound
                .entry(epoch)
                .or_default()
                .push_back((env, exp));
            st.eviction_order.push_back(epoch);
            st.total_buffered += 1;
        }
    }
    for (epoch, share, exp_unix) in parsed.shares {
        if st.total_shares >= DELEGATE_MAX_THRESHOLD_SHARES {
            break;
        }
        if exp_unix > now_unix
            && !share.y_bytes.is_empty()
            && share.y_bytes.len() <= DELEGATE_MAX_SHARE_BYTES
        {
            let exp = now_inst + Duration::from_secs(exp_unix - now_unix);
            st.threshold_shares
                .entry(epoch)
                .or_default()
                .push_back((share, exp));
            st.share_eviction_order.push_back(epoch);
            st.total_shares += 1;
        }
    }
    Ok(())
}

pub async fn serve_delegate_stream(
    mut tunnel: PqNoiseStream,
    peer_ip: Option<std::net::IpAddr>,
    engine: Arc<ObliviousDelegateEngine>,
    rate_limiter: Option<Arc<Mutex<PerIpRateLimiter>>>,
) -> Result<(), ShadowError> {
    let session_start = Instant::now();
    loop {
        if session_start.elapsed() >= DELEGATE_MAX_SESSION_LIFETIME {
            break;
        }
        let req_bytes =
            match tokio::time::timeout(DELEGATE_IO_TIMEOUT, tunnel.recv_encrypted()).await {
                Ok(Ok(b)) => b,
                _ => break,
            };
        if let (Some(ip), Some(rl)) = (peer_ip, rate_limiter.as_ref())
            && !rl.lock().await.check_allow(ip)
        {
            let err_bytes = postcard::to_allocvec(&DelegateResponse::Error(
                "delegate rate limit exceeded".into(),
            ))
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let _ =
                tokio::time::timeout(DELEGATE_IO_TIMEOUT, tunnel.send_encrypted(&err_bytes)).await;
            break;
        }
        let resp = match postcard::from_bytes::<DelegateRequest>(&req_bytes) {
            Ok(req) => engine.handle_request(req).await,
            Err(e) => DelegateResponse::Error(e.to_string()),
        };
        let resp_bytes =
            postcard::to_allocvec(&resp).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if tokio::time::timeout(DELEGATE_IO_TIMEOUT, tunnel.send_encrypted(&resp_bytes))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

pub async fn serve_delegate_pq_noise_connection(
    stream: TcpStream,
    identity: Arc<PqNoiseEndpointIdentity>,
    engine: Arc<ObliviousDelegateEngine>,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    rate_limiter: Option<Arc<Mutex<PerIpRateLimiter>>>,
) -> Result<(), ShadowError> {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let tunnel = tokio::time::timeout(
        DELEGATE_IO_TIMEOUT,
        PqNoiseStream::accept(stream, &identity, obfuscator),
    )
    .await
    .map_err(|_| ShadowError::Transport("delegate PQ-Noise handshake timeout".into()))??;
    serve_delegate_stream(tunnel, peer_ip, engine, rate_limiter).await
}

/// Spawn a native `tokio-rustls` TLS 1.3 WebTunnel `shadow-delegate` listener (active-probe HTML 200 deflection)!
pub async fn spawn_shadow_delegate_tls_webtunnel_listener(
    bind_addr: &str,
    identity: Arc<PqNoiseEndpointIdentity>,
    engine: Arc<ObliviousDelegateEngine>,
    webtunnel: Arc<RealTlsWebTunnel>,
    server_tls: Arc<rustls::ServerConfig>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        ShadowError::Transport(format!(
            "bind shadow-delegate TLS-WebTunnel {bind_addr}: {e}"
        ))
    })?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| ShadowError::Transport(e.to_string()))?
        .to_string();
    let conn_limit = Arc::new(Semaphore::new(DELEGATE_MAX_CONCURRENT_CONNS));
    let rate_limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((stream, addr)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let id = Arc::clone(&identity);
                let eng = Arc::clone(&engine);
                let wt = Arc::clone(&webtunnel);
                let tls_cfg = Arc::clone(&server_tls);
                let rl = Arc::clone(&rate_limiter);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(tunnel)) = tokio::time::timeout(
                        DELEGATE_IO_TIMEOUT,
                        PqNoiseStream::accept_tls_webtunnel(stream, &id, &wt, tls_cfg),
                    )
                    .await
                    {
                        let _ = serve_delegate_stream(tunnel, Some(addr.ip()), eng, Some(rl)).await;
                    }
                });
            }
        }
    });
    Ok((actual_addr, handle))
}

/// Spawn a native `quinn` RFC 9000 UDP QUIC/HTTP3 MASQUE `shadow-delegate` listener!
pub async fn spawn_shadow_delegate_quic_masque_listener(
    bind_addr: std::net::SocketAddr,
    identity: Arc<PqNoiseEndpointIdentity>,
    engine: Arc<ObliviousDelegateEngine>,
    server_tls: Arc<rustls::ServerConfig>,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), ShadowError> {
    let ep = RealQuicMasqueEndpoint::bind_server(bind_addr, server_tls)?;
    let local = ep.local_addr();
    let conn_limit = Arc::new(Semaphore::new(DELEGATE_MAX_CONCURRENT_CONNS));
    let rate_limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        while let Ok(conn) = ep.accept_connection().await {
            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                conn.close(0u32.into(), b"busy");
                continue;
            };
            let peer_ip = conn.remote_address().ip();
            let id = Arc::clone(&identity);
            let eng = Arc::clone(&engine);
            let rl = Arc::clone(&rate_limiter);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(Ok(tunnel)) = tokio::time::timeout(
                    DELEGATE_IO_TIMEOUT,
                    PqNoiseStream::accept_quic_masque(conn, &id),
                )
                .await
                {
                    let _ = serve_delegate_stream(tunnel, Some(peer_ip), eng, Some(rl)).await;
                }
            });
        }
    });
    Ok((local, handle))
}

pub async fn send_delegate_request_pq_noise(
    tunnel: &mut PqNoiseStream,
    req: &DelegateRequest,
) -> Result<DelegateResponse, ShadowError> {
    let raw = postcard::to_allocvec(req).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    tunnel.send_encrypted(&raw).await?;
    let resp_raw = tunnel.recv_encrypted().await?;
    postcard::from_bytes(&resp_raw).map_err(|e| ShadowError::Serialization(e.to_string()))
}

pub async fn spawn_shadow_delegate_listener(
    bind_addr: &str,
    identity: Arc<PqNoiseEndpointIdentity>,
    engine: Arc<ObliviousDelegateEngine>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    spawn_shadow_delegate_listener_with_obfs(bind_addr, identity, engine, None).await
}

pub async fn spawn_shadow_delegate_listener_with_obfs(
    bind_addr: &str,
    identity: Arc<PqNoiseEndpointIdentity>,
    engine: Arc<ObliviousDelegateEngine>,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ShadowError::Transport(format!("bind shadow-delegate {bind_addr}: {e}")))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| ShadowError::Transport(e.to_string()))?
        .to_string();
    let conn_limit = Arc::new(Semaphore::new(DELEGATE_MAX_CONCURRENT_CONNS));
    let rate_limiter = Arc::new(Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let id = Arc::clone(&identity);
                let eng = Arc::clone(&engine);
                let ob = obfuscator.clone();
                let rl = Arc::clone(&rate_limiter);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = serve_delegate_pq_noise_connection(stream, id, eng, ob, Some(rl)).await;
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

    #[tokio::test]
    async fn delegate_pq_noise_tcp_drains_constant_batch_and_constant_threshold_shares() {
        let engine = ObliviousDelegateEngine::new_threshold_shard(ShaperConfig::default(), 1, 2, 3);
        let id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let pub_id = id.public_identity();
        let (addr, handle) = spawn_shadow_delegate_listener("127.0.0.1:0", id, engine)
            .await
            .unwrap();

        let mut cli = PqNoiseStream::connect(&addr, &pub_id, None).await.unwrap();
        let epoch = BlindedEpochId([3u8; 32]);
        let real = WireEnvelope::dummy_standard().unwrap();

        assert!(matches!(
            send_delegate_request_pq_noise(
                &mut cli,
                &DelegateRequest::BufferIncoming {
                    client_epoch: epoch,
                    envelope: real.clone(),
                    pow: None,
                }
            )
            .await
            .unwrap(),
            DelegateResponse::Ok
        ));

        let DelegateResponse::Batch(batch) = send_delegate_request_pq_noise(
            &mut cli,
            &DelegateRequest::DrainFixedBatch {
                client_epoch: epoch,
            },
        )
        .await
        .unwrap() else {
            panic!("expected batch");
        };
        assert_eq!(batch.len(), DELEGATE_FIXED_DRAIN_BATCH);
        assert_eq!(batch[0], real);

        // Constant-size DrainThresholdShares even when empty!
        let DelegateResponse::ThresholdShares(padded_shares) = send_delegate_request_pq_noise(
            &mut cli,
            &DelegateRequest::DrainThresholdShares {
                client_epoch: epoch,
            },
        )
        .await
        .unwrap() else {
            panic!("expected constant padded shares");
        };
        assert_eq!(padded_shares.len(), DELEGATE_FIXED_DRAIN_BATCH);

        let DelegateResponse::DpIntervalMs(ms) = send_delegate_request_pq_noise(
            &mut cli,
            &DelegateRequest::GetDifferentialPrivacyJitterMs {
                epsilon: 0.8,
                base_interval_ms: 1500,
            },
        )
        .await
        .unwrap() else {
            panic!("expected DP interval");
        };
        assert!((100..=60_000).contains(&ms));
        handle.abort();
    }

    #[tokio::test]
    async fn delegate_threshold_shamir_2_of_3_and_live_box_upstream_cover_tick() {
        let d1 = ObliviousDelegateEngine::new_threshold_shard(ShaperConfig::default(), 1, 2, 3);
        let d2 = ObliviousDelegateEngine::new_threshold_shard(ShaperConfig::default(), 2, 2, 3);
        let d3 = ObliviousDelegateEngine::new_threshold_shard(ShaperConfig::default(), 3, 2, 3);

        let epoch = BlindedEpochId([0x66u8; 32]);
        let secret_env = WireEnvelope::dummy_standard().unwrap();
        let shares =
            ObliviousDelegateEngine::split_for_threshold_delegates(&secret_env, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);

        d1.buffer_threshold_share(epoch, shares[0].clone())
            .await
            .unwrap();
        d2.buffer_threshold_share(epoch, shares[1].clone())
            .await
            .unwrap();
        d3.buffer_threshold_share(epoch, shares[2].clone())
            .await
            .unwrap();

        let mut gathered = d1.drain_real_threshold_shares(&epoch).await;
        gathered.extend(d3.drain_real_threshold_shares(&epoch).await);
        let reconstructed =
            ObliviousDelegateEngine::reconstruct_from_threshold_delegates(&gathered).unwrap();
        assert_eq!(reconstructed, secret_env);

        // Live upstream Groove cover tick to real shadow-box (protocol compatibility verified!)
        let box_store = shadow_box::BlindedSlotStore::with_limits(64, 6);
        let box_id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let box_pub = box_id.public_identity();
        let (box_addr, box_h) =
            shadow_box::spawn_shadow_box_listener("127.0.0.1:0", box_id, box_store)
                .await
                .unwrap();

        let is_real = d1
            .emit_live_cover_tick_to_upstream(&box_addr, &box_pub, None, 6)
            .await
            .unwrap();
        assert!(!is_real);
        box_h.abort();
    }

    #[tokio::test]
    async fn dp_budget_exhaustion_falls_back_to_randomized_zero_sensitivity_poisson() {
        let d = ObliviousDelegateEngine::new(ShaperConfig::default());
        // Exhaust the 10.0 hourly epsilon budget completely (6 requests * 2.0 eps cap)
        for _ in 0..8 {
            let _ = d
                .handle_request(DelegateRequest::GetDifferentialPrivacyJitterMs {
                    epsilon: 2.0,
                    base_interval_ms: 1500,
                })
                .await;
        }
        // Subsequent exhausted-budget intervals MUST remain randomized (never collapse to flat 1500ms!)
        let mut samples = std::collections::HashSet::new();
        for _ in 0..16 {
            let DelegateResponse::DpIntervalMs(ms) = d
                .handle_request(DelegateRequest::GetDifferentialPrivacyJitterMs {
                    epsilon: 1.0,
                    base_interval_ms: 1500,
                })
                .await
            else {
                panic!("expected DpIntervalMs");
            };
            assert!((100..=60_000).contains(&ms));
            samples.insert(ms);
        }
        assert!(
            samples.len() >= 4,
            "exhausted DP budget must not collapse to deterministic constant tick; got {samples:?}"
        );
    }
}
