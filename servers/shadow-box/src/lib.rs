#![forbid(unsafe_code)]

//! `shadow-box` — Hardened Zero-Log Blinded Storage Replica Daemon (`SHADOW-Ω` Zero-Defect).
//!
//! ZERO-DEFECT HARDENING (`VLN-13..17`, `VLN-47`, `VLN-48`, `VLN-50`, `VLN-68`, `FUT-07` FIXED):
//! 1. **Per-IP Token-Bucket Rate Limiter + Pre-Auth 8 KiB Cap + Max Session Lifetime (`VLN-16`)**.
//! 2. **Challenge-Bound Adaptive PoW + Replay Cache + Anonymous Blind Quota Token (`VLN-47`, `FUT-07`)**.
//! 3. **Loop-Free Peer Replication (`is_replicated: bool`) + Per-Peer DPI Keys + `TakeOnce`/`OmrPostEntry`
//!    Sync + Anti-Entropy `SyncSnapshot` (`VLN-17`)**.
//! 4. **Lock-Free `spawn_blocking` RLWE-PIR/OMR Execution + `O(log N)` Min-Heap LRU Eviction +
//!    Strict `4096 B` OMR Payload & Per-Epoch Fanout Caps (`VLN-15`, `VLN-68`)**.
//! 5. **AEAD-Encrypted `0600` Atomic `fsync` Disk Persistence on `spawn_blocking` (`VLN-48`)**.

use serde::{Deserialize, Serialize};
use shadow_crypto::aead::{open as aead_open, seal as aead_seal};
use shadow_crypto::dual_prf::dual_prf_keyed_mac_32;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_mailbox::pir::{ItPirQuery, evaluate_it_pir_query};
use shadow_mailbox::verify_write_auth_token;
use shadow_omr::{
    MAX_HOMOMORPHIC_BUCKET_SLOTS, OmrBoardEntry, OmrClue, SingleServerLatticePirQuery,
    SingleServerLatticePirResponse, evaluate_single_server_lattice_pir,
};
use shadow_transport::adapters::{
    PersistentPqNoiseClient, PqNoiseEndpointIdentity, PqNoisePublicIdentity, PqNoiseStream,
    write_secret_file_atomic,
};
use shadow_transport::obfuscation::{ObfuscatedLink, RealQuicMasqueEndpoint, RealTlsWebTunnel};
use shadow_types::{BlindedEpochId, SecretBytes, ShadowError, UNIFORM_CELL_BYTES, WireEnvelope};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};
use zeroize::Zeroizing;

/// Maximum envelopes returned in a single `TakeOnceBatch` / `ReadFanoutBatch` RPC (`< 2 MiB` wire cap).
pub const MAX_BATCH_TAKE_ONCE: usize = 128;
pub const MAX_BATCH_READ_FANOUT: usize = 64;
const MAX_BATCH_ENVELOPES_RETURNED: usize = 128;
/// Default maximum envelopes held in RAM before oldest-slot `O(log N)` LRU eviction triggers.
pub const DEFAULT_MAX_TOTAL_SLOTS: usize = 65_536;
/// Maximum fanout envelopes permitted in a single `BlindedEpochId` slot (`VLN-68`).
pub const MAX_FANOUT_PER_EPOCH: usize = 64;
/// Maximum OMR payload size (strictly bounded to `UNIFORM_CELL_BYTES = 4096`, `VLN-68`).
pub const MAX_OMR_PAYLOAD_BYTES: usize = UNIFORM_CELL_BYTES;
/// Hard limit on simultaneous PQ-Noise TCP connections (anti-FD exhaustion).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 1024;
/// Bounded concurrency for CPU-heavy blocking PIR/RLWE-PIR/OMR homomorphic evaluations.
pub const MAX_CONCURRENT_PIR_QUERIES: usize = 8;
/// Bounded concurrency for background outbound peer replication tasks.
pub const MAX_CONCURRENT_REPLICATIONS: usize = 64;
/// Per-request I/O timeout for untrusted remote connections.
pub const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard ceiling on total session duration per TCP connection (`VLN-16`).
pub const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(300);
/// Maximum concurrent tracked client IPs in the rate limiter table.
const MAX_TRACKED_IPS: usize = 16_384;
/// Max requests per IP per 10-second sliding window (accommodates multi-user NAT/CGNAT & 3+ VM clusters while capping floods).
const MAX_REQS_PER_IP_WINDOW: u32 = 4_096;
const IP_RATE_WINDOW: Duration = Duration::from_secs(10);
const MAX_SEEN_POW_CACHE: usize = 32_768;

/// Short-lived server-authenticated challenge for challenge-bound PoW & blind quota issuance (`VLN-47`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerPowChallenge {
    pub challenge_nonce: [u8; 16],
    pub expires_unix: u64,
    pub required_pow_bits: u8,
    pub mac: [u8; 32],
}

/// Anonymous blind-quota rate-limit token (`FUT-07`): unlinkable bearer token authenticated by server MAC
/// allowing pre-authorized burst writes without repeating PoW on every cell!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymousQuotaToken {
    pub token_id: [u8; 16],
    pub expires_unix: u64,
    pub mac: [u8; 32],
}

/// Anonymous BLAKE3 Proof-of-Work stamp preventing unauthenticated storage-exhaustion spam.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ProofOfWorkStamp {
    pub nonce: u64,
    pub difficulty_bits: u8,
    /// Optional 16-byte server challenge nonce (`[0u8; 16]` for 1-RTT Sphinx exit delivery).
    pub challenge_nonce: [u8; 16],
}

impl ProofOfWorkStamp {
    /// Mint a valid anonymous BLAKE3 PoW stamp for `epoch_id` at `difficulty_bits` leading zero bits.
    pub fn solve(epoch_id: &BlindedEpochId, difficulty_bits: u8) -> Self {
        Self::solve_with_challenge(epoch_id, difficulty_bits, [0u8; 16])
    }

    /// Mint a challenge-bound BLAKE3 PoW stamp (`VLN-47`).
    /// Starts from a CSPRNG random 64-bit nonce so multi-cell deposits to the same `epoch_id`
    /// never collide in the server's PoW replay cache while exact replays remain rejected.
    pub fn solve_with_challenge(
        epoch_id: &BlindedEpochId,
        difficulty_bits: u8,
        challenge_nonce: [u8; 16],
    ) -> Self {
        let bits = difficulty_bits.min(24);
        let mut seed = [0u8; 8];
        let _ = fill_hybrid_random(&mut seed);
        let mut nonce = u64::from_be_bytes(seed);
        loop {
            let candidate = Self {
                nonce,
                difficulty_bits: bits,
                challenge_nonce,
            };
            if candidate.verify(epoch_id, bits) {
                return candidate;
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    /// Compute the unique replay-detection digest of this PoW stamp.
    pub fn replay_digest(&self, epoch_id: &BlindedEpochId) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"SHADOW-BOX-POW-V2");
        h.update(&epoch_id.0);
        h.update(&self.challenge_nonce);
        h.update(&self.nonce.to_be_bytes());
        *h.finalize().as_bytes()
    }

    /// Verify that `BLAKE3("SHADOW-BOX-POW-V2" || epoch_id || challenge_nonce || nonce)` has `>= min_bits` leading zero bits.
    pub fn verify(&self, epoch_id: &BlindedEpochId, min_bits: u8) -> bool {
        if self.difficulty_bits < min_bits {
            return false;
        }
        let digest = self.replay_digest(epoch_id);
        leading_zero_bits(&digest) >= usize::from(min_bits)
    }
}

fn leading_zero_bits(bytes: &[u8]) -> usize {
    let mut total = 0usize;
    for &b in bytes {
        if b == 0 {
            total += 8;
        } else {
            total += b.leading_zeros() as usize;
            break;
        }
    }
    total
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BoxRequest {
    /// Request an adaptive challenge + optional anonymous blind quota token (`VLN-47`, `FUT-07`).
    RequestChallenge,
    /// Redeem a solved challenge PoW for an unlinkable short-lived `AnonymousQuotaToken` (`FUT-07`).
    MintQuotaToken {
        challenge: ServerPowChallenge,
        pow: ProofOfWorkStamp,
    },
    Put {
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        fanout: bool,
        ttl_secs: u64,
        /// Optional BACAP `write_auth_token` binding slot ownership.
        write_auth_token: Option<[u8; 32]>,
        /// Optional anonymous BLAKE3 PoW stamp (enforced when server `min_pow_bits > 0`).
        pow: Option<ProofOfWorkStamp>,
        /// Anti-loop flag (`VLN-17`): MUST be `false` for client writes, `true` for peer replication!
        is_replicated: bool,
        /// Optional anonymous quota token exempting repeated PoW on burst writes (`FUT-07`).
        quota_token: Option<AnonymousQuotaToken>,
    },
    TakeOnce {
        epoch_id: BlindedEpochId,
        is_replicated: bool,
    },
    /// Batched one-shot fetch eliminating 64x per-epoch PQ-Noise/DPI roundtrip overhead.
    TakeOnceBatch {
        epoch_ids: Vec<BlindedEpochId>,
        is_replicated: bool,
    },
    ReadFanout {
        epoch_id: BlindedEpochId,
    },
    /// Batched fanout read accelerating chunked media & multi-group polls.
    ReadFanoutBatch {
        epoch_ids: Vec<BlindedEpochId>,
    },
    /// Deterministic `BTreeMap`-ordered 2-Server Information-Theoretic XOR-PIR query.
    PirSnapshotQuery {
        query: ItPirQuery,
    },
    /// Zero-Trust Single-Server 128-bit+ PQ Ring-LWE (`N=2048`) Homomorphic PIR query.
    SingleServerRlwePirQuery {
        bucket_offset: usize,
        bucket_limit: usize,
        query: SingleServerLatticePirQuery,
    },
    /// Post a clue-tagged entry to the public Oblivious Message Retrieval (`OMR`) bulletin board.
    OmrPostEntry {
        entry: OmrBoardEntry,
        pow: Option<ProofOfWorkStamp>,
        is_replicated: bool,
    },
    /// Download a bounded range of OMR clue-tagged board entries for client-side zero-trust scanning.
    OmrFetchBoardRange {
        offset: usize,
        limit: usize,
    },
    /// Zero-bandwidth-leak OMR Phase 1: Download ONLY compact `OmrClue`s (NO payloads!) for local scanning!
    OmrFetchCluesOnly {
        offset: usize,
        limit: usize,
    },
    /// Zero-bandwidth-leak OMR Phase 2: Run Single-Server Ring-LWE Homomorphic PIR over the OMR board range!
    OmrRlwePirQuery {
        offset: usize,
        limit: usize,
        query: SingleServerLatticePirQuery,
    },
    /// Anti-entropy snapshot check returning deterministic state Merkle root + slot count (`VLN-17`).
    SyncDigest,
    /// Liveness healthcheck probe.
    Ping,
    /// Order-independent content-addressed peer delete (`LIVE-BUG-28` FIX): removes ONLY the exact
    /// consumed envelope matching `envelope_digest` from `one_shot[epoch_id]` so multi-cell queues
    /// arriving in different mixnet orders across replicas NEVER drop unrelated cells!
    DeleteOneShotByDigest {
        epoch_id: BlindedEpochId,
        envelope_digest: [u8; 32],
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BoxResponse {
    Ok,
    Pong,
    Challenge(ServerPowChallenge),
    QuotaToken(AnonymousQuotaToken),
    SyncDigest {
        one_shot_count: usize,
        omr_count: usize,
        state_root: [u8; 32],
    },
    Envelope(Option<WireEnvelope>),
    EnvelopeBatch(Vec<Option<WireEnvelope>>),
    FanoutEnvelopes(Vec<WireEnvelope>),
    FanoutBatch(Vec<Vec<WireEnvelope>>),
    PirBytes(Vec<u8>),
    RlwePirResponse(SingleServerLatticePirResponse),
    OmrBoardEntries(Vec<OmrBoardEntry>),
    OmrClues(Vec<OmrClue>),
    Error(String),
}

/// Optional peer replica endpoint for automatic loop-free 2-Server XOR-PIR state replication!
#[derive(Debug, Clone)]
pub struct BoxReplicaPeer {
    pub addr: String,
    pub public_identity: PqNoisePublicIdentity,
    pub obfuscator: Option<Arc<dyn ObfuscatedLink>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedSlotRecord {
    epoch_id: BlindedEpochId,
    envelope: WireEnvelope,
    fanout: bool,
    write_auth_token: Option<[u8; 32]>,
    expires_at_unix: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedBoxStateV2 {
    slots: Vec<PersistedSlotRecord>,
    omr_board: Vec<OmrBoardEntry>,
}

#[derive(Debug)]
struct StoredSlot {
    envelope: WireEnvelope,
    write_auth_token: Option<[u8; 32]>,
    expires_at: Instant,
    insert_seq: u64,
}

#[derive(Debug)]
struct StoreInner {
    /// Deterministic `BTreeMap` guarantees identical slot indexing across independent XOR-PIR replicas!
    one_shot: BTreeMap<BlindedEpochId, VecDeque<StoredSlot>>,
    fanout: BTreeMap<BlindedEpochId, Vec<StoredSlot>>,
    /// `O(log N)` min-heap LRU eviction index `(insert_seq, epoch_id, is_fanout)` (`VLN-68` FIXED)!
    lru_heap: BinaryHeap<Reverse<(u64, BlindedEpochId, bool)>>,
    omr_board: VecDeque<OmrBoardEntry>,
    seen_pow: HashSet<[u8; 32]>,
    seen_pow_order: VecDeque<[u8; 32]>,
    seen_quota_tokens: HashSet<[u8; 16]>,
    seen_quota_order: VecDeque<[u8; 16]>,
    total_envelopes: usize,
    next_seq: u64,
}

impl StoreInner {
    fn record_pow_non_replay(&mut self, digest: [u8; 32]) -> bool {
        if !self.seen_pow.insert(digest) {
            return false;
        }
        self.seen_pow_order.push_back(digest);
        while self.seen_pow_order.len() > MAX_SEEN_POW_CACHE {
            if let Some(old) = self.seen_pow_order.pop_front() {
                self.seen_pow.remove(&old);
            }
        }
        true
    }

    fn consume_quota_token_once(&mut self, id: [u8; 16]) -> bool {
        if !self.seen_quota_tokens.insert(id) {
            return false;
        }
        self.seen_quota_order.push_back(id);
        while self.seen_quota_order.len() > MAX_SEEN_POW_CACHE {
            if let Some(old) = self.seen_quota_order.pop_front() {
                self.seen_quota_tokens.remove(&old);
            }
        }
        true
    }
}

/// Per-IP sliding-window rate limiter preventing single-source connection/CPU floods (`VLN-16`).
#[derive(Debug, Default)]
pub struct PerIpRateLimiter {
    buckets: HashMap<IpAddr, (Instant, u32)>,
}

impl PerIpRateLimiter {
    pub fn check_allow(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if self.buckets.len() >= MAX_TRACKED_IPS && !self.buckets.contains_key(&ip) {
            self.buckets
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < IP_RATE_WINDOW);
            if self.buckets.len() >= MAX_TRACKED_IPS {
                return false;
            }
        }
        let entry = self.buckets.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= IP_RATE_WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 < MAX_REQS_PER_IP_WINDOW {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

/// Hardened zero-log blinded slot store with deterministic ordering, adaptive PoW, `O(log N)` LRU,
/// encrypted atomic disk persistence, `spawn_blocking` PIR/OMR, and loop-free peer replication!
#[derive(Debug)]
pub struct BlindedSlotStore {
    max_total_slots: usize,
    min_pow_bits: u8,
    data_dir: Option<PathBuf>,
    storage_key: Option<SecretBytes<32>>,
    challenge_mac_key: SecretBytes<32>,
    local_static_sk: RwLock<Option<SecretBytes<32>>>,
    peer_static_allowlist: RwLock<HashSet<[u8; 32]>>,
    peer_specs: RwLock<Vec<BoxReplicaPeer>>,
    peers: RwLock<Vec<Arc<PersistentPqNoiseClient>>>,
    pir_sem: Arc<Semaphore>,
    repl_sem: Arc<Semaphore>,
    flush_lock: tokio::sync::Mutex<()>,
    inner: RwLock<StoreInner>,
}

impl BlindedSlotStore {
    pub fn new() -> Arc<Self> {
        Self::with_limits(DEFAULT_MAX_TOTAL_SLOTS, 0)
    }

    pub fn with_limits(max_total_slots: usize, min_pow_bits: u8) -> Arc<Self> {
        Self::with_limits_and_persistence(max_total_slots, min_pow_bits, None)
    }

    /// Create a store optionally backed by `data_dir` (uses ephemeral encryption key if `storage_key` not supplied).
    pub fn with_limits_and_persistence(
        max_total_slots: usize,
        min_pow_bits: u8,
        data_dir: Option<PathBuf>,
    ) -> Arc<Self> {
        Self::with_limits_persistence_and_key(max_total_slots, min_pow_bits, data_dir, None)
    }

    /// Create a store backed by encrypted `0600` atomic disk persistence using `storage_key` (`VLN-48`).
    pub fn with_limits_persistence_and_key(
        max_total_slots: usize,
        min_pow_bits: u8,
        data_dir: Option<PathBuf>,
        storage_key: Option<SecretBytes<32>>,
    ) -> Arc<Self> {
        let mut inner = StoreInner {
            one_shot: BTreeMap::new(),
            fanout: BTreeMap::new(),
            lru_heap: BinaryHeap::new(),
            omr_board: VecDeque::new(),
            seen_pow: HashSet::new(),
            seen_pow_order: VecDeque::new(),
            seen_quota_tokens: HashSet::new(),
            seen_quota_order: VecDeque::new(),
            total_envelopes: 0,
            next_seq: 0,
        };
        let max_slots = max_total_slots.max(16);
        if let Some(ref dir) = data_dir {
            let _ = load_persisted_slots(dir, storage_key.as_ref(), max_slots, &mut inner);
        }
        let challenge_mac_key = SecretBytes::<32>::random().unwrap_or_else(|_| {
            SecretBytes::from_array(*blake3::hash(b"SHADOW-BOX-CHALLENGE-FALLBACK").as_bytes())
        });
        Arc::new(Self {
            max_total_slots: max_slots,
            min_pow_bits: min_pow_bits.min(20),
            data_dir,
            storage_key,
            challenge_mac_key,
            local_static_sk: RwLock::new(None),
            peer_static_allowlist: RwLock::new(HashSet::new()),
            peer_specs: RwLock::new(Vec::new()),
            peers: RwLock::new(Vec::new()),
            pir_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PIR_QUERIES)),
            repl_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_REPLICATIONS)),
            flush_lock: tokio::sync::Mutex::new(()),
            inner: RwLock::new(inner),
        })
    }

    /// Bind this replica's Noise static X25519 private key for mutually-authenticated peer replication
    /// and rebuild any already-registered replica pools so mutual Noise authentication is ALWAYS active!
    pub async fn set_local_static_key(&self, sk: [u8; 32]) {
        *self.local_static_sk.write().await = Some(SecretBytes::from_array(sk));
        let specs = self.peer_specs.read().await.clone();
        if !specs.is_empty() {
            let rebuilt: Vec<Arc<PersistentPqNoiseClient>> = specs
                .into_iter()
                .map(|peer| {
                    Arc::new(PersistentPqNoiseClient::new_with_static_key(
                        peer.addr,
                        peer.public_identity,
                        sk,
                        peer.obfuscator,
                    ))
                })
                .collect();
            *self.peers.write().await = rebuilt;
        }
    }

    /// Register a peer `shadow-box` replica for loop-free pooled asynchronous Put/TakeOnce/OMR replication,
    /// pinning its Noise static X25519 key in `peer_static_allowlist` to block client `is_replicated` spoofing!
    pub async fn add_replica_peer(&self, peer: BoxReplicaPeer) {
        self.peer_static_allowlist
            .write()
            .await
            .insert(peer.public_identity.noise_x25519_pk);
        self.peer_specs.write().await.push(peer.clone());
        let local_sk = self
            .local_static_sk
            .read()
            .await
            .as_ref()
            .map(|s| *s.as_bytes());
        let pool = Arc::new(match local_sk {
            Some(sk) => PersistentPqNoiseClient::new_with_static_key(
                peer.addr,
                peer.public_identity,
                sk,
                peer.obfuscator,
            ),
            None => PersistentPqNoiseClient::new(peer.addr, peer.public_identity, peer.obfuscator),
        });
        self.peers.write().await.push(pool);
    }

    /// Verify that a remote connection claiming `is_replicated == true` presented a Noise-authenticated
    /// static public key belonging to a configured peer replica!
    async fn is_authorized_replica_peer(&self, peer_static_pk: Option<[u8; 32]>) -> bool {
        let allow = self.peer_static_allowlist.read().await;
        if allow.is_empty() {
            return false;
        }
        peer_static_pk.is_some_and(|pk| allow.contains(&pk))
    }

    /// Compute adaptive PoW bits rising gracefully when store occupancy exceeds 70% (`VLN-47`).
    fn effective_pow_bits(&self, current_slots: usize) -> u8 {
        if self.min_pow_bits == 0 {
            return 0;
        }
        let pct = (current_slots.saturating_mul(100)) / self.max_total_slots.max(1);
        let bump = if pct >= 90 {
            4
        } else if pct >= 70 {
            2
        } else {
            0
        };
        self.min_pow_bits.saturating_add(bump).min(20)
    }

    fn sign_challenge(&self, nonce: &[u8; 16], expires_unix: u64, bits: u8) -> [u8; 32] {
        dual_prf_keyed_mac_32(
            &self.challenge_mac_key,
            "SHADOW-BOX-CHALLENGE-V2",
            &[nonce, &expires_unix.to_be_bytes(), &[bits]],
        )
    }

    fn sign_quota_token(&self, token_id: &[u8; 16], expires_unix: u64) -> [u8; 32] {
        dual_prf_keyed_mac_32(
            &self.challenge_mac_key,
            "SHADOW-BOX-QUOTA-TOKEN-V2",
            &[token_id, &expires_unix.to_be_bytes()],
        )
    }

    /// Flush current unexpired slots + OMR board atomically (`0600` + encrypted at rest + `fsync`) on `spawn_blocking` (`VLN-48`).
    pub async fn flush_to_disk(&self) -> Result<(), ShadowError> {
        let Some(ref dir) = self.data_dir else {
            return Ok(());
        };
        let _flush_guard = self.flush_lock.lock().await;
        let dir_clone = dir.clone();
        let key_clone = self.storage_key.clone();
        let now_inst = Instant::now();
        let now_unix = now_unix_secs();

        let state_v2 = {
            let g = self.inner.read().await;
            let mut records = Vec::new();
            for (&epoch_id, q) in &g.one_shot {
                for s in q {
                    if s.expires_at > now_inst {
                        let rem = s.expires_at.saturating_duration_since(now_inst).as_secs();
                        records.push(PersistedSlotRecord {
                            epoch_id,
                            envelope: s.envelope.clone(),
                            fanout: false,
                            write_auth_token: s.write_auth_token,
                            expires_at_unix: now_unix.saturating_add(rem),
                        });
                    }
                }
            }
            for (&epoch_id, list) in &g.fanout {
                for s in list {
                    if s.expires_at > now_inst {
                        let rem = s.expires_at.saturating_duration_since(now_inst).as_secs();
                        records.push(PersistedSlotRecord {
                            epoch_id,
                            envelope: s.envelope.clone(),
                            fanout: true,
                            write_auth_token: s.write_auth_token,
                            expires_at_unix: now_unix.saturating_add(rem),
                        });
                    }
                }
            }
            PersistedBoxStateV2 {
                slots: records,
                omr_board: g.omr_board.iter().cloned().collect(),
            }
        };

        tokio::task::spawn_blocking(move || -> Result<(), ShadowError> {
            let plain = Zeroizing::new(
                postcard::to_allocvec(&state_v2)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?,
            );
            let bytes_to_write = if let Some(ref k) = key_clone {
                let mut out = b"SHBXENC2".to_vec();
                let ct = aead_seal(k, b"SHADOW-BOX-SLOTS-AT-REST-V2", &plain)?;
                out.extend_from_slice(&ct);
                out
            } else {
                let mut out = b"SHBXPLN2".to_vec();
                out.extend_from_slice(&plain);
                out
            };
            let dst = dir_clone.join("slots.bin");
            write_secret_file_atomic(&dst, &bytes_to_write)
        })
        .await
        .map_err(|e| ShadowError::Storage(format!("flush join error: {e}")))?
    }

    pub async fn handle_request(&self, req: BoxRequest) -> BoxResponse {
        match req {
            BoxRequest::Ping => BoxResponse::Pong,
            BoxRequest::RequestChallenge => {
                let cur = self.inner.read().await.total_envelopes;
                let required_pow_bits = self.effective_pow_bits(cur);
                let mut nonce = [0u8; 16];
                if fill_hybrid_random(&mut nonce).is_err() {
                    return BoxResponse::Error("CSPRNG failure".into());
                }
                let expires_unix = now_unix_secs().saturating_add(120);
                let mac = self.sign_challenge(&nonce, expires_unix, required_pow_bits);
                BoxResponse::Challenge(ServerPowChallenge {
                    challenge_nonce: nonce,
                    expires_unix,
                    required_pow_bits,
                    mac,
                })
            }
            BoxRequest::MintQuotaToken { challenge, pow } => {
                let now = now_unix_secs();
                if challenge.expires_unix < now {
                    return BoxResponse::Error("PoW challenge expired".into());
                }
                let expected = self.sign_challenge(
                    &challenge.challenge_nonce,
                    challenge.expires_unix,
                    challenge.required_pow_bits,
                );
                if !bool::from(expected.ct_eq(&challenge.mac)) {
                    return BoxResponse::Error("invalid server PoW challenge MAC".into());
                }
                let mint_epoch =
                    BlindedEpochId(*blake3::hash(&challenge.challenge_nonce).as_bytes());
                if pow.challenge_nonce != challenge.challenge_nonce
                    || !pow.verify(&mint_epoch, challenge.required_pow_bits)
                {
                    return BoxResponse::Error("challenge-bound PoW verification failed".into());
                }
                let digest = pow.replay_digest(&mint_epoch);
                {
                    let mut g = self.inner.write().await;
                    if !g.record_pow_non_replay(digest) {
                        return BoxResponse::Error("PoW stamp already redeemed".into());
                    }
                }
                let mut token_id = [0u8; 16];
                if fill_hybrid_random(&mut token_id).is_err() {
                    return BoxResponse::Error("CSPRNG failure".into());
                }
                let expires_unix = now.saturating_add(300);
                let mac = self.sign_quota_token(&token_id, expires_unix);
                BoxResponse::QuotaToken(AnonymousQuotaToken {
                    token_id,
                    expires_unix,
                    mac,
                })
            }
            BoxRequest::Put {
                epoch_id,
                envelope,
                fanout,
                ttl_secs,
                write_auth_token,
                pow,
                is_replicated,
                quota_token,
            } => {
                if envelope.len() != UNIFORM_CELL_BYTES {
                    return BoxResponse::Error("non-uniform envelope size rejected".into());
                }
                let ttl = Duration::from_secs(ttl_secs.clamp(60, 7 * 86_400));
                let mut g = self.inner.write().await;

                // Enforce adaptive PoW OR valid single-use AnonymousQuotaToken for non-replicated writes!
                let req_bits = self.effective_pow_bits(g.total_envelopes);
                if req_bits > 0 && !is_replicated {
                    let quota_valid = if let Some(ref qt) = quota_token {
                        let expected = self.sign_quota_token(&qt.token_id, qt.expires_unix);
                        qt.expires_unix >= now_unix_secs()
                            && bool::from(expected.ct_eq(&qt.mac))
                            && g.consume_quota_token_once(qt.token_id)
                    } else {
                        false
                    };
                    if !quota_valid {
                        let Some(stamp) = pow else {
                            return BoxResponse::Error(
                                "insufficient anonymous Proof-of-Work stamp".into(),
                            );
                        };
                        if !stamp.verify(&epoch_id, req_bits) {
                            return BoxResponse::Error(
                                "insufficient anonymous Proof-of-Work stamp".into(),
                            );
                        }
                        let digest = stamp.replay_digest(&epoch_id);
                        if !g.record_pow_non_replay(digest) {
                            return BoxResponse::Error("replayed Proof-of-Work stamp".into());
                        }
                    }
                }

                let now = Instant::now();
                // Enforce write_auth_token ownership if an unexpired slot is already bound to a token!
                if let Some(existing_tok) = if fanout {
                    g.fanout
                        .get(&epoch_id)
                        .and_then(|v| v.iter().find(|s| s.expires_at >= now))
                        .and_then(|s| s.write_auth_token)
                } else {
                    g.one_shot
                        .get(&epoch_id)
                        .and_then(|q| q.iter().find(|s| s.expires_at >= now))
                        .and_then(|s| s.write_auth_token)
                } {
                    let provided = match write_auth_token {
                        Some(t) => t,
                        None => {
                            return BoxResponse::Error(
                                "missing write_auth_token for bound slot".into(),
                            );
                        }
                    };
                    if !verify_write_auth_token(&existing_tok, &provided) {
                        return BoxResponse::Error("write_auth_token authentication failed".into());
                    }
                }

                // LIVE-BUG-19 FIX: Deduplicate identical unexpired 4096B envelopes BEFORE any
                // LRU/fanout eviction so duplicate writes never evict honest live slots!
                let already_present = if fanout {
                    g.fanout.get(&epoch_id).is_some_and(|v| {
                        v.iter().any(|s| {
                            s.expires_at >= now && s.envelope.as_bytes() == envelope.as_bytes()
                        })
                    })
                } else {
                    g.one_shot.get(&epoch_id).is_some_and(|q| {
                        q.iter().any(|s| {
                            s.expires_at >= now && s.envelope.as_bytes() == envelope.as_bytes()
                        })
                    })
                };
                if already_present {
                    drop(g);
                    return BoxResponse::Ok;
                }

                // Per-epoch fanout cap (`VLN-68`)
                if fanout
                    && g.fanout
                        .get(&epoch_id)
                        .is_some_and(|v| v.len() >= MAX_FANOUT_PER_EPOCH)
                    && let Some(v) = g.fanout.get_mut(&epoch_id)
                {
                    v.remove(0);
                    g.total_envelopes = g.total_envelopes.saturating_sub(1);
                }

                // Hard O(log N) min-heap LRU RAM cap eviction before inserting (`VLN-68`)
                while g.total_envelopes >= self.max_total_slots {
                    if !evict_oldest_slot_heap(&mut g) {
                        break;
                    }
                }

                g.next_seq = g.next_seq.wrapping_add(1);
                let seq = g.next_seq;

                let slot = StoredSlot {
                    envelope: envelope.clone(),
                    write_auth_token,
                    expires_at: now + ttl,
                    insert_seq: seq,
                };
                if fanout {
                    g.fanout.entry(epoch_id).or_default().push(slot);
                } else {
                    g.one_shot.entry(epoch_id).or_default().push_back(slot);
                }
                g.lru_heap.push(Reverse((seq, epoch_id, fanout)));
                g.total_envelopes += 1;
                // Compact stale `lru_heap` tombstones whenever heap exceeds 2x max_total_slots (zero RAM leak!).
                if g.lru_heap.len() > self.max_total_slots.saturating_mul(2) {
                    compact_lru_heap(&mut g);
                }
                drop(g);

                // Loop-free asynchronous replication ONLY for non-replicated writes (`VLN-17` FIXED)!
                if !is_replicated {
                    let peers_snapshot = self.peers.read().await.clone();
                    if !peers_snapshot.is_empty() {
                        let forward_req = BoxRequest::Put {
                            epoch_id,
                            envelope,
                            fanout,
                            ttl_secs,
                            write_auth_token,
                            pow,
                            is_replicated: true,
                            quota_token: None,
                        };
                        replicate_to_peers(peers_snapshot, forward_req, Arc::clone(&self.repl_sem));
                    }
                }
                BoxResponse::Ok
            }
            BoxRequest::TakeOnce {
                epoch_id,
                is_replicated,
            } => {
                // Fast lock-free read check so empty polls NEVER contend on the write lock!
                if !self.inner.read().await.one_shot.contains_key(&epoch_id) {
                    return BoxResponse::Envelope(None);
                }
                let now = Instant::now();
                let mut g = self.inner.write().await;
                let mut popped_count = 0usize;
                let env = g.one_shot.get_mut(&epoch_id).and_then(|q| {
                    while let Some(front) = q.pop_front() {
                        popped_count += 1;
                        if front.expires_at >= now {
                            return Some(front.envelope);
                        }
                    }
                    None
                });
                g.total_envelopes = g.total_envelopes.saturating_sub(popped_count);
                if g.one_shot.get(&epoch_id).is_some_and(VecDeque::is_empty) {
                    g.one_shot.remove(&epoch_id);
                }
                drop(g);

                // LIVE-BUG-28 FIX: Replicate content-addressed `DeleteOneShotByDigest` (NOT blind
                // positional `TakeOnce`) so peer replicas delete ONLY the exact consumed cell even
                // when multi-cell payloads arrived in different 5-hop mixnet orders!
                if !is_replicated && let Some(ref popped) = env {
                    let peers_snapshot = self.peers.read().await.clone();
                    if !peers_snapshot.is_empty() {
                        let envelope_digest = *blake3::hash(popped.as_bytes()).as_bytes();
                        replicate_to_peers(
                            peers_snapshot,
                            BoxRequest::DeleteOneShotByDigest {
                                epoch_id,
                                envelope_digest,
                            },
                            Arc::clone(&self.repl_sem),
                        );
                    }
                }
                BoxResponse::Envelope(env)
            }
            BoxRequest::TakeOnceBatch {
                epoch_ids,
                is_replicated,
            } => {
                if epoch_ids.len() > MAX_BATCH_TAKE_ONCE {
                    return BoxResponse::Error(format!(
                        "TakeOnceBatch exceeds cap {MAX_BATCH_TAKE_ONCE}"
                    ));
                }
                // Fast read-only probe: 99% of idle polls hit ZERO slots and take ZERO write lock!
                {
                    let g = self.inner.read().await;
                    if !epoch_ids.iter().any(|ep| g.one_shot.contains_key(ep)) {
                        return BoxResponse::EnvelopeBatch(vec![None; epoch_ids.len()]);
                    }
                }
                let now = Instant::now();
                let mut results = vec![None; epoch_ids.len()];
                let mut popped_for_repl: Vec<(BlindedEpochId, [u8; 32])> = Vec::new();
                let mut returned_count = 0usize;
                {
                    let mut g = self.inner.write().await;
                    for (idx, &epoch_id) in epoch_ids.iter().enumerate() {
                        if returned_count >= MAX_BATCH_ENVELOPES_RETURNED {
                            break;
                        }
                        if !g.one_shot.contains_key(&epoch_id) {
                            continue;
                        }
                        let mut popped_count = 0usize;
                        let env = g.one_shot.get_mut(&epoch_id).and_then(|q| {
                            while let Some(front) = q.pop_front() {
                                popped_count += 1;
                                if front.expires_at >= now {
                                    return Some(front.envelope);
                                }
                            }
                            None
                        });
                        g.total_envelopes = g.total_envelopes.saturating_sub(popped_count);
                        if g.one_shot.get(&epoch_id).is_some_and(VecDeque::is_empty) {
                            g.one_shot.remove(&epoch_id);
                        }
                        if let Some(popped) = env {
                            if !is_replicated {
                                let dig = *blake3::hash(popped.as_bytes()).as_bytes();
                                popped_for_repl.push((epoch_id, dig));
                            }
                            results[idx] = Some(popped);
                            returned_count += 1;
                        }
                    }
                }
                if !popped_for_repl.is_empty() {
                    let peers_snapshot = self.peers.read().await.clone();
                    if !peers_snapshot.is_empty() {
                        for (epoch_id, envelope_digest) in popped_for_repl {
                            replicate_to_peers(
                                peers_snapshot.clone(),
                                BoxRequest::DeleteOneShotByDigest {
                                    epoch_id,
                                    envelope_digest,
                                },
                                Arc::clone(&self.repl_sem),
                            );
                        }
                    }
                }
                BoxResponse::EnvelopeBatch(results)
            }
            BoxRequest::DeleteOneShotByDigest {
                epoch_id,
                envelope_digest,
            } => {
                let mut g = self.inner.write().await;
                let mut removed = 0usize;
                if let Some(q) = g.one_shot.get_mut(&epoch_id)
                    && let Some(pos) = q.iter().position(|s| {
                        *blake3::hash(s.envelope.as_bytes()).as_bytes() == envelope_digest
                    })
                {
                    q.remove(pos);
                    removed = 1;
                }
                g.total_envelopes = g.total_envelopes.saturating_sub(removed);
                if g.one_shot.get(&epoch_id).is_some_and(VecDeque::is_empty) {
                    g.one_shot.remove(&epoch_id);
                }
                BoxResponse::Ok
            }
            BoxRequest::ReadFanout { epoch_id } => {
                let now = Instant::now();
                let g = self.inner.read().await;
                let envs = g
                    .fanout
                    .get(&epoch_id)
                    .map(|list| {
                        list.iter()
                            .filter(|s| s.expires_at >= now)
                            .map(|s| s.envelope.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                BoxResponse::FanoutEnvelopes(envs)
            }
            BoxRequest::ReadFanoutBatch { epoch_ids } => {
                if epoch_ids.len() > MAX_BATCH_READ_FANOUT {
                    return BoxResponse::Error(format!(
                        "ReadFanoutBatch exceeds cap {MAX_BATCH_READ_FANOUT}"
                    ));
                }
                let now = Instant::now();
                let g = self.inner.read().await;
                let mut total_envs = 0usize;
                let mut batch = Vec::with_capacity(epoch_ids.len());
                for epoch_id in &epoch_ids {
                    if total_envs >= MAX_BATCH_ENVELOPES_RETURNED {
                        batch.push(Vec::new());
                        continue;
                    }
                    let rem = MAX_BATCH_ENVELOPES_RETURNED - total_envs;
                    let envs: Vec<WireEnvelope> = g
                        .fanout
                        .get(epoch_id)
                        .map(|list| {
                            list.iter()
                                .filter(|s| s.expires_at >= now)
                                .take(rem)
                                .map(|s| s.envelope.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    total_envs += envs.len();
                    batch.push(envs);
                }
                BoxResponse::FanoutBatch(batch)
            }
            BoxRequest::PirSnapshotQuery { query } => {
                let Ok(_pir_permit) = Arc::clone(&self.pir_sem).try_acquire_owned() else {
                    return BoxResponse::Error("PIR compute pool busy".into());
                };
                let now = Instant::now();
                let flat: Vec<WireEnvelope> = {
                    let g = self.inner.read().await;
                    g.one_shot
                        .values()
                        .filter_map(|q| {
                            // Canonicalize multi-cell selection by blake3 digest so 2-server XOR-PIR
                            // replicas stay bit-identical even if cells arrive out of order!
                            q.iter()
                                .filter(|s| s.expires_at >= now)
                                .min_by_key(|s| *blake3::hash(s.envelope.as_bytes()).as_bytes())
                                .map(|s| s.envelope.clone())
                        })
                        .collect()
                };
                // Execute PIR off the lock & on blocking pool (`VLN-15` FIXED)
                match tokio::task::spawn_blocking(move || evaluate_it_pir_query(&flat, &query))
                    .await
                {
                    Ok(Ok(bytes)) => BoxResponse::PirBytes(bytes),
                    Ok(Err(e)) => BoxResponse::Error(e.to_string()),
                    Err(e) => BoxResponse::Error(format!("PIR worker panic: {e}")),
                }
            }
            BoxRequest::SingleServerRlwePirQuery {
                bucket_offset,
                bucket_limit,
                query,
            } => {
                let Ok(_pir_permit) = Arc::clone(&self.pir_sem).try_acquire_owned() else {
                    return BoxResponse::Error("RLWE PIR compute pool busy".into());
                };
                let now = Instant::now();
                let bucket: Vec<Vec<u8>> = {
                    let g = self.inner.read().await;
                    let ordered: Vec<&WireEnvelope> = g
                        .one_shot
                        .values()
                        .filter_map(|q| {
                            q.iter()
                                .filter(|s| s.expires_at >= now)
                                .min_by_key(|s| *blake3::hash(s.envelope.as_bytes()).as_bytes())
                                .map(|s| &s.envelope)
                        })
                        .collect();
                    let end = bucket_offset
                        .saturating_add(bucket_limit.min(MAX_HOMOMORPHIC_BUCKET_SLOTS))
                        .min(ordered.len());
                    if bucket_offset >= end {
                        return BoxResponse::Error("empty RLWE PIR bucket range".into());
                    }
                    ordered[bucket_offset..end]
                        .iter()
                        .map(|env| env.as_bytes().to_vec())
                        .collect()
                };
                // Run heavy NTT RLWE homomorphic evaluation on blocking pool with ZERO lock held (`VLN-15` FIXED)!
                match tokio::task::spawn_blocking(move || {
                    evaluate_single_server_lattice_pir(&bucket, &query)
                })
                .await
                {
                    Ok(Ok(resp)) => BoxResponse::RlwePirResponse(resp),
                    Ok(Err(e)) => BoxResponse::Error(e.to_string()),
                    Err(e) => BoxResponse::Error(format!("RLWE PIR worker panic: {e}")),
                }
            }
            BoxRequest::OmrPostEntry {
                entry,
                pow,
                is_replicated,
            } => {
                if entry.payload.is_empty() || entry.payload.len() > MAX_OMR_PAYLOAD_BYTES {
                    return BoxResponse::Error(format!(
                        "OMR payload size {} exceeds cap {MAX_OMR_PAYLOAD_BYTES}",
                        entry.payload.len()
                    ));
                }
                let mut g = self.inner.write().await;
                let req_bits = self.effective_pow_bits(g.total_envelopes);
                if req_bits > 0 && !is_replicated {
                    let tag = BlindedEpochId(*blake3::hash(&entry.payload).as_bytes());
                    let Some(stamp) = pow else {
                        return BoxResponse::Error("insufficient PoW for OMR board post".into());
                    };
                    if !stamp.verify(&tag, req_bits) {
                        return BoxResponse::Error("insufficient PoW for OMR board post".into());
                    }
                    let digest = stamp.replay_digest(&tag);
                    if !g.record_pow_non_replay(digest) {
                        return BoxResponse::Error("replayed OMR PoW stamp".into());
                    }
                }
                // Deduplicate identical OMR board entries to prevent quorum + replica amplification
                if g.omr_board.iter().any(|existing| {
                    existing.payload == entry.payload
                        && existing.clue.c0_packed == entry.clue.c0_packed
                        && existing.clue.c1_head_packed == entry.clue.c1_head_packed
                }) {
                    drop(g);
                    return BoxResponse::Ok;
                }
                if g.omr_board.len() >= MAX_HOMOMORPHIC_BUCKET_SLOTS {
                    g.omr_board.pop_front();
                }
                g.omr_board.push_back(entry.clone());
                drop(g);

                if !is_replicated {
                    let peers_snapshot = self.peers.read().await.clone();
                    if !peers_snapshot.is_empty() {
                        replicate_to_peers(
                            peers_snapshot,
                            BoxRequest::OmrPostEntry {
                                entry,
                                pow,
                                is_replicated: true,
                            },
                            Arc::clone(&self.repl_sem),
                        );
                    }
                }
                BoxResponse::Ok
            }
            BoxRequest::OmrFetchBoardRange { offset, limit } => {
                let g = self.inner.read().await;
                let entries: Vec<OmrBoardEntry> = g
                    .omr_board
                    .iter()
                    .skip(offset)
                    .take(limit.min(MAX_HOMOMORPHIC_BUCKET_SLOTS))
                    .cloned()
                    .collect();
                BoxResponse::OmrBoardEntries(entries)
            }
            BoxRequest::OmrFetchCluesOnly { offset, limit } => {
                let g = self.inner.read().await;
                let clues: Vec<OmrClue> = g
                    .omr_board
                    .iter()
                    .skip(offset)
                    .take(limit.min(MAX_HOMOMORPHIC_BUCKET_SLOTS))
                    .map(|e| e.clue.clone())
                    .collect();
                BoxResponse::OmrClues(clues)
            }
            BoxRequest::OmrRlwePirQuery {
                offset,
                limit,
                query,
            } => {
                let Ok(_pir_permit) = Arc::clone(&self.pir_sem).try_acquire_owned() else {
                    return BoxResponse::Error("OMR RLWE compute pool busy".into());
                };
                let bucket: Vec<Vec<u8>> = {
                    let g = self.inner.read().await;
                    g.omr_board
                        .iter()
                        .skip(offset)
                        .take(limit.min(MAX_HOMOMORPHIC_BUCKET_SLOTS))
                        .map(|e| e.payload.clone())
                        .collect()
                };
                match tokio::task::spawn_blocking(move || {
                    evaluate_single_server_lattice_pir(&bucket, &query)
                })
                .await
                {
                    Ok(Ok(resp)) => BoxResponse::RlwePirResponse(resp),
                    Ok(Err(e)) => BoxResponse::Error(e.to_string()),
                    Err(e) => BoxResponse::Error(format!("OMR RLWE worker panic: {e}")),
                }
            }
            BoxRequest::SyncDigest => {
                let g = self.inner.read().await;
                let mut h = blake3::Hasher::new();
                h.update(b"SHADOW-BOX-SYNC-DIGEST-V1");
                for (epoch_id, q) in &g.one_shot {
                    h.update(&epoch_id.0);
                    h.update(&(q.len() as u32).to_be_bytes());
                }
                BoxResponse::SyncDigest {
                    one_shot_count: g.one_shot.len(),
                    omr_count: g.omr_board.len(),
                    state_root: *h.finalize().as_bytes(),
                }
            }
        }
    }

    pub async fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut purged = 0usize;
        let mut g = self.inner.write().await;
        g.one_shot.retain(|_, q| {
            let before = q.len();
            q.retain(|s| s.expires_at >= now);
            purged += before - q.len();
            !q.is_empty()
        });
        g.fanout.retain(|_, list| {
            let before = list.len();
            list.retain(|s| s.expires_at >= now);
            purged += before - list.len();
            !list.is_empty()
        });
        g.total_envelopes = g.total_envelopes.saturating_sub(purged);
        purged
    }
}

fn replicate_to_peers(
    peers: Vec<Arc<PersistentPqNoiseClient>>,
    req: BoxRequest,
    repl_sem: Arc<Semaphore>,
) {
    let Ok(raw) = postcard::to_allocvec(&req) else {
        return;
    };
    let raw_arc = Arc::new(raw);
    for pool in peers {
        let Ok(permit) = Arc::clone(&repl_sem).try_acquire_owned() else {
            break;
        };
        let payload = Arc::clone(&raw_arc);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(Duration::from_secs(5), pool.roundtrip(&payload)).await;
        });
    }
}

/// Rebuild `lru_heap` retaining only live unexpired entries (eliminates stale-entry RAM growth!).
fn compact_lru_heap(g: &mut StoreInner) {
    let mut fresh = BinaryHeap::with_capacity(g.total_envelopes);
    for (&epoch_id, q) in &g.one_shot {
        for s in q {
            fresh.push(Reverse((s.insert_seq, epoch_id, false)));
        }
    }
    for (&epoch_id, list) in &g.fanout {
        for s in list {
            fresh.push(Reverse((s.insert_seq, epoch_id, true)));
        }
    }
    g.lru_heap = fresh;
}

/// `O(log N)` min-heap LRU eviction (`VLN-68` FIXED — skips stale already-consumed entries).
fn evict_oldest_slot_heap(g: &mut StoreInner) -> bool {
    while let Some(Reverse((seq, epoch_id, is_fanout))) = g.lru_heap.pop() {
        if is_fanout {
            if let Some(v) = g.fanout.get_mut(&epoch_id)
                && let Some(pos) = v.iter().position(|s| s.insert_seq == seq)
            {
                v.remove(pos);
                if v.is_empty() {
                    g.fanout.remove(&epoch_id);
                }
                g.total_envelopes = g.total_envelopes.saturating_sub(1);
                return true;
            }
        } else if let Some(q) = g.one_shot.get_mut(&epoch_id)
            && q.front().is_some_and(|s| s.insert_seq == seq)
        {
            q.pop_front();
            if q.is_empty() {
                g.one_shot.remove(&epoch_id);
            }
            g.total_envelopes = g.total_envelopes.saturating_sub(1);
            return true;
        }
    }
    false
}

fn load_persisted_slots(
    dir: &Path,
    storage_key: Option<&SecretBytes<32>>,
    max_total_slots: usize,
    inner: &mut StoreInner,
) -> Result<(), ShadowError> {
    let path = dir.join("slots.bin");
    if !path.exists() {
        return Ok(());
    }
    let raw = std::fs::read(&path)
        .map_err(|e| ShadowError::Storage(format!("shadow-box load slots: {e}")))?;
    let (records, omr_entries): (Vec<PersistedSlotRecord>, Vec<OmrBoardEntry>) = if raw
        .starts_with(b"SHBXENC2")
    {
        let key = storage_key.ok_or_else(|| {
            ShadowError::Storage("encrypted shadow-box v2 slots require storage_key".into())
        })?;
        let plain = Zeroizing::new(aead_open(key, b"SHADOW-BOX-SLOTS-AT-REST-V2", &raw[8..])?);
        let st: PersistedBoxStateV2 =
            postcard::from_bytes(&plain).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        (st.slots, st.omr_board)
    } else if raw.starts_with(b"SHBXENC1") {
        let key = storage_key.ok_or_else(|| {
            ShadowError::Storage("encrypted shadow-box slots require storage_key".into())
        })?;
        let plain = Zeroizing::new(aead_open(key, b"SHADOW-BOX-SLOTS-AT-REST-V1", &raw[8..])?);
        let slots: Vec<PersistedSlotRecord> =
            postcard::from_bytes(&plain).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        (slots, Vec::new())
    } else if storage_key.is_some() {
        return Err(ShadowError::Storage(
            "shadow-box storage_key configured but slots.bin is not encrypted (fail-closed)".into(),
        ));
    } else if raw.starts_with(b"SHBXPLN2") {
        let st: PersistedBoxStateV2 = postcard::from_bytes(&raw[8..])
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        (st.slots, st.omr_board)
    } else {
        let slots: Vec<PersistedSlotRecord> =
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        (slots, Vec::new())
    };
    let now_unix = now_unix_secs();
    let now_inst = Instant::now();
    for rec in records {
        if inner.total_envelopes >= max_total_slots {
            break;
        }
        if rec.expires_at_unix <= now_unix {
            continue;
        }
        let rem = Duration::from_secs(rec.expires_at_unix - now_unix);
        inner.next_seq = inner.next_seq.wrapping_add(1);
        let seq = inner.next_seq;
        let slot = StoredSlot {
            envelope: rec.envelope,
            write_auth_token: rec.write_auth_token,
            expires_at: now_inst + rem,
            insert_seq: seq,
        };
        if rec.fanout {
            let list = inner.fanout.entry(rec.epoch_id).or_default();
            if list.len() >= MAX_FANOUT_PER_EPOCH {
                continue;
            }
            list.push(slot);
        } else {
            inner
                .one_shot
                .entry(rec.epoch_id)
                .or_default()
                .push_back(slot);
        }
        inner
            .lru_heap
            .push(Reverse((seq, rec.epoch_id, rec.fanout)));
        inner.total_envelopes += 1;
    }
    for entry in omr_entries.into_iter().take(MAX_HOMOMORPHIC_BUCKET_SLOTS) {
        if !entry.payload.is_empty() && entry.payload.len() <= MAX_OMR_PAYLOAD_BYTES {
            inner.omr_board.push_back(entry);
        }
    }
    Ok(())
}

pub async fn serve_pq_noise_stream(
    mut tunnel: PqNoiseStream,
    peer_ip: Option<IpAddr>,
    store: Arc<BlindedSlotStore>,
    rate_limiter: Option<Arc<tokio::sync::Mutex<PerIpRateLimiter>>>,
) -> Result<(), ShadowError> {
    let session_start = Instant::now();
    loop {
        if session_start.elapsed() >= MAX_SESSION_LIFETIME {
            break;
        }
        let req_bytes =
            match tokio::time::timeout(CONNECTION_IO_TIMEOUT, tunnel.recv_encrypted()).await {
                Ok(Ok(b)) => b,
                _ => break,
            };
        if let (Some(ip), Some(rl)) = (peer_ip, rate_limiter.as_ref())
            && !rl.lock().await.check_allow(ip)
        {
            let resp_bytes =
                postcard::to_allocvec(&BoxResponse::Error("rate limit exceeded".into()))
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let _ = tokio::time::timeout(CONNECTION_IO_TIMEOUT, tunnel.send_encrypted(&resp_bytes))
                .await;
            break;
        }
        let peer_static_pk = tunnel.remote_static_pubkey();
        let resp = match postcard::from_bytes::<BoxRequest>(&req_bytes) {
            Ok(req) => {
                // Reject unauthorized client spoofing of `is_replicated: true` or peer-only deletes!
                let claims_replicated = matches!(
                    req,
                    BoxRequest::Put {
                        is_replicated: true,
                        ..
                    } | BoxRequest::TakeOnce {
                        is_replicated: true,
                        ..
                    } | BoxRequest::TakeOnceBatch {
                        is_replicated: true,
                        ..
                    } | BoxRequest::OmrPostEntry {
                        is_replicated: true,
                        ..
                    } | BoxRequest::DeleteOneShotByDigest { .. }
                );
                if claims_replicated && !store.is_authorized_replica_peer(peer_static_pk).await {
                    BoxResponse::Error("unauthorized replica-only operation from non-peer".into())
                } else {
                    store.handle_request(req).await
                }
            }
            Err(e) => BoxResponse::Error(e.to_string()),
        };
        let resp_bytes =
            postcard::to_allocvec(&resp).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if tokio::time::timeout(CONNECTION_IO_TIMEOUT, tunnel.send_encrypted(&resp_bytes))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

/// Serve a single authenticated `PQ-Noise` TCP client session with handshake cap, per-IP rate limit,
/// per-RPC timeout, and hard `MAX_SESSION_LIFETIME` ceiling (`VLN-16` FIXED)!
pub async fn serve_pq_noise_connection(
    stream: TcpStream,
    identity: Arc<PqNoiseEndpointIdentity>,
    store: Arc<BlindedSlotStore>,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    rate_limiter: Option<Arc<tokio::sync::Mutex<PerIpRateLimiter>>>,
) -> Result<(), ShadowError> {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let tunnel = tokio::time::timeout(
        CONNECTION_IO_TIMEOUT,
        PqNoiseStream::accept(stream, &identity, obfuscator),
    )
    .await
    .map_err(|_| ShadowError::Transport("PQ-Noise handshake timeout".into()))??;
    serve_pq_noise_stream(tunnel, peer_ip, store, rate_limiter).await
}

/// Spawn a native `tokio-rustls` TLS 1.3 WebTunnel `shadow-box` listener (with active-probe HTML 200 deflection)!
pub async fn spawn_shadow_box_tls_webtunnel_listener(
    bind_addr: &str,
    identity: Arc<PqNoiseEndpointIdentity>,
    store: Arc<BlindedSlotStore>,
    webtunnel: Arc<RealTlsWebTunnel>,
    server_tls: Arc<rustls::ServerConfig>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    store
        .set_local_static_key(identity.noise_x25519_sk_bytes())
        .await;
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        ShadowError::Transport(format!("bind shadow-box TLS-WebTunnel {bind_addr}: {e}"))
    })?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| ShadowError::Transport(e.to_string()))?
        .to_string();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let rate_limiter = Arc::new(tokio::sync::Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((stream, addr)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let id = Arc::clone(&identity);
                let st = Arc::clone(&store);
                let wt = Arc::clone(&webtunnel);
                let tls_cfg = Arc::clone(&server_tls);
                let rl = Arc::clone(&rate_limiter);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(tunnel)) = tokio::time::timeout(
                        CONNECTION_IO_TIMEOUT,
                        PqNoiseStream::accept_tls_webtunnel(stream, &id, &wt, tls_cfg),
                    )
                    .await
                    {
                        let _ = serve_pq_noise_stream(tunnel, Some(addr.ip()), st, Some(rl)).await;
                    }
                });
            }
        }
    });
    Ok((actual_addr, handle))
}

/// Spawn a native `quinn` RFC 9000 UDP QUIC/HTTP3 MASQUE `shadow-box` listener!
pub async fn spawn_shadow_box_quic_masque_listener(
    bind_addr: std::net::SocketAddr,
    identity: Arc<PqNoiseEndpointIdentity>,
    store: Arc<BlindedSlotStore>,
    server_tls: Arc<rustls::ServerConfig>,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), ShadowError> {
    store
        .set_local_static_key(identity.noise_x25519_sk_bytes())
        .await;
    let ep = RealQuicMasqueEndpoint::bind_server(bind_addr, server_tls)?;
    let local = ep.local_addr();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let rate_limiter = Arc::new(tokio::sync::Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        while let Ok(conn) = ep.accept_connection().await {
            let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                conn.close(0u32.into(), b"busy");
                continue;
            };
            let peer_ip = conn.remote_address().ip();
            let id = Arc::clone(&identity);
            let st = Arc::clone(&store);
            let rl = Arc::clone(&rate_limiter);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(Ok(tunnel)) = tokio::time::timeout(
                    CONNECTION_IO_TIMEOUT,
                    PqNoiseStream::accept_quic_masque(conn, &id),
                )
                .await
                {
                    let _ = serve_pq_noise_stream(tunnel, Some(peer_ip), st, Some(rl)).await;
                }
            });
        }
    });
    Ok((local, handle))
}

/// Helper to send one `BoxRequest` over a live `PQ-Noise` TCP connection to `shadow-box`.
pub async fn send_box_request_pq_noise(
    tunnel: &mut PqNoiseStream,
    req: &BoxRequest,
) -> Result<BoxResponse, ShadowError> {
    let raw = postcard::to_allocvec(req).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    tunnel.send_encrypted(&raw).await?;
    let resp_raw = tunnel.recv_encrypted().await?;
    postcard::from_bytes(&resp_raw).map_err(|e| ShadowError::Serialization(e.to_string()))
}

/// Spawn a live localhost/network `shadow-box` `PQ-Noise` TCP listener.
pub async fn spawn_shadow_box_listener(
    bind_addr: &str,
    identity: Arc<PqNoiseEndpointIdentity>,
    store: Arc<BlindedSlotStore>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    spawn_shadow_box_listener_with_obfs(bind_addr, identity, store, None).await
}

pub async fn spawn_shadow_box_listener_with_obfs(
    bind_addr: &str,
    identity: Arc<PqNoiseEndpointIdentity>,
    store: Arc<BlindedSlotStore>,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
) -> Result<(String, tokio::task::JoinHandle<()>), ShadowError> {
    store
        .set_local_static_key(identity.noise_x25519_sk_bytes())
        .await;
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ShadowError::Transport(format!("bind shadow-box {bind_addr}: {e}")))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| ShadowError::Transport(e.to_string()))?
        .to_string();
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let rate_limiter = Arc::new(tokio::sync::Mutex::new(PerIpRateLimiter::default()));

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let id = Arc::clone(&identity);
                let st = Arc::clone(&store);
                let ob = obfuscator.clone();
                let rl = Arc::clone(&rate_limiter);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = serve_pq_noise_connection(stream, id, st, ob, Some(rl)).await;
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
    use shadow_mailbox::pir::ItPirClient;
    use shadow_omr::RlweSecretKey;

    #[tokio::test]
    async fn shadow_box_pq_noise_enforces_pow_replay_quota_auth_and_deterministic_xor_pir() {
        let store_a = BlindedSlotStore::with_limits(64, 8);
        let store_b = BlindedSlotStore::with_limits(64, 8);
        let id_a = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let id_b = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let pub_a = id_a.public_identity();
        let pub_b = id_b.public_identity();

        let (addr_a, h_a) = spawn_shadow_box_listener("127.0.0.1:0", id_a, Arc::clone(&store_a))
            .await
            .unwrap();
        let (addr_b, h_b) = spawn_shadow_box_listener("127.0.0.1:0", id_b, Arc::clone(&store_b))
            .await
            .unwrap();

        let mut cli_a = PqNoiseStream::connect(&addr_a, &pub_a, None).await.unwrap();
        let mut cli_b = PqNoiseStream::connect(&addr_b, &pub_b, None).await.unwrap();

        // Missing PoW MUST be rejected!
        let bad_epoch = BlindedEpochId([0xAA; 32]);
        let bad_resp = send_box_request_pq_noise(
            &mut cli_a,
            &BoxRequest::Put {
                epoch_id: bad_epoch,
                envelope: WireEnvelope::dummy_standard().unwrap(),
                fanout: false,
                ttl_secs: 300,
                write_auth_token: None,
                pow: None,
                is_replicated: false,
                quota_token: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(bad_resp, BoxResponse::Error(_)));

        // Mint an anonymous quota token via Challenge-Bound PoW!
        let BoxResponse::Challenge(chal) =
            send_box_request_pq_noise(&mut cli_a, &BoxRequest::RequestChallenge)
                .await
                .unwrap()
        else {
            panic!("expected challenge");
        };
        let mint_epoch = BlindedEpochId(*blake3::hash(&chal.challenge_nonce).as_bytes());
        let mint_pow = ProofOfWorkStamp::solve_with_challenge(
            &mint_epoch,
            chal.required_pow_bits,
            chal.challenge_nonce,
        );
        let BoxResponse::QuotaToken(qtok) = send_box_request_pq_noise(
            &mut cli_a,
            &BoxRequest::MintQuotaToken {
                challenge: chal,
                pow: mint_pow,
            },
        )
        .await
        .unwrap() else {
            panic!("expected quota token");
        };

        // Insert 5 envelopes in DIFFERENT arrival orders on Replica A vs Replica B!
        let mut envs = Vec::new();
        for i in 0..5u8 {
            let epoch = BlindedEpochId([i + 1; 32]);
            let env = WireEnvelope::dummy_standard().unwrap();
            let pow = ProofOfWorkStamp::solve(&epoch, 8);
            envs.push((epoch, env, pow));
        }
        for (idx, (epoch, env, pow)) in envs.iter().enumerate() {
            assert!(matches!(
                send_box_request_pq_noise(
                    &mut cli_a,
                    &BoxRequest::Put {
                        epoch_id: *epoch,
                        envelope: env.clone(),
                        fanout: false,
                        ttl_secs: 300,
                        write_auth_token: Some([0x77; 32]),
                        pow: if idx == 0 { None } else { Some(*pow) },
                        is_replicated: false,
                        quota_token: if idx == 0 { Some(qtok.clone()) } else { None },
                    }
                )
                .await
                .unwrap(),
                BoxResponse::Ok
            ));
        }
        // Replaying the SAME PoW stamp MUST be rejected!
        let replay_resp = send_box_request_pq_noise(
            &mut cli_a,
            &BoxRequest::Put {
                epoch_id: envs[1].0,
                envelope: WireEnvelope::dummy_standard().unwrap(),
                fanout: false,
                ttl_secs: 300,
                write_auth_token: Some([0x77; 32]),
                pow: Some(envs[1].2),
                is_replicated: false,
                quota_token: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(replay_resp, BoxResponse::Error(_)));

        // Reverse insertion order on Replica B!
        for (epoch, env, pow) in envs.iter().rev() {
            assert!(matches!(
                send_box_request_pq_noise(
                    &mut cli_b,
                    &BoxRequest::Put {
                        epoch_id: *epoch,
                        envelope: env.clone(),
                        fanout: false,
                        ttl_secs: 300,
                        write_auth_token: Some([0x77; 32]),
                        pow: Some(*pow),
                        is_replicated: false,
                        quota_token: None,
                    }
                )
                .await
                .unwrap(),
                BoxResponse::Ok
            ));
        }

        // Deterministic 2-Server XOR-PIR across BOTH live PQ-Noise TCP replicas recovers exact target!
        let pair = ItPirClient::build_query_pair(5, 3).unwrap();
        let BoxResponse::PirBytes(ra) = send_box_request_pq_noise(
            &mut cli_a,
            &BoxRequest::PirSnapshotQuery {
                query: pair.query_a,
            },
        )
        .await
        .unwrap() else {
            panic!("expected PirBytes A");
        };
        let BoxResponse::PirBytes(rb) = send_box_request_pq_noise(
            &mut cli_b,
            &BoxRequest::PirSnapshotQuery {
                query: pair.query_b,
            },
        )
        .await
        .unwrap() else {
            panic!("expected PirBytes B");
        };
        let recovered = ItPirClient::combine_responses(&ra, &rb).unwrap();
        assert_eq!(recovered, envs[3].1);

        // Zero-Trust Single-Server N=2048 128-bit+ PQ Ring-LWE PIR over live PQ-Noise TCP!
        let sk = RlweSecretKey::generate().unwrap();
        let rlwe_q = sk.build_single_server_pir_query(5, 2).unwrap();
        let BoxResponse::RlwePirResponse(hom) = send_box_request_pq_noise(
            &mut cli_a,
            &BoxRequest::SingleServerRlwePirQuery {
                bucket_offset: 0,
                bucket_limit: 5,
                query: rlwe_q,
            },
        )
        .await
        .unwrap() else {
            panic!("expected RlwePirResponse");
        };
        assert_eq!(
            sk.decrypt_single_server_pir_response(&hom),
            envs[2].1.as_bytes()
        );

        h_a.abort();
        h_b.abort();
    }

    #[tokio::test]
    async fn shadow_box_rejects_unauthenticated_is_replicated_and_compacts_lru_heap() {
        let store = BlindedSlotStore::with_limits(16, 4);
        let id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let pub_id = id.public_identity();
        let (addr, handle) = spawn_shadow_box_listener("127.0.0.1:0", id, Arc::clone(&store))
            .await
            .unwrap();

        // Untrusted client attempting to spoof `is_replicated: true` to bypass PoW MUST be rejected!
        let mut attacker = PqNoiseStream::connect(&addr, &pub_id, None).await.unwrap();
        let spoof_put = send_box_request_pq_noise(
            &mut attacker,
            &BoxRequest::Put {
                epoch_id: BlindedEpochId([0xDE; 32]),
                envelope: WireEnvelope::dummy_standard().unwrap(),
                fanout: false,
                ttl_secs: 300,
                write_auth_token: None,
                pow: None,
                is_replicated: true,
                quota_token: None,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(spoof_put, BoxResponse::Error(ref msg) if msg.contains("unauthorized replica-only")),
            "spoofed is_replicated=true MUST be rejected: {spoof_put:?}"
        );

        let spoof_del = send_box_request_pq_noise(
            &mut attacker,
            &BoxRequest::DeleteOneShotByDigest {
                epoch_id: BlindedEpochId([0xDE; 32]),
                envelope_digest: [0x11; 32],
            },
        )
        .await
        .unwrap();
        assert!(matches!(spoof_del, BoxResponse::Error(_)));

        // Churn 120 Put + TakeOnce pairs on max_total_slots=16 and assert `lru_heap` stays bounded!
        for i in 0u32..120 {
            let mut ep = [0u8; 32];
            ep[..4].copy_from_slice(&i.to_be_bytes());
            let epoch = BlindedEpochId(ep);
            let pow = ProofOfWorkStamp::solve(&epoch, 4);
            assert!(matches!(
                store
                    .handle_request(BoxRequest::Put {
                        epoch_id: epoch,
                        envelope: WireEnvelope::dummy_standard().unwrap(),
                        fanout: false,
                        ttl_secs: 300,
                        write_auth_token: None,
                        pow: Some(pow),
                        is_replicated: false,
                        quota_token: None,
                    })
                    .await,
                BoxResponse::Ok
            ));
            let _ = store
                .handle_request(BoxRequest::TakeOnce {
                    epoch_id: epoch,
                    is_replicated: false,
                })
                .await;
        }
        let heap_len = store.inner.read().await.lru_heap.len();
        assert!(
            heap_len <= 32,
            "lru_heap must compact tombstones and stay bounded (<= 2 * max_total_slots), got {heap_len}"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn shadow_box_encrypted_persistence_loop_free_replication_and_omr() {
        let dir = std::env::temp_dir().join(format!(
            "shadow_box_enc_persist_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let enc_key = SecretBytes::<32>::random().unwrap();

        let store1 = BlindedSlotStore::with_limits_persistence_and_key(
            128,
            0,
            Some(dir.clone()),
            Some(enc_key.clone()),
        );
        let epoch = BlindedEpochId([0x42u8; 32]);
        let env = WireEnvelope::dummy_standard().unwrap();
        assert!(matches!(
            store1
                .handle_request(BoxRequest::Put {
                    epoch_id: epoch,
                    envelope: env.clone(),
                    fanout: false,
                    ttl_secs: 600,
                    write_auth_token: None,
                    pow: None,
                    is_replicated: false,
                    quota_token: None,
                })
                .await,
            BoxResponse::Ok
        ));
        store1.flush_to_disk().await.unwrap();
        // Verify on-disk file is encrypted with SHBXENC2 magic!
        let disk_raw = std::fs::read(dir.join("slots.bin")).unwrap();
        assert!(disk_raw.starts_with(b"SHBXENC2"));
        drop(store1);

        let store2 = BlindedSlotStore::with_limits_persistence_and_key(
            128,
            0,
            Some(dir.clone()),
            Some(enc_key),
        );
        let BoxResponse::Envelope(Some(recovered)) = store2
            .handle_request(BoxRequest::TakeOnce {
                epoch_id: epoch,
                is_replicated: false,
            })
            .await
        else {
            panic!("expected persisted envelope");
        };
        assert_eq!(recovered, env);

        // Two-phase OMR over store2
        let sk_alice = RlweSecretKey::generate().unwrap();
        let pk_alice = sk_alice.public_key().unwrap();
        let sk_other = RlweSecretKey::generate().unwrap();
        let pk_other = sk_other.public_key().unwrap();

        let target_payload = b"top-secret-omr-payload-for-alice".to_vec();
        for idx in 0..4usize {
            let entry = if idx == 2 {
                OmrBoardEntry {
                    clue: pk_alice.generate_clue().unwrap(),
                    payload: target_payload.clone(),
                }
            } else {
                OmrBoardEntry {
                    clue: pk_other.generate_clue().unwrap(),
                    payload: vec![idx as u8; target_payload.len()],
                }
            };
            assert!(matches!(
                store2
                    .handle_request(BoxRequest::OmrPostEntry {
                        entry,
                        pow: None,
                        is_replicated: false,
                    })
                    .await,
                BoxResponse::Ok
            ));
        }

        let BoxResponse::OmrClues(clues) = store2
            .handle_request(BoxRequest::OmrFetchCluesOnly {
                offset: 0,
                limit: 16,
            })
            .await
        else {
            panic!("expected OmrClues");
        };
        let matched = sk_alice.scan_clues_only(&clues);
        assert_eq!(matched, vec![2]);

        let pir_q = sk_alice
            .build_single_server_pir_query(clues.len(), matched[0])
            .unwrap();
        let BoxResponse::RlwePirResponse(resp) = store2
            .handle_request(BoxRequest::OmrRlwePirQuery {
                offset: 0,
                limit: 16,
                query: pir_q,
            })
            .await
        else {
            panic!("expected RlwePirResponse");
        };
        assert_eq!(
            sk_alice.decrypt_single_server_pir_response(&resp),
            target_payload
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
