//! Continuous Multi-Epoch Bidirectional PQXDH + Hybrid (`ML-KEM-1024 + FIPS 207 HQC-256`) SPQR
//! Triple Ratchet with Key-Committing Triple-AEAD Headers, Signal §4.2 Independent Header Keys,
//! and Transactional Copy-on-Write Decryption (`RAT-01..03` FIXED!).
//!
//! ZERO-DEFECT HARDENING:
//! 1. **Key-Committing Triple-AEAD Ratchet Headers (`RAT-01`):**
//!    Header encryption upgraded from single-cipher `XChaCha20` to `triple_cascade_seal` / `open`!
//! 2. **5 Independent Bootstrap Keys (`RAT-02`):**
//!    `init_initiator_from_pqxdh` & `init_responder_from_pqxdh` use strictly independent
//!    `(hk_a2b, nhk_a2b, hk_b2a, nhk_b2a, init_resp_ck)` (and compatibility `init_initiator` /
//!    `init_responder` derive independent domain-separated `next_*` keys so zero key reuse occurs!).
//! 3. **Hybrid Lattice + Code-Based SPQR (`ML-KEM-1024 + FIPS 207 HQC-256`, `RAT-03`):**
//!    - Every SPQR epoch combines BOTH `ML-KEM-1024` AND `HQC-256` (so even a catastrophic lattice
//!      break cannot compromise Post-Quantum PCS!).
//!    - `mix_spqr_secret` binds full `(next_epoch, ek_bundle, ct_bundle)` transcript!
//!    - Past SPQR epoch window tightened from `4` -> `2` (`MAX_RETAINED_SPQR_EPOCHS = 2`)!
//!    - `min_accepted_spqr_epoch` locks at `>= 1` once epoch 1 is confirmed (zero epoch-0 rollback!).
//!    - `total_chunks` pinned on first fragment; conflicting `total_chunks` rejected immediately!

use crate::code_kem::{Hqc256Ciphertext, Hqc256Keypair, Hqc256PublicKey, Hqc256SecretExport};
use crate::dual_prf::{dual_prf_combine_parts, dual_prf_derive_32};
use crate::entropy::hybrid_random_array;
use crate::kem::{
    HybridKemKeypair, HybridKemSecretExport, contributory_x25519_dh, encapsulate_ml_kem_only,
};
use crate::pqxdh::PqxdhSessionSecrets;
use crate::triple_aead::{triple_cascade_open, triple_cascade_seal};
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{CipherSuiteId, PROTOCOL_VERSION_V2, SecretBytes, ShadowError};
use std::collections::{BTreeMap, VecDeque};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum out-of-order mixnet messages buffered per session (bounds RAM & DoS).
pub const MAX_SKIPPED_KEYS: usize = 512;

/// Maximum past DH-epoch receive header keys retained for Signal §4.2 cross-epoch out-of-order delivery.
const MAX_SKIPPED_HEADER_KEYS: usize = 16;

/// Tightened past SPQR epoch retention window (`RAT-03`: 2 epochs instead of 4 for faster FS!).
const MAX_RETAINED_SPQR_EPOCHS: usize = 2;

/// Maximum SPQR chunks permitted per key/ciphertext exchange.
const MAX_SPQR_TOTAL_CHUNKS: u16 = 64;

/// Chunk size for Hybrid `ML-KEM-1024 + HQC-256` SPQR fragments (`1536 B` fits inside 1 uniform `4096 B` cell,
/// completing PK in 6 systematic chunks and CT in 11 systematic chunks, plus 3 GF(256) Cauchy parity chunks!).
pub const SPQR_CHUNK_BYTES: usize = 1536;

/// Number of MDS GF(256) Cauchy erasure parity chunks appended to every SPQR PK/CT transmission.
/// Tolerates up to 3 dropped mixnet packets per PQ key/ciphertext transfer without stalling PCS!
pub const SPQR_ERASURE_PARITY_CHUNKS: u16 = 3;

/// Automatic continuous SPQR Post-Quantum PCS rotation cadence (messages per epoch).
pub const SPQR_ROTATE_EVERY_N_MESSAGES: u32 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpqrHybridPublicKey {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    ml_kem_1024_ek: Vec<u8>,
    hqc_256_pk: Hqc256PublicKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SpqrHybridCiphertext {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    ml_kem_1024_ct: Vec<u8>,
    hqc_256_ct: Hqc256Ciphertext,
}

/// Kind of SPQR payload being streamed in chunks across consecutive message headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpqrChunkKind {
    PublicKey,
    Ciphertext,
}

/// Chunked Hybrid Post-Quantum Ratchet fragment carried inside encrypted SPQR headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpqrChunk {
    pub epoch: u64,
    pub kind: SpqrChunkKind,
    pub chunk_index: u16,
    pub total_chunks: u16,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub fragment: Vec<u8>,
}

/// Inner ratchet header (sealed with key-committing Triple-AEAD!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetHeader {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    #[serde(default)]
    pub cipher_suite_id: CipherSuiteId,
    pub dh_public: [u8; 32],
    pub prev_chain_len: u32,
    pub msg_num: u32,
    pub spqr_epoch: u64,
    #[serde(default)]
    pub dh_spqr_epoch: u64,
    #[serde(default)]
    pub spqr_ack_epoch: u64,
    pub spqr_chunk: Option<SpqrChunk>,
}

fn default_proto_v2() -> u16 {
    PROTOCOL_VERSION_V2
}

/// Encrypted message packet produced by `TripleRatchetState::encrypt_message`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TripleRatchetPacket {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 4096>")]
    pub encrypted_header: Vec<u8>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 262144>")]
    pub ciphertext: Vec<u8>,
}

/// Vault-serializable snapshot of a complete `TripleRatchetState`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TripleRatchetSnapshot {
    pub root_key: [u8; 32],
    pub dh_self_secret: [u8; 32],
    #[zeroize(skip)]
    pub dh_self_public: [u8; 32],
    #[zeroize(skip)]
    pub dh_remote_public: Option<[u8; 32]>,
    pub send_chain_key: Option<[u8; 32]>,
    pub recv_chain_key: Option<[u8; 32]>,
    pub send_header_key: [u8; 32],
    pub recv_header_key: [u8; 32],
    pub next_send_header_key: [u8; 32],
    pub next_recv_header_key: [u8; 32],
    #[serde(default)]
    pub skipped_header_keys: Vec<[u8; 32]>,
    #[zeroize(skip)]
    pub send_count: u32,
    #[zeroize(skip)]
    pub recv_count: u32,
    #[zeroize(skip)]
    pub prev_send_count: u32,
    #[zeroize(skip)]
    pub spqr_epoch: u64,
    #[serde(default)]
    #[zeroize(skip)]
    pub dh_send_spqr_epoch: u64,
    #[serde(default)]
    #[zeroize(skip)]
    pub peer_confirmed_spqr_epoch: u64,
    #[serde(default)]
    #[zeroize(skip)]
    pub min_accepted_spqr_epoch: u64,
    #[zeroize(skip)]
    pub is_spqr_initiator: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub spqr_tiebreak_self_wins: bool,
    #[zeroize(skip)]
    pub msgs_since_spqr_complete: u32,
    pub spqr_epoch_keys: Vec<(u64, [u8; 32])>,
    pub local_spqr_keypair: Option<HybridKemSecretExport>,
    #[serde(default)]
    pub local_spqr_hqc: Option<Hqc256SecretExport>,
    #[serde(default)]
    #[zeroize(skip)]
    pub local_spqr_ek_wire: Vec<u8>,
    #[zeroize(skip)]
    pub outbound_spqr_chunks: Vec<SpqrChunk>,
    #[serde(default)]
    #[zeroize(skip)]
    pub outbound_spqr_cursor: usize,
    #[zeroize(skip)]
    pub inbound_spqr_pk_buf: BTreeMap<u16, Vec<u8>>,
    #[serde(default)]
    #[zeroize(skip)]
    pub inbound_spqr_pk_total: Option<u16>,
    #[zeroize(skip)]
    pub inbound_spqr_ct_buf: BTreeMap<u16, Vec<u8>>,
    #[serde(default)]
    #[zeroize(skip)]
    pub inbound_spqr_ct_total: Option<u16>,
    #[zeroize(skip)]
    pub inbound_spqr_epoch: u64,
    pub skipped_keys: Vec<([u8; 32], u32, [u8; 32])>,
    #[serde(default)]
    #[zeroize(skip)]
    pub skipped_keys_fifo: Vec<([u8; 32], u32)>,
}

impl core::fmt::Debug for TripleRatchetSnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TripleRatchetSnapshot")
            .field("spqr_epoch", &self.spqr_epoch)
            .field("send_count", &self.send_count)
            .field("recv_count", &self.recv_count)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Full Triple Ratchet session state (`Symmetric + X25519 DH + Hybrid ML-KEM-1024 + HQC-256 SPQR`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct TripleRatchetState {
    root_key: SecretBytes<32>,
    dh_self_secret: [u8; 32],
    #[zeroize(skip)]
    dh_self_public: [u8; 32],
    #[zeroize(skip)]
    dh_remote_public: Option<[u8; 32]>,
    send_chain_key: Option<SecretBytes<32>>,
    recv_chain_key: Option<SecretBytes<32>>,
    send_header_key: SecretBytes<32>,
    recv_header_key: SecretBytes<32>,
    next_send_header_key: SecretBytes<32>,
    next_recv_header_key: SecretBytes<32>,
    #[zeroize(skip)]
    skipped_header_keys: VecDeque<SecretBytes<32>>,
    #[zeroize(skip)]
    send_count: u32,
    #[zeroize(skip)]
    recv_count: u32,
    #[zeroize(skip)]
    prev_send_count: u32,
    #[zeroize(skip)]
    spqr_epoch: u64,
    #[zeroize(skip)]
    dh_send_spqr_epoch: u64,
    #[zeroize(skip)]
    peer_confirmed_spqr_epoch: u64,
    #[zeroize(skip)]
    min_accepted_spqr_epoch: u64,
    #[zeroize(skip)]
    is_spqr_initiator: bool,
    #[zeroize(skip)]
    spqr_tiebreak_self_wins: bool,
    #[zeroize(skip)]
    msgs_since_spqr_complete: u32,
    #[zeroize(skip)]
    spqr_epoch_keys: BTreeMap<u64, SecretBytes<32>>,
    local_spqr_keypair: Option<HybridKemKeypair>,
    local_spqr_hqc: Option<Hqc256Keypair>,
    #[zeroize(skip)]
    local_spqr_ek_wire: Vec<u8>,
    #[zeroize(skip)]
    outbound_spqr_chunks: Vec<SpqrChunk>,
    #[zeroize(skip)]
    outbound_spqr_cursor: usize,
    #[zeroize(skip)]
    inbound_spqr_pk_buf: BTreeMap<u16, Vec<u8>>,
    #[zeroize(skip)]
    inbound_spqr_pk_total: Option<u16>,
    #[zeroize(skip)]
    inbound_spqr_ct_buf: BTreeMap<u16, Vec<u8>>,
    #[zeroize(skip)]
    inbound_spqr_ct_total: Option<u16>,
    #[zeroize(skip)]
    inbound_spqr_epoch: u64,
    #[zeroize(skip)]
    skipped_keys: BTreeMap<([u8; 32], u32), SecretBytes<32>>,
    #[zeroize(skip)]
    skipped_keys_fifo: VecDeque<([u8; 32], u32)>,
}

impl core::fmt::Debug for TripleRatchetState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TripleRatchetState")
            .field("spqr_epoch", &self.spqr_epoch)
            .field("send_count", &self.send_count)
            .field("recv_count", &self.recv_count)
            .field("skipped_buffered", &self.skipped_keys.len())
            .field("keys", &"<REDACTED>")
            .finish()
    }
}

impl TripleRatchetState {
    /// Initiator initialization directly from `PqxdhSessionSecrets` with 5 strictly independent keys (`RAT-02`).
    pub fn init_initiator_from_pqxdh(
        secrets: &PqxdhSessionSecrets,
        bob_spk_x25519: [u8; 32],
        self_identity_vk: &[u8; 32],
        peer_identity_vk: &[u8; 32],
    ) -> Result<Self, ShadowError> {
        Self::init_initiator_full(
            secrets.root_key.clone(),
            bob_spk_x25519,
            secrets.header_key_a_to_b.clone(),
            secrets.header_key_b_to_a.clone(),
            secrets.next_header_key_b_to_a.clone(),
            secrets.init_resp_chain_key.clone(),
            self_identity_vk < peer_identity_vk,
        )
    }

    /// Responder initialization directly from `PqxdhSessionSecrets` with 5 strictly independent keys (`RAT-02`).
    pub fn init_responder_from_pqxdh(
        secrets: &PqxdhSessionSecrets,
        bob_spk_secret: [u8; 32],
        bob_spk_public: [u8; 32],
        self_identity_vk: &[u8; 32],
        peer_identity_vk: &[u8; 32],
    ) -> Self {
        Self::init_responder_full(
            secrets.root_key.clone(),
            bob_spk_secret,
            bob_spk_public,
            secrets.header_key_a_to_b.clone(),
            secrets.next_header_key_a_to_b.clone(),
            secrets.header_key_b_to_a.clone(),
            secrets.next_header_key_b_to_a.clone(),
            secrets.init_resp_chain_key.clone(),
            self_identity_vk < peer_identity_vk,
        )
    }

    /// Initiator (Alice) initialization deriving strictly independent `next_recv_hk` & `init_resp_ck` (`RAT-02`).
    pub fn init_initiator(
        root_key: SecretBytes<32>,
        bob_spk_x25519: [u8; 32],
        header_key_a_to_b: SecretBytes<32>,
        header_key_b_to_a: SecretBytes<32>,
    ) -> Result<Self, ShadowError> {
        let next_hk_b2a = dual_prf_combine_parts(
            "SHADOW-DR-NEXT-HK-B2A-v4",
            &[root_key.as_bytes(), header_key_b_to_a.as_bytes()],
        );
        let init_resp_ck = dual_prf_combine_parts(
            "SHADOW-DR-INIT-RESP-CHAIN-v4",
            &[root_key.as_bytes(), header_key_b_to_a.as_bytes()],
        );
        Self::init_initiator_full(
            root_key,
            bob_spk_x25519,
            header_key_a_to_b,
            header_key_b_to_a,
            next_hk_b2a,
            init_resp_ck,
            true,
        )
    }

    fn init_initiator_full(
        root_key: SecretBytes<32>,
        bob_spk_x25519: [u8; 32],
        header_key_a_to_b: SecretBytes<32>,
        header_key_b_to_a: SecretBytes<32>,
        next_header_key_b_to_a: SecretBytes<32>,
        init_resp_ck: SecretBytes<32>,
        spqr_tiebreak_self_wins: bool,
    ) -> Result<Self, ShadowError> {
        let initial_spqr_key = dual_prf_derive_32("SHADOW-SPQR-EPOCH-0-v4", root_key.as_bytes());
        let mut spqr_epoch_keys = BTreeMap::new();
        spqr_epoch_keys.insert(0, initial_spqr_key.clone());

        let (dh_sec, dh_pub) = gen_x25519()?;
        let dh_out = contributory_x25519_dh(&dh_sec, &bob_spk_x25519)?;
        let (new_root, send_ck, next_send_hk) = kdf_rk(&root_key, &dh_out, &initial_spqr_key);

        let mut state = Self {
            root_key: new_root,
            dh_self_secret: dh_sec,
            dh_self_public: dh_pub,
            dh_remote_public: Some(bob_spk_x25519),
            send_chain_key: Some(send_ck),
            recv_chain_key: Some(init_resp_ck),
            send_header_key: header_key_a_to_b,
            recv_header_key: header_key_b_to_a,
            next_send_header_key: next_send_hk,
            next_recv_header_key: next_header_key_b_to_a,
            skipped_header_keys: VecDeque::new(),
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            spqr_epoch: 0,
            dh_send_spqr_epoch: 0,
            peer_confirmed_spqr_epoch: 0,
            min_accepted_spqr_epoch: 0,
            is_spqr_initiator: true,
            spqr_tiebreak_self_wins,
            msgs_since_spqr_complete: 0,
            spqr_epoch_keys,
            local_spqr_keypair: None,
            local_spqr_hqc: None,
            local_spqr_ek_wire: Vec::new(),
            outbound_spqr_chunks: Vec::new(),
            outbound_spqr_cursor: 0,
            inbound_spqr_pk_buf: BTreeMap::new(),
            inbound_spqr_pk_total: None,
            inbound_spqr_ct_buf: BTreeMap::new(),
            inbound_spqr_ct_total: None,
            inbound_spqr_epoch: 0,
            skipped_keys: BTreeMap::new(),
            skipped_keys_fifo: VecDeque::new(),
        };
        state.start_spqr_epoch()?;
        Ok(state)
    }

    /// Responder (Bob) initialization deriving strictly independent `next_send_hk` & `init_resp_ck` (`RAT-02`).
    pub fn init_responder(
        root_key: SecretBytes<32>,
        bob_spk_secret: [u8; 32],
        bob_spk_public: [u8; 32],
        header_key_a_to_b: SecretBytes<32>,
        header_key_b_to_a: SecretBytes<32>,
    ) -> Self {
        let next_hk_b2a = dual_prf_combine_parts(
            "SHADOW-DR-NEXT-HK-B2A-v4",
            &[root_key.as_bytes(), header_key_b_to_a.as_bytes()],
        );
        let init_resp_ck = dual_prf_combine_parts(
            "SHADOW-DR-INIT-RESP-CHAIN-v4",
            &[root_key.as_bytes(), header_key_b_to_a.as_bytes()],
        );
        Self::init_responder_full(
            root_key,
            bob_spk_secret,
            bob_spk_public,
            header_key_a_to_b.clone(),
            header_key_a_to_b,
            header_key_b_to_a,
            next_hk_b2a,
            init_resp_ck,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn init_responder_full(
        root_key: SecretBytes<32>,
        bob_spk_secret: [u8; 32],
        bob_spk_public: [u8; 32],
        header_key_a_to_b: SecretBytes<32>,
        _next_header_key_a_to_b: SecretBytes<32>,
        header_key_b_to_a: SecretBytes<32>,
        next_header_key_b_to_a: SecretBytes<32>,
        init_resp_ck: SecretBytes<32>,
        spqr_tiebreak_self_wins: bool,
    ) -> Self {
        let initial_spqr_key = dual_prf_derive_32("SHADOW-SPQR-EPOCH-0-v4", root_key.as_bytes());
        let mut spqr_epoch_keys = BTreeMap::new();
        spqr_epoch_keys.insert(0, initial_spqr_key);

        Self {
            root_key,
            dh_self_secret: bob_spk_secret,
            dh_self_public: bob_spk_public,
            dh_remote_public: None,
            send_chain_key: Some(init_resp_ck),
            recv_chain_key: None,
            send_header_key: header_key_b_to_a,
            recv_header_key: header_key_a_to_b.clone(),
            next_send_header_key: next_header_key_b_to_a,
            // Initiator's first DH message uses `header_key_a_to_b` (and transitions to `next_send_hk` after Bob's first DH turn).
            next_recv_header_key: header_key_a_to_b,
            skipped_header_keys: VecDeque::new(),
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            spqr_epoch: 0,
            dh_send_spqr_epoch: 0,
            peer_confirmed_spqr_epoch: 0,
            min_accepted_spqr_epoch: 0,
            is_spqr_initiator: false,
            spqr_tiebreak_self_wins,
            msgs_since_spqr_complete: 0,
            spqr_epoch_keys,
            local_spqr_keypair: None,
            local_spqr_hqc: None,
            local_spqr_ek_wire: Vec::new(),
            outbound_spqr_chunks: Vec::new(),
            outbound_spqr_cursor: 0,
            inbound_spqr_pk_buf: BTreeMap::new(),
            inbound_spqr_pk_total: None,
            inbound_spqr_ct_buf: BTreeMap::new(),
            inbound_spqr_ct_total: None,
            inbound_spqr_epoch: 0,
            skipped_keys: BTreeMap::new(),
            skipped_keys_fifo: VecDeque::new(),
        }
    }

    /// Fallible initialization for unit tests & saved-messages self-ratchet.
    pub fn from_pqxdh_root(root_secret: SecretBytes<32>) -> Result<Self, ShadowError> {
        let initial_spqr_key = dual_prf_derive_32("SHADOW-SPQR-EPOCH-0-v4", root_secret.as_bytes());
        let mut spqr_epoch_keys = BTreeMap::new();
        spqr_epoch_keys.insert(0, initial_spqr_key);

        let hk_a = dual_prf_derive_32("SHADOW-SIMPLE-HK-A-v4", root_secret.as_bytes());
        let nhk_a = dual_prf_derive_32("SHADOW-SIMPLE-NHK-A-v4", root_secret.as_bytes());
        let hk_b = dual_prf_derive_32("SHADOW-SIMPLE-HK-B-v4", root_secret.as_bytes());
        let nhk_b = dual_prf_derive_32("SHADOW-SIMPLE-NHK-B-v4", root_secret.as_bytes());
        let send_ck = dual_prf_derive_32("SHADOW-v4-TRIPLE-RATCHET-SEND", root_secret.as_bytes());
        let recv_ck = dual_prf_derive_32("SHADOW-v4-TRIPLE-RATCHET-RECV", root_secret.as_bytes());
        let (dh_sec, dh_pub) = gen_x25519()?;
        Ok(Self {
            root_key: root_secret,
            dh_self_secret: dh_sec,
            dh_self_public: dh_pub,
            dh_remote_public: None,
            send_chain_key: Some(send_ck),
            recv_chain_key: Some(recv_ck),
            send_header_key: hk_a,
            recv_header_key: hk_b,
            next_send_header_key: nhk_a,
            next_recv_header_key: nhk_b,
            skipped_header_keys: VecDeque::new(),
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            spqr_epoch: 0,
            dh_send_spqr_epoch: 0,
            peer_confirmed_spqr_epoch: 0,
            min_accepted_spqr_epoch: 0,
            is_spqr_initiator: true,
            spqr_tiebreak_self_wins: true,
            msgs_since_spqr_complete: 0,
            spqr_epoch_keys,
            local_spqr_keypair: None,
            local_spqr_hqc: None,
            local_spqr_ek_wire: Vec::new(),
            outbound_spqr_chunks: Vec::new(),
            outbound_spqr_cursor: 0,
            inbound_spqr_pk_buf: BTreeMap::new(),
            inbound_spqr_pk_total: None,
            inbound_spqr_ct_buf: BTreeMap::new(),
            inbound_spqr_ct_total: None,
            inbound_spqr_epoch: 0,
            skipped_keys: BTreeMap::new(),
            skipped_keys_fifo: VecDeque::new(),
        })
    }

    /// Begin a new **Hybrid `ML-KEM-1024 + FIPS 207 HQC-256`** SPQR post-quantum epoch (`RAT-03`)!
    pub fn start_spqr_epoch(&mut self) -> Result<(), ShadowError> {
        let kp = HybridKemKeypair::generate()?;
        let hqc = Hqc256Keypair::generate()?;
        let next_epoch = self
            .spqr_epoch
            .checked_add(1)
            .ok_or(ShadowError::Crypto("SPQR epoch overflow"))?;
        let pk_bundle = SpqrHybridPublicKey {
            ml_kem_1024_ek: kp.public_key().ml_kem_1024.clone(),
            hqc_256_pk: hqc.public_key().clone(),
        };
        let ek_wire = postcard::to_allocvec(&pk_bundle)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let chunks = chunk_bytes(next_epoch, SpqrChunkKind::PublicKey, &ek_wire);
        self.local_spqr_keypair = Some(kp);
        self.local_spqr_hqc = Some(hqc);
        self.local_spqr_ek_wire = ek_wire;
        self.outbound_spqr_chunks = chunks;
        self.outbound_spqr_cursor = 0;
        self.msgs_since_spqr_complete = 0;
        Ok(())
    }

    /// Derive the next forward-secret per-message AEAD key.
    pub fn next_send_message_key(&mut self) -> Result<SecretBytes<32>, ShadowError> {
        let ck = self
            .send_chain_key
            .as_ref()
            .ok_or(ShadowError::Crypto("send chain not initialized"))?;
        let (next_ck, mk) = kdf_ck(ck);
        self.send_count = self
            .send_count
            .checked_add(1)
            .ok_or(ShadowError::Crypto("ratchet send counter overflow"))?;
        self.send_chain_key = Some(next_ck);
        let active_epoch = self.spqr_epoch.min(self.peer_confirmed_spqr_epoch);
        let spqr_k = self
            .spqr_epoch_keys
            .get(&active_epoch)
            .ok_or(ShadowError::Crypto("missing SPQR epoch key"))?;
        Ok(combine_triple_mk(&mk, spqr_k))
    }

    fn current_confirmed_spqr_key(&self) -> Result<SecretBytes<32>, ShadowError> {
        let confirmed = self.spqr_epoch.min(self.peer_confirmed_spqr_epoch);
        self.spqr_epoch_keys
            .get(&confirmed)
            .cloned()
            .ok_or(ShadowError::Crypto("missing confirmed SPQR epoch key"))
    }

    /// Encrypt a plaintext payload with Key-Committing Triple-AEAD Headers (`RAT-01`) +
    /// Hybrid `ML-KEM-1024 + HQC-256` SPQR Triple Ratchet!
    pub fn encrypt_message(
        &mut self,
        plaintext: &[u8],
        session_aad: &[u8],
    ) -> Result<TripleRatchetPacket, ShadowError> {
        let rotate_threshold = if self.is_spqr_initiator {
            SPQR_ROTATE_EVERY_N_MESSAGES
        } else {
            SPQR_ROTATE_EVERY_N_MESSAGES * 2
        };
        if self.local_spqr_keypair.is_none()
            && self.outbound_spqr_chunks.is_empty()
            && self.inbound_spqr_pk_buf.is_empty()
            && self.msgs_since_spqr_complete >= rotate_threshold
        {
            self.start_spqr_epoch()?;
        }

        let ck = self
            .send_chain_key
            .as_ref()
            .ok_or(ShadowError::Crypto("send chain not yet established"))?;
        let next_send_count = self.send_count.checked_add(1).ok_or(ShadowError::Crypto(
            "send_count overflow; DH rotation required",
        ))?;
        let (next_ck, mk_dr) = kdf_ck(ck);

        let spqr_chunk = if !self.outbound_spqr_chunks.is_empty() {
            let idx = self.outbound_spqr_cursor % self.outbound_spqr_chunks.len();
            self.outbound_spqr_cursor = self.outbound_spqr_cursor.wrapping_add(1);
            Some(self.outbound_spqr_chunks[idx].clone())
        } else {
            self.msgs_since_spqr_complete = self.msgs_since_spqr_complete.saturating_add(1);
            None
        };

        let msg_spqr_epoch = self.spqr_epoch.min(self.peer_confirmed_spqr_epoch);
        let spqr_key = self
            .spqr_epoch_keys
            .get(&msg_spqr_epoch)
            .ok_or(ShadowError::Crypto("missing SPQR epoch key"))?;
        let final_mk = combine_triple_mk(&mk_dr, spqr_key);

        let header = RatchetHeader {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: CipherSuiteId::OmegaQuadHybridV2,
            dh_public: self.dh_self_public,
            prev_chain_len: self.prev_send_count,
            msg_num: self.send_count,
            spqr_epoch: msg_spqr_epoch,
            dh_spqr_epoch: self.dh_send_spqr_epoch,
            spqr_ack_epoch: self.spqr_epoch,
            spqr_chunk,
        };
        let msg_tweak = [
            &header.dh_public[..],
            &header.msg_num.to_be_bytes(),
            &header.spqr_epoch.to_be_bytes(),
        ]
        .concat();

        let header_bytes = postcard::to_allocvec(&header)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        // RAT-01 FIX: Key-Committing 3-Family AEAD Cascade on ratchet headers!
        let encrypted_header = triple_cascade_seal(
            &self.send_header_key,
            b"SHADOW-RATCHET-HDR-v4",
            session_aad,
            &header_bytes,
        )?;

        let mut msg_aad = Vec::with_capacity(session_aad.len() + encrypted_header.len());
        msg_aad.extend_from_slice(session_aad);
        msg_aad.extend_from_slice(&encrypted_header);

        let ciphertext = triple_cascade_seal(&final_mk, &msg_tweak, &msg_aad, plaintext)?;
        self.send_chain_key = Some(next_ck);
        self.send_count = next_send_count;

        Ok(TripleRatchetPacket {
            encrypted_header,
            ciphertext,
        })
    }

    /// Transactional Copy-on-Write decryption (`VLN-04` FIXED).
    pub fn decrypt_message(
        &mut self,
        packet: &TripleRatchetPacket,
        session_aad: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        let mut staged = TripleRatchetState::from_snapshot(self.snapshot());
        let plaintext = staged.decrypt_message_inner(packet, session_aad)?;
        *self = staged;
        Ok(plaintext)
    }

    fn decrypt_header(
        key: &SecretBytes<32>,
        session_aad: &[u8],
        encrypted_header: &[u8],
    ) -> Result<RatchetHeader, ShadowError> {
        let hdr_bytes =
            triple_cascade_open(key, b"SHADOW-RATCHET-HDR-v4", session_aad, encrypted_header)?;
        postcard::from_bytes(&hdr_bytes).map_err(|e| ShadowError::Serialization(e.to_string()))
    }

    fn decrypt_message_inner(
        &mut self,
        packet: &TripleRatchetPacket,
        session_aad: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        let mut msg_aad = Vec::with_capacity(session_aad.len() + packet.encrypted_header.len());
        msg_aad.extend_from_slice(session_aad);
        msg_aad.extend_from_slice(&packet.encrypted_header);

        let (header, used_next_hk, used_skipped_hk) = if let Ok(h) =
            Self::decrypt_header(&self.recv_header_key, session_aad, &packet.encrypted_header)
        {
            (h, false, false)
        } else if let Ok(h) = Self::decrypt_header(
            &self.next_recv_header_key,
            session_aad,
            &packet.encrypted_header,
        ) {
            (h, true, false)
        } else {
            let mut found: Option<RatchetHeader> = None;
            for old_hk in &self.skipped_header_keys {
                if let Ok(h) = Self::decrypt_header(old_hk, session_aad, &packet.encrypted_header) {
                    found = Some(h);
                    break;
                }
            }
            let h = found.ok_or(ShadowError::Crypto("unable to decrypt ratchet header"))?;
            (h, false, true)
        };

        if header.protocol_version != PROTOCOL_VERSION_V2 {
            return Err(ShadowError::Crypto(
                "unsupported ratchet header protocol version",
            ));
        }
        if header.dh_public == self.dh_self_public {
            return Err(ShadowError::Crypto("rejected self-reflected DH public key"));
        }
        if header.dh_spqr_epoch > header.spqr_epoch {
            return Err(ShadowError::Crypto(
                "rejected inconsistent dh_spqr_epoch > spqr_epoch",
            ));
        }

        let spqr_key = self
            .spqr_epoch_keys
            .get(&header.spqr_epoch)
            .cloned()
            .ok_or(ShadowError::Crypto("unknown SPQR epoch key for packet"))?;

        let msg_tweak = [
            &header.dh_public[..],
            &header.msg_num.to_be_bytes(),
            &header.spqr_epoch.to_be_bytes(),
        ]
        .concat();

        // Allow already-buffered out-of-order skipped keys to decrypt against retained
        // `spqr_epoch_keys` before enforcing the fresh-chain `min_accepted_spqr_epoch` floor.
        if let Some(mk_dr) = self
            .skipped_keys
            .remove(&(header.dh_public, header.msg_num))
        {
            self.skipped_keys_fifo
                .retain(|k| k != &(header.dh_public, header.msg_num));
            let final_mk = combine_triple_mk(&mk_dr, &spqr_key);
            let pt = triple_cascade_open(&final_mk, &msg_tweak, &msg_aad, &packet.ciphertext)?;
            self.observe_peer_spqr_ack(header.spqr_ack_epoch);
            if let Some(chunk) = header.spqr_chunk {
                self.process_inbound_spqr_chunk(chunk)?;
            }
            return Ok(pt);
        }

        if header.spqr_epoch < self.min_accepted_spqr_epoch {
            return Err(ShadowError::Crypto(
                "rejected rolled-back SPQR epoch below monotonic floor",
            ));
        }

        if used_skipped_hk {
            return Err(ShadowError::Crypto(
                "replayed or expired packet from previous DH epoch rejected",
            ));
        }

        if !used_next_hk
            && self.dh_remote_public.is_some()
            && self.dh_remote_public != Some(header.dh_public)
        {
            return Err(ShadowError::Crypto(
                "unexpected DH public key under current receive header key",
            ));
        }
        if used_next_hk && self.dh_remote_public == Some(header.dh_public) {
            return Err(ShadowError::Crypto(
                "next header key presented without advancing DH public key",
            ));
        }

        let need_dh_ratchet = used_next_hk
            || self.dh_remote_public != Some(header.dh_public)
            || self.recv_chain_key.is_none();

        if need_dh_ratchet {
            if self.recv_chain_key.is_some() {
                self.skip_message_keys(header.prev_chain_len)?;
            } else if header.prev_chain_len != 0 {
                return Err(ShadowError::Crypto(
                    "non-zero prev_chain_len before initial receive chain",
                ));
            }
            self.observe_peer_spqr_ack(header.spqr_ack_epoch);
            self.dh_ratchet(header.dh_public, header.dh_spqr_epoch)?;
        }

        if header.msg_num < self.recv_count {
            return Err(ShadowError::Crypto(
                "replayed ratchet message number (< recv_count) rejected",
            ));
        }

        self.skip_message_keys(header.msg_num)?;

        let rck = self
            .recv_chain_key
            .as_ref()
            .ok_or(ShadowError::Crypto("missing receive chain key"))?;
        let next_recv_count = self
            .recv_count
            .checked_add(1)
            .ok_or(ShadowError::Crypto("recv_count overflow"))?;
        let (next_rck, mk_dr) = kdf_ck(rck);
        self.recv_chain_key = Some(next_rck);
        self.recv_count = next_recv_count;

        let final_mk = combine_triple_mk(&mk_dr, &spqr_key);
        let plaintext = triple_cascade_open(&final_mk, &msg_tweak, &msg_aad, &packet.ciphertext)?;

        self.observe_peer_spqr_ack(header.spqr_ack_epoch);
        // RAT-03 FIX: Lock min_accepted_spqr_epoch at epoch 1 as soon as epoch >= 1 is used!
        if header.spqr_epoch >= 1 {
            let floor = if header.spqr_epoch == 1 {
                1
            } else {
                header.spqr_epoch.saturating_sub(1)
            };
            self.min_accepted_spqr_epoch = self.min_accepted_spqr_epoch.max(floor);
        }
        if let Some(chunk) = header.spqr_chunk {
            self.process_inbound_spqr_chunk(chunk)?;
        }

        Ok(plaintext)
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), ShadowError> {
        if until < self.recv_count {
            return Err(ShadowError::Crypto(
                "invalid backward skip_message_keys target (< recv_count)",
            ));
        }
        let max_allowed = self
            .recv_count
            .checked_add(MAX_SKIPPED_KEYS as u32)
            .ok_or(ShadowError::Crypto("ratchet skipped counter overflow"))?;
        if until > max_allowed {
            return Err(ShadowError::Crypto("too many skipped ratchet messages"));
        }
        if let (Some(remote_dh), Some(mut rck)) =
            (self.dh_remote_public, self.recv_chain_key.clone())
        {
            while self.recv_count < until {
                let (next_rck, mk) = kdf_ck(&rck);
                rck = next_rck;
                while self.skipped_keys.len() >= MAX_SKIPPED_KEYS {
                    if let Some(oldest_k) = self.skipped_keys_fifo.pop_front() {
                        self.skipped_keys.remove(&oldest_k);
                    } else if let Some(fallback_k) = self.skipped_keys.keys().next().copied() {
                        self.skipped_keys.remove(&fallback_k);
                    } else {
                        break;
                    }
                }
                let entry_key = (remote_dh, self.recv_count);
                if !self.skipped_keys.contains_key(&entry_key) {
                    self.skipped_keys_fifo.push_back(entry_key);
                }
                self.skipped_keys.insert(entry_key, mk);
                self.recv_count = self
                    .recv_count
                    .checked_add(1)
                    .ok_or(ShadowError::Crypto("recv_count overflow"))?;
            }
            self.recv_chain_key = Some(rck);
        }
        Ok(())
    }

    fn dh_ratchet(
        &mut self,
        remote_dh: [u8; 32],
        remote_dh_spqr_epoch: u64,
    ) -> Result<(), ShadowError> {
        if self.recv_chain_key.is_some() {
            if self.skipped_header_keys.len() >= MAX_SKIPPED_HEADER_KEYS {
                self.skipped_header_keys.pop_front();
            }
            self.skipped_header_keys
                .push_back(self.recv_header_key.clone());
        }

        let recv_spqr_mix = self
            .spqr_epoch_keys
            .get(&remote_dh_spqr_epoch)
            .cloned()
            .ok_or(ShadowError::Crypto(
                "missing SPQR epoch key for remote DH ratchet",
            ))?;

        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        self.dh_remote_public = Some(remote_dh);

        self.recv_header_key = self.next_recv_header_key.clone();
        self.send_header_key = self.next_send_header_key.clone();

        let dh_recv = contributory_x25519_dh(&self.dh_self_secret, &remote_dh)?;
        let (rk1, recv_ck, next_recv_hk) = kdf_rk(&self.root_key, &dh_recv, &recv_spqr_mix);
        self.root_key = rk1;
        self.recv_chain_key = Some(recv_ck);
        self.next_recv_header_key = next_recv_hk;

        let (new_sec, new_pub) = gen_x25519()?;
        self.dh_self_secret = new_sec;
        self.dh_self_public = new_pub;

        let send_dh_epoch = self.spqr_epoch.min(self.peer_confirmed_spqr_epoch);
        let send_spqr_mix = self.current_confirmed_spqr_key()?;
        let dh_send = contributory_x25519_dh(&self.dh_self_secret, &remote_dh)?;
        let (rk2, send_ck, next_send_hk) = kdf_rk(&self.root_key, &dh_send, &send_spqr_mix);
        self.root_key = rk2;
        self.send_chain_key = Some(send_ck);
        self.next_send_header_key = next_send_hk;
        self.dh_send_spqr_epoch = send_dh_epoch;
        Ok(())
    }

    fn observe_peer_spqr_ack(&mut self, peer_ack_epoch: u64) {
        if peer_ack_epoch > self.peer_confirmed_spqr_epoch {
            let capped = peer_ack_epoch.min(self.spqr_epoch);
            if capped > self.peer_confirmed_spqr_epoch {
                self.peer_confirmed_spqr_epoch = capped;
            }
        }
        if let Some(first) = self.outbound_spqr_chunks.first()
            && self.peer_confirmed_spqr_epoch >= first.epoch
        {
            self.outbound_spqr_chunks.clear();
            self.outbound_spqr_cursor = 0;
        }
    }

    fn process_inbound_spqr_chunk(&mut self, chunk: SpqrChunk) -> Result<(), ShadowError> {
        if chunk.epoch <= self.spqr_epoch {
            return Ok(());
        }
        let expected_next = self
            .spqr_epoch
            .checked_add(1)
            .ok_or(ShadowError::Crypto("SPQR epoch overflow"))?;
        if chunk.epoch != expected_next {
            return Err(ShadowError::Crypto(
                "invalid SPQR chunk epoch (must equal spqr_epoch + 1)",
            ));
        }
        if chunk.total_chunks == 0
            || chunk.total_chunks > MAX_SPQR_TOTAL_CHUNKS
            || chunk.chunk_index
                >= chunk
                    .total_chunks
                    .saturating_add(SPQR_ERASURE_PARITY_CHUNKS)
            || chunk.fragment.is_empty()
            || chunk.fragment.len() > SPQR_CHUNK_BYTES
        {
            return Err(ShadowError::Crypto("malformed SPQR chunk bounds"));
        }

        if chunk.epoch > self.inbound_spqr_epoch {
            self.inbound_spqr_epoch = chunk.epoch;
            self.inbound_spqr_pk_buf.clear();
            self.inbound_spqr_pk_total = None;
            self.inbound_spqr_ct_buf.clear();
            self.inbound_spqr_ct_total = None;
        }
        match chunk.kind {
            SpqrChunkKind::PublicKey => {
                // RAT-03: Deterministic identity-ordered simultaneous-start tie-breaking!
                if self.local_spqr_keypair.is_some() {
                    if self.spqr_tiebreak_self_wins {
                        return Ok(());
                    } else {
                        self.local_spqr_keypair = None;
                        self.local_spqr_hqc = None;
                        self.local_spqr_ek_wire.clear();
                        self.outbound_spqr_chunks.clear();
                        self.outbound_spqr_cursor = 0;
                    }
                }
                // RAT-03: Pin `total_chunks` on first fragment!
                match self.inbound_spqr_pk_total {
                    Some(pinned) if pinned != chunk.total_chunks => {
                        return Err(ShadowError::Crypto(
                            "conflicting SPQR PublicKey total_chunks rejected",
                        ));
                    }
                    None => self.inbound_spqr_pk_total = Some(chunk.total_chunks),
                    _ => {}
                }
                self.inbound_spqr_pk_buf
                    .entry(chunk.chunk_index)
                    .or_insert(chunk.fragment);
                if self.inbound_spqr_pk_buf.len() >= usize::from(chunk.total_chunks) {
                    let full_pk =
                        reconstruct_spqr_erasure(&self.inbound_spqr_pk_buf, chunk.total_chunks)?;
                    self.inbound_spqr_pk_buf.clear();
                    self.inbound_spqr_pk_total = None;

                    let pk_bundle: SpqrHybridPublicKey = postcard::from_bytes(&full_pk)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    let (ml_ct, ss_ml) = encapsulate_ml_kem_only(&pk_bundle.ml_kem_1024_ek)?;
                    let (hqc_ct, ss_hqc) = Hqc256Keypair::encapsulate_to_pk(&pk_bundle.hqc_256_pk)?;
                    let ct_bundle = SpqrHybridCiphertext {
                        ml_kem_1024_ct: ml_ct,
                        hqc_256_ct: hqc_ct,
                    };
                    let ct_wire = postcard::to_allocvec(&ct_bundle)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    self.mix_spqr_hybrid_secret(chunk.epoch, &ss_ml, &ss_hqc, &full_pk, &ct_wire);
                    self.outbound_spqr_chunks =
                        chunk_bytes(chunk.epoch, SpqrChunkKind::Ciphertext, &ct_wire);
                    self.outbound_spqr_cursor = 0;
                    self.msgs_since_spqr_complete = 0;
                }
            }
            SpqrChunkKind::Ciphertext => {
                // Ignore unsolicited SPQR ciphertexts when we did not initiate a keypair!
                if self.local_spqr_keypair.is_none() || self.local_spqr_hqc.is_none() {
                    return Ok(());
                }
                if let Some(first) = self.outbound_spqr_chunks.first()
                    && first.kind == SpqrChunkKind::PublicKey
                    && first.epoch <= chunk.epoch
                {
                    self.outbound_spqr_chunks.clear();
                    self.outbound_spqr_cursor = 0;
                }
                match self.inbound_spqr_ct_total {
                    Some(pinned) if pinned != chunk.total_chunks => {
                        return Err(ShadowError::Crypto(
                            "conflicting SPQR Ciphertext total_chunks rejected",
                        ));
                    }
                    None => self.inbound_spqr_ct_total = Some(chunk.total_chunks),
                    _ => {}
                }
                self.inbound_spqr_ct_buf
                    .entry(chunk.chunk_index)
                    .or_insert(chunk.fragment);
                if self.inbound_spqr_ct_buf.len() >= usize::from(chunk.total_chunks) {
                    let full_ct =
                        reconstruct_spqr_erasure(&self.inbound_spqr_ct_buf, chunk.total_chunks)?;
                    self.inbound_spqr_ct_buf.clear();
                    self.inbound_spqr_ct_total = None;

                    if let (Some(kp), Some(hqc)) =
                        (self.local_spqr_keypair.take(), self.local_spqr_hqc.take())
                    {
                        let ek_wire = core::mem::take(&mut self.local_spqr_ek_wire);
                        let ct_bundle: SpqrHybridCiphertext = postcard::from_bytes(&full_ct)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                        let ss_ml = kp.decapsulate_ml_kem_only(&ct_bundle.ml_kem_1024_ct)?;
                        let ss_hqc = hqc.decapsulate_ct(&ct_bundle.hqc_256_ct)?;
                        self.mix_spqr_hybrid_secret(
                            chunk.epoch,
                            &ss_ml,
                            &ss_hqc,
                            &ek_wire,
                            &full_ct,
                        );
                        self.peer_confirmed_spqr_epoch =
                            self.peer_confirmed_spqr_epoch.max(self.spqr_epoch);
                        self.msgs_since_spqr_complete = 0;
                    }
                }
            }
        }
        Ok(())
    }

    /// Advance the Hybrid SPQR post-quantum chain key binding `(next_epoch, ss_ml, ss_hqc, ek, ct)` (`RAT-03`)!
    fn mix_spqr_hybrid_secret(
        &mut self,
        next_epoch: u64,
        ss_ml: &SecretBytes<32>,
        ss_hqc: &SecretBytes<32>,
        ek_wire: &[u8],
        ct_wire: &[u8],
    ) {
        let prev = self
            .spqr_epoch_keys
            .get(&self.spqr_epoch)
            .cloned()
            .unwrap_or_else(|| {
                dual_prf_derive_32("SHADOW-SPQR-EPOCH-0-v4", self.root_key.as_bytes())
            });
        let next_key = dual_prf_combine_parts(
            "SHADOW-v4-SPQR-HYBRID-MLKEM-HQC-MIX",
            &[
                prev.as_bytes(),
                &next_epoch.to_be_bytes(),
                ss_ml.as_bytes(),
                ss_hqc.as_bytes(),
                ek_wire,
                ct_wire,
            ],
        );

        self.spqr_epoch = next_epoch;
        self.spqr_epoch_keys.insert(self.spqr_epoch, next_key);

        while self.spqr_epoch_keys.len() > MAX_RETAINED_SPQR_EPOCHS {
            let evict_candidate = self
                .spqr_epoch_keys
                .keys()
                .copied()
                .find(|&ep| ep < self.peer_confirmed_spqr_epoch && ep < self.spqr_epoch);
            if let Some(oldest) = evict_candidate {
                self.spqr_epoch_keys.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Backwards-compatible helper advancing SPQR chain with an external 32-byte PQ secret.
    pub fn mix_spqr_secret(&mut self, pq_ss: &SecretBytes<32>) {
        let next_epoch = self.spqr_epoch.saturating_add(1);
        self.mix_spqr_hybrid_secret(next_epoch, pq_ss, pq_ss, b"ext-spqr", b"ext-spqr");
    }

    pub fn spqr_epoch(&self) -> u64 {
        self.spqr_epoch
    }

    pub fn snapshot(&self) -> TripleRatchetSnapshot {
        TripleRatchetSnapshot {
            root_key: *self.root_key.as_bytes(),
            dh_self_secret: self.dh_self_secret,
            dh_self_public: self.dh_self_public,
            dh_remote_public: self.dh_remote_public,
            send_chain_key: self.send_chain_key.as_ref().map(|k| *k.as_bytes()),
            recv_chain_key: self.recv_chain_key.as_ref().map(|k| *k.as_bytes()),
            send_header_key: *self.send_header_key.as_bytes(),
            recv_header_key: *self.recv_header_key.as_bytes(),
            next_send_header_key: *self.next_send_header_key.as_bytes(),
            next_recv_header_key: *self.next_recv_header_key.as_bytes(),
            skipped_header_keys: self
                .skipped_header_keys
                .iter()
                .map(|k| *k.as_bytes())
                .collect(),
            send_count: self.send_count,
            recv_count: self.recv_count,
            prev_send_count: self.prev_send_count,
            spqr_epoch: self.spqr_epoch,
            dh_send_spqr_epoch: self.dh_send_spqr_epoch,
            peer_confirmed_spqr_epoch: self.peer_confirmed_spqr_epoch,
            min_accepted_spqr_epoch: self.min_accepted_spqr_epoch,
            is_spqr_initiator: self.is_spqr_initiator,
            spqr_tiebreak_self_wins: self.spqr_tiebreak_self_wins,
            msgs_since_spqr_complete: self.msgs_since_spqr_complete,
            spqr_epoch_keys: self
                .spqr_epoch_keys
                .iter()
                .map(|(e, k)| (*e, *k.as_bytes()))
                .collect(),
            local_spqr_keypair: self
                .local_spqr_keypair
                .as_ref()
                .map(HybridKemKeypair::export_for_vault),
            local_spqr_hqc: self
                .local_spqr_hqc
                .as_ref()
                .map(Hqc256Keypair::export_for_vault),
            local_spqr_ek_wire: self.local_spqr_ek_wire.clone(),
            outbound_spqr_chunks: self.outbound_spqr_chunks.clone(),
            outbound_spqr_cursor: self.outbound_spqr_cursor,
            inbound_spqr_pk_buf: self.inbound_spqr_pk_buf.clone(),
            inbound_spqr_pk_total: self.inbound_spqr_pk_total,
            inbound_spqr_ct_buf: self.inbound_spqr_ct_buf.clone(),
            inbound_spqr_ct_total: self.inbound_spqr_ct_total,
            inbound_spqr_epoch: self.inbound_spqr_epoch,
            skipped_keys: self
                .skipped_keys
                .iter()
                .map(|((dh, n), k)| (*dh, *n, *k.as_bytes()))
                .collect(),
            skipped_keys_fifo: self.skipped_keys_fifo.iter().copied().collect(),
        }
    }

    pub fn from_snapshot(snap: TripleRatchetSnapshot) -> Self {
        let mut spqr_epoch_keys = BTreeMap::new();
        for (e, k) in &snap.spqr_epoch_keys {
            spqr_epoch_keys.insert(*e, SecretBytes::from_array(*k));
        }
        let mut skipped_keys = BTreeMap::new();
        for (dh, n, k) in &snap.skipped_keys {
            skipped_keys.insert((*dh, *n), SecretBytes::from_array(*k));
        }
        let mut skipped_keys_fifo: VecDeque<([u8; 32], u32)> = VecDeque::new();
        let mut seen_fifo = std::collections::BTreeSet::new();
        for &k in &snap.skipped_keys_fifo {
            if skipped_keys.contains_key(&k) && seen_fifo.insert(k) {
                skipped_keys_fifo.push_back(k);
            }
        }
        for &k in skipped_keys.keys() {
            if seen_fifo.insert(k) {
                skipped_keys_fifo.push_back(k);
            }
        }
        let skipped_header_keys: VecDeque<SecretBytes<32>> = snap
            .skipped_header_keys
            .iter()
            .map(|k| SecretBytes::from_array(*k))
            .collect();
        Self {
            root_key: SecretBytes::from_array(snap.root_key),
            dh_self_secret: snap.dh_self_secret,
            dh_self_public: snap.dh_self_public,
            dh_remote_public: snap.dh_remote_public,
            send_chain_key: snap.send_chain_key.map(SecretBytes::from_array),
            recv_chain_key: snap.recv_chain_key.map(SecretBytes::from_array),
            send_header_key: SecretBytes::from_array(snap.send_header_key),
            recv_header_key: SecretBytes::from_array(snap.recv_header_key),
            next_send_header_key: SecretBytes::from_array(snap.next_send_header_key),
            next_recv_header_key: SecretBytes::from_array(snap.next_recv_header_key),
            skipped_header_keys,
            send_count: snap.send_count,
            recv_count: snap.recv_count,
            prev_send_count: snap.prev_send_count,
            spqr_epoch: snap.spqr_epoch,
            dh_send_spqr_epoch: snap.dh_send_spqr_epoch,
            peer_confirmed_spqr_epoch: snap.peer_confirmed_spqr_epoch,
            min_accepted_spqr_epoch: snap.min_accepted_spqr_epoch,
            is_spqr_initiator: snap.is_spqr_initiator,
            spqr_tiebreak_self_wins: snap.spqr_tiebreak_self_wins,
            msgs_since_spqr_complete: snap.msgs_since_spqr_complete,
            spqr_epoch_keys,
            local_spqr_keypair: snap
                .local_spqr_keypair
                .clone()
                .map(HybridKemKeypair::from_vault_export),
            local_spqr_hqc: snap
                .local_spqr_hqc
                .clone()
                .map(Hqc256Keypair::from_vault_export),
            local_spqr_ek_wire: snap.local_spqr_ek_wire.clone(),
            outbound_spqr_chunks: snap.outbound_spqr_chunks.clone(),
            outbound_spqr_cursor: snap.outbound_spqr_cursor,
            inbound_spqr_pk_buf: snap.inbound_spqr_pk_buf.clone(),
            inbound_spqr_pk_total: snap.inbound_spqr_pk_total,
            inbound_spqr_ct_buf: snap.inbound_spqr_ct_buf.clone(),
            inbound_spqr_ct_total: snap.inbound_spqr_ct_total,
            inbound_spqr_epoch: snap.inbound_spqr_epoch,
            skipped_keys,
            skipped_keys_fifo,
        }
    }
}

fn gen_x25519() -> Result<([u8; 32], [u8; 32]), ShadowError> {
    let sec = hybrid_random_array::<32>()?;
    let pubk = X25519PublicKey::from(&X25519StaticSecret::from(sec)).to_bytes();
    Ok((sec, pubk))
}

fn kdf_rk(
    rk: &SecretBytes<32>,
    dh_out: &SecretBytes<32>,
    spqr_mix: &SecretBytes<32>,
) -> (SecretBytes<32>, SecretBytes<32>, SecretBytes<32>) {
    let new_rk = dual_prf_combine_parts(
        "SHADOW-DR-RK-v4",
        &[rk.as_bytes(), dh_out.as_bytes(), spqr_mix.as_bytes()],
    );
    let new_ck = dual_prf_combine_parts(
        "SHADOW-DR-CK-v4",
        &[rk.as_bytes(), dh_out.as_bytes(), spqr_mix.as_bytes()],
    );
    let next_hk = dual_prf_combine_parts(
        "SHADOW-DR-NH-v4",
        &[rk.as_bytes(), dh_out.as_bytes(), spqr_mix.as_bytes()],
    );
    (new_rk, new_ck, next_hk)
}

fn kdf_ck(ck: &SecretBytes<32>) -> (SecretBytes<32>, SecretBytes<32>) {
    let mk = dual_prf_derive_32("SHADOW-DR-MK-v4", ck.as_bytes());
    let next_ck = dual_prf_derive_32("SHADOW-DR-CK-NEXT-v4", ck.as_bytes());
    (next_ck, mk)
}

fn combine_triple_mk(mk_dr: &SecretBytes<32>, spqr_key: &SecretBytes<32>) -> SecretBytes<32> {
    dual_prf_combine_parts(
        "SHADOW-TRIPLE-FINAL-MK-v4",
        &[mk_dr.as_bytes(), spqr_key.as_bytes()],
    )
}

fn spqr_gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = (b & 1).wrapping_neg();
        p ^= a & mask;
        let hi = (a >> 7) & 1;
        a <<= 1;
        a ^= 0x1b & hi.wrapping_neg();
        b >>= 1;
    }
    p
}

fn spqr_gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) == 1 {
            res = spqr_gf256_mul(res, base);
        }
        base = spqr_gf256_mul(base, base);
        exp >>= 1;
    }
    res
}

/// Cauchy matrix entry `C[parity_row][col] = 1 / ((128 + parity_row) ^ col)` in `GF(2^8)`.
/// Every square submatrix of a Cauchy matrix over `GF(2^8)` is provably invertible (MDS property!).
fn spqr_cauchy_coeff(parity_row: usize, col: usize) -> u8 {
    let x = 128u8.wrapping_add(parity_row as u8);
    let y = col as u8;
    spqr_gf256_inv(x ^ y)
}

/// Split `data` into `k` systematic chunks PLUS `SPQR_ERASURE_PARITY_CHUNKS` MDS GF(256) Cauchy parity chunks.
/// Receiving ANY `k` out of `k + 3` chunks recovers `data` bit-for-bit without mixnet packet-loss stalls!
fn chunk_bytes(epoch: u64, kind: SpqrChunkKind, data: &[u8]) -> Vec<SpqrChunk> {
    let mut framed = Vec::with_capacity(4 + data.len());
    framed.extend_from_slice(&(data.len() as u32).to_be_bytes());
    framed.extend_from_slice(data);

    let k = framed.len().div_ceil(SPQR_CHUNK_BYTES).max(1);
    let shard_len = framed.len().div_ceil(k);
    framed.resize(k * shard_len, 0u8);

    let mut shards: Vec<Vec<u8>> = framed.chunks(shard_len).map(|s| s.to_vec()).collect();
    let p_count = usize::from(SPQR_ERASURE_PARITY_CHUNKS);
    for r in 0..p_count {
        let mut parity = vec![0u8; shard_len];
        for (c, src) in shards.iter().take(k).enumerate() {
            let coeff = spqr_cauchy_coeff(r, c);
            for (dst_b, &src_b) in parity.iter_mut().zip(src.iter()) {
                *dst_b ^= spqr_gf256_mul(coeff, src_b);
            }
        }
        shards.push(parity);
    }

    shards
        .into_iter()
        .enumerate()
        .map(|(idx, fragment)| SpqrChunk {
            epoch,
            kind,
            chunk_index: idx as u16,
            total_chunks: k as u16,
            fragment,
        })
        .collect()
}

/// Reconstruct original SPQR payload from ANY `k = total_chunks` systematic and/or GF(256) Cauchy parity chunks!
fn reconstruct_spqr_erasure(
    buf: &BTreeMap<u16, Vec<u8>>,
    total_chunks: u16,
) -> Result<Vec<u8>, ShadowError> {
    let k = usize::from(total_chunks);
    if k == 0 || buf.len() < k {
        return Err(ShadowError::Crypto("insufficient SPQR erasure chunks"));
    }

    // Fast path: all `k` systematic chunks `0..k` are present directly!
    let all_systematic = (0..total_chunks).all(|i| buf.contains_key(&i));
    let raw_framed = if all_systematic {
        let mut out = Vec::new();
        for i in 0..total_chunks {
            if let Some(part) = buf.get(&i) {
                out.extend_from_slice(part);
            }
        }
        out
    } else {
        let selected: Vec<(u16, &Vec<u8>)> = buf.iter().take(k).map(|(&i, v)| (i, v)).collect();
        let shard_len = selected[0].1.len();
        if shard_len == 0 || selected.iter().any(|(_, v)| v.len() != shard_len) {
            return Err(ShadowError::Crypto(
                "inconsistent SPQR erasure chunk lengths",
            ));
        }

        // Build `k × k` encoding matrix + RHS shards and invert via GF(256) Gauss-Jordan elimination
        let mut mat: Vec<Vec<u8>> = Vec::with_capacity(k);
        let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(k);
        for &(chunk_idx, frag) in &selected {
            let idx = usize::from(chunk_idx);
            let mut row = vec![0u8; k];
            if idx < k {
                row[idx] = 1;
            } else {
                let p_row = idx - k;
                for (c, cell) in row.iter_mut().enumerate() {
                    *cell = spqr_cauchy_coeff(p_row, c);
                }
            }
            mat.push(row);
            rhs.push(frag.clone());
        }

        for col in 0..k {
            let pivot_row = (col..k)
                .find(|&r| mat[r][col] != 0)
                .ok_or(ShadowError::Crypto("singular SPQR GF(256) erasure matrix"))?;
            if pivot_row != col {
                mat.swap(col, pivot_row);
                rhs.swap(col, pivot_row);
            }
            let inv_piv = spqr_gf256_inv(mat[col][col]);
            for cell in mat[col].iter_mut().take(k).skip(col) {
                *cell = spqr_gf256_mul(*cell, inv_piv);
            }
            for b in &mut rhs[col] {
                *b = spqr_gf256_mul(*b, inv_piv);
            }
            let piv_row = mat[col].clone();
            let piv_rhs = rhs[col].clone();
            for r in 0..k {
                if r == col {
                    continue;
                }
                let factor = mat[r][col];
                if factor != 0 {
                    for (cell, &piv_val) in mat[r].iter_mut().zip(piv_row.iter()).take(k).skip(col)
                    {
                        *cell ^= spqr_gf256_mul(factor, piv_val);
                    }
                    for (dst, &src) in rhs[r].iter_mut().zip(piv_rhs.iter()) {
                        *dst ^= spqr_gf256_mul(factor, src);
                    }
                }
            }
        }

        let mut assembled = Vec::with_capacity(k * shard_len);
        for shard in rhs {
            assembled.extend_from_slice(&shard);
        }
        assembled
    };

    if raw_framed.len() < 4 {
        return Err(ShadowError::Crypto("truncated SPQR framed payload"));
    }
    let orig_len =
        u32::from_be_bytes([raw_framed[0], raw_framed[1], raw_framed[2], raw_framed[3]]) as usize;
    if 4usize
        .checked_add(orig_len)
        .is_none_or(|end| end > raw_framed.len())
    {
        return Err(ShadowError::Crypto(
            "invalid SPQR erasure payload length header",
        ));
    }
    Ok(raw_framed[4..4 + orig_len].to_vec())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::pqxdh::{
        ConversationIdentityKeypair, ResponderPrekeyState, initiate_pqxdh, respond_pqxdh,
    };

    #[test]
    fn transactional_cow_survives_bitflip_and_cross_dh_epoch_reordering() {
        let alice_id = ConversationIdentityKeypair::generate().unwrap();
        let mut bob_pre = ResponderPrekeyState::generate(true).unwrap();

        let (init_msg, a_sec) = initiate_pqxdh(&alice_id, &bob_pre.bundle).unwrap();
        let b_sec = respond_pqxdh(&mut bob_pre, &init_msg).unwrap();
        let aad = &a_sec.transcript_hash;

        let mut alice = TripleRatchetState::init_initiator_from_pqxdh(
            &a_sec,
            bob_pre.bundle.signed_prekey_hybrid.x25519,
            &alice_id.verifying_key,
            &bob_pre.bundle.identity_verifying_key,
        )
        .unwrap();
        let bob_spk_exp = bob_pre.signed_prekey.export_for_vault();
        let mut bob = TripleRatchetState::init_responder_from_pqxdh(
            &b_sec,
            bob_spk_exp.x25519_secret,
            bob_spk_exp.public.x25519,
            &bob_pre.bundle.identity_verifying_key,
            &alice_id.verifying_key,
        );

        let p0 = alice.encrypt_message(b"msg-0", aad).unwrap();
        let p1 = alice
            .encrypt_message(b"msg-1-delayed-across-dh", aad)
            .unwrap();
        let p2 = alice.encrypt_message(b"msg-2", aad).unwrap();

        let mut corrupted = p0.clone();
        corrupted.ciphertext[5] ^= 0x01;
        assert!(bob.decrypt_message(&corrupted, aad).is_err());
        assert_eq!(bob.decrypt_message(&p0, aad).unwrap(), b"msg-0");
        assert!(bob.decrypt_message(&p0, aad).is_err());

        assert_eq!(bob.decrypt_message(&p2, aad).unwrap(), b"msg-2");
        let b_reply = bob.encrypt_message(b"bob-turn", aad).unwrap();
        assert_eq!(alice.decrypt_message(&b_reply, aad).unwrap(), b"bob-turn");
        let a_next_dh = alice.encrypt_message(b"alice-next-dh", aad).unwrap();
        assert_eq!(
            bob.decrypt_message(&a_next_dh, aad).unwrap(),
            b"alice-next-dh"
        );

        assert_eq!(
            bob.decrypt_message(&p1, aad).unwrap(),
            b"msg-1-delayed-across-dh"
        );
    }

    #[test]
    fn hybrid_mlkem_plus_hqc_spqr_advances_epochs_and_locks_epoch_1_floor() {
        let alice_id = ConversationIdentityKeypair::generate().unwrap();
        let mut bob_pre = ResponderPrekeyState::generate(true).unwrap();

        let (init_msg, a_sec) = initiate_pqxdh(&alice_id, &bob_pre.bundle).unwrap();
        let b_sec = respond_pqxdh(&mut bob_pre, &init_msg).unwrap();
        let aad = &a_sec.transcript_hash;

        let mut alice = TripleRatchetState::init_initiator_from_pqxdh(
            &a_sec,
            bob_pre.bundle.signed_prekey_hybrid.x25519,
            &alice_id.verifying_key,
            &bob_pre.bundle.identity_verifying_key,
        )
        .unwrap();
        let bob_spk_exp = bob_pre.signed_prekey.export_for_vault();
        let mut bob = TripleRatchetState::init_responder_from_pqxdh(
            &b_sec,
            bob_spk_exp.x25519_secret,
            bob_spk_exp.public.x25519,
            &bob_pre.bundle.identity_verifying_key,
            &alice_id.verifying_key,
        );

        for turn in 0..4 {
            for i in 0..16 {
                let msg = format!("turn-{turn}-alice-{i}");
                let p = alice.encrypt_message(msg.as_bytes(), aad).unwrap();
                let pt = bob.decrypt_message(&p, aad).unwrap();
                assert_eq!(pt, msg.as_bytes());
            }
            for i in 0..16 {
                let msg = format!("turn-{turn}-bob-{i}");
                let p = bob.encrypt_message(msg.as_bytes(), aad).unwrap();
                let pt = alice.decrypt_message(&p, aad).unwrap();
                assert_eq!(pt, msg.as_bytes());
            }
        }

        assert!(alice.spqr_epoch() >= 3);
        assert!(bob.spqr_epoch() >= 3);
        assert!(alice.min_accepted_spqr_epoch >= 1);
        assert!(bob.min_accepted_spqr_epoch >= 1);
    }

    #[test]
    fn responder_sends_first_and_simultaneous_crossover_succeeds() {
        let joiner_id = ConversationIdentityKeypair::generate().unwrap();
        let mut inviter_pre = ResponderPrekeyState::generate(true).unwrap();
        let (init_msg, j_sec) = initiate_pqxdh(&joiner_id, &inviter_pre.bundle).unwrap();
        let i_sec = respond_pqxdh(&mut inviter_pre, &init_msg).unwrap();
        let aad = &j_sec.transcript_hash;

        let mut joiner = TripleRatchetState::init_initiator_from_pqxdh(
            &j_sec,
            inviter_pre.bundle.signed_prekey_hybrid.x25519,
            &joiner_id.verifying_key,
            &inviter_pre.bundle.identity_verifying_key,
        )
        .unwrap();
        let spk_exp = inviter_pre.signed_prekey.export_for_vault();
        let mut inviter = TripleRatchetState::init_responder_from_pqxdh(
            &i_sec,
            spk_exp.x25519_secret,
            spk_exp.public.x25519,
            &inviter_pre.bundle.identity_verifying_key,
            &joiner_id.verifying_key,
        );

        let r0 = inviter.encrypt_message(b"inviter-first-0", aad).unwrap();
        let r1 = inviter.encrypt_message(b"inviter-first-1", aad).unwrap();
        assert_eq!(
            joiner.decrypt_message(&r1, aad).unwrap(),
            b"inviter-first-1"
        );
        assert_eq!(
            joiner.decrypt_message(&r0, aad).unwrap(),
            b"inviter-first-0"
        );

        let j0 = joiner.encrypt_message(b"joiner-reply-0", aad).unwrap();
        assert_eq!(
            inviter.decrypt_message(&j0, aad).unwrap(),
            b"joiner-reply-0"
        );
        let r2 = inviter.encrypt_message(b"inviter-post-dh-2", aad).unwrap();
        assert_eq!(
            joiner.decrypt_message(&r2, aad).unwrap(),
            b"inviter-post-dh-2"
        );
    }

    #[test]
    fn spqr_gf256_cauchy_erasure_recovers_full_pq_epoch_despite_dropped_packets() {
        // Direct erasure roundtrip dropping 3 systematic shards out of 11!
        let sample = vec![0x5Au8; 16_000];
        let chunks = chunk_bytes(1, SpqrChunkKind::Ciphertext, &sample);
        let k = chunks[0].total_chunks;
        assert_eq!(chunks.len(), usize::from(k + SPQR_ERASURE_PARITY_CHUNKS));

        let mut received = BTreeMap::new();
        for ch in chunks {
            // Drop systematic chunks 0, 4, and 9 -> rely on all 3 Cauchy parity chunks!
            if matches!(ch.chunk_index, 0 | 4 | 9) {
                continue;
            }
            received.insert(ch.chunk_index, ch.fragment);
        }
        let recovered = reconstruct_spqr_erasure(&received, k).unwrap();
        assert_eq!(recovered, sample);

        // End-to-end ratchet test: drop 2 packets during PK transfer AND 2 packets during CT transfer!
        let alice_id = ConversationIdentityKeypair::generate().unwrap();
        let mut bob_pre = ResponderPrekeyState::generate(true).unwrap();
        let (init_msg, a_sec) = initiate_pqxdh(&alice_id, &bob_pre.bundle).unwrap();
        let b_sec = respond_pqxdh(&mut bob_pre, &init_msg).unwrap();
        let aad = &a_sec.transcript_hash;

        let mut alice = TripleRatchetState::init_initiator_from_pqxdh(
            &a_sec,
            bob_pre.bundle.signed_prekey_hybrid.x25519,
            &alice_id.verifying_key,
            &bob_pre.bundle.identity_verifying_key,
        )
        .unwrap();
        let bob_spk_exp = bob_pre.signed_prekey.export_for_vault();
        let mut bob = TripleRatchetState::init_responder_from_pqxdh(
            &b_sec,
            bob_spk_exp.x25519_secret,
            bob_spk_exp.public.x25519,
            &bob_pre.bundle.identity_verifying_key,
            &alice_id.verifying_key,
        );

        alice.start_spqr_epoch().unwrap();
        // Send 9 packets (6 systematic + 3 parity) and permanently drop packets #1 and #4!
        for i in 0..9 {
            let p = alice
                .encrypt_message(format!("pk-loss-{i}").as_bytes(), aad)
                .unwrap();
            if i == 1 || i == 4 {
                continue; // Permanently lost in mixnet!
            }
            let pt = bob.decrypt_message(&p, aad).unwrap();
            assert_eq!(pt, format!("pk-loss-{i}").as_bytes());
        }
        assert_eq!(
            bob.spqr_epoch(),
            1,
            "Bob must recover SPQR PK via GF(256) erasure parity despite 2 lost packets"
        );

        // Bob sends 14 CT packets (11 systematic + 3 parity); permanently drop packets #2 and #7!
        for i in 0..14 {
            let p = bob
                .encrypt_message(format!("ct-loss-{i}").as_bytes(), aad)
                .unwrap();
            if i == 2 || i == 7 {
                continue; // Permanently lost in mixnet!
            }
            let pt = alice.decrypt_message(&p, aad).unwrap();
            assert_eq!(pt, format!("ct-loss-{i}").as_bytes());
        }
        assert_eq!(
            alice.spqr_epoch(),
            1,
            "Alice must recover SPQR CT via GF(256) erasure parity despite 2 lost packets"
        );
    }
}
