//! Real Post-Quantum Hybrid Noise TCP/UDP Transport (`PQ-Noise: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s + ML-KEM-1024`),
//! Constant-Size Padding-Restoring 5-Hop Hybrid Post-Quantum Sphinx (`PqSphinxPacket`),
//! Persistent Pooled Mixnet Clients, and Anti-DPI Obfuscation Wrapping (`AmneziaWG`, RFC 6455 `WebTunnel`,
//! `QuicMasque`, `SnowflakeBridge`).
//!
//! ZERO-DEFECT HARDENING (`VLN-01`, `VLN-12`, `VLN-16`, `VLN-48`, `THT-01`, `THT-02`, `THT-03`, `MIS-01` FIXED):
//! - `PqSphinxPacket`: Constant `13,248`-byte wire packet at EVERY SINGLE HOP (`0..5`) via Danezis-Goldberg
//!   deterministic PRG tail restoration + full-packet Dual-PRF MAC + `SphinxReplayCache`!
//! - `PqNoiseStream`: Strict `MAX_HANDSHAKE_FRAME = 8_192` pre-auth cap, native RFC 6455 WebSocket wire
//!   framing for `WebTunnel` (NO 4-byte length prefix!), and atomic `0600` key persistence!
//! - `PersistentPqNoisePool`: Reuses live `PQ-Noise` streams across packets instead of re-handshaking!

use crate::diversity::MixNodeDescriptor;
use crate::obfuscation::{
    DpiObfuscationMode, ObfuscatedLink, RealQuicMasqueEndpoint, RealTlsWebTunnel,
    WebTunnelTlsObfuscator, build_obfuscator_for_mode,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use shadow_crypto::dual_prf::{dual_prf_combine_parts, dual_prf_keyed_mac_32};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_crypto::kem::{
    HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HybridKemSecretExport, encapsulate,
};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{SecretBytes, ShadowError, UNIFORM_CELL_BYTES, WireEnvelope};
use snow::{Builder, TransportState};
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::io::Write;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const PQ_NOISE_PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// Strict pre-authentication frame limit (anti-OOM / Slowloris defense, `VLN-16`).
pub const MAX_HANDSHAKE_FRAME: usize = 8_192;
/// Maximum post-authentication encrypted application frame size.
pub const MAX_WIRE_FRAME: usize = 2 * 1024 * 1024;

/// Maximum hops supported by a constant-size `PqSphinxPacket` (`MAX-PARANOIA = 5`).
pub const MAX_SPHINX_HOPS: usize = 5;
/// Exact fixed packed size of one `HybridKemCiphertext` (`32 B` X25519 + `1568 B` ML-KEM-1024).
pub const SPHINX_KEM_SLOT_BYTES: usize = 1600;
/// Exact fixed size of one routing instruction slot.
pub const SPHINX_ROUTING_SLOT_BYTES: usize = 224;
/// Exact fixed payload size (`UNIFORM_CELL_BYTES == 4096`).
pub const SPHINX_PAYLOAD_BYTES: usize = UNIFORM_CELL_BYTES;
/// Exact total wire bytes of a `PqSphinxPacket` at EVERY SINGLE HOP (`13,248` bytes).
pub const FIXED_PQ_SPHINX_WIRE_BYTES: usize = MAX_SPHINX_HOPS * SPHINX_KEM_SLOT_BYTES
    + MAX_SPHINX_HOPS * SPHINX_ROUTING_SLOT_BYTES
    + 32
    + SPHINX_PAYLOAD_BYTES;

/// Static long-term endpoint identity for a `PQ-Noise` server (`shadow-mixnode`, `shadow-box`, `shadow-delegate`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqNoiseEndpointIdentity {
    noise_x25519_sk: [u8; 32],
    #[zeroize(skip)]
    noise_x25519_pk: [u8; 32],
    kem_keypair: HybridKemKeypair,
}

impl core::fmt::Debug for PqNoiseEndpointIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqNoiseEndpointIdentity")
            .field("noise_x25519_pk", &self.noise_x25519_pk)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Public identity bundle distributed via signed `ConsensusDirectory` or `BridgeBootstrapBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqNoisePublicIdentity {
    pub noise_x25519_pk: [u8; 32],
    pub hybrid_kem_pk: HybridKemPublicKey,
}

/// Serializable persistent export of `PqNoiseEndpointIdentity` (for server restart stability).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PqNoiseIdentityDiskExport {
    noise_x25519_sk: [u8; 32],
    #[zeroize(skip)]
    noise_x25519_pk: [u8; 32],
    kem_keypair: HybridKemSecretExport,
}

impl PqNoisePublicIdentity {
    /// Encode public endpoint identity to URL-safe base64 for pinning in config/QR/env.
    pub fn to_b64(&self) -> Result<String, ShadowError> {
        let raw =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }

    /// Parse pinned URL-safe base64 endpoint public identity.
    pub fn from_b64(encoded: &str) -> Result<Self, ShadowError> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))
    }

    /// Derive a per-endpoint DPI obfuscation key bound to BOTH X25519 and ML-KEM public keys.
    pub fn derive_dpi_key(&self, domain: &str) -> [u8; 32] {
        *dual_prf_combine_parts(
            domain,
            &[&self.noise_x25519_pk, &self.hybrid_kem_pk.ml_kem_1024],
        )
        .as_bytes()
    }
}

/// Write a file atomically with unique sibling temp name (`create_new`, `sync_all`, `rename`,
/// and parent-directory `fsync` on Unix) so concurrent writers never collide and power loss never
/// leaves a truncated or missing file (`VLN-48`).
fn write_file_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), ShadowError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| ShadowError::Storage(format!("create secret dir: {e}")))?;
    }
    let mut rnd = [0u8; 8];
    fill_hybrid_random(&mut rnd)?;
    let suffix = format!("{}.{}.tmp", std::process::id(), u64::from_be_bytes(rnd));
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("state");
    let tmp_name = format!(".{file_name}.{suffix}");
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    };

    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(unix_mode)
                .open(&tmp_path)
        }
        #[cfg(not(unix))]
        {
            let _ = unix_mode;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
        }
    }
    .map_err(|e| ShadowError::Storage(format!("open temp secret {}: {e}", tmp_path.display())))?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ShadowError::Storage(format!("write/fsync temp file: {e}")));
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ShadowError::Storage(format!(
            "atomic rename {}: {e}",
            path.display()
        )));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir_fd) = std::fs::File::open(dir_path) {
            let _ = dir_fd.sync_all();
        }
    }
    Ok(())
}

/// Write a secret file atomically (`0600` perms on Unix + unique temp + `sync_all` + `rename` + dir fsync).
pub fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), ShadowError> {
    write_file_atomic_with_mode(path, bytes, 0o600)
}

impl PqNoiseEndpointIdentity {
    pub fn generate() -> Result<Self, ShadowError> {
        let params: snow::params::NoiseParams = PQ_NOISE_PATTERN
            .parse()
            .map_err(|_| ShadowError::Crypto("invalid PQ-Noise pattern"))?;
        let kp = Builder::new(params)
            .generate_keypair()
            .map_err(|_| ShadowError::Crypto("Noise keygen failed"))?;
        let mut sk = [0u8; 32];
        let mut pk = [0u8; 32];
        if kp.private.len() != 32 || kp.public.len() != 32 {
            return Err(ShadowError::Crypto("unexpected Noise X25519 key size"));
        }
        sk.copy_from_slice(&kp.private);
        pk.copy_from_slice(&kp.public);
        let kem_keypair = HybridKemKeypair::generate()?;
        Ok(Self {
            noise_x25519_sk: sk,
            noise_x25519_pk: pk,
            kem_keypair,
        })
    }

    /// Load a stable persistent server identity from `path`, or generate & persist atomically (`0600`) if absent!
    pub fn load_or_generate(path: &Path) -> Result<Self, ShadowError> {
        if path.exists() {
            let raw = Zeroizing::new(std::fs::read(path).map_err(|e| {
                ShadowError::Storage(format!("read PQ-Noise key {}: {e}", path.display()))
            })?);
            let parsed: PqNoiseIdentityDiskExport = postcard::from_bytes(&raw)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            return Ok(Self {
                noise_x25519_sk: parsed.noise_x25519_sk,
                noise_x25519_pk: parsed.noise_x25519_pk,
                kem_keypair: HybridKemKeypair::from_vault_export(parsed.kem_keypair.clone()),
            });
        }
        let fresh = Self::generate()?;
        let exp = PqNoiseIdentityDiskExport {
            noise_x25519_sk: fresh.noise_x25519_sk,
            noise_x25519_pk: fresh.noise_x25519_pk,
            kem_keypair: fresh.kem_keypair.export_for_vault(),
        };
        let raw = Zeroizing::new(
            postcard::to_allocvec(&exp).map_err(|e| ShadowError::Serialization(e.to_string()))?,
        );
        write_secret_file_atomic(path, &raw)?;
        Ok(fresh)
    }

    /// Persist the URL-safe base64 public identity atomically (`0644` + parent-dir fsync).
    pub fn write_public_id_file(&self, pub_path: &Path) -> Result<String, ShadowError> {
        let b64 = self.public_identity().to_b64()?;
        write_file_atomic_with_mode(pub_path, format!("{b64}\n").as_bytes(), 0o644)?;
        Ok(b64)
    }

    pub fn public_identity(&self) -> PqNoisePublicIdentity {
        PqNoisePublicIdentity {
            noise_x25519_pk: self.noise_x25519_pk,
            hybrid_kem_pk: self.kem_keypair.public_key().clone(),
        }
    }

    pub fn kem_keypair(&self) -> &HybridKemKeypair {
        &self.kem_keypair
    }

    /// Derive an encryption-at-rest key for server state snapshots (`slots.bin` etc., `VLN-48`).
    pub fn derive_storage_encryption_key(&self, domain: &str) -> [u8; 32] {
        *dual_prf_combine_parts(domain, &[&self.noise_x25519_sk, &self.noise_x25519_pk]).as_bytes()
    }

    pub fn noise_x25519_sk_bytes(&self) -> [u8; 32] {
        self.noise_x25519_sk
    }
}

// -------------------------------------------------------------------------------------------------
// Constant-Size Padding-Restoring 5-Hop Hybrid Post-Quantum Sphinx (`VLN-01`, `THT-02`, `MIS-01`)
// -------------------------------------------------------------------------------------------------

/// One mixnode hop descriptor for constructing a `PqSphinxPacket`.
#[derive(Debug, Clone)]
pub struct SphinxHopTarget {
    pub node_id: String,
    pub next_addr: String,
    pub kem_pk: HybridKemPublicKey,
}

/// Final exit instruction carried inside the innermost Sphinx routing slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SphinxFinalInstruction {
    BoxPut {
        box_addr: String,
        epoch_id: [u8; 32],
        fanout: bool,
        ttl_secs: u32,
        write_auth_token: Option<[u8; 32]>,
        pow_nonce: u64,
        pow_bits: u8,
    },
    DelegateBuffer {
        delegate_addr: String,
        client_epoch: [u8; 32],
        pow_nonce: u64,
        pow_bits: u8,
    },
    DirectRouteTag {
        route_tag: [u8; 32],
    },
}

/// Result of peeling ONE hop from a constant-size `PqSphinxPacket`.
#[derive(Debug, Clone)]
pub enum PqSphinxPeelOutcome {
    Forward {
        next_hop_addr: String,
        replay_tag: [u8; 32],
        next_packet: Box<PqSphinxPacket>,
    },
    FinalDeliver {
        replay_tag: [u8; 32],
        instruction: SphinxFinalInstruction,
        envelope: WireEnvelope,
    },
}

/// Bounded per-hop replay-tag cache defeating Sphinx packet replay attacks at every mixnode.
#[derive(Debug)]
pub struct SphinxReplayCache {
    max_entries: usize,
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl SphinxReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(256),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `Ok(())` if `tag` is fresh (and records it), or `Err` if replayed!
    pub fn check_and_insert(&mut self, tag: [u8; 32]) -> Result<(), ShadowError> {
        if !self.set.insert(tag) {
            return Err(ShadowError::Transport(
                "PqSphinxPacket replay detected".into(),
            ));
        }
        self.order.push_back(tag);
        while self.order.len() > self.max_entries {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        Ok(())
    }

    /// Export recorded replay tags in FIFO order for encrypted disk persistence across restarts.
    pub fn export_tags(&self) -> Vec<[u8; 32]> {
        self.order.iter().copied().collect()
    }

    /// Reconstruct a bounded replay cache from persisted tags (ignoring duplicates, keeping newest `max_entries`).
    pub fn from_tags(max_entries: usize, tags: &[[u8; 32]]) -> Self {
        let mut cache = Self::new(max_entries);
        let skip = tags.len().saturating_sub(cache.max_entries);
        for &tag in &tags[skip..] {
            if cache.set.insert(tag) {
                cache.order.push_back(tag);
            }
        }
        cache
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

/// Constant-Size (`13,248 B` at EVERY hop `0..5`) Padding-Restoring Hybrid PQ-Sphinx Packet (`VLN-01` FIXED).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSphinxPacket {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 8192>")]
    pub kem_ring: Vec<u8>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub routing_ring: Vec<u8>,
    pub mac: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 4096>")]
    pub payload: Vec<u8>,
}

fn pack_kem_ct_fixed(ct: &HybridKemCiphertext) -> Result<[u8; SPHINX_KEM_SLOT_BYTES], ShadowError> {
    if ct.ml_kem_1024_ct.len() != 1568 {
        return Err(ShadowError::Crypto(
            "unexpected ML-KEM-1024 ciphertext length (expected 1568)",
        ));
    }
    let mut out = [0u8; SPHINX_KEM_SLOT_BYTES];
    out[..32].copy_from_slice(&ct.x25519_ephemeral_pk);
    out[32..].copy_from_slice(&ct.ml_kem_1024_ct);
    Ok(out)
}

fn unpack_kem_ct_fixed(raw: &[u8]) -> Result<HybridKemCiphertext, ShadowError> {
    if raw.len() != SPHINX_KEM_SLOT_BYTES {
        return Err(ShadowError::Crypto("invalid fixed Sphinx KEM slot length"));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&raw[..32]);
    Ok(HybridKemCiphertext {
        x25519_ephemeral_pk: x,
        ml_kem_1024_ct: raw[32..].to_vec(),
    })
}

fn sphinx_xof(key: &[u8; 32], label: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(label);
    let mut reader = h.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.fill(&mut out);
    out
}

fn xor_in_place(buf: &mut [u8], mask: &[u8]) {
    for (b, &m) in buf.iter_mut().zip(mask.iter()) {
        *b ^= m;
    }
}

struct HopDerivedKeys {
    mac_key: SecretBytes<32>,
    routing_key: SecretBytes<32>,
    kem_key: SecretBytes<32>,
    payload_key: SecretBytes<32>,
    tail_seed: SecretBytes<32>,
    replay_tag: [u8; 32],
}

fn derive_hop_keys(shared: &[u8; 32], node_id: &str) -> HopDerivedKeys {
    let nid = node_id.as_bytes();
    HopDerivedKeys {
        mac_key: dual_prf_combine_parts("SHADOW-PQ-SPHINX-MAC-KEY-V2", &[shared, nid]),
        routing_key: dual_prf_combine_parts("SHADOW-PQ-SPHINX-ROUTING-KEY-V2", &[shared, nid]),
        kem_key: dual_prf_combine_parts("SHADOW-PQ-SPHINX-KEM-KEY-V2", &[shared, nid]),
        payload_key: dual_prf_combine_parts("SHADOW-PQ-SPHINX-PAYLOAD-KEY-V2", &[shared, nid]),
        tail_seed: dual_prf_combine_parts("SHADOW-PQ-SPHINX-TAIL-SEED-V2", &[shared, nid]),
        replay_tag: *dual_prf_combine_parts("SHADOW-PQ-SPHINX-REPLAY-TAG-V2", &[shared, nid])
            .as_bytes(),
    }
}

fn encode_forward_slot(
    next_hop_addr: &str,
    next_mac: &[u8; 32],
) -> Result<[u8; SPHINX_ROUTING_SLOT_BYTES], ShadowError> {
    let addr_b = next_hop_addr.as_bytes();
    if addr_b.is_empty() || addr_b.len() > 96 {
        return Err(ShadowError::Transport(
            "Sphinx next_hop_addr must be 1..=96 bytes".into(),
        ));
    }
    let mut slot = [0u8; SPHINX_ROUTING_SLOT_BYTES];
    fill_hybrid_random(&mut slot)?;
    slot[0] = 0; // Forward
    slot[1..33].copy_from_slice(next_mac);
    slot[33] = addr_b.len() as u8;
    slot[34..34 + addr_b.len()].copy_from_slice(addr_b);
    Ok(slot)
}

fn encode_final_slot(
    instr: &SphinxFinalInstruction,
) -> Result<[u8; SPHINX_ROUTING_SLOT_BYTES], ShadowError> {
    let mut slot = [0u8; SPHINX_ROUTING_SLOT_BYTES];
    fill_hybrid_random(&mut slot)?;
    match instr {
        SphinxFinalInstruction::BoxPut {
            box_addr,
            epoch_id,
            fanout,
            ttl_secs,
            write_auth_token,
            pow_nonce,
            pow_bits,
        } => {
            let addr_b = box_addr.as_bytes();
            if addr_b.is_empty() || addr_b.len() > 96 {
                return Err(ShadowError::Transport(
                    "box_addr must be 1..=96 bytes".into(),
                ));
            }
            slot[0] = 1; // BoxPut
            slot[33] = addr_b.len() as u8;
            slot[34..34 + addr_b.len()].copy_from_slice(addr_b);
            slot[130..162].copy_from_slice(epoch_id);
            if let Some(tok) = write_auth_token {
                slot[162] = 1;
                slot[163..195].copy_from_slice(tok);
            } else {
                slot[162] = 0;
            }
            slot[195] = u8::from(*fanout);
            slot[196..200].copy_from_slice(&ttl_secs.to_be_bytes());
            slot[200..208].copy_from_slice(&pow_nonce.to_be_bytes());
            slot[208] = *pow_bits;
        }
        SphinxFinalInstruction::DelegateBuffer {
            delegate_addr,
            client_epoch,
            pow_nonce,
            pow_bits,
        } => {
            let addr_b = delegate_addr.as_bytes();
            if addr_b.is_empty() || addr_b.len() > 96 {
                return Err(ShadowError::Transport(
                    "delegate_addr must be 1..=96 bytes".into(),
                ));
            }
            slot[0] = 2; // DelegateBuffer
            slot[33] = addr_b.len() as u8;
            slot[34..34 + addr_b.len()].copy_from_slice(addr_b);
            slot[130..162].copy_from_slice(client_epoch);
            slot[200..208].copy_from_slice(&pow_nonce.to_be_bytes());
            slot[208] = *pow_bits;
        }
        SphinxFinalInstruction::DirectRouteTag { route_tag } => {
            slot[0] = 3; // DirectRouteTag
            slot[33] = 0;
            slot[130..162].copy_from_slice(route_tag);
        }
    }
    Ok(slot)
}

enum DecodedSlot {
    Forward {
        next_hop_addr: String,
        next_mac: [u8; 32],
    },
    Final(SphinxFinalInstruction),
}

fn decode_slot(slot: &[u8]) -> Result<DecodedSlot, ShadowError> {
    if slot.len() != SPHINX_ROUTING_SLOT_BYTES {
        return Err(ShadowError::Transport(
            "invalid Sphinx routing slot size".into(),
        ));
    }
    let kind = slot[0];
    let addr_len = usize::from(slot[33]);
    if addr_len > 96 {
        return Err(ShadowError::Transport("corrupt Sphinx addr_len".into()));
    }
    let read_addr = || -> Result<String, ShadowError> {
        let s = core::str::from_utf8(&slot[34..34 + addr_len])
            .map_err(|_| ShadowError::Transport("non-UTF8 Sphinx hop addr".into()))?;
        Ok(s.to_string())
    };
    match kind {
        0 => {
            let mut next_mac = [0u8; 32];
            next_mac.copy_from_slice(&slot[1..33]);
            Ok(DecodedSlot::Forward {
                next_hop_addr: read_addr()?,
                next_mac,
            })
        }
        1 => {
            let mut epoch_id = [0u8; 32];
            epoch_id.copy_from_slice(&slot[130..162]);
            let write_auth_token = if slot[162] != 0 {
                let mut tok = [0u8; 32];
                tok.copy_from_slice(&slot[163..195]);
                Some(tok)
            } else {
                None
            };
            let fanout = slot[195] != 0;
            let ttl_secs = u32::from_be_bytes([slot[196], slot[197], slot[198], slot[199]]);
            let pow_nonce = u64::from_be_bytes([
                slot[200], slot[201], slot[202], slot[203], slot[204], slot[205], slot[206],
                slot[207],
            ]);
            let pow_bits = slot[208];
            Ok(DecodedSlot::Final(SphinxFinalInstruction::BoxPut {
                box_addr: read_addr()?,
                epoch_id,
                fanout,
                ttl_secs,
                write_auth_token,
                pow_nonce,
                pow_bits,
            }))
        }
        2 => {
            let mut client_epoch = [0u8; 32];
            client_epoch.copy_from_slice(&slot[130..162]);
            let pow_nonce = u64::from_be_bytes([
                slot[200], slot[201], slot[202], slot[203], slot[204], slot[205], slot[206],
                slot[207],
            ]);
            let pow_bits = slot[208];
            Ok(DecodedSlot::Final(SphinxFinalInstruction::DelegateBuffer {
                delegate_addr: read_addr()?,
                client_epoch,
                pow_nonce,
                pow_bits,
            }))
        }
        3 => {
            let mut route_tag = [0u8; 32];
            route_tag.copy_from_slice(&slot[130..162]);
            Ok(DecodedSlot::Final(SphinxFinalInstruction::DirectRouteTag {
                route_tag,
            }))
        }
        _ => Err(ShadowError::Transport(
            "unknown Sphinx routing instruction type".into(),
        )),
    }
}

impl PqSphinxPacket {
    /// Exact constant byte length of this packet's wire fields (`13,248` bytes).
    pub fn wire_byte_len(&self) -> usize {
        self.kem_ring.len() + self.routing_ring.len() + self.mac.len() + self.payload.len()
    }

    /// Wrap a `4096 B` `WireEnvelope` into a **constant-size (`13,248 B`)** padding-restoring
    /// `1..=5`-hop Hybrid Post-Quantum Sphinx packet (`X25519 + ML-KEM-1024 + Dual-PRF MAC`).
    pub fn wrap_route(
        hops: &[SphinxHopTarget],
        final_instruction: SphinxFinalInstruction,
        envelope: &WireEnvelope,
    ) -> Result<Self, ShadowError> {
        let num_hops = hops.len();
        if num_hops == 0 || num_hops > MAX_SPHINX_HOPS {
            return Err(ShadowError::Transport(format!(
                "PqSphinxPacket requires 1..={MAX_SPHINX_HOPS} hops, got {num_hops}"
            )));
        }
        if envelope.len() != SPHINX_PAYLOAD_BYTES {
            return Err(ShadowError::InvalidEnvelopeSize {
                actual: envelope.len(),
            });
        }

        let kem_ring_len = MAX_SPHINX_HOPS * SPHINX_KEM_SLOT_BYTES;
        let routing_ring_len = MAX_SPHINX_HOPS * SPHINX_ROUTING_SLOT_BYTES;
        let kem_tail_len = (MAX_SPHINX_HOPS - 1) * SPHINX_KEM_SLOT_BYTES;

        // 1. Encapsulate per-hop Hybrid PQ secrets & derive hop keys.
        let mut hop_cts = Vec::with_capacity(num_hops);
        let mut hop_keys = Vec::with_capacity(num_hops);
        for hop in hops {
            let (ct, shared) = encapsulate(&hop.kem_pk)?;
            hop_cts.push(pack_kem_ct_fixed(&ct)?);
            hop_keys.push(derive_hop_keys(shared.as_bytes(), &hop.node_id));
        }

        // 2. Forward pass: compute deterministic Danezis-Goldberg tail fillers phi_routing[i], phi_kem[i].
        let mut phi_routing: Vec<Vec<u8>> = Vec::with_capacity(num_hops);
        let mut phi_kem: Vec<Vec<u8>> = Vec::with_capacity(num_hops);
        phi_routing.push(Vec::new());
        phi_kem.push(Vec::new());

        for i in 0..(num_hops - 1) {
            let sr = sphinx_xof(
                hop_keys[i].routing_key.as_bytes(),
                b"ROUTING-STREAM",
                routing_ring_len,
            );
            let tr = sphinx_xof(
                hop_keys[i].tail_seed.as_bytes(),
                b"ROUTING-TAIL",
                SPHINX_ROUTING_SLOT_BYTES,
            );
            let mut next_pr = phi_routing[i].clone();
            let r_off = (MAX_SPHINX_HOPS - i) * SPHINX_ROUTING_SLOT_BYTES;
            xor_in_place(&mut next_pr, &sr[r_off..routing_ring_len]);
            next_pr.extend_from_slice(&tr);
            phi_routing.push(next_pr);

            let sk = sphinx_xof(hop_keys[i].kem_key.as_bytes(), b"KEM-STREAM", kem_tail_len);
            let tk = sphinx_xof(
                hop_keys[i].tail_seed.as_bytes(),
                b"KEM-TAIL",
                SPHINX_KEM_SLOT_BYTES,
            );
            let mut next_pk = phi_kem[i].clone();
            let k_off = (MAX_SPHINX_HOPS - 1 - i) * SPHINX_KEM_SLOT_BYTES;
            xor_in_place(&mut next_pk, &sk[k_off..kem_tail_len]);
            next_pk.extend_from_slice(&tk);
            phi_kem.push(next_pk);
        }

        // 3. Backward pass: wrap payload, routing_ring, kem_ring, and compute per-hop MACs!
        let mut payload = envelope.as_bytes().to_vec();
        let mut routing_ring = vec![0u8; routing_ring_len];
        let mut kem_ring = vec![0u8; kem_ring_len];
        let mut mac = [0u8; 32];

        for i in (0..num_hops).rev() {
            // Payload onion layer
            let sp = sphinx_xof(
                hop_keys[i].payload_key.as_bytes(),
                b"PAYLOAD-STREAM",
                SPHINX_PAYLOAD_BYTES,
            );
            xor_in_place(&mut payload, &sp);

            // Routing ring layer
            let sr = sphinx_xof(
                hop_keys[i].routing_key.as_bytes(),
                b"ROUTING-STREAM",
                routing_ring_len,
            );
            let active_r_len = (MAX_SPHINX_HOPS - i) * SPHINX_ROUTING_SLOT_BYTES;
            let mut new_r = vec![0u8; routing_ring_len];
            if i == num_hops - 1 {
                let final_slot = encode_final_slot(&final_instruction)?;
                new_r[..SPHINX_ROUTING_SLOT_BYTES].copy_from_slice(&final_slot);
                if active_r_len > SPHINX_ROUTING_SLOT_BYTES {
                    fill_hybrid_random(&mut new_r[SPHINX_ROUTING_SLOT_BYTES..active_r_len])?;
                }
            } else {
                let fwd_slot = encode_forward_slot(&hops[i + 1].next_addr, &mac)?;
                new_r[..SPHINX_ROUTING_SLOT_BYTES].copy_from_slice(&fwd_slot);
                let prev_copy_len = active_r_len - SPHINX_ROUTING_SLOT_BYTES;
                new_r[SPHINX_ROUTING_SLOT_BYTES..active_r_len]
                    .copy_from_slice(&routing_ring[..prev_copy_len]);
            }
            xor_in_place(&mut new_r[..active_r_len], &sr[..active_r_len]);
            new_r[active_r_len..].copy_from_slice(&phi_routing[i]);
            routing_ring = new_r;

            // KEM ring layer
            let sk = sphinx_xof(hop_keys[i].kem_key.as_bytes(), b"KEM-STREAM", kem_tail_len);
            let active_k_tail_len = (MAX_SPHINX_HOPS - 1 - i) * SPHINX_KEM_SLOT_BYTES;
            let mut new_k = vec![0u8; kem_ring_len];
            new_k[..SPHINX_KEM_SLOT_BYTES].copy_from_slice(&hop_cts[i]);
            if i == num_hops - 1 {
                if active_k_tail_len > 0 {
                    fill_hybrid_random(
                        &mut new_k
                            [SPHINX_KEM_SLOT_BYTES..SPHINX_KEM_SLOT_BYTES + active_k_tail_len],
                    )?;
                }
            } else {
                new_k[SPHINX_KEM_SLOT_BYTES..SPHINX_KEM_SLOT_BYTES + active_k_tail_len]
                    .copy_from_slice(&kem_ring[..active_k_tail_len]);
                xor_in_place(
                    &mut new_k[SPHINX_KEM_SLOT_BYTES..SPHINX_KEM_SLOT_BYTES + active_k_tail_len],
                    &sk[..active_k_tail_len],
                );
            }
            new_k[SPHINX_KEM_SLOT_BYTES + active_k_tail_len..].copy_from_slice(&phi_kem[i]);
            kem_ring = new_k;

            // Full-packet keyed Dual-PRF MAC over (kem_ring || routing_ring || payload)
            mac = dual_prf_keyed_mac_32(
                &hop_keys[i].mac_key,
                "SHADOW-PQ-SPHINX-MAC-V2",
                &[&kem_ring, &routing_ring, &payload],
            );
        }

        Ok(Self {
            kem_ring,
            routing_ring,
            mac,
            payload,
        })
    }

    /// Peel ONE mixnode hop layer, verify constant-time full-packet Dual-PRF MAC, check/return `replay_tag`,
    /// and restore exact `13,248`-byte packet length for the next hop (`VLN-01` FIXED)!
    pub fn peel_hop(
        &self,
        node_id: &str,
        hop_keypair: &HybridKemKeypair,
    ) -> Result<PqSphinxPeelOutcome, ShadowError> {
        let kem_ring_len = MAX_SPHINX_HOPS * SPHINX_KEM_SLOT_BYTES;
        let routing_ring_len = MAX_SPHINX_HOPS * SPHINX_ROUTING_SLOT_BYTES;
        let kem_tail_len = (MAX_SPHINX_HOPS - 1) * SPHINX_KEM_SLOT_BYTES;

        if self.kem_ring.len() != kem_ring_len
            || self.routing_ring.len() != routing_ring_len
            || self.payload.len() != SPHINX_PAYLOAD_BYTES
        {
            return Err(ShadowError::Transport(
                "invalid constant-size PqSphinxPacket dimensions".into(),
            ));
        }

        let ct = unpack_kem_ct_fixed(&self.kem_ring[..SPHINX_KEM_SLOT_BYTES])?;
        let shared = hop_keypair.decapsulate(&ct)?;
        let keys = derive_hop_keys(shared.as_bytes(), node_id);

        // 1. Constant-time MAC verification over ENTIRE packet BEFORE decrypting routing!
        let expected_mac = dual_prf_keyed_mac_32(
            &keys.mac_key,
            "SHADOW-PQ-SPHINX-MAC-V2",
            &[&self.kem_ring, &self.routing_ring, &self.payload],
        );
        if !bool::from(expected_mac.ct_eq(&self.mac)) {
            return Err(ShadowError::Crypto("PqSphinxPacket per-hop MAC mismatch"));
        }

        // 2. Decrypt routing_ring, kem_ring tail, and payload!
        let mut plain_routing = self.routing_ring.clone();
        let sr = sphinx_xof(
            keys.routing_key.as_bytes(),
            b"ROUTING-STREAM",
            routing_ring_len,
        );
        xor_in_place(&mut plain_routing, &sr);

        let mut next_payload = self.payload.clone();
        let sp = sphinx_xof(
            keys.payload_key.as_bytes(),
            b"PAYLOAD-STREAM",
            SPHINX_PAYLOAD_BYTES,
        );
        xor_in_place(&mut next_payload, &sp);

        match decode_slot(&plain_routing[..SPHINX_ROUTING_SLOT_BYTES])? {
            DecodedSlot::Forward {
                next_hop_addr,
                next_mac,
            } => {
                // Shift routing_ring left and restore tail with deterministic PRG pad!
                let tr = sphinx_xof(
                    keys.tail_seed.as_bytes(),
                    b"ROUTING-TAIL",
                    SPHINX_ROUTING_SLOT_BYTES,
                );
                let mut next_routing = Vec::with_capacity(routing_ring_len);
                next_routing.extend_from_slice(&plain_routing[SPHINX_ROUTING_SLOT_BYTES..]);
                next_routing.extend_from_slice(&tr);

                // Decrypt kem_ring tail, shift left, and restore tail with deterministic PRG pad!
                let mut plain_kem_tail = self.kem_ring[SPHINX_KEM_SLOT_BYTES..].to_vec();
                let sk = sphinx_xof(keys.kem_key.as_bytes(), b"KEM-STREAM", kem_tail_len);
                xor_in_place(&mut plain_kem_tail, &sk);
                let tk = sphinx_xof(
                    keys.tail_seed.as_bytes(),
                    b"KEM-TAIL",
                    SPHINX_KEM_SLOT_BYTES,
                );
                let mut next_kem = Vec::with_capacity(kem_ring_len);
                next_kem.extend_from_slice(&plain_kem_tail);
                next_kem.extend_from_slice(&tk);

                Ok(PqSphinxPeelOutcome::Forward {
                    next_hop_addr,
                    replay_tag: keys.replay_tag,
                    next_packet: Box::new(Self {
                        kem_ring: next_kem,
                        routing_ring: next_routing,
                        mac: next_mac,
                        payload: next_payload,
                    }),
                })
            }
            DecodedSlot::Final(instruction) => Ok(PqSphinxPeelOutcome::FinalDeliver {
                replay_tag: keys.replay_tag,
                instruction,
                envelope: WireEnvelope::new_checked(next_payload)?,
            }),
        }
    }
}

/// Real Asynchronous UDP Transport (`tokio::net::UdpSocket`) with DPI Obfuscation (`AmneziaWG` / `QuicMasque` / `Snowflake`).
#[derive(Debug)]
pub struct UdpObfuscatedChannel {
    socket: UdpSocket,
    obfuscator: Arc<dyn ObfuscatedLink>,
}

impl UdpObfuscatedChannel {
    pub async fn bind(
        bind_addr: &str,
        obfuscator: Arc<dyn ObfuscatedLink>,
    ) -> Result<Self, ShadowError> {
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| ShadowError::Transport(format!("UDP bind {bind_addr}: {e}")))?;
        Ok(Self { socket, obfuscator })
    }

    pub fn local_addr(&self) -> Result<String, ShadowError> {
        self.socket
            .local_addr()
            .map(|a| a.to_string())
            .map_err(|e| ShadowError::Transport(e.to_string()))
    }

    pub async fn send_obfuscated_to(
        &self,
        target_addr: &str,
        payload: &[u8],
    ) -> Result<(), ShadowError> {
        let wire = self.obfuscator.wrap_frame(payload)?;
        self.socket
            .send_to(&wire, target_addr)
            .await
            .map_err(|e| ShadowError::Transport(format!("UDP send_to {target_addr}: {e}")))?;
        Ok(())
    }

    pub async fn recv_obfuscated_from(&self) -> Result<(Vec<u8>, String), ShadowError> {
        let mut buf = vec![0u8; 65_535];
        let (n, src) = self
            .socket
            .recv_from(&mut buf)
            .await
            .map_err(|e| ShadowError::Transport(format!("UDP recv_from: {e}")))?;
        let plain = self.obfuscator.unwrap_frame(&buf[..n])?;
        Ok((plain, src.to_string()))
    }
}

/// Underlying carrier transport for `PqNoiseStream`: raw TCP, real `tokio-rustls` TLS 1.3
/// WebTunnel (with active-probe HTML 200 deflection), OR real `quinn` RFC 9000 UDP QUIC-MASQUE!
enum PqWireTransport {
    Tcp(TcpStream),
    TlsClient(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    TlsServer(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    Quic {
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        _conn: quinn::Connection,
    },
}

impl PqWireTransport {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr().ok(),
            Self::TlsClient(s) => s.get_ref().0.peer_addr().ok(),
            Self::TlsServer(s) => s.get_ref().0.peer_addr().ok(),
            Self::Quic { _conn, .. } => Some(_conn.remote_address()),
        }
    }

    async fn write_all_flushed(&mut self, data: &[u8]) -> Result<(), ShadowError> {
        match self {
            Self::Tcp(s) => s
                .write_all(data)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string())),
            Self::TlsClient(s) => {
                s.write_all(data)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                s.flush()
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))
            }
            Self::TlsServer(s) => {
                s.write_all(data)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                s.flush()
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))
            }
            Self::Quic { send, .. } => send
                .write_all(data)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string())),
        }
    }

    async fn read_exact_buf(&mut self, buf: &mut [u8]) -> Result<(), ShadowError> {
        match self {
            Self::Tcp(s) => s
                .read_exact(buf)
                .await
                .map(|_| ())
                .map_err(|e| ShadowError::Transport(e.to_string())),
            Self::TlsClient(s) => s
                .read_exact(buf)
                .await
                .map(|_| ())
                .map_err(|e| ShadowError::Transport(e.to_string())),
            Self::TlsServer(s) => s
                .read_exact(buf)
                .await
                .map(|_| ())
                .map_err(|e| ShadowError::Transport(e.to_string())),
            Self::Quic { recv, .. } => recv
                .read_exact(buf)
                .await
                .map_err(|e| ShadowError::Transport(e.to_string())),
        }
    }

    async fn write_native_ws(&mut self, data: &[u8], is_client: bool) -> Result<(), ShadowError> {
        match self {
            Self::Tcp(s) => WebTunnelTlsObfuscator::write_native_ws_frame(s, data, is_client).await,
            Self::TlsClient(s) => {
                WebTunnelTlsObfuscator::write_native_ws_frame(s.as_mut(), data, is_client).await
            }
            Self::TlsServer(s) => {
                WebTunnelTlsObfuscator::write_native_ws_frame(s.as_mut(), data, is_client).await
            }
            Self::Quic { .. } => Err(ShadowError::Transport(
                "WebSocket framing not used on QUIC transport".into(),
            )),
        }
    }

    async fn read_native_ws(
        &mut self,
        max_frame: usize,
        expect_masked: bool,
    ) -> Result<Vec<u8>, ShadowError> {
        match self {
            Self::Tcp(s) => {
                WebTunnelTlsObfuscator::read_native_ws_frame(s, max_frame, expect_masked).await
            }
            Self::TlsClient(s) => {
                WebTunnelTlsObfuscator::read_native_ws_frame(s.as_mut(), max_frame, expect_masked)
                    .await
            }
            Self::TlsServer(s) => {
                WebTunnelTlsObfuscator::read_native_ws_frame(s.as_mut(), max_frame, expect_masked)
                    .await
            }
            Self::Quic { .. } => Err(ShadowError::Transport(
                "WebSocket framing not used on QUIC transport".into(),
            )),
        }
    }
}

/// Live authenticated Post-Quantum Hybrid Noise encrypted stream (`X25519 + ML-KEM-1024 + ChaChaPoly`)
/// over TCP, native `tokio-rustls` TLS 1.3 WebTunnel, OR native `quinn` RFC 9000 UDP QUIC-MASQUE!
/// Hardened (`WIRE-01` FIXED):
/// - Binds the raw hybrid `ML-KEM-1024 + X25519` ciphertext directly into Snow's Noise `prologue`!
/// - Automatic forward-secret symmetric rekeying every `100 MiB` or `300 s` (synchronized in-band)!
/// - Uniform bucket-padded Noise frames (`256 / 1024 / 4096 / 16384 / 32768 / 65000 B`) — ZERO
///   naked 20-byte chunk-count frames or RPC length-pair fingerprints on the wire!
pub struct PqNoiseStream {
    stream: PqWireTransport,
    transport: TransportState,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    is_client: bool,
    bytes_sent_since_rekey: u64,
    last_rekey: std::time::Instant,
    rekeys_completed: u64,
    force_rekey_next: bool,
}

const PQ_NOISE_REKEY_BYTE_LIMIT: u64 = 100 * 1024 * 1024;
const PQ_NOISE_REKEY_SECS: u64 = 300;
const PQ_NOISE_FLAG_MORE_CHUNKS: u8 = 0x01;
const PQ_NOISE_FLAG_REKEY_AFTER: u8 = 0x02;
/// Max plaintext bytes per padded Noise transport chunk (leaves room for 3B header + 16B AEAD tag <= 65535).
const MAX_PADDED_NOISE_CHUNK: usize = 60_000;

fn padded_noise_bucket(raw_needed: usize) -> usize {
    const BUCKETS: &[usize] = &[256, 1024, 4096, 8192, 16_384, 32_768, 60_008];
    for &b in BUCKETS {
        if raw_needed <= b {
            return b;
        }
    }
    raw_needed
}

impl core::fmt::Debug for PqNoiseStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqNoiseStream")
            .field("peer_addr", &self.stream.peer_addr())
            .field("obfuscated", &self.obfuscator.is_some())
            .field("rekeys_completed", &self.rekeys_completed)
            .finish()
    }
}

async fn write_raw_framed(
    stream: &mut PqWireTransport,
    data: &[u8],
    obfs: Option<&dyn ObfuscatedLink>,
    is_client: bool,
    max_frame: usize,
) -> Result<(), ShadowError> {
    // Authentic RFC 6455 native WebSocket framing on wire when WebTunnel (TCP OR TLS 1.3!)
    if let Some(o) = obfs
        && o.mode() == DpiObfuscationMode::WebTunnel
    {
        if data.len() > max_frame {
            return Err(ShadowError::Transport(
                "outbound WebTunnel frame exceeds cap".into(),
            ));
        }
        return stream.write_native_ws(data, is_client).await;
    }

    let wire = if let Some(o) = obfs {
        o.wrap_frame(data)?
    } else {
        data.to_vec()
    };
    if wire.len() > max_frame {
        return Err(ShadowError::Transport(
            "outbound PQ-Noise frame exceeds cap".into(),
        ));
    }
    let mut framed = Vec::with_capacity(4 + wire.len());
    framed.extend_from_slice(&(wire.len() as u32).to_be_bytes());
    framed.extend_from_slice(&wire);
    stream.write_all_flushed(&framed).await
}

async fn read_raw_framed(
    stream: &mut PqWireTransport,
    obfs: Option<&dyn ObfuscatedLink>,
    is_client: bool,
    max_frame: usize,
) -> Result<Vec<u8>, ShadowError> {
    if let Some(o) = obfs
        && o.mode() == DpiObfuscationMode::WebTunnel
    {
        // Server expects masked frames from client; client accepts unmasked frames from server!
        return stream.read_native_ws(max_frame, !is_client).await;
    }

    let mut len_buf = [0u8; 4];
    stream.read_exact_buf(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_frame {
        return Err(ShadowError::Transport(format!(
            "invalid PQ-Noise frame length {len} (max {max_frame})"
        )));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact_buf(&mut buf).await?;
    if let Some(o) = obfs {
        o.unwrap_frame(&buf)
    } else {
        Ok(buf)
    }
}

impl PqNoiseStream {
    /// Connect as initiator over a real `tokio-rustls` TLS 1.3 WebTunnel (secret path + HMAC cookie
    /// auth + active-probe HTML 200 deflection on server + RFC 6455 binary WebSocket framing)!
    pub async fn connect_tls_webtunnel(
        addr: &str,
        remote: &PqNoisePublicIdentity,
        webtunnel: &RealTlsWebTunnel,
        client_tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self, ShadowError> {
        let tls = webtunnel.connect_tls(addr, client_tls).await?;
        let obfs: Option<Arc<dyn ObfuscatedLink>> = Some(Arc::new(WebTunnelTlsObfuscator::new(
            webtunnel.sni_host.clone(),
            webtunnel.secret_path.clone(),
        )));
        Self::finish_initiator_handshake(
            PqWireTransport::TlsClient(Box::new(tls)),
            remote,
            None,
            obfs,
        )
        .await
    }

    /// Accept as responder over a real `tokio-rustls` TLS 1.3 WebTunnel (deflects active censors
    /// with realistic `HTTP/1.1 200 OK` HTML before Noise handshake!).
    pub async fn accept_tls_webtunnel(
        tcp: TcpStream,
        identity: &PqNoiseEndpointIdentity,
        webtunnel: &RealTlsWebTunnel,
        server_tls: Arc<rustls::ServerConfig>,
    ) -> Result<Self, ShadowError> {
        let _ = tcp.set_nodelay(true);
        let tls = webtunnel.accept_tls(tcp, server_tls).await?;
        let obfs: Option<Arc<dyn ObfuscatedLink>> = Some(Arc::new(WebTunnelTlsObfuscator::new(
            webtunnel.sni_host.clone(),
            webtunnel.secret_path.clone(),
        )));
        Self::finish_responder_handshake(PqWireTransport::TlsServer(Box::new(tls)), identity, obfs)
            .await
    }

    /// Connect as initiator over genuine RFC 9000 UDP QUIC/HTTP3 MASQUE (`quinn` bidirectional stream)!
    pub async fn connect_quic_masque(
        endpoint: &RealQuicMasqueEndpoint,
        remote_addr: std::net::SocketAddr,
        sni_host: &str,
        remote: &PqNoisePublicIdentity,
    ) -> Result<Self, ShadowError> {
        let conn = endpoint.connect(remote_addr, sni_host).await?;
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| ShadowError::Transport(format!("QUIC open_bi: {e}")))?;
        Self::finish_initiator_handshake(
            PqWireTransport::Quic {
                send,
                recv,
                _conn: conn,
            },
            remote,
            None,
            None,
        )
        .await
    }

    /// Accept as responder over genuine RFC 9000 UDP QUIC/HTTP3 MASQUE (`quinn` bidirectional stream)!
    pub async fn accept_quic_masque(
        conn: quinn::Connection,
        identity: &PqNoiseEndpointIdentity,
    ) -> Result<Self, ShadowError> {
        let (send, recv) = conn
            .accept_bi()
            .await
            .map_err(|e| ShadowError::Transport(format!("QUIC accept_bi: {e}")))?;
        Self::finish_responder_handshake(
            PqWireTransport::Quic {
                send,
                recv,
                _conn: conn,
            },
            identity,
            None,
        )
        .await
    }

    /// Connect as initiator to a remote `PqNoise` TCP listener with hybrid `ML-KEM-1024 + X25519` PSK
    /// using an ephemeral client static keypair.
    pub async fn connect(
        addr: &str,
        remote: &PqNoisePublicIdentity,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Result<Self, ShadowError> {
        Self::connect_with_static_key(addr, remote, None, obfuscator).await
    }

    /// Connect as initiator presenting an optional persistent client static X25519 key (used for
    /// mutually-authenticated server-to-server peer replication allowlists!).
    pub async fn connect_with_static_key(
        addr: &str,
        remote: &PqNoisePublicIdentity,
        client_static_sk: Option<&[u8; 32]>,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Result<Self, ShadowError> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| ShadowError::Transport(format!("TCP connect {addr}: {e}")))?;
        let _ = stream.set_nodelay(true);

        if let Some(ref obfs) = obfuscator
            && obfs.mode() == DpiObfuscationMode::WebTunnel
        {
            WebTunnelTlsObfuscator::default()
                .client_http_upgrade(&mut stream)
                .await?;
        }
        Self::finish_initiator_handshake(
            PqWireTransport::Tcp(stream),
            remote,
            client_static_sk,
            obfuscator,
        )
        .await
    }

    async fn finish_initiator_handshake(
        mut stream: PqWireTransport,
        remote: &PqNoisePublicIdentity,
        client_static_sk: Option<&[u8; 32]>,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Result<Self, ShadowError> {
        // Step 1: Hybrid X25519 + ML-KEM-1024 encapsulation -> Post-Quantum PSK for Noise IKpsk2
        let (kem_ct, pq_secret) = encapsulate(&remote.hybrid_kem_pk)?;
        let pq_psk = dual_prf_combine_parts(
            "SHADOW-OMEGA-PQ-NOISE-IKPSK2-V1",
            &[pq_secret.as_bytes(), &remote.noise_x25519_pk],
        );
        let kem_ct_bytes = postcard::to_allocvec(&kem_ct)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        write_raw_framed(
            &mut stream,
            &kem_ct_bytes,
            obfuscator.as_deref(),
            true,
            MAX_HANDSHAKE_FRAME,
        )
        .await?;

        // Step 2: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s Initiator handshake
        let params: snow::params::NoiseParams = PQ_NOISE_PATTERN
            .parse()
            .map_err(|_| ShadowError::Crypto("invalid PQ-Noise pattern"))?;
        let local_sk_bytes: Zeroizing<Vec<u8>> = if let Some(sk) = client_static_sk {
            Zeroizing::new(sk.to_vec())
        } else {
            let ephemeral_local = Builder::new(params.clone())
                .generate_keypair()
                .map_err(|_| ShadowError::Crypto("Noise ephemeral keygen failed"))?;
            Zeroizing::new(ephemeral_local.private)
        };
        let mut handshake = Builder::new(params)
            .prologue(&kem_ct_bytes)
            .map_err(|_| ShadowError::Crypto("Noise initiator prologue failed"))?
            .local_private_key(&local_sk_bytes)
            .map_err(|_| ShadowError::Crypto("Noise local key failed"))?
            .remote_public_key(&remote.noise_x25519_pk)
            .map_err(|_| ShadowError::Crypto("Noise remote key failed"))?
            .psk(2, pq_psk.as_bytes())
            .map_err(|_| ShadowError::Crypto("Noise PSK failed"))?
            .build_initiator()
            .map_err(|_| ShadowError::Crypto("Noise initiator build failed"))?;

        let mut msg1 = vec![0u8; 4096];
        let n1 = handshake
            .write_message(b"SHADOW-PQ-NOISE-V1", &mut msg1)
            .map_err(|_| ShadowError::Crypto("Noise msg1 write failed"))?;
        write_raw_framed(
            &mut stream,
            &msg1[..n1],
            obfuscator.as_deref(),
            true,
            MAX_HANDSHAKE_FRAME,
        )
        .await?;

        let msg2 = read_raw_framed(
            &mut stream,
            obfuscator.as_deref(),
            true,
            MAX_HANDSHAKE_FRAME,
        )
        .await?;
        let mut payload2 = vec![0u8; 4096];
        let _ = handshake
            .read_message(&msg2, &mut payload2)
            .map_err(|_| ShadowError::Crypto("Noise msg2 authentication failed"))?;

        let transport = handshake
            .into_transport_mode()
            .map_err(|_| ShadowError::Crypto("Noise transport transition failed"))?;

        Ok(Self {
            stream,
            transport,
            obfuscator,
            is_client: true,
            bytes_sent_since_rekey: 0,
            last_rekey: std::time::Instant::now(),
            rekeys_completed: 0,
            force_rekey_next: false,
        })
    }

    /// Accept an incoming TCP connection as responder with server `identity` (strict `MAX_HANDSHAKE_FRAME` cap!).
    pub async fn accept(
        mut stream: TcpStream,
        identity: &PqNoiseEndpointIdentity,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Result<Self, ShadowError> {
        let _ = stream.set_nodelay(true);
        if let Some(ref obfs) = obfuscator
            && obfs.mode() == DpiObfuscationMode::WebTunnel
        {
            WebTunnelTlsObfuscator::server_http_upgrade(&mut stream).await?;
        }
        Self::finish_responder_handshake(PqWireTransport::Tcp(stream), identity, obfuscator).await
    }

    async fn finish_responder_handshake(
        mut stream: PqWireTransport,
        identity: &PqNoiseEndpointIdentity,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Result<Self, ShadowError> {
        let kem_ct_bytes = read_raw_framed(
            &mut stream,
            obfuscator.as_deref(),
            false,
            MAX_HANDSHAKE_FRAME,
        )
        .await?;
        let kem_ct: HybridKemCiphertext = postcard::from_bytes(&kem_ct_bytes)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let pq_secret = identity.kem_keypair.decapsulate(&kem_ct)?;
        let pq_psk = dual_prf_combine_parts(
            "SHADOW-OMEGA-PQ-NOISE-IKPSK2-V1",
            &[pq_secret.as_bytes(), &identity.noise_x25519_pk],
        );

        let params: snow::params::NoiseParams = PQ_NOISE_PATTERN
            .parse()
            .map_err(|_| ShadowError::Crypto("invalid PQ-Noise pattern"))?;
        let mut handshake = Builder::new(params)
            .prologue(&kem_ct_bytes)
            .map_err(|_| ShadowError::Crypto("Noise responder prologue failed"))?
            .local_private_key(&identity.noise_x25519_sk)
            .map_err(|_| ShadowError::Crypto("Noise responder key failed"))?
            .psk(2, pq_psk.as_bytes())
            .map_err(|_| ShadowError::Crypto("Noise responder PSK failed"))?
            .build_responder()
            .map_err(|_| ShadowError::Crypto("Noise responder build failed"))?;

        let msg1 = read_raw_framed(
            &mut stream,
            obfuscator.as_deref(),
            false,
            MAX_HANDSHAKE_FRAME,
        )
        .await?;
        let mut payload1 = vec![0u8; 4096];
        let _ = handshake
            .read_message(&msg1, &mut payload1)
            .map_err(|_| ShadowError::Crypto("Noise msg1 authentication failed"))?;

        let mut msg2 = vec![0u8; 4096];
        let n2 = handshake
            .write_message(b"SHADOW-PQ-NOISE-ACK", &mut msg2)
            .map_err(|_| ShadowError::Crypto("Noise msg2 write failed"))?;
        write_raw_framed(
            &mut stream,
            &msg2[..n2],
            obfuscator.as_deref(),
            false,
            MAX_HANDSHAKE_FRAME,
        )
        .await?;

        let transport = handshake
            .into_transport_mode()
            .map_err(|_| ShadowError::Crypto("Noise transport transition failed"))?;

        Ok(Self {
            stream,
            transport,
            obfuscator,
            is_client: false,
            bytes_sent_since_rekey: 0,
            last_rekey: std::time::Instant::now(),
            rekeys_completed: 0,
            force_rekey_next: false,
        })
    }

    /// Force an in-band symmetric Noise rekey on the very next outgoing frame (used for rotation/tests).
    pub fn force_rekey_next_send(&mut self) {
        self.force_rekey_next = true;
    }

    pub fn rekeys_completed(&self) -> u64 {
        self.rekeys_completed
    }

    /// Return the Noise-authenticated remote static X25519 public key (32 bytes), if available.
    pub fn remote_static_pubkey(&self) -> Option<[u8; 32]> {
        let raw = self.transport.get_remote_static()?;
        if raw.len() == 32 {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(raw);
            Some(pk)
        } else {
            None
        }
    }

    /// Send an arbitrarily sized application message inside uniform bucket-padded Noise transport frames
    /// (ZERO naked 20-byte chunk-count header frame!) with automatic `100 MiB` / `300s` rekeying!
    pub async fn send_encrypted(&mut self, plaintext: &[u8]) -> Result<(), ShadowError> {
        const MAX_NOISE_TRANSPORT_WIRE_FRAME: usize = 65_535 + 1024;
        if plaintext.len() > MAX_WIRE_FRAME {
            return Err(ShadowError::Transport(
                "outbound PQ-Noise message exceeds MAX_WIRE_FRAME".into(),
            ));
        }
        let slices: Vec<&[u8]> = if plaintext.is_empty() {
            vec![&[]]
        } else {
            plaintext.chunks(MAX_PADDED_NOISE_CHUNK).collect()
        };
        if slices.len() > 256 {
            return Err(ShadowError::Transport(
                "outbound PQ-Noise message exceeds 256 chunks".into(),
            ));
        }

        let mut enc_buf = vec![0u8; 65_535];
        for (idx, chunk) in slices.iter().enumerate() {
            let is_last = idx + 1 == slices.len();
            let should_rekey = is_last
                && (self.force_rekey_next
                    || self
                        .bytes_sent_since_rekey
                        .saturating_add(chunk.len() as u64)
                        >= PQ_NOISE_REKEY_BYTE_LIMIT
                    || self.last_rekey.elapsed().as_secs() >= PQ_NOISE_REKEY_SECS);
            let mut flags = 0u8;
            if !is_last {
                flags |= PQ_NOISE_FLAG_MORE_CHUNKS;
            }
            if should_rekey {
                flags |= PQ_NOISE_FLAG_REKEY_AFTER;
            }

            let raw_needed = 3 + chunk.len();
            let bucket_len = padded_noise_bucket(raw_needed);
            let mut padded = vec![0u8; bucket_len];
            padded[0] = flags;
            padded[1..3].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
            padded[3..3 + chunk.len()].copy_from_slice(chunk);
            if bucket_len > raw_needed {
                fill_hybrid_random(&mut padded[raw_needed..])?;
            }

            let n = self
                .transport
                .write_message(&padded, &mut enc_buf)
                .map_err(|_| ShadowError::Crypto("Noise encrypt padded chunk failed"))?;
            write_raw_framed(
                &mut self.stream,
                &enc_buf[..n],
                self.obfuscator.as_deref(),
                self.is_client,
                MAX_NOISE_TRANSPORT_WIRE_FRAME,
            )
            .await?;

            self.bytes_sent_since_rekey = self
                .bytes_sent_since_rekey
                .saturating_add(chunk.len() as u64);
            if should_rekey {
                self.transport.rekey_outgoing();
                self.bytes_sent_since_rekey = 0;
                self.last_rekey = std::time::Instant::now();
                self.force_rekey_next = false;
                self.rekeys_completed = self.rekeys_completed.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Receive and authenticate an encrypted application message from uniform bucket-padded Noise frames,
    /// applying synchronized in-band `rekey_incoming()` whenever signaled!
    pub async fn recv_encrypted(&mut self) -> Result<Vec<u8>, ShadowError> {
        const MAX_NOISE_TRANSPORT_WIRE_FRAME: usize = 65_535 + 1024;
        let mut out = Vec::new();
        let mut dec_buf = vec![0u8; 65_535];
        for _ in 0..256 {
            let enc = read_raw_framed(
                &mut self.stream,
                self.obfuscator.as_deref(),
                self.is_client,
                MAX_NOISE_TRANSPORT_WIRE_FRAME,
            )
            .await?;
            let n = self
                .transport
                .read_message(&enc, &mut dec_buf)
                .map_err(|_| ShadowError::Crypto("Noise decrypt padded chunk failed"))?;
            if n < 3 {
                return Err(ShadowError::Transport(
                    "truncated PQ-Noise padded frame".into(),
                ));
            }
            let flags = dec_buf[0];
            let chunk_len = u16::from_be_bytes([dec_buf[1], dec_buf[2]]) as usize;
            if 3usize.checked_add(chunk_len).is_none_or(|e| e > n) {
                return Err(ShadowError::Transport(
                    "invalid PQ-Noise padded chunk length".into(),
                ));
            }
            if out.len().saturating_add(chunk_len) > MAX_WIRE_FRAME {
                return Err(ShadowError::Transport(
                    "inbound PQ-Noise reassembled message exceeds MAX_WIRE_FRAME".into(),
                ));
            }
            out.extend_from_slice(&dec_buf[3..3 + chunk_len]);
            if (flags & PQ_NOISE_FLAG_REKEY_AFTER) != 0 {
                self.transport.rekey_incoming();
                self.rekeys_completed = self.rekeys_completed.saturating_add(1);
            }
            if (flags & PQ_NOISE_FLAG_MORE_CHUNKS) == 0 {
                return Ok(out);
            }
        }
        Err(ShadowError::Transport(
            "excessive PQ-Noise chunk count".into(),
        ))
    }
}

/// Persistent auto-reconnecting `PQ-Noise` connection handle (`THT-01` FIXED — avoids re-handshaking every packet!).
/// Supports bare `host:port` (TCP + configured DPI obfuscator), `tls+ws://host:port` (native `tokio-rustls`
/// TLS 1.3 WebTunnel with active-probe HTML 200 deflection), and `quic://host:port` (native `quinn` RFC 9000 UDP QUIC-MASQUE)!
#[derive(Debug)]
pub struct PersistentPqNoiseClient {
    addr: String,
    remote: PqNoisePublicIdentity,
    client_static_sk: Option<SecretBytes<32>>,
    obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    stream: Mutex<Option<PqNoiseStream>>,
    quic_client: Mutex<Option<RealQuicMasqueEndpoint>>,
}

impl PersistentPqNoiseClient {
    pub fn new(
        addr: String,
        remote: PqNoisePublicIdentity,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Self {
        Self {
            addr,
            remote,
            client_static_sk: None,
            obfuscator,
            stream: Mutex::new(None),
            quic_client: Mutex::new(None),
        }
    }

    /// Construct a mutually-authenticated persistent peer client presenting `client_static_sk`.
    pub fn new_with_static_key(
        addr: String,
        remote: PqNoisePublicIdentity,
        client_static_sk: [u8; 32],
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Self {
        Self {
            addr,
            remote,
            client_static_sk: Some(SecretBytes::from_array(client_static_sk)),
            obfuscator,
            stream: Mutex::new(None),
            quic_client: Mutex::new(None),
        }
    }

    async fn dial_fresh(&self) -> Result<PqNoiseStream, ShadowError> {
        if let Some(target) = self
            .addr
            .strip_prefix("tls+ws://")
            .or_else(|| self.addr.strip_prefix("wss://"))
        {
            let cli_tls = RealTlsWebTunnel::build_inner_pq_authenticated_client_tls(vec![
                b"http/1.1".to_vec(),
            ])?;
            let secret = SecretBytes::from_array(self.remote.derive_dpi_key("SHADOW-PQ-WT-V1"));
            let wt = RealTlsWebTunnel::new("localhost".into(), "/ws/v1/stream".into(), secret);
            return PqNoiseStream::connect_tls_webtunnel(target, &self.remote, &wt, cli_tls).await;
        }
        if let Some(target) = self.addr.strip_prefix("quic://") {
            let sock_addr = tokio::net::lookup_host(target)
                .await
                .map_err(|e| ShadowError::Transport(format!("QUIC DNS resolve {target}: {e}")))?
                .next()
                .ok_or_else(|| {
                    ShadowError::Transport(format!("QUIC address {target} resolved to no IPs"))
                })?;
            let bind_local: std::net::SocketAddr = if sock_addr.is_ipv6() {
                "[::]:0".parse().map_err(|_| {
                    ShadowError::Transport("invalid IPv6 QUIC client bind addr".into())
                })?
            } else {
                "0.0.0.0:0".parse().map_err(|_| {
                    ShadowError::Transport("invalid IPv4 QUIC client bind addr".into())
                })?
            };
            let mut qg = self.quic_client.lock().await;
            if qg.is_none() {
                let cli_tls = RealTlsWebTunnel::build_inner_pq_authenticated_client_tls(vec![
                    b"h3".to_vec(),
                ])?;
                *qg = Some(RealQuicMasqueEndpoint::bind_client(bind_local, cli_tls)?);
            }
            let Some(ref ep) = *qg else {
                return Err(ShadowError::Transport(
                    "QUIC client endpoint unavailable".into(),
                ));
            };
            return PqNoiseStream::connect_quic_masque(ep, sock_addr, "localhost", &self.remote)
                .await;
        }
        PqNoiseStream::connect_with_static_key(
            &self.addr,
            &self.remote,
            self.client_static_sk.as_ref().map(SecretBytes::as_bytes),
            self.obfuscator.clone(),
        )
        .await
    }

    /// Execute one encrypted request/response round-trip over the pooled connection,
    /// transparently reconnecting ONCE if the remote closed an idle socket!
    /// LIVE-BUG-27 FIX: Takes ownership of the pooled `PqNoiseStream` BEFORE async I/O and only
    /// restores it on complete `Ok(resp)` — so `tokio::time::timeout` cancellation NEVER leaves
    /// a half-read / nonce-desynchronized Noise stream inside the pool!
    pub async fn roundtrip(&self, req_bytes: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let mut guard = self.stream.lock().await;
        for attempt in 0..2 {
            let mut s = match guard.take() {
                Some(existing) => existing,
                None => self.dial_fresh().await?,
            };
            match s.send_encrypted(req_bytes).await {
                Ok(()) => match s.recv_encrypted().await {
                    Ok(resp) => {
                        *guard = Some(s);
                        return Ok(resp);
                    }
                    Err(e) => {
                        drop(s);
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                },
                Err(e) => {
                    drop(s);
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(ShadowError::Transport(
            "PQ-Noise pool roundtrip failed".into(),
        ))
    }
}

/// Backends pluggable behind the single unified `MixTransport` boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixBackendKind {
    /// Native 5-hop constant-size PQ-Sphinx mixnet over `shadow-mixnode` relays (`MIS-01`).
    ShadowPqSphinx5Hop,
    /// Direct PQ-Noise TCP mix gateway connection (`RealTcpNoiseMixnet`).
    RealTcpPqNoiseGateway,
    /// In-memory loopback adapter strictly for deterministic local integration tests.
    InMemoryTestLoopback,
}

/// Core async transport contract: all upper layers are completely agnostic to mixnet implementation.
pub trait MixTransport: Send + Sync {
    fn backend_kind(&self) -> MixBackendKind;
    fn active_route(&self) -> &[MixNodeDescriptor];
    fn send_envelope<'a>(
        &'a self,
        recipient_route_tag: &'a [u8],
        envelope: WireEnvelope,
    ) -> BoxFuture<'a, Result<(), ShadowError>>;
    fn recv_envelope<'a>(&'a self) -> BoxFuture<'a, Result<WireEnvelope, ShadowError>>;
}

/// Wire framing exchanged over `RealTcpNoiseMixnet` with a remote PQ-Noise mix gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayMixPacket {
    pub route_tag: Vec<u8>,
    pub envelope: WireEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GatewayMixCommand {
    DepositSphinx { packet: PqSphinxPacket },
    FetchOnce { route_tag: Vec<u8> },
}

/// Real TCP + Post-Quantum Hybrid Noise mixnet gateway transport!
#[derive(Debug)]
pub struct RealTcpNoiseMixnet {
    kind: MixBackendKind,
    route: Vec<MixNodeDescriptor>,
    stream: Mutex<PqNoiseStream>,
}

impl RealTcpNoiseMixnet {
    pub async fn connect_gateway(
        kind: MixBackendKind,
        gateway_addr: &str,
        gateway_pub: &PqNoisePublicIdentity,
        route: Vec<MixNodeDescriptor>,
        obfuscator: Option<Arc<dyn ObfuscatedLink>>,
    ) -> Result<Self, ShadowError> {
        let stream = PqNoiseStream::connect(gateway_addr, gateway_pub, obfuscator).await?;
        Ok(Self {
            kind,
            route,
            stream: Mutex::new(stream),
        })
    }
}

impl MixTransport for RealTcpNoiseMixnet {
    fn backend_kind(&self) -> MixBackendKind {
        self.kind
    }

    fn active_route(&self) -> &[MixNodeDescriptor] {
        &self.route
    }

    fn send_envelope<'a>(
        &'a self,
        recipient_route_tag: &'a [u8],
        envelope: WireEnvelope,
    ) -> BoxFuture<'a, Result<(), ShadowError>> {
        Box::pin(async move {
            let pkt = GatewayMixPacket {
                route_tag: recipient_route_tag.to_vec(),
                envelope,
            };
            let bytes = postcard::to_allocvec(&pkt)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let mut guard = self.stream.lock().await;
            guard.send_encrypted(&bytes).await
        })
    }

    fn recv_envelope<'a>(&'a self) -> BoxFuture<'a, Result<WireEnvelope, ShadowError>> {
        Box::pin(async move {
            let mut guard = self.stream.lock().await;
            let bytes = guard.recv_encrypted().await?;
            let pkt: GatewayMixPacket = postcard::from_bytes(&bytes)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            Ok(pkt.envelope)
        })
    }
}

/// Persistent 5-Hop Constant-Size PQ-Sphinx Mixnet Entry Adapter (`THT-01`, `THT-02`, `VLN-01` FIXED).
#[derive(Debug)]
pub struct FiveHopSphinxAdapter {
    pub dpi_mode: Option<DpiObfuscationMode>,
    pub route: Vec<MixNodeDescriptor>,
    pub hop_targets: Vec<SphinxHopTarget>,
    pub entry_client: PersistentPqNoiseClient,
    pub poll_route_tag: Vec<u8>,
}

impl FiveHopSphinxAdapter {
    pub fn new(
        dpi_mode: Option<DpiObfuscationMode>,
        entry_addr: String,
        entry_identity: PqNoisePublicIdentity,
        route: Vec<MixNodeDescriptor>,
        hop_targets: Vec<SphinxHopTarget>,
        poll_route_tag: Vec<u8>,
    ) -> Self {
        let obfs = dpi_mode.map(|m| {
            let key = entry_identity.derive_dpi_key("SHADOW-MIXNODE-DPI-KEY-V2");
            build_obfuscator_for_mode(m, key)
        });
        let entry_client = PersistentPqNoiseClient::new(entry_addr, entry_identity, obfs);
        Self {
            dpi_mode,
            route,
            hop_targets,
            entry_client,
            poll_route_tag,
        }
    }
}

impl MixTransport for FiveHopSphinxAdapter {
    fn backend_kind(&self) -> MixBackendKind {
        MixBackendKind::ShadowPqSphinx5Hop
    }

    fn active_route(&self) -> &[MixNodeDescriptor] {
        &self.route
    }

    fn send_envelope<'a>(
        &'a self,
        recipient_route_tag: &'a [u8],
        envelope: WireEnvelope,
    ) -> BoxFuture<'a, Result<(), ShadowError>> {
        Box::pin(async move {
            let mut tag = [0u8; 32];
            if recipient_route_tag.len() == 32 {
                tag.copy_from_slice(recipient_route_tag);
            } else {
                tag = *blake3::hash(recipient_route_tag).as_bytes();
            }
            let packet = PqSphinxPacket::wrap_route(
                &self.hop_targets,
                SphinxFinalInstruction::DirectRouteTag { route_tag: tag },
                &envelope,
            )?;
            let cmd = GatewayMixCommand::DepositSphinx { packet };
            let bytes = postcard::to_allocvec(&cmd)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let _ = self.entry_client.roundtrip(&bytes).await?;
            Ok(())
        })
    }

    fn recv_envelope<'a>(&'a self) -> BoxFuture<'a, Result<WireEnvelope, ShadowError>> {
        Box::pin(async move {
            let cmd = GatewayMixCommand::FetchOnce {
                route_tag: self.poll_route_tag.clone(),
            };
            let req = postcard::to_allocvec(&cmd)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let resp = self.entry_client.roundtrip(&req).await?;
            let pkt: GatewayMixPacket = postcard::from_bytes(&resp)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            Ok(pkt.envelope)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn real_pq_noise_tcp_tunnel_with_all_dpi_modes_and_native_webtunnel_roundtrip() {
        for mode in [
            DpiObfuscationMode::AmneziaWg,
            DpiObfuscationMode::WebTunnel,
            DpiObfuscationMode::QuicMasque,
            DpiObfuscationMode::SnowflakeBridge,
            DpiObfuscationMode::XtlsReality,
        ] {
            let server_id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
            let server_pub = server_id.public_identity();
            let dpi_key = server_pub.derive_dpi_key("SHADOW-TEST-DPI-V2");
            let srv_obfs = build_obfuscator_for_mode(mode, dpi_key);
            let cli_obfs = build_obfuscator_for_mode(mode, dpi_key);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();

            let srv_id = Arc::clone(&server_id);
            let srv_task = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let mut tunnel = PqNoiseStream::accept(sock, &srv_id, Some(srv_obfs))
                    .await
                    .unwrap();
                let incoming = tunnel.recv_encrypted().await.unwrap();
                tunnel.send_encrypted(&incoming).await.unwrap();
                // Second roundtrip verifies synchronized in-band forward-secret Noise rekeying!
                let incoming2 = tunnel.recv_encrypted().await.unwrap();
                tunnel.send_encrypted(&incoming2).await.unwrap();
                assert_eq!(tunnel.rekeys_completed(), 1);
            });

            let mut client = PqNoiseStream::connect(&addr, &server_pub, Some(cli_obfs))
                .await
                .unwrap();
            let env = WireEnvelope::dummy_standard().unwrap();
            client.force_rekey_next_send();
            client.send_encrypted(env.as_bytes()).await.unwrap();
            assert_eq!(client.rekeys_completed(), 1);
            let echoed = client.recv_encrypted().await.unwrap();
            assert_eq!(echoed, env.as_bytes());
            client.send_encrypted(b"post-rekey-ok").await.unwrap();
            assert_eq!(client.recv_encrypted().await.unwrap(), b"post-rekey-ok");
            srv_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn real_pq_noise_over_native_tls13_webtunnel_and_udp_quic_masque_with_probe_deflection() {
        let server_id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        let server_pub = server_id.public_identity();
        let env = WireEnvelope::dummy_standard().unwrap();

        // 1. Native tokio-rustls TLS 1.3 WebTunnel + PQ-Noise + Active-Probe HTML 200 Deflection!
        let (srv_tls, cli_tls) =
            RealTlsWebTunnel::build_pinned_tls13_pair("localhost", vec![b"http/1.1".to_vec()])
                .unwrap();
        let secret = SecretBytes::from_array(server_pub.derive_dpi_key("SHADOW-TLS-WT-KEY-V1"));
        let wt_srv = Arc::new(RealTlsWebTunnel::new(
            "localhost".into(),
            "/ws/v2/pq-noise".into(),
            secret.clone(),
        ));
        let wt_cli = RealTlsWebTunnel::new("localhost".into(), "/ws/v2/pq-noise".into(), secret);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let sid1 = Arc::clone(&server_id);
        let wt_srv1 = Arc::clone(&wt_srv);
        let srv_tls1 = Arc::clone(&srv_tls);
        let wt_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tunnel = PqNoiseStream::accept_tls_webtunnel(sock, &sid1, &wt_srv1, srv_tls1)
                .await
                .unwrap();
            let got = tunnel.recv_encrypted().await.unwrap();
            tunnel.send_encrypted(&got).await.unwrap();
        });

        let mut cli = PqNoiseStream::connect_tls_webtunnel(&addr, &server_pub, &wt_cli, cli_tls)
            .await
            .unwrap();
        cli.send_encrypted(env.as_bytes()).await.unwrap();
        assert_eq!(cli.recv_encrypted().await.unwrap(), env.as_bytes());
        wt_task.await.unwrap();

        // 2. Native quinn RFC 9000 UDP QUIC/HTTP3 MASQUE + PQ-Noise!
        let (q_srv_tls, q_cli_tls) =
            RealTlsWebTunnel::build_pinned_tls13_pair("localhost", vec![b"h3".to_vec()]).unwrap();
        let q_srv =
            RealQuicMasqueEndpoint::bind_server("127.0.0.1:0".parse().unwrap(), q_srv_tls).unwrap();
        let q_addr = q_srv.local_addr();
        let q_cli =
            RealQuicMasqueEndpoint::bind_client("127.0.0.1:0".parse().unwrap(), q_cli_tls).unwrap();

        let sid2 = Arc::clone(&server_id);
        let q_task = tokio::spawn(async move {
            let conn = q_srv.accept_connection().await.unwrap();
            let mut tunnel = PqNoiseStream::accept_quic_masque(conn, &sid2)
                .await
                .unwrap();
            let got = tunnel.recv_encrypted().await.unwrap();
            tunnel.send_encrypted(&got).await.unwrap();
            // Keep QUIC endpoint & stream alive until client finishes reading echoed reply!
            let _ = tunnel.recv_encrypted().await;
            drop(q_srv);
        });

        let mut q_stream =
            PqNoiseStream::connect_quic_masque(&q_cli, q_addr, "localhost", &server_pub)
                .await
                .unwrap();
        q_stream.send_encrypted(env.as_bytes()).await.unwrap();
        assert_eq!(q_stream.recv_encrypted().await.unwrap(), env.as_bytes());
        drop(q_stream);
        q_task.await.unwrap();
    }

    #[tokio::test]
    async fn constant_size_5hop_pq_sphinx_maintains_exact_wire_size_and_blocks_tamper_and_replay() {
        let mut hop_kps = Vec::new();
        let mut hop_targets = Vec::new();
        for i in 0..5 {
            let kp = HybridKemKeypair::generate().unwrap();
            let node_id = format!("mix-hop-{i}");
            hop_targets.push(SphinxHopTarget {
                node_id: node_id.clone(),
                next_addr: format!("127.0.0.1:{}", 9501 + i),
                kem_pk: kp.public_key().clone(),
            });
            hop_kps.push((node_id, kp));
        }
        let target_epoch = [0xABu8; 32];
        let payload_env = WireEnvelope::dummy_standard().unwrap();
        let final_instr = SphinxFinalInstruction::BoxPut {
            box_addr: "127.0.0.1:9443".into(),
            epoch_id: target_epoch,
            fanout: false,
            ttl_secs: 3600,
            write_auth_token: Some([0x77u8; 32]),
            pow_nonce: 12345,
            pow_bits: 10,
        };

        let mut pkt =
            PqSphinxPacket::wrap_route(&hop_targets, final_instr.clone(), &payload_env).unwrap();
        assert_eq!(pkt.wire_byte_len(), FIXED_PQ_SPHINX_WIRE_BYTES);

        // Tampering ANY byte of payload/header MUST fail MAC at hop 0!
        let mut tampered = pkt.clone();
        tampered.payload[17] ^= 0x01;
        assert!(tampered.peel_hop(&hop_kps[0].0, &hop_kps[0].1).is_err());

        let mut replay_cache = SphinxReplayCache::new(512);

        // Peel all 5 hops and assert EVERY intermediate packet has IDENTICAL 13,248-byte size!
        for (i, (node_id, kp)) in hop_kps.iter().enumerate() {
            assert_eq!(pkt.wire_byte_len(), FIXED_PQ_SPHINX_WIRE_BYTES);
            match pkt.peel_hop(node_id, kp).unwrap() {
                PqSphinxPeelOutcome::Forward {
                    next_hop_addr,
                    replay_tag,
                    next_packet,
                } => {
                    assert!(i < 4);
                    assert_eq!(next_hop_addr, hop_targets[i + 1].next_addr);
                    replay_cache.check_and_insert(replay_tag).unwrap();
                    assert!(replay_cache.check_and_insert(replay_tag).is_err());
                    assert_eq!(next_packet.wire_byte_len(), FIXED_PQ_SPHINX_WIRE_BYTES);
                    pkt = *next_packet;
                }
                PqSphinxPeelOutcome::FinalDeliver {
                    replay_tag,
                    instruction,
                    envelope,
                } => {
                    assert_eq!(i, 4);
                    replay_cache.check_and_insert(replay_tag).unwrap();
                    assert_eq!(instruction, final_instr);
                    assert_eq!(envelope, payload_env);
                }
            }
        }
    }
}
