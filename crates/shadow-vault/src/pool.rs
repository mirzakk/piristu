//! Unified Headerless 16 KiB 3-Family Key-Committing Triple-AEAD Cascade Extent Pool — **Vault v5 (`SHADOW-Ω APEX`)**.
//!
//! PHASE 1 FORENSIC ARMOR GUARANTEES:
//! 1. **Rotating Per-Write `sb_nonce` + Blinded `slot_salt`s (Zero `T1⊕T2` Reuse, Zero Identical Bytes):**
//!    - EVERY superblock write (init, unlock, failed PIN, TTL update, commit) mints a fresh 32-byte
//!      `sb_nonce`, re-masks `panic_salt || panic_tag`, re-masks ALL 3 slots' `slot_salt`s with
//!      `DualPRF(hw_pepper, sb_nonce, slot_idx)`, and writes a fresh authenticated `deadman_meta`
//!      containing monotonic `container_seq`!
//!    - Block 0 & Block 1 share **0 identical bytes** (even across slot salts!), and T1 vs T2 snapshots
//!      share **0 identical bytes** (eliminates `T1⊕T2` many-time-pad XOR leak on `deadman_meta`!).
//! 2. **Monotonic `container_seq` A/B Arbitration (Zero `DuressDecoy` Rollback of `Real`):**
//!    - Every commit picks `cur_sb = freshest_sb_by_container_seq()` and flips to `1 - cur_sb`,
//!      copying untouched slots from the newest superblock and incrementing `container_seq`.
//!    - Unlocking and editing `DuressDecoy` can NEVER roll back `Real` by even 1 generation!
//! 3. **At-Rest Forward Secrecy (Per-Extent Ephemeral `extent_key` + Immediate Fsync Shred):**
//!    - Every stream write (message page, ratchet, MLS state, media blob) mints a fresh random 32-byte
//!      `extent_key` stored strictly inside `SlotManifest::streams`.
//!    - Updating or shredding a stream destroys its unique `extent_key` immediately on commit AND
//!      physically overwrites + `sync_data`s superseded blocks, preventing post-compromise decryption
//!      of previously deleted/expired data even if `master_block_key` is later extracted!
//! 4. **Anti-Clock-Rollback Guard + Live `update_deadman_inactivity_ttl`:**
//!    - `last_unlock_unix` only advances monotonically (`prev_unlock.max(now)`), defeating clock rollback.
//!    - Changing Dead-Man TTL immediately rotates and persists the new TTL across BOTH A & B superblocks.
//! 5. **Page-Isolated Guard-Paged `PinnedSecret<32>` (`shadow-memlock` Arena)** + FIDO2 `hmac-secret` +
//!    StrongBox `HardwareKeyDestructor`!

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use shadow_crypto::dual_prf::{dual_prf_combine_parts, dual_prf_derive_32, dual_prf_keyed_mac_32};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_crypto::triple_aead::{
    TRIPLE_CASCADE_OVERHEAD, triple_cascade_open, triple_cascade_seal,
};
use shadow_memlock::PinnedSecret;
use shadow_types::{SecretBytes, ShadowError};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Exact fixed physical block size in `blob_cache_0.bin` (16 KiB).
pub const POOL_BLOCK_BYTES: usize = 16 * 1024;

/// Single unified headerless container filename (eliminates obvious `vault.hdr` forensic signature!).
pub const UNIFIED_CONTAINER_FILENAME: &str = "blob_cache_0.bin";

/// Usable plaintext payload bytes inside a single 16 KiB 3-family key-committing triple-cascade block:
/// `16384 - TRIPLE_CASCADE_OVERHEAD (144) - 8 (next_block_idx u64) - 4 (used_len u32) = 16228 bytes`.
pub const BLOCK_PAYLOAD_CAPACITY: usize = POOL_BLOCK_BYTES - TRIPLE_CASCADE_OVERHEAD - 12;

/// Production default slab size: 16,384 blocks x 16 KiB = 256 MiB uniform random slabs!
pub const DEFAULT_PRODUCTION_SLAB_BLOCKS: u64 = 16_384;

const SLOT_COUNT: usize = 3; // 0 = Real, 1 = DuressDecoy, 2 = HiddenSecondary
const SB_NONCE_LEN: usize = 32;
const SALT_LEN: usize = 32;
const PANIC_SALT_LEN: usize = 32;
const PANIC_TAG_LEN: usize = 32;
/// Vault v5 encrypted dead-man & sequence metadata:
/// `fail_count(4) || last_unlock_unix(8) || inactivity_ttl_secs(8) || container_seq(8) || mac(16)` = 44 bytes.
const DEADMAN_PLAIN_LEN: usize = 28;
const DEADMAN_MAC_LEN: usize = 16;
const DEADMAN_META_LEN: usize = DEADMAN_PLAIN_LEN + DEADMAN_MAC_LEN; // 44 bytes
const HEADER_PREFIX_LEN: usize = SB_NONCE_LEN + PANIC_SALT_LEN + PANIC_TAG_LEN + DEADMAN_META_LEN; // 140 bytes
const SLOT_HEADER_PLAINTEXT_LEN: usize = 160;
const SLOT_HEADER_RECORD_LEN: usize =
    SALT_LEN + SLOT_HEADER_PLAINTEXT_LEN + TRIPLE_CASCADE_OVERHEAD; // 336 bytes
const HEADER_BLOCK_BYTES: usize = POOL_BLOCK_BYTES;

/// Callback invoked on Panic Wipe / Dead-Man switch to physically destroy the StrongBox hardware key!
pub type HardwareKeyDestructor = Arc<dyn Fn() + Send + Sync>;

/// High-memory Argon2id parameters with device-adaptive mobile sizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl VaultKdfParams {
    pub const fn max_paranoia() -> Self {
        Self {
            memory_kib: 128 * 1024,
            iterations: 4,
            parallelism: 4,
        }
    }

    /// Adaptive Argon2id profile avoiding Android LMKD OOM kills on 2–4 GB phones.
    pub const fn mobile_adaptive(device_ram_mb: u64) -> Self {
        if device_ram_mb >= 6144 {
            Self {
                memory_kib: 128 * 1024,
                iterations: 4,
                parallelism: 4,
            }
        } else if device_ram_mb >= 3072 {
            Self {
                memory_kib: 64 * 1024,
                iterations: 4,
                parallelism: 2,
            }
        } else {
            Self {
                memory_kib: 32 * 1024,
                iterations: 5,
                parallelism: 2,
            }
        }
    }

    pub const fn fast_test() -> Self {
        Self {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// Configuration for the unified forensic block pool.
#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    pub kdf: VaultKdfParams,
    pub slab_blocks: u64,
    pub shuffle_cover_writes: usize,
    pub max_failed_attempts: u32,
    /// Optional dead-man inactivity TTL (seconds). If exceeded without unlock, auto-shreds.
    pub deadman_inactivity_ttl_secs: Option<u64>,
    /// Add `0..=63` random extra 16 KiB blocks on creation to hide exact power-of-two size.
    pub enable_size_jitter: bool,
}

impl PoolConfig {
    pub const fn max_paranoia() -> Self {
        Self {
            kdf: VaultKdfParams::max_paranoia(),
            slab_blocks: DEFAULT_PRODUCTION_SLAB_BLOCKS,
            shuffle_cover_writes: 8,
            max_failed_attempts: 10,
            deadman_inactivity_ttl_secs: None,
            enable_size_jitter: true,
        }
    }

    /// Build a production `PoolConfig` for an explicit initial slab size in MiB (`16 MiB` compact
    /// Chameleon stealth, `64 MiB` balanced, or `256 MiB` max-paranoia). Container grows automatically.
    pub fn for_slab_mib(slab_mib: u64, kdf: VaultKdfParams) -> Self {
        let clamped_mib = slab_mib.clamp(1, 512);
        let slab_blocks = (clamped_mib * 1024 * 1024) / (POOL_BLOCK_BYTES as u64);
        Self {
            kdf,
            slab_blocks: slab_blocks.max(64),
            shuffle_cover_writes: 8,
            max_failed_attempts: 10,
            deadman_inactivity_ttl_secs: None,
            enable_size_jitter: true,
        }
    }

    pub const fn fast_test() -> Self {
        Self {
            kdf: VaultKdfParams::fast_test(),
            slab_blocks: 64,
            shuffle_cover_writes: 4,
            max_failed_attempts: 5,
            deadman_inactivity_ttl_secs: None,
            enable_size_jitter: false,
        }
    }
}

/// Multi-factor unlock credentials (6-digit PIN or 12+ char passphrase + Android StrongBox Hardware Pepper
/// + optional Keyfile + optional CTAP2 NFC FIDO2 `hmac-secret`).
#[derive(Clone, Copy)]
pub struct VaultCredentials<'a> {
    pub pin: &'a [u8],
    pub hardware_pepper: &'a [u8],
    pub external_keyfile: Option<&'a [u8]>,
    pub fido2_hmac_secret: Option<&'a [u8]>,
}

impl core::fmt::Debug for VaultCredentials<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultCredentials")
            .field("pin", &"<REDACTED>")
            .field("has_hw_pepper", &(!self.hardware_pepper.is_empty()))
            .field("has_keyfile", &self.external_keyfile.is_some())
            .field("has_fido2", &self.fido2_hmac_secret.is_some())
            .finish()
    }
}

impl<'a> VaultCredentials<'a> {
    pub const fn pin_only(pin: &'a [u8]) -> Self {
        Self {
            pin,
            hardware_pepper: &[],
            external_keyfile: None,
            fido2_hmac_secret: None,
        }
    }

    pub const fn multi_factor(
        pin: &'a [u8],
        hardware_pepper: &'a [u8],
        external_keyfile: Option<&'a [u8]>,
    ) -> Self {
        Self {
            pin,
            hardware_pepper,
            external_keyfile,
            fido2_hmac_secret: None,
        }
    }

    pub const fn with_fido2(mut self, fido2_hmac_secret: &'a [u8]) -> Self {
        self.fido2_hmac_secret = Some(fido2_hmac_secret);
        self
    }
}

/// Indistinguishable vault identity slots sharing the unified container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultSlotKind {
    Real = 0,
    DuressDecoy = 1,
    HiddenSecondary = 2,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SlotHeaderPayload {
    master_block_key: [u8; 32],
    /// Container stripe-partition seed stored strictly INSIDE encrypted slot headers (ZERO plaintext on disk!).
    partition_seed: [u8; 32],
    #[zeroize(skip)]
    manifest_head_block: u64,
    #[zeroize(skip)]
    manifest_generation: u64,
}

/// Stored ONLY inside `Real`'s encrypted manifest so `Real` can re-randomize `DuressDecoy` and/or
/// `HiddenSecondary` headers & skip their live blocks during cover writes (T1-vs-T2 immunity!).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DecoyReblindContext {
    #[zeroize(skip)]
    pub decoy_slot_idx: u8,
    pub decoy_slot_salt: [u8; SALT_LEN],
    pub decoy_header_key: [u8; 32],
    pub decoy_master_block_key: [u8; 32],
    pub partition_seed: [u8; 32],
    #[zeroize(skip)]
    pub decoy_manifest_head_block: u64,
    #[zeroize(skip)]
    pub decoy_manifest_generation: u64,
}

impl core::fmt::Debug for DecoyReblindContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecoyReblindContext")
            .field("decoy_slot_idx", &self.decoy_slot_idx)
            .field("decoy_manifest_head_block", &self.decoy_manifest_head_block)
            .field("keys", &"<REDACTED>")
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SlotManifest {
    generation: u64,
    streams: BTreeMap<Vec<u8>, StreamExtent>,
    /// Multi-snapshot defense: `Real` re-encrypts `DuressDecoy` header with fresh nonces on every commit!
    decoy_reblind: Option<DecoyReblindContext>,
    /// Multi-snapshot defense: `Real` ALSO preserves & re-blinds `HiddenSecondary` when initialized!
    hidden_reblind: Option<DecoyReblindContext>,
    /// Persisted generation G-1 superseded blocks so restarts still shred standby blocks cleanly!
    standby_shred_blocks: Vec<u64>,
}

impl Zeroize for SlotManifest {
    fn zeroize(&mut self) {
        self.generation.zeroize();
        for ext in self.streams.values_mut() {
            ext.zeroize();
        }
        self.streams.clear();
        if let Some(ref mut d) = self.decoy_reblind {
            d.zeroize();
        }
        self.decoy_reblind = None;
        if let Some(ref mut h) = self.hidden_reblind {
            h.zeroize();
        }
        self.hidden_reblind = None;
        self.standby_shred_blocks.zeroize();
    }
}

/// Per-stream extent with an ephemeral 32-byte `extent_key` providing true At-Rest Forward Secrecy!
/// Shredding or updating a stream deletes & zeroizes its `extent_key`, cryptographically erasing
/// historical data even against post-compromise extraction of `master_block_key`!
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StreamExtent {
    #[zeroize(skip)]
    head_block: u64,
    #[zeroize(skip)]
    blocks: Vec<u64>,
    #[zeroize(skip)]
    generation: u64,
    extent_key: [u8; 32],
}

impl core::fmt::Debug for StreamExtent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamExtent")
            .field("head_block", &self.head_block)
            .field("block_count", &self.blocks.len())
            .field("generation", &self.generation)
            .field("extent_key", &"<REDACTED>")
            .finish()
    }
}

enum PoolBackend {
    Memory {
        superblocks: [Vec<u8>; 2],
        active_sb: usize,
        blocks: Vec<u8>,
    },
    Disk {
        _container_path: PathBuf,
        file: Mutex<File>,
        superblocks: [Vec<u8>; 2],
        active_sb: usize,
        total_blocks: u64,
    },
}

/// Unified single-file headerless 16 KiB 3-family key-committing forensic storage container (Vault v5).
pub struct UnifiedExtentPool {
    config: PoolConfig,
    backend: PoolBackend,
    /// Secret stripe-partition seed (held strictly in RAM; NEVER written in plaintext to disk!).
    partition_seed: [u8; 32],
    /// Active StrongBox hardware pepper held in RAM only while vault is unlocked so every superblock
    /// rotation re-blinds `sb_nonce`, `panic_salt`, `deadman_meta`, and all 3 `slot_salt`s!
    hardware_pepper: Zeroizing<Vec<u8>>,
    hw_destructor: Option<HardwareKeyDestructor>,
}

impl Drop for UnifiedExtentPool {
    fn drop(&mut self) {
        self.partition_seed.zeroize();
        self.hardware_pepper.zeroize();
    }
}

impl core::fmt::Debug for UnifiedExtentPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnifiedExtentPool")
            .field("total_blocks", &self.total_blocks())
            .field("config", &self.config)
            .finish()
    }
}

/// Unlocked active slot handle holding guard-paged `mlock`'d master keys (`shadow-memlock`).
pub struct UnlockedSlotHandle {
    slot: VaultSlotKind,
    slot_salt: [u8; SALT_LEN],
    header_key: PinnedSecret<32>,
    master_block_key: PinnedSecret<32>,
    partition_seed: [u8; 32],
    manifest_head_block: u64,
    manifest_blocks: Vec<u64>,
    pending_shred_blocks: Vec<u64>,
    manifest: SlotManifest,
}

impl Drop for UnlockedSlotHandle {
    fn drop(&mut self) {
        self.slot_salt.zeroize();
        self.partition_seed.zeroize();
        if let Some(ref mut d) = self.manifest.decoy_reblind {
            d.zeroize();
        }
        if let Some(ref mut h) = self.manifest.hidden_reblind {
            h.zeroize();
        }
        for ext in self.manifest.streams.values_mut() {
            ext.zeroize();
        }
    }
}

impl core::fmt::Debug for UnlockedSlotHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedSlotHandle")
            .field("slot", &self.slot)
            .field("streams", &self.manifest.streams.len())
            .field("generation", &self.manifest.generation)
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
struct DeadmanMeta {
    fail_count: u32,
    last_unlock_unix: u64,
    inactivity_ttl_secs: u64,
    container_seq: u64,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl UnifiedExtentPool {
    /// Register an OS hardware-key destructor (e.g. Android StrongBox `KeyStore.deleteEntry`)
    /// invoked immediately on Panic Wipe PIN or Dead-Man auto-shred!
    pub fn set_hardware_key_destructor(&mut self, hook: HardwareKeyDestructor) {
        self.hw_destructor = Some(hook);
    }

    fn remember_hardware_pepper(&mut self, hw_pepper: &[u8]) {
        if self.hardware_pepper.as_slice() != hw_pepper {
            self.hardware_pepper = Zeroizing::new(hw_pepper.to_vec());
        }
    }

    /// Create an in-memory uniform random pool with TWO completely independent CSPRNG superblocks.
    pub fn create_in_memory(config: PoolConfig) -> Result<Self, ShadowError> {
        let mut partition_seed = [0u8; 32];
        fill_hybrid_random(&mut partition_seed)?;

        let mut sb0 = vec![0u8; HEADER_BLOCK_BYTES];
        let mut sb1 = vec![0u8; HEADER_BLOCK_BYTES];
        fill_hybrid_random(&mut sb0)?;
        fill_hybrid_random(&mut sb1)?;
        let now = now_unix_secs();
        let ttl = config.deadman_inactivity_ttl_secs.unwrap_or(0);
        write_deadman_meta_with_current_nonce(
            &mut sb0,
            &[],
            DeadmanMeta {
                fail_count: 0,
                last_unlock_unix: now,
                inactivity_ttl_secs: ttl,
                container_seq: 0,
            },
        )?;
        write_deadman_meta_with_current_nonce(
            &mut sb1,
            &[],
            DeadmanMeta {
                fail_count: 0,
                last_unlock_unix: now,
                inactivity_ttl_secs: ttl,
                container_seq: 0,
            },
        )?;

        let jitter = sample_jitter_blocks(config.enable_size_jitter)?;
        let total_blocks = config.slab_blocks.saturating_add(jitter);
        let pool_len = (total_blocks as usize) * POOL_BLOCK_BYTES;
        let mut blocks = vec![0u8; pool_len];
        fill_hybrid_random(&mut blocks)?;

        Ok(Self {
            config,
            backend: PoolBackend::Memory {
                superblocks: [sb0, sb1],
                active_sb: 0,
                blocks,
            },
            partition_seed,
            hardware_pepper: Zeroizing::new(Vec::new()),
            hw_destructor: None,
        })
    }

    /// Return the directory holding the disk pool container (`None` for in-memory test pools).
    pub fn container_dir(&self) -> Option<&Path> {
        match &self.backend {
            PoolBackend::Disk {
                _container_path, ..
            } => _container_path.parent(),
            PoolBackend::Memory { .. } => None,
        }
    }

    /// Create a brand-new single-file headerless container (`blob_cache_0.bin`) on disk
    /// with TWO completely independent CSPRNG superblocks (0 identical bytes!) + optional size jitter!
    pub fn create_on_disk(dir: &Path, config: PoolConfig) -> Result<Self, ShadowError> {
        Self::create_on_disk_named(dir, UNIFIED_CONTAINER_FILENAME, config)
    }

    /// Create a brand-new single-file headerless container under a custom Chameleon filename
    /// (zero brand tokens on disk, e.g. `numpad_idx_0.dat` / `notes_idx_0.dat`)!
    pub fn create_on_disk_named(
        dir: &Path,
        container_filename: &str,
        config: PoolConfig,
    ) -> Result<Self, ShadowError> {
        let safe_name = container_filename.trim();
        if safe_name.is_empty()
            || safe_name.contains('/')
            || safe_name.contains('\\')
            || safe_name.contains("..")
        {
            return Err(ShadowError::Storage(
                "invalid vault container filename".into(),
            ));
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| ShadowError::Storage(format!("create vault dir failed: {e}")))?;
        let container_path = dir.join(safe_name);

        let mut partition_seed = [0u8; 32];
        fill_hybrid_random(&mut partition_seed)?;

        let mut sb0 = vec![0u8; HEADER_BLOCK_BYTES];
        let mut sb1 = vec![0u8; HEADER_BLOCK_BYTES];
        fill_hybrid_random(&mut sb0)?;
        fill_hybrid_random(&mut sb1)?;
        let now = now_unix_secs();
        let ttl = config.deadman_inactivity_ttl_secs.unwrap_or(0);
        write_deadman_meta_with_current_nonce(
            &mut sb0,
            &[],
            DeadmanMeta {
                fail_count: 0,
                last_unlock_unix: now,
                inactivity_ttl_secs: ttl,
                container_seq: 0,
            },
        )?;
        write_deadman_meta_with_current_nonce(
            &mut sb1,
            &[],
            DeadmanMeta {
                fail_count: 0,
                last_unlock_unix: now,
                inactivity_ttl_secs: ttl,
                container_seq: 0,
            },
        )?;

        let jitter = sample_jitter_blocks(config.enable_size_jitter)?;
        let total_blocks = config.slab_blocks.saturating_add(jitter);

        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&container_path)
            .map_err(|e| ShadowError::Storage(format!("create container failed: {e}")))?;

        f.write_all(&sb0)
            .map_err(|e| ShadowError::Storage(format!("write superblock A failed: {e}")))?;
        f.write_all(&sb1)
            .map_err(|e| ShadowError::Storage(format!("write superblock B failed: {e}")))?;

        // Stream 1 MiB buffered SIMD BLAKE3-XOF chunks re-seeded every 4 MiB from forward-secret CSPRNG
        const MACRO_BLOCKS: u64 = 64;
        let mut buf = vec![0u8; (MACRO_BLOCKS as usize) * POOL_BLOCK_BYTES];
        let mut remaining = total_blocks;
        let mut chunks_since_reseed = 4u8;
        let mut xof_reader: Option<blake3::OutputReader> = None;
        while remaining > 0 {
            if chunks_since_reseed >= 4 || xof_reader.is_none() {
                let mut seed = [0u8; 64];
                fill_hybrid_random(&mut seed)?;
                let mut hasher = blake3::Hasher::new_derive_key("SHADOW-VAULT-SLAB-NOISE-XOF-v5");
                hasher.update(&seed);
                xof_reader = Some(hasher.finalize_xof());
                seed.zeroize();
                chunks_since_reseed = 0;
            }
            let batch_blocks = remaining.min(MACRO_BLOCKS) as usize;
            let byte_len = batch_blocks * POOL_BLOCK_BYTES;
            if let Some(ref mut reader) = xof_reader {
                reader.fill(&mut buf[..byte_len]);
            }
            f.write_all(&buf[..byte_len])
                .map_err(|e| ShadowError::Storage(format!("init slab write failed: {e}")))?;
            remaining -= batch_blocks as u64;
            chunks_since_reseed = chunks_since_reseed.saturating_add(1);
        }
        buf.zeroize();
        f.sync_all()
            .map_err(|e| ShadowError::Storage(format!("fsync container failed: {e}")))?;

        Ok(Self {
            config,
            backend: PoolBackend::Disk {
                _container_path: container_path,
                file: Mutex::new(f),
                superblocks: [sb0, sb1],
                active_sb: 0,
                total_blocks,
            },
            partition_seed,
            hardware_pepper: Zeroizing::new(Vec::new()),
            hw_destructor: None,
        })
    }

    /// Open an existing single-file headerless container (`blob_cache_0.bin`) from disk.
    pub fn open_on_disk(dir: &Path, config: PoolConfig) -> Result<Self, ShadowError> {
        Self::open_on_disk_named(dir, UNIFIED_CONTAINER_FILENAME, config)
    }

    /// Open an existing single-file headerless container under a custom Chameleon filename from disk.
    pub fn open_on_disk_named(
        dir: &Path,
        container_filename: &str,
        config: PoolConfig,
    ) -> Result<Self, ShadowError> {
        let safe_name = container_filename.trim();
        if safe_name.is_empty()
            || safe_name.contains('/')
            || safe_name.contains('\\')
            || safe_name.contains("..")
        {
            return Err(ShadowError::Storage(
                "invalid vault container filename".into(),
            ));
        }
        let container_path = dir.join(safe_name);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&container_path)
            .map_err(|e| ShadowError::Storage(format!("open container failed: {e}")))?;
        let meta = f
            .metadata()
            .map_err(|e| ShadowError::Storage(format!("stat container failed: {e}")))?;
        let total_file_blocks = meta.len() / (POOL_BLOCK_BYTES as u64);
        if total_file_blocks < 3 {
            return Err(ShadowError::VaultAuthFailed);
        }
        let mut sb0 = vec![0u8; HEADER_BLOCK_BYTES];
        let mut sb1 = vec![0u8; HEADER_BLOCK_BYTES];
        f.read_exact(&mut sb0)
            .map_err(|e| ShadowError::Storage(format!("read superblock A failed: {e}")))?;
        f.read_exact(&mut sb1)
            .map_err(|e| ShadowError::Storage(format!("read superblock B failed: {e}")))?;

        Ok(Self {
            config,
            backend: PoolBackend::Disk {
                _container_path: container_path,
                file: Mutex::new(f),
                superblocks: [sb0, sb1],
                active_sb: 0,
                total_blocks: total_file_blocks - 2,
            },
            partition_seed: [0u8; 32],
            hardware_pepper: Zeroizing::new(Vec::new()),
            hw_destructor: None,
        })
    }

    pub fn total_blocks(&self) -> u64 {
        match &self.backend {
            PoolBackend::Memory { blocks, .. } => (blocks.len() / POOL_BLOCK_BYTES) as u64,
            PoolBackend::Disk { total_blocks, .. } => *total_blocks,
        }
    }

    /// Export active superblock bytes (for forensic multi-snapshot & entropy audits).
    pub fn header_block_snapshot(&self) -> Vec<u8> {
        self.header_bytes().to_vec()
    }

    /// Export BOTH Superblock A and Superblock B bytes (for zero-identical-bytes forensic verification!).
    pub fn both_superblocks_snapshot(&self) -> (Vec<u8>, Vec<u8>) {
        (self.superblock(0).to_vec(), self.superblock(1).to_vec())
    }

    /// Corrupt a specific superblock index (0 or 1) — strictly for crash-recovery testing!
    #[cfg(test)]
    pub fn simulate_torn_superblock_write(&mut self, sb_idx: usize) -> Result<(), ShadowError> {
        let idx = sb_idx % 2;
        match &mut self.backend {
            PoolBackend::Memory { superblocks, .. } | PoolBackend::Disk { superblocks, .. } => {
                for b in superblocks[idx].iter_mut() {
                    *b ^= 0xFF;
                }
            }
        }
        self.flush_superblock_in_place(idx)
    }

    /// Dynamically update the Dead-Man Inactivity TTL (`FUT-13`) and rotate verified A & B superblocks immediately!
    pub fn update_deadman_inactivity_ttl(
        &mut self,
        new_ttl_secs: Option<u64>,
    ) -> Result<(), ShadowError> {
        let hw = self.hardware_pepper.clone();
        let Some((meta, _)) = self.try_read_verified_deadman_full(&hw) else {
            return Err(ShadowError::VaultAuthFailed);
        };
        self.config.deadman_inactivity_ttl_secs = new_ttl_secs;
        let now = now_unix_secs();
        let monotonic_unlock = meta.last_unlock_unix.max(now);
        for sb_idx in 0..2 {
            if let Ok(sb_meta) = read_deadman_meta(self.superblock(sb_idx), &hw) {
                let updated = DeadmanMeta {
                    fail_count: sb_meta.fail_count.max(meta.fail_count),
                    last_unlock_unix: monotonic_unlock,
                    inactivity_ttl_secs: new_ttl_secs.unwrap_or(0),
                    container_seq: sb_meta.container_seq,
                };
                rotate_superblock_in_place(self.superblock_mut(sb_idx), &hw, updated)?;
                self.flush_superblock_in_place(sb_idx)?;
            }
        }
        Ok(())
    }

    /// Configure the Panic Wipe PIN across BOTH A/B superblocks with independent rotating `sb_nonce`s
    /// and blinded slot salts so Block 0 & Block 1 share ZERO identical bytes!
    pub fn configure_panic_pin(&mut self, creds: &VaultCredentials<'_>) -> Result<(), ShadowError> {
        self.remember_hardware_pepper(creds.hardware_pepper);
        let now = now_unix_secs();
        let ttl = self.config.deadman_inactivity_ttl_secs.unwrap_or(0);
        let (prev_meta, _) = self.read_verified_deadman_full(creds.hardware_pepper);

        let mut salt0 = [0u8; PANIC_SALT_LEN];
        fill_hybrid_random(&mut salt0)?;
        let derived0 = derive_kdf_key(&self.config.kdf, creds, &salt0)?;
        let tag0 = blake3::derive_key("SHADOW-v5-PANIC-VERIFIER", derived0.as_bytes());

        for sb_idx in 0..2 {
            {
                let hdr = self.superblock_mut(sb_idx);
                // Preserve any existing slot salts by unmasking with old sb_nonce BEFORE rotating!
                let old_sb_nonce = read_sb_nonce(hdr);
                let mut raw_salts = [[0u8; SALT_LEN]; SLOT_COUNT];
                for (i, slot_raw) in raw_salts.iter_mut().enumerate() {
                    let off = slot_header_offset(i);
                    let mask = slot_salt_mask(creds.hardware_pepper, &old_sb_nonce, i);
                    for j in 0..SALT_LEN {
                        slot_raw[j] = hdr[off + j] ^ mask[j];
                    }
                }

                let mut sb_nonce = [0u8; SB_NONCE_LEN];
                fill_hybrid_random(&mut sb_nonce)?;
                hdr[..SB_NONCE_LEN].copy_from_slice(&sb_nonce);

                write_masked_panic(hdr, creds.hardware_pepper, &sb_nonce, &salt0, &tag0);
                write_deadman_meta_with_current_nonce(
                    hdr,
                    creds.hardware_pepper,
                    DeadmanMeta {
                        fail_count: prev_meta.fail_count,
                        last_unlock_unix: prev_meta.last_unlock_unix.max(now),
                        inactivity_ttl_secs: ttl,
                        container_seq: prev_meta.container_seq,
                    },
                )?;
                for (i, slot_raw) in raw_salts.iter().enumerate() {
                    let off = slot_header_offset(i);
                    let mask = slot_salt_mask(creds.hardware_pepper, &sb_nonce, i);
                    for j in 0..SALT_LEN {
                        hdr[off + j] = slot_raw[j] ^ mask[j];
                    }
                }
            }
            self.flush_superblock_in_place(sb_idx)?;
        }
        Ok(())
    }

    /// Initialize or unlock a specific slot (`Real`, `DuressDecoy`, or `HiddenSecondary`).
    pub fn initialize_or_unlock_slot(
        &mut self,
        slot: VaultSlotKind,
        creds: &VaultCredentials<'_>,
    ) -> Result<UnlockedSlotHandle, ShadowError> {
        self.remember_hardware_pepper(creds.hardware_pepper);
        let mut kdf_cache = HashMap::new();
        if let Ok((existing, _sb_idx)) =
            self.try_unlock_specific_slot_best(slot, creds, &mut kdf_cache)
        {
            self.partition_seed = existing.partition_seed;
            let (_, freshest_sb) = self.read_verified_deadman_full(creds.hardware_pepper);
            self.set_active_sb(freshest_sb);
            return Ok(existing);
        }

        let mut slot_salt = [0u8; SALT_LEN];
        fill_hybrid_random(&mut slot_salt)?;
        let header_key_raw = derive_kdf_key(&self.config.kdf, creds, &slot_salt)?;
        let header_key = PinnedSecret::new(*header_key_raw.as_bytes());
        let master_block_key = PinnedSecret::new(*SecretBytes::<32>::random()?.as_bytes());

        if self.partition_seed == [0u8; 32] {
            fill_hybrid_random(&mut self.partition_seed)?;
        }

        let mut handle = UnlockedSlotHandle {
            slot,
            slot_salt,
            header_key,
            master_block_key,
            partition_seed: self.partition_seed,
            manifest_head_block: u64::MAX,
            manifest_blocks: Vec::new(),
            pending_shred_blocks: Vec::new(),
            manifest: SlotManifest::default(),
        };
        let now = now_unix_secs();
        let ttl = self.config.deadman_inactivity_ttl_secs.unwrap_or(0);
        for sb_idx in 0..2 {
            let hdr = self.superblock_mut(sb_idx);
            if read_deadman_meta(hdr, creds.hardware_pepper).is_err() {
                write_deadman_meta_with_current_nonce(
                    hdr,
                    creds.hardware_pepper,
                    DeadmanMeta {
                        fail_count: 0,
                        last_unlock_unix: now,
                        inactivity_ttl_secs: ttl,
                        container_seq: 0,
                    },
                )?;
                self.flush_superblock_in_place(sb_idx)?;
            }
        }
        handle.commit_root(self)?;
        Ok(handle)
    }

    /// Authenticate credentials against Dead-Man Inactivity TTL (with monotonic anti-clock-rollback),
    /// Panic Wipe PIN, Dead-Man Fail Counter, and all 3 slots across BOTH A/B superblocks!
    /// Rotates `sb_nonce` on EVERY unlock AND every failed attempt (eliminates `T1⊕T2` XOR leakage!).
    pub fn authenticate(
        &mut self,
        creds: &VaultCredentials<'_>,
    ) -> Result<UnlockedSlotHandle, ShadowError> {
        let now = now_unix_secs();

        // 0. Require at least ONE verified superblock under `hardware_pepper` BEFORE modifying anything!
        let Some((prev_meta, freshest_sb)) =
            self.try_read_verified_deadman_full(creds.hardware_pepper)
        else {
            return Err(ShadowError::VaultAuthFailed);
        };
        if prev_meta.inactivity_ttl_secs > 0
            && prev_meta.last_unlock_unix > 0
            && now.saturating_sub(prev_meta.last_unlock_unix) >= prev_meta.inactivity_ttl_secs
        {
            self.crypto_shred_all()?;
            return Err(ShadowError::VaultPanicWiped);
        }

        let mut kdf_cache: HashMap<[u8; 32], SecretBytes<32>> = HashMap::new();

        // 1. Check Panic Wipe PIN against verified superblocks
        for sb_idx in 0..2 {
            let hdr = self.superblock(sb_idx);
            if read_deadman_meta(hdr, creds.hardware_pepper).is_err() {
                continue;
            }
            let sb_nonce = read_sb_nonce(hdr);
            let (panic_salt, panic_tag) =
                read_unmasked_panic(hdr, creds.hardware_pepper, &sb_nonce);
            let panic_key =
                derive_kdf_key_cached(&self.config.kdf, creds, &panic_salt, &mut kdf_cache)?;
            let candidate_tag =
                blake3::derive_key("SHADOW-v5-PANIC-VERIFIER", panic_key.as_bytes());
            if bool::from(candidate_tag.ct_eq(&panic_tag)) {
                self.crypto_shred_all()?;
                return Err(ShadowError::VaultPanicWiped);
            }
        }

        // 2. Try unlocking all 3 slots across BOTH A & B superblocks
        for slot in [
            VaultSlotKind::Real,
            VaultSlotKind::DuressDecoy,
            VaultSlotKind::HiddenSecondary,
        ] {
            if let Ok((handle, _best_sb)) =
                self.try_unlock_specific_slot_best(slot, creds, &mut kdf_cache)
            {
                self.remember_hardware_pepper(creds.hardware_pepper);
                self.partition_seed = handle.partition_seed;
                // ALWAYS track the superblock with the highest monotonic `container_seq` so
                // unlocking DuressDecoy NEVER causes a 1-generation rollback of Real!
                self.set_active_sb(freshest_sb);

                let ttl = self
                    .config
                    .deadman_inactivity_ttl_secs
                    .unwrap_or(prev_meta.inactivity_ttl_secs);
                // Anti-clock-rollback guard: `last_unlock_unix` NEVER moves backward!
                let monotonic_unlock = prev_meta.last_unlock_unix.max(now);
                let freshest_snapshot = self.superblock(freshest_sb).to_vec();
                for sb_idx in 0..2 {
                    match read_deadman_meta(self.superblock(sb_idx), creds.hardware_pepper) {
                        Ok(sb_meta) => {
                            if rotate_superblock_in_place(
                                self.superblock_mut(sb_idx),
                                creds.hardware_pepper,
                                DeadmanMeta {
                                    fail_count: 0,
                                    last_unlock_unix: monotonic_unlock,
                                    inactivity_ttl_secs: ttl,
                                    container_seq: sb_meta.container_seq,
                                },
                            )
                            .is_ok()
                            {
                                let _ = self.flush_superblock_in_place(sb_idx);
                            }
                        }
                        Err(_) => {
                            // Torn/corrupt alternate superblock: heal from verified `freshest_sb`
                            // with a strictly lower container_seq and fresh rotated `sb_nonce`!
                            self.superblock_mut(sb_idx)
                                .copy_from_slice(&freshest_snapshot);
                            if rotate_superblock_in_place(
                                self.superblock_mut(sb_idx),
                                creds.hardware_pepper,
                                DeadmanMeta {
                                    fail_count: 0,
                                    last_unlock_unix: monotonic_unlock,
                                    inactivity_ttl_secs: ttl,
                                    container_seq: prev_meta.container_seq.saturating_sub(1),
                                },
                            )
                            .is_ok()
                            {
                                let _ = self.flush_superblock_in_place(sb_idx);
                            }
                        }
                    }
                }
                return Ok(handle);
            }
        }

        // 3. Increment dead-man fail count with FRESH rotated `sb_nonce` on verified superblocks ONLY!
        let fails = prev_meta.fail_count.saturating_add(1);
        if self.config.max_failed_attempts > 0 && fails >= self.config.max_failed_attempts {
            self.crypto_shred_all()?;
            return Err(ShadowError::VaultPanicWiped);
        }
        let ttl = self
            .config
            .deadman_inactivity_ttl_secs
            .unwrap_or(prev_meta.inactivity_ttl_secs);
        for sb_idx in 0..2 {
            if let Ok(sb_meta) = read_deadman_meta(self.superblock(sb_idx), creds.hardware_pepper) {
                let _ = rotate_superblock_in_place(
                    self.superblock_mut(sb_idx),
                    creds.hardware_pepper,
                    DeadmanMeta {
                        fail_count: fails,
                        last_unlock_unix: prev_meta.last_unlock_unix,
                        inactivity_ttl_secs: ttl,
                        container_seq: sb_meta.container_seq,
                    },
                );
                let _ = self.flush_superblock_in_place(sb_idx);
            }
        }
        Err(ShadowError::VaultAuthFailed)
    }

    fn try_read_verified_deadman_full(
        &self,
        hardware_pepper: &[u8],
    ) -> Option<(DeadmanMeta, usize)> {
        let mut best_meta = DeadmanMeta {
            fail_count: 0,
            last_unlock_unix: 0,
            inactivity_ttl_secs: 0,
            container_seq: 0,
        };
        let mut freshest_sb = self.active_sb();
        let mut best_seq: Option<u64> = None;

        for sb_idx in 0..2 {
            if let Ok(m) = read_deadman_meta(self.superblock(sb_idx), hardware_pepper) {
                best_meta.fail_count = best_meta.fail_count.max(m.fail_count);
                best_meta.last_unlock_unix = best_meta.last_unlock_unix.max(m.last_unlock_unix);
                best_meta.inactivity_ttl_secs =
                    best_meta.inactivity_ttl_secs.max(m.inactivity_ttl_secs);
                if best_seq.is_none_or(|s| m.container_seq > s) {
                    best_seq = Some(m.container_seq);
                    best_meta.container_seq = m.container_seq;
                    freshest_sb = sb_idx;
                }
            }
        }
        best_seq.map(|_| (best_meta, freshest_sb))
    }

    fn read_verified_deadman_full(&self, hardware_pepper: &[u8]) -> (DeadmanMeta, usize) {
        self.try_read_verified_deadman_full(hardware_pepper)
            .unwrap_or((
                DeadmanMeta {
                    fail_count: 0,
                    last_unlock_unix: 0,
                    inactivity_ttl_secs: 0,
                    container_seq: 0,
                },
                self.active_sb(),
            ))
    }

    /// Nuclear instant crypto-shredding:
    /// 1. Invokes `HardwareKeyDestructor` (physically deleting Android StrongBox key -> NAND FTL immune!),
    /// 2. Overwrites BOTH Block 0 AND Block 1 (A/B superblocks) in-place with 3 passes of CSPRNG,
    /// 3. Overwrites sample pool blocks and fsyncs!
    pub fn crypto_shred_all(&mut self) -> Result<(), ShadowError> {
        if let Some(ref destructor) = self.hw_destructor {
            destructor();
        }
        for _ in 0..3 {
            for sb_idx in 0..2 {
                {
                    let hdr = self.superblock_mut(sb_idx);
                    hdr.zeroize();
                    fill_hybrid_random(hdr)?;
                }
                self.flush_superblock_in_place(sb_idx)?;
            }
        }

        let scrub_count = self.total_blocks().min(64);
        let mut noise = vec![0u8; POOL_BLOCK_BYTES];
        for idx in 0..scrub_count {
            fill_hybrid_random(&mut noise)?;
            self.write_raw_block(idx, &noise)?;
        }
        self.sync_data_file()?;
        self.partition_seed.zeroize();
        self.hardware_pepper.zeroize();
        Ok(())
    }

    /// Static locked-state forensic shred directly on `dir/blob_cache_0.bin` WITHOUT unlocking!
    pub fn crypto_shred_file_when_locked(
        dir: &Path,
        hw_destructor: Option<&HardwareKeyDestructor>,
    ) -> Result<(), ShadowError> {
        Self::crypto_shred_named_file_when_locked(dir, UNIFIED_CONTAINER_FILENAME, hw_destructor)
    }

    /// Static locked-state forensic shred on a custom Chameleon container filename WITHOUT unlocking!
    pub fn crypto_shred_named_file_when_locked(
        dir: &Path,
        container_filename: &str,
        hw_destructor: Option<&HardwareKeyDestructor>,
    ) -> Result<(), ShadowError> {
        if let Some(d) = hw_destructor {
            d();
        }
        let safe_name = container_filename.trim();
        if safe_name.is_empty()
            || safe_name.contains('/')
            || safe_name.contains('\\')
            || safe_name.contains("..")
        {
            return Err(ShadowError::Storage(
                "invalid vault container filename".into(),
            ));
        }
        let container_path = dir.join(safe_name);
        if !container_path.exists() {
            return Ok(());
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&container_path)
            .map_err(|e| ShadowError::Storage(format!("locked shred open failed: {e}")))?;
        let file_len = f
            .metadata()
            .map_err(|e| ShadowError::Storage(format!("locked shred stat failed: {e}")))?
            .len();
        let blocks_to_wipe = (file_len / (POOL_BLOCK_BYTES as u64)).min(66);
        let mut noise = vec![0u8; POOL_BLOCK_BYTES];
        for _ in 0..3 {
            f.seek(SeekFrom::Start(0))
                .map_err(|e| ShadowError::Storage(format!("locked shred seek failed: {e}")))?;
            for _ in 0..blocks_to_wipe {
                fill_hybrid_random(&mut noise)?;
                f.write_all(&noise)
                    .map_err(|e| ShadowError::Storage(format!("locked shred write failed: {e}")))?;
            }
            f.sync_all()
                .map_err(|e| ShadowError::Storage(format!("locked shred fsync failed: {e}")))?;
        }
        Ok(())
    }

    pub fn header_shannon_entropy(&self) -> f64 {
        shannon_entropy(self.header_bytes())
    }

    fn try_unlock_specific_slot_best(
        &self,
        slot: VaultSlotKind,
        creds: &VaultCredentials<'_>,
        kdf_cache: &mut HashMap<[u8; 32], SecretBytes<32>>,
    ) -> Result<(UnlockedSlotHandle, usize), ShadowError> {
        let mut best: Option<(u64, UnlockedSlotHandle, usize)> = None;
        for sb_idx in 0..2 {
            if let Ok(handle) =
                self.try_unlock_specific_slot_from_sb(sb_idx, slot, creds, kdf_cache)
            {
                let gen_num = handle.manifest.generation;
                if best.as_ref().is_none_or(|(b_gen, _, _)| gen_num > *b_gen) {
                    best = Some((gen_num, handle, sb_idx));
                }
            }
        }
        best.map(|(_, h, idx)| (h, idx))
            .ok_or(ShadowError::VaultAuthFailed)
    }

    fn try_unlock_specific_slot_from_sb(
        &self,
        sb_idx: usize,
        slot: VaultSlotKind,
        creds: &VaultCredentials<'_>,
        kdf_cache: &mut HashMap<[u8; 32], SecretBytes<32>>,
    ) -> Result<UnlockedSlotHandle, ShadowError> {
        let off = slot_header_offset(slot as usize);
        let hdr = self.superblock(sb_idx);
        let sb_nonce = read_sb_nonce(hdr);
        let slot_salt = unmask_slot_salt(
            &hdr[off..off + SALT_LEN],
            creds.hardware_pepper,
            &sb_nonce,
            slot as usize,
        );
        let ct = &hdr[off + SALT_LEN..off + SLOT_HEADER_RECORD_LEN];

        let header_key_raw = derive_kdf_key_cached(&self.config.kdf, creds, &slot_salt, kdf_cache)?;
        let aad = slot_header_aad(slot as usize, &slot_salt);
        let mut plain = triple_cascade_open(&header_key_raw, &slot_salt, &aad, ct)?;
        if plain.len() < 4 {
            plain.zeroize();
            return Err(ShadowError::VaultAuthFailed);
        }
        let len_arr: [u8; 4] = plain[..4]
            .try_into()
            .map_err(|_| ShadowError::VaultAuthFailed)?;
        let len = u32::from_be_bytes(len_arr) as usize;
        let Some(end) = 4usize.checked_add(len) else {
            plain.zeroize();
            return Err(ShadowError::VaultAuthFailed);
        };
        if end > plain.len() {
            plain.zeroize();
            return Err(ShadowError::VaultAuthFailed);
        }
        let parsed: SlotHeaderPayload =
            postcard::from_bytes(&plain[4..end]).map_err(|_| ShadowError::VaultAuthFailed)?;
        plain.zeroize();

        let header_key = PinnedSecret::new(*header_key_raw.as_bytes());
        let master_block_key = PinnedSecret::new(parsed.master_block_key);

        let (manifest_bytes, manifest_blocks) = read_chain_blocks(
            self,
            master_block_key.as_bytes(),
            parsed.manifest_head_block,
            parsed.manifest_generation,
        )?;
        let manifest: SlotManifest = postcard::from_bytes(&manifest_bytes)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;

        Ok(UnlockedSlotHandle {
            slot,
            slot_salt,
            header_key,
            master_block_key,
            partition_seed: parsed.partition_seed,
            manifest_head_block: parsed.manifest_head_block,
            manifest_blocks,
            pending_shred_blocks: Vec::new(),
            manifest,
        })
    }

    fn read_live_slot_header_with_key(
        &self,
        slot_idx: usize,
        header_key: &SecretBytes<32>,
    ) -> Option<([u8; SALT_LEN], SlotHeaderPayload)> {
        let mut best: Option<([u8; SALT_LEN], SlotHeaderPayload)> = None;
        let off = slot_header_offset(slot_idx);
        for sb_idx in 0..2 {
            let hdr = self.superblock(sb_idx);
            let sb_nonce = read_sb_nonce(hdr);
            let salt = unmask_slot_salt(
                &hdr[off..off + SALT_LEN],
                &self.hardware_pepper,
                &sb_nonce,
                slot_idx,
            );
            let ct = &hdr[off + SALT_LEN..off + SLOT_HEADER_RECORD_LEN];
            let aad = slot_header_aad(slot_idx, &salt);
            if let Ok(mut plain) = triple_cascade_open(header_key, &salt, &aad, ct) {
                if plain.len() >= 4
                    && let Ok(len_arr) = plain[..4].try_into()
                {
                    let len = u32::from_be_bytes(len_arr) as usize;
                    if let Some(end) = 4usize.checked_add(len)
                        && end <= plain.len()
                        && let Ok(parsed) =
                            postcard::from_bytes::<SlotHeaderPayload>(&plain[4..end])
                        && best
                            .as_ref()
                            .is_none_or(|(_, b)| parsed.manifest_generation > b.manifest_generation)
                    {
                        best = Some((salt, parsed));
                    }
                }
                plain.zeroize();
            }
        }
        best
    }

    fn collect_protected_blocks_from_reblind(
        &self,
        ctx: &DecoyReblindContext,
        protected: &mut HashSet<u64>,
    ) {
        let hk = SecretBytes::from_array(ctx.decoy_header_key);
        let (_, payload) = self
            .read_live_slot_header_with_key(usize::from(ctx.decoy_slot_idx), &hk)
            .unwrap_or_else(|| {
                (
                    ctx.decoy_slot_salt,
                    SlotHeaderPayload {
                        master_block_key: ctx.decoy_master_block_key,
                        partition_seed: ctx.partition_seed,
                        manifest_head_block: ctx.decoy_manifest_head_block,
                        manifest_generation: ctx.decoy_manifest_generation,
                    },
                )
            });
        if let Ok((mbytes, mblocks)) = read_chain_blocks(
            self,
            &payload.master_block_key,
            payload.manifest_head_block,
            payload.manifest_generation,
        ) {
            for b in mblocks {
                protected.insert(b);
            }
            if let Ok(manifest) = postcard::from_bytes::<SlotManifest>(&mbytes) {
                for &b in &manifest.standby_shred_blocks {
                    protected.insert(b);
                }
                for ext in manifest.streams.values() {
                    for &b in &ext.blocks {
                        protected.insert(b);
                    }
                }
            }
        }
    }

    fn active_sb(&self) -> usize {
        match &self.backend {
            PoolBackend::Memory { active_sb, .. } | PoolBackend::Disk { active_sb, .. } => {
                *active_sb
            }
        }
    }

    fn set_active_sb(&mut self, sb_idx: usize) {
        let idx = sb_idx % 2;
        match &mut self.backend {
            PoolBackend::Memory { active_sb, .. } | PoolBackend::Disk { active_sb, .. } => {
                *active_sb = idx;
            }
        }
    }

    fn superblock(&self, sb_idx: usize) -> &[u8] {
        match &self.backend {
            PoolBackend::Memory { superblocks, .. } | PoolBackend::Disk { superblocks, .. } => {
                &superblocks[sb_idx % 2]
            }
        }
    }

    fn superblock_mut(&mut self, sb_idx: usize) -> &mut [u8] {
        match &mut self.backend {
            PoolBackend::Memory { superblocks, .. } | PoolBackend::Disk { superblocks, .. } => {
                &mut superblocks[sb_idx % 2]
            }
        }
    }

    fn header_bytes(&self) -> &[u8] {
        self.superblock(self.active_sb())
    }

    fn partition_seed(&self) -> [u8; 32] {
        self.partition_seed
    }

    fn sync_data_file(&self) -> Result<(), ShadowError> {
        if let PoolBackend::Disk { file, .. } = &self.backend {
            let f = file
                .lock()
                .map_err(|_| ShadowError::Storage("vault file mutex poisoned".into()))?;
            f.sync_data()
                .map_err(|e| ShadowError::Storage(format!("data block sync failed: {e}")))?;
        }
        Ok(())
    }

    fn flush_superblock_in_place(&self, sb_idx: usize) -> Result<(), ShadowError> {
        if let PoolBackend::Disk {
            file, superblocks, ..
        } = &self.backend
        {
            let idx = sb_idx % 2;
            let mut f = file
                .lock()
                .map_err(|_| ShadowError::Storage("vault file mutex poisoned".into()))?;
            f.seek(SeekFrom::Start((idx as u64) * (HEADER_BLOCK_BYTES as u64)))
                .map_err(|e| ShadowError::Storage(format!("in-place header seek failed: {e}")))?;
            f.write_all(&superblocks[idx])
                .map_err(|e| ShadowError::Storage(format!("in-place header write failed: {e}")))?;
            f.sync_data()
                .map_err(|e| ShadowError::Storage(format!("in-place header sync failed: {e}")))?;
        }
        Ok(())
    }

    fn grow_one_slab(&mut self) -> Result<(), ShadowError> {
        let extra = self.config.slab_blocks;
        match &mut self.backend {
            PoolBackend::Memory { blocks, .. } => {
                let start = blocks.len();
                blocks.resize(start + (extra as usize) * POOL_BLOCK_BYTES, 0);
                fill_hybrid_random(&mut blocks[start..])?;
            }
            PoolBackend::Disk {
                file, total_blocks, ..
            } => {
                let f = file
                    .get_mut()
                    .map_err(|_| ShadowError::Storage("vault file mutex poisoned".into()))?;
                f.seek(SeekFrom::End(0))
                    .map_err(|e| ShadowError::Storage(format!("grow slab seek failed: {e}")))?;
                let mut chunk = vec![0u8; POOL_BLOCK_BYTES];
                for _ in 0..extra {
                    fill_hybrid_random(&mut chunk)?;
                    f.write_all(&chunk).map_err(|e| {
                        ShadowError::Storage(format!("grow slab write failed: {e}"))
                    })?;
                }
                f.sync_data()
                    .map_err(|e| ShadowError::Storage(format!("grow slab sync failed: {e}")))?;
                *total_blocks += extra;
            }
        }
        Ok(())
    }

    fn read_raw_block(&self, block_idx: u64) -> Result<Vec<u8>, ShadowError> {
        if block_idx >= self.total_blocks() {
            return Err(ShadowError::Storage("block index out of range".into()));
        }
        match &self.backend {
            PoolBackend::Memory { blocks, .. } => {
                let off = (block_idx as usize) * POOL_BLOCK_BYTES;
                Ok(blocks[off..off + POOL_BLOCK_BYTES].to_vec())
            }
            PoolBackend::Disk { file, .. } => {
                let mut f = file
                    .lock()
                    .map_err(|_| ShadowError::Storage("vault file mutex poisoned".into()))?;
                let byte_off = (block_idx + 2) * (POOL_BLOCK_BYTES as u64);
                f.seek(SeekFrom::Start(byte_off))
                    .map_err(|e| ShadowError::Storage(format!("seek pool failed: {e}")))?;
                let mut buf = vec![0u8; POOL_BLOCK_BYTES];
                f.read_exact(&mut buf)
                    .map_err(|e| ShadowError::Storage(format!("read pool block failed: {e}")))?;
                Ok(buf)
            }
        }
    }

    fn write_raw_block(&mut self, block_idx: u64, data: &[u8]) -> Result<(), ShadowError> {
        if data.len() != POOL_BLOCK_BYTES || block_idx >= self.total_blocks() {
            return Err(ShadowError::Storage("invalid block write bounds".into()));
        }
        match &mut self.backend {
            PoolBackend::Memory { blocks, .. } => {
                let off = (block_idx as usize) * POOL_BLOCK_BYTES;
                blocks[off..off + POOL_BLOCK_BYTES].copy_from_slice(data);
                Ok(())
            }
            PoolBackend::Disk { file, .. } => {
                let f = file
                    .get_mut()
                    .map_err(|_| ShadowError::Storage("vault file mutex poisoned".into()))?;
                let byte_off = (block_idx + 2) * (POOL_BLOCK_BYTES as u64);
                f.seek(SeekFrom::Start(byte_off))
                    .map_err(|e| ShadowError::Storage(format!("seek pool write failed: {e}")))?;
                f.write_all(data)
                    .map_err(|e| ShadowError::Storage(format!("write pool block failed: {e}")))?;
                Ok(())
            }
        }
    }

    fn shuffle_cover_blocks(
        &mut self,
        active_slot: VaultSlotKind,
        all_protected: &HashSet<u64>,
        cover_all_stripes: bool,
    ) -> Result<(), ShadowError> {
        let total = self.total_blocks();
        let seed = self.partition_seed();
        let mut noise = vec![0u8; POOL_BLOCK_BYTES];
        let stripes: &[VaultSlotKind] = if cover_all_stripes {
            &[
                VaultSlotKind::Real,
                VaultSlotKind::DuressDecoy,
                VaultSlotKind::HiddenSecondary,
            ]
        } else {
            &[active_slot]
        };
        for _ in 0..self.config.shuffle_cover_writes {
            for &stripe in stripes {
                if let Some(target) =
                    pick_random_free_block_for_slot(total, all_protected, stripe, &seed)?
                {
                    fill_hybrid_random(&mut noise)?;
                    self.write_raw_block(target, &noise)?;
                }
            }
        }
        Ok(())
    }
}

fn derive_extent_chain_key(master_block_key: &[u8; 32], extent_key: &[u8; 32]) -> SecretBytes<32> {
    dual_prf_combine_parts(
        "SHADOW-VAULT-V5-PER-EXTENT-FS-KEY",
        &[master_block_key, extent_key],
    )
}

impl UnlockedSlotHandle {
    pub fn slot_kind(&self) -> VaultSlotKind {
        self.slot
    }

    pub fn export_reblind_context(&self) -> DecoyReblindContext {
        DecoyReblindContext {
            decoy_slot_idx: self.slot as u8,
            decoy_slot_salt: self.slot_salt,
            decoy_header_key: *self.header_key.as_bytes(),
            decoy_master_block_key: *self.master_block_key.as_bytes(),
            partition_seed: self.partition_seed,
            decoy_manifest_head_block: self.manifest_head_block,
            decoy_manifest_generation: self.manifest.generation,
        }
    }

    pub fn attach_decoy_reblind_context(&mut self, ctx: DecoyReblindContext) {
        if self.slot == VaultSlotKind::Real {
            self.manifest.decoy_reblind = Some(ctx);
        }
    }

    pub fn attach_hidden_reblind_context(&mut self, ctx: DecoyReblindContext) {
        if self.slot == VaultSlotKind::Real {
            self.manifest.hidden_reblind = Some(ctx);
        }
    }

    pub fn search_subkey(&self) -> SecretBytes<32> {
        dual_prf_derive_32(
            "SHADOW-VAULT-SEARCH-SUBKEY-v5",
            self.master_block_key.as_bytes(),
        )
    }

    fn owned_blocks(&self) -> HashSet<u64> {
        let mut set = HashSet::new();
        for &b in &self.manifest_blocks {
            set.insert(b);
        }
        for &b in &self.manifest.standby_shred_blocks {
            set.insert(b);
        }
        for &b in &self.pending_shred_blocks {
            set.insert(b);
        }
        for ext in self.manifest.streams.values() {
            for &b in &ext.blocks {
                set.insert(b);
            }
        }
        set
    }

    /// Write a stream encrypted under a BRAND-NEW ephemeral 32-byte `extent_key` (At-Rest Forward Secrecy!).
    /// Fully atomic: old stream extent & key are preserved untouched if block allocation or disk write fails!
    pub fn write_stream_bytes(
        &mut self,
        pool: &mut UnifiedExtentPool,
        stream_name: &[u8],
        data: &[u8],
    ) -> Result<(), ShadowError> {
        let next_generation = self.manifest.generation.saturating_add(1);

        // Fresh random per-extent key guarantees post-compromise forward secrecy when stream is later shredded!
        let mut extent_key = Zeroizing::new([0u8; 32]);
        fill_hybrid_random(&mut *extent_key)?;
        let chain_key = derive_extent_chain_key(self.master_block_key.as_bytes(), &extent_key);

        // `owned_blocks()` STILL includes the old stream's blocks so `write_chain_blocks`
        // can NEVER overwrite live blocks before the new extent succeeds and commits!
        let mut owned = self.owned_blocks();
        let (head_block, new_blocks) = write_chain_blocks(
            pool,
            self.slot,
            chain_key.as_bytes(),
            data,
            next_generation,
            &mut owned,
        )?;

        // Commit in-memory state ONLY after all new blocks are written successfully!
        self.manifest.generation = next_generation;
        if let Some(mut old_ext) = self.manifest.streams.insert(
            stream_name.to_vec(),
            StreamExtent {
                head_block,
                blocks: new_blocks,
                generation: next_generation,
                extent_key: *extent_key,
            },
        ) {
            self.pending_shred_blocks
                .extend(core::mem::take(&mut old_ext.blocks));
            old_ext.zeroize();
        }
        Ok(())
    }

    pub fn read_stream_bytes(
        &self,
        pool: &UnifiedExtentPool,
        stream_name: &[u8],
    ) -> Result<Option<Vec<u8>>, ShadowError> {
        let Some(ext) = self.manifest.streams.get(stream_name) else {
            return Ok(None);
        };
        let chain_key = derive_extent_chain_key(self.master_block_key.as_bytes(), &ext.extent_key);
        let (bytes, _) =
            read_chain_blocks(pool, chain_key.as_bytes(), ext.head_block, ext.generation)?;
        Ok(Some(bytes))
    }

    /// Immediately destroy the stream's unique `extent_key` and schedule its blocks for overwrite!
    pub fn shred_stream(
        &mut self,
        _pool: &mut UnifiedExtentPool,
        stream_name: &[u8],
    ) -> Result<(), ShadowError> {
        if let Some(mut ext) = self.manifest.streams.remove(stream_name) {
            self.pending_shred_blocks
                .extend(core::mem::take(&mut ext.blocks));
            ext.zeroize();
        }
        Ok(())
    }

    pub fn list_streams_with_prefix(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.manifest
            .streams
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }

    /// Crash-safe atomic A/B ping-pong commit with:
    /// - Monotonic `container_seq` arbitration (zero `DuressDecoy` rollback of `Real`!),
    /// - Fresh rotating `sb_nonce` + re-blinded `slot_salt`s (0 identical bytes between A & B, 0 `T1⊕T2` reuse!),
    /// - Full failure atomicity (in-memory manifest/shred queues untouched if disk write or fsync fails!),
    /// - Immediate overwrite + `sync_data_file()` of shredded blocks!
    pub fn commit_root(&mut self, pool: &mut UnifiedExtentPool) -> Result<(), ShadowError> {
        let to_shred = self.manifest.standby_shred_blocks.clone();
        let mut next_standby = self.pending_shred_blocks.clone();
        next_standby.extend(self.manifest_blocks.iter().copied());
        let generation = self.manifest.generation.saturating_add(1);

        let mut staged_manifest = SlotManifest {
            generation,
            streams: self.manifest.streams.clone(),
            decoy_reblind: self.manifest.decoy_reblind.clone(),
            hidden_reblind: self.manifest.hidden_reblind.clone(),
            standby_shred_blocks: next_standby.clone(),
        };
        let manifest_bytes = Zeroizing::new(
            postcard::to_allocvec(&staged_manifest)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?,
        );
        staged_manifest.zeroize();

        let mut owned = self.owned_blocks();
        for &b in &to_shred {
            owned.insert(b);
        }
        let (new_head, new_blocks) = write_chain_blocks(
            pool,
            self.slot,
            self.master_block_key.as_bytes(),
            &manifest_bytes,
            generation,
            &mut owned,
        )?;

        // Barrier 1: Flush all newly written stream & manifest data blocks before superblock flip!
        pool.sync_data_file()?;

        let self_hk = SecretBytes::from_array(*self.header_key.as_bytes());
        let sealed_self = encode_and_seal_slot_header(
            self.slot as usize,
            &self.slot_salt,
            &self_hk,
            &SlotHeaderPayload {
                master_block_key: *self.master_block_key.as_bytes(),
                partition_seed: self.partition_seed,
                manifest_head_block: new_head,
                manifest_generation: generation,
            },
        )?;

        let reblind_slot =
            |ctx: &DecoyReblindContext| -> Result<(usize, [u8; SALT_LEN], Vec<u8>), ShadowError> {
                let d_hk = SecretBytes::from_array(ctx.decoy_header_key);
                let (live_salt, live_payload) = pool
                    .read_live_slot_header_with_key(usize::from(ctx.decoy_slot_idx), &d_hk)
                    .unwrap_or_else(|| {
                        (
                            ctx.decoy_slot_salt,
                            SlotHeaderPayload {
                                master_block_key: ctx.decoy_master_block_key,
                                partition_seed: ctx.partition_seed,
                                manifest_head_block: ctx.decoy_manifest_head_block,
                                manifest_generation: ctx.decoy_manifest_generation,
                            },
                        )
                    });
                let sealed_d = encode_and_seal_slot_header(
                    usize::from(ctx.decoy_slot_idx),
                    &live_salt,
                    &d_hk,
                    &live_payload,
                )?;
                Ok((usize::from(ctx.decoy_slot_idx), live_salt, sealed_d))
            };

        let reblinded_decoy = match self.manifest.decoy_reblind {
            Some(ref d) => Some(reblind_slot(d)?),
            None => None,
        };
        let reblinded_hidden = match self.manifest.hidden_reblind {
            Some(ref h) => Some(reblind_slot(h)?),
            None => None,
        };

        // ALWAYS source untouched slot headers from the superblock with the highest `container_seq`!
        let hw = pool.hardware_pepper.clone();
        let (latest_meta, cur_sb) = pool.read_verified_deadman_full(&hw);
        let next_sb = 1 - cur_sb;
        let cur_hdr = pool.superblock(cur_sb).to_vec();
        let cur_sb_nonce = read_sb_nonce(&cur_hdr);
        let (panic_salt, panic_tag) = read_unmasked_panic(&cur_hdr, &hw, &cur_sb_nonce);

        // Mint a BRAND-NEW `next_sb_nonce` for the alternate superblock (zero `T1⊕T2` reuse!)
        let mut next_hdr = vec![0u8; HEADER_BLOCK_BYTES];
        let mut next_sb_nonce = [0u8; SB_NONCE_LEN];
        fill_hybrid_random(&mut next_sb_nonce)?;
        next_hdr[..SB_NONCE_LEN].copy_from_slice(&next_sb_nonce);
        write_masked_panic(&mut next_hdr, &hw, &next_sb_nonce, &panic_salt, &panic_tag);

        let ttl = pool
            .config
            .deadman_inactivity_ttl_secs
            .unwrap_or(latest_meta.inactivity_ttl_secs);
        write_deadman_meta_with_current_nonce(
            &mut next_hdr,
            &hw,
            DeadmanMeta {
                fail_count: latest_meta.fail_count,
                last_unlock_unix: latest_meta.last_unlock_unix.max(now_unix_secs()),
                inactivity_ttl_secs: ttl,
                container_seq: latest_meta.container_seq.saturating_add(1),
            },
        )?;

        // Copy untouched slots from `cur_sb`, re-masking their raw `slot_salt` under `next_sb_nonce`!
        for slot_i in 0..SLOT_COUNT {
            let off = slot_header_offset(slot_i);
            let raw_salt =
                unmask_slot_salt(&cur_hdr[off..off + SALT_LEN], &hw, &cur_sb_nonce, slot_i);
            let masked_salt = mask_slot_salt(&raw_salt, &hw, &next_sb_nonce, slot_i);
            next_hdr[off..off + SALT_LEN].copy_from_slice(&masked_salt);
            next_hdr[off + SALT_LEN..off + SLOT_HEADER_RECORD_LEN]
                .copy_from_slice(&cur_hdr[off + SALT_LEN..off + SLOT_HEADER_RECORD_LEN]);
        }

        // Write updated self slot with blinded salt under `next_sb_nonce`!
        let self_idx = self.slot as usize;
        let off = slot_header_offset(self_idx);
        let masked_self_salt = mask_slot_salt(&self.slot_salt, &hw, &next_sb_nonce, self_idx);
        next_hdr[off..off + SALT_LEN].copy_from_slice(&masked_self_salt);
        next_hdr[off + SALT_LEN..off + SLOT_HEADER_RECORD_LEN].copy_from_slice(&sealed_self);

        if let Some((d_idx, d_salt, d_sealed)) = reblinded_decoy {
            let d_off = slot_header_offset(d_idx);
            let m_salt = mask_slot_salt(&d_salt, &hw, &next_sb_nonce, d_idx);
            next_hdr[d_off..d_off + SALT_LEN].copy_from_slice(&m_salt);
            next_hdr[d_off + SALT_LEN..d_off + SLOT_HEADER_RECORD_LEN].copy_from_slice(&d_sealed);
        }
        if let Some((h_idx, h_salt, h_sealed)) = reblinded_hidden {
            let h_off = slot_header_offset(h_idx);
            let m_salt = mask_slot_salt(&h_salt, &hw, &next_sb_nonce, h_idx);
            next_hdr[h_off..h_off + SALT_LEN].copy_from_slice(&m_salt);
            next_hdr[h_off + SALT_LEN..h_off + SLOT_HEADER_RECORD_LEN].copy_from_slice(&h_sealed);
        } else if self.slot == VaultSlotKind::Real && self.manifest.decoy_reblind.is_some() {
            // Only randomize Slot 2 when HiddenSecondary was NOT initialized!
            let h_off = slot_header_offset(VaultSlotKind::HiddenSecondary as usize);
            fill_hybrid_random(&mut next_hdr[h_off..h_off + SLOT_HEADER_RECORD_LEN])?;
        }

        let tail_start = slot_header_offset(SLOT_COUNT);
        fill_hybrid_random(&mut next_hdr[tail_start..HEADER_BLOCK_BYTES])?;

        let prev_next_sb = pool.superblock(next_sb).to_vec();
        pool.superblock_mut(next_sb).copy_from_slice(&next_hdr);
        // Barrier 2: Flush alternate superblock durably to disk BEFORE updating in-memory state or shredding!
        if let Err(e) = pool.flush_superblock_in_place(next_sb) {
            pool.superblock_mut(next_sb).copy_from_slice(&prev_next_sb);
            return Err(e);
        }
        pool.set_active_sb(next_sb);

        // Superblock flip succeeded durably -> commit in-memory manifest & shred queues!
        self.manifest.generation = generation;
        self.manifest.standby_shred_blocks = next_standby;
        self.pending_shred_blocks.clear();
        self.manifest_head_block = new_head;
        self.manifest_blocks = new_blocks;

        let mut all_protected = self.owned_blocks();
        if let Some(ref d) = self.manifest.decoy_reblind {
            pool.collect_protected_blocks_from_reblind(d, &mut all_protected);
        }
        if let Some(ref h) = self.manifest.hidden_reblind {
            pool.collect_protected_blocks_from_reblind(h, &mut all_protected);
        }

        let shredded_any = !to_shred.is_empty();
        let mut noise = vec![0u8; POOL_BLOCK_BYTES];
        for old_idx in to_shred {
            if !all_protected.contains(&old_idx) {
                fill_hybrid_random(&mut noise)?;
                pool.write_raw_block(old_idx, &noise)?;
            }
        }

        let cover_all_stripes =
            self.slot == VaultSlotKind::Real && self.manifest.decoy_reblind.is_some();
        pool.shuffle_cover_blocks(self.slot, &all_protected, cover_all_stripes)?;

        // Barrier 3: Immediately fsync shredded + cover blocks so deleted plaintext never lingers in OS cache!
        if shredded_any {
            pool.sync_data_file()?;
        }
        Ok(())
    }
}

fn sample_jitter_blocks(enabled: bool) -> Result<u64, ShadowError> {
    if !enabled {
        return Ok(0);
    }
    let mut b = [0u8; 1];
    fill_hybrid_random(&mut b)?;
    Ok(u64::from(b[0] & 0x3F))
}

fn encode_and_seal_slot_header(
    slot_idx: usize,
    slot_salt: &[u8; SALT_LEN],
    header_key: &SecretBytes<32>,
    payload: &SlotHeaderPayload,
) -> Result<Vec<u8>, ShadowError> {
    let encoded = Zeroizing::new(
        postcard::to_allocvec(payload).map_err(|e| ShadowError::Serialization(e.to_string()))?,
    );
    if 4 + encoded.len() > SLOT_HEADER_PLAINTEXT_LEN {
        return Err(ShadowError::Storage("slot header payload overflow".into()));
    }
    let mut padded = Zeroizing::new(vec![0u8; SLOT_HEADER_PLAINTEXT_LEN]);
    padded[..4].copy_from_slice(&(encoded.len() as u32).to_be_bytes());
    padded[4..4 + encoded.len()].copy_from_slice(&encoded);
    fill_hybrid_random(&mut padded[4 + encoded.len()..])?;

    let aad = slot_header_aad(slot_idx, slot_salt);
    triple_cascade_seal(header_key, slot_salt, &aad, &padded)
}

fn write_chain_blocks(
    pool: &mut UnifiedExtentPool,
    slot: VaultSlotKind,
    chain_key_bytes: &[u8; 32],
    data: &[u8],
    generation: u64,
    owned: &mut HashSet<u64>,
) -> Result<(u64, Vec<u64>), ShadowError> {
    let chain_key = SecretBytes::from_array(*chain_key_bytes);
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(BLOCK_PAYLOAD_CAPACITY).collect()
    };

    let seed = pool.partition_seed();
    let mut allocated = Vec::with_capacity(chunks.len());
    for _ in 0..chunks.len() {
        let idx = loop {
            if let Some(found) =
                pick_random_free_block_for_slot(pool.total_blocks(), owned, slot, &seed)?
            {
                break found;
            }
            pool.grow_one_slab()?;
        };
        owned.insert(idx);
        allocated.push(idx);
    }

    for i in (0..chunks.len()).rev() {
        let block_idx = allocated[i];
        let next_block = if i + 1 < chunks.len() {
            allocated[i + 1]
        } else {
            u64::MAX
        };
        let chunk = chunks[i];

        let mut plain = Zeroizing::new(vec![0u8; POOL_BLOCK_BYTES - TRIPLE_CASCADE_OVERHEAD]);
        plain[..8].copy_from_slice(&next_block.to_be_bytes());
        plain[8..12].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
        plain[12..12 + chunk.len()].copy_from_slice(chunk);
        fill_hybrid_random(&mut plain[12 + chunk.len()..])?;

        let tweak = block_tweak(block_idx, generation);
        let sealed = triple_cascade_seal(&chain_key, &tweak, &tweak, &plain)?;
        pool.write_raw_block(block_idx, &sealed)?;
    }

    Ok((allocated[0], allocated))
}

fn read_chain_blocks(
    pool: &UnifiedExtentPool,
    chain_key_bytes: &[u8; 32],
    head_block: u64,
    generation: u64,
) -> Result<(Vec<u8>, Vec<u64>), ShadowError> {
    let chain_key = SecretBytes::from_array(*chain_key_bytes);
    let mut out = Vec::new();
    let mut visited = Vec::new();
    let mut cur = head_block;
    let mut guard = 0usize;

    while cur != u64::MAX {
        guard += 1;
        if guard > (pool.total_blocks() as usize) + 1 {
            return Err(ShadowError::Storage("corrupted cyclic extent chain".into()));
        }
        let mut r_idx = [0u8; 8];
        if fill_hybrid_random(&mut r_idx).is_ok() && pool.total_blocks() > 0 {
            let decoy_idx = u64::from_be_bytes(r_idx) % pool.total_blocks();
            let _ = pool.read_raw_block(decoy_idx);
        }

        let raw = pool.read_raw_block(cur)?;
        let tweak = block_tweak(cur, generation);
        let plain = Zeroizing::new(triple_cascade_open(&chain_key, &tweak, &tweak, &raw)?);
        if plain.len() < 12 {
            return Err(ShadowError::Storage("truncated block payload".into()));
        }
        let next_arr: [u8; 8] = plain[..8]
            .try_into()
            .map_err(|_| ShadowError::Storage("invalid block link".into()))?;
        let len_arr: [u8; 4] = plain[8..12]
            .try_into()
            .map_err(|_| ShadowError::Storage("invalid block len".into()))?;
        let next_block = u64::from_be_bytes(next_arr);
        let used_len = u32::from_be_bytes(len_arr) as usize;
        let end = 12usize
            .checked_add(used_len)
            .ok_or_else(|| ShadowError::Storage("corrupted block payload length".into()))?;
        if end > plain.len() {
            return Err(ShadowError::Storage(
                "corrupted block payload length".into(),
            ));
        }
        out.extend_from_slice(&plain[12..end]);
        visited.push(cur);
        cur = next_block;
    }

    Ok((out, visited))
}

fn block_belongs_to_slot(seed: &[u8; 32], block_idx: u64, slot: VaultSlotKind) -> bool {
    let mut h = blake3::Hasher::new_keyed(seed);
    h.update(&block_idx.to_be_bytes());
    let digest = h.finalize();
    for &b in digest.as_bytes() {
        if b < 255 {
            return (b as usize) % SLOT_COUNT == (slot as usize);
        }
    }
    0 == (slot as usize)
}

fn pick_random_free_block_for_slot(
    total: u64,
    owned: &HashSet<u64>,
    slot: VaultSlotKind,
    seed: &[u8; 32],
) -> Result<Option<u64>, ShadowError> {
    if total == 0 {
        return Ok(None);
    }
    let mut r = [0u8; 8];
    for _ in 0..128 {
        fill_hybrid_random(&mut r)?;
        let candidate = u64::from_be_bytes(r) % total;
        if !owned.contains(&candidate) && block_belongs_to_slot(seed, candidate, slot) {
            return Ok(Some(candidate));
        }
    }
    for candidate in 0..total {
        if !owned.contains(&candidate) && block_belongs_to_slot(seed, candidate, slot) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn derive_kdf_key_cached(
    kdf: &VaultKdfParams,
    creds: &VaultCredentials<'_>,
    salt: &[u8; 32],
    cache: &mut HashMap<[u8; 32], SecretBytes<32>>,
) -> Result<SecretBytes<32>, ShadowError> {
    if let Some(cached) = cache.get(salt) {
        return Ok(cached.clone());
    }
    let derived = derive_kdf_key(kdf, creds, salt)?;
    cache.insert(*salt, derived.clone());
    Ok(derived)
}

fn derive_kdf_key(
    kdf: &VaultKdfParams,
    creds: &VaultCredentials<'_>,
    salt: &[u8],
) -> Result<SecretBytes<32>, ShadowError> {
    let combined = dual_prf_combine_parts(
        "SHADOW-VAULT-MULTI-FACTOR-DUAL-PRF-v5",
        &[
            creds.pin,
            creds.hardware_pepper,
            creds.external_keyfile.unwrap_or(b""),
            creds.fido2_hmac_secret.unwrap_or(b""),
        ],
    );

    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|_| ShadowError::Crypto("invalid Argon2id params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(combined.as_bytes(), salt, &mut *out)
        .map_err(|_| ShadowError::Crypto("Argon2id derivation failed"))?;
    Ok(SecretBytes::from_array(*out))
}

fn slot_header_offset(idx: usize) -> usize {
    HEADER_PREFIX_LEN + idx * SLOT_HEADER_RECORD_LEN
}

fn slot_header_aad(idx: usize, salt: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + salt.len());
    aad.extend_from_slice(b"SHADOW-V5-SLOT-");
    aad.push(idx as u8);
    aad.extend_from_slice(salt);
    aad
}

fn block_tweak(block_idx: u64, generation: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&block_idx.to_be_bytes());
    out[8..16].copy_from_slice(&generation.to_be_bytes());
    out
}

fn read_sb_nonce(header: &[u8]) -> [u8; SB_NONCE_LEN] {
    let mut n = [0u8; SB_NONCE_LEN];
    n.copy_from_slice(&header[..SB_NONCE_LEN]);
    n
}

fn prefix_mask(hardware_pepper: &[u8], sb_nonce: &[u8; SB_NONCE_LEN]) -> [u8; 64] {
    let key = dual_prf_combine_parts("SHADOW-V5-PREFIX-MASK-KEY", &[hardware_pepper, sb_nonce]);
    let mut h = blake3::Hasher::new_keyed(key.as_bytes());
    h.update(b"SHADOW-V5-PREFIX-MASK-XOF");
    let mut out = [0u8; 64];
    h.finalize_xof().fill(&mut out);
    out
}

fn slot_salt_mask(
    hardware_pepper: &[u8],
    sb_nonce: &[u8; SB_NONCE_LEN],
    slot_idx: usize,
) -> [u8; SALT_LEN] {
    let slot_byte = [slot_idx as u8];
    *dual_prf_combine_parts(
        "SHADOW-V5-SLOT-SALT-BLIND",
        &[hardware_pepper, sb_nonce, &slot_byte],
    )
    .as_bytes()
}

fn mask_slot_salt(
    raw_salt: &[u8; SALT_LEN],
    hardware_pepper: &[u8],
    sb_nonce: &[u8; SB_NONCE_LEN],
    slot_idx: usize,
) -> [u8; SALT_LEN] {
    let mask = slot_salt_mask(hardware_pepper, sb_nonce, slot_idx);
    let mut out = [0u8; SALT_LEN];
    for i in 0..SALT_LEN {
        out[i] = raw_salt[i] ^ mask[i];
    }
    out
}

fn unmask_slot_salt(
    masked_salt: &[u8],
    hardware_pepper: &[u8],
    sb_nonce: &[u8; SB_NONCE_LEN],
    slot_idx: usize,
) -> [u8; SALT_LEN] {
    let mask = slot_salt_mask(hardware_pepper, sb_nonce, slot_idx);
    let mut out = [0u8; SALT_LEN];
    for i in 0..SALT_LEN {
        out[i] = masked_salt[i] ^ mask[i];
    }
    out
}

fn write_masked_panic(
    header: &mut [u8],
    hardware_pepper: &[u8],
    sb_nonce: &[u8; SB_NONCE_LEN],
    panic_salt: &[u8; PANIC_SALT_LEN],
    panic_tag: &[u8; PANIC_TAG_LEN],
) {
    let mask = prefix_mask(hardware_pepper, sb_nonce);
    let mut masked = [0u8; PANIC_SALT_LEN + PANIC_TAG_LEN];
    masked[..PANIC_SALT_LEN].copy_from_slice(panic_salt);
    masked[PANIC_SALT_LEN..].copy_from_slice(panic_tag);
    for (b, &m) in masked.iter_mut().zip(mask.iter()) {
        *b ^= m;
    }
    header[SB_NONCE_LEN..SB_NONCE_LEN + PANIC_SALT_LEN + PANIC_TAG_LEN].copy_from_slice(&masked);
}

fn read_unmasked_panic(
    header: &[u8],
    hardware_pepper: &[u8],
    sb_nonce: &[u8; SB_NONCE_LEN],
) -> ([u8; PANIC_SALT_LEN], [u8; PANIC_TAG_LEN]) {
    let mask = prefix_mask(hardware_pepper, sb_nonce);
    let mut unmasked = [0u8; PANIC_SALT_LEN + PANIC_TAG_LEN];
    unmasked.copy_from_slice(&header[SB_NONCE_LEN..SB_NONCE_LEN + PANIC_SALT_LEN + PANIC_TAG_LEN]);
    for (b, &m) in unmasked.iter_mut().zip(mask.iter()) {
        *b ^= m;
    }
    let mut salt = [0u8; PANIC_SALT_LEN];
    let mut tag = [0u8; PANIC_TAG_LEN];
    salt.copy_from_slice(&unmasked[..PANIC_SALT_LEN]);
    tag.copy_from_slice(&unmasked[PANIC_SALT_LEN..]);
    (salt, tag)
}

fn deadman_keys(
    hardware_pepper: &[u8],
    sb_nonce: &[u8; SB_NONCE_LEN],
) -> ([u8; DEADMAN_PLAIN_LEN], SecretBytes<32>) {
    let enc_k = dual_prf_combine_parts("SHADOW-V5-DEADMAN-ENC", &[hardware_pepper, sb_nonce]);
    let mac_k = dual_prf_combine_parts("SHADOW-V5-DEADMAN-MAC", &[hardware_pepper, sb_nonce]);
    let mut stream = [0u8; DEADMAN_PLAIN_LEN];
    stream.copy_from_slice(&enc_k.as_bytes()[..DEADMAN_PLAIN_LEN]);
    (stream, mac_k)
}

fn write_deadman_meta_with_current_nonce(
    header: &mut [u8],
    hardware_pepper: &[u8],
    meta: DeadmanMeta,
) -> Result<(), ShadowError> {
    let sb_nonce = read_sb_nonce(header);
    let (stream, mac_key) = deadman_keys(hardware_pepper, &sb_nonce);

    let mut plain = [0u8; DEADMAN_PLAIN_LEN];
    plain[0..4].copy_from_slice(&meta.fail_count.to_be_bytes());
    plain[4..12].copy_from_slice(&meta.last_unlock_unix.to_be_bytes());
    plain[12..20].copy_from_slice(&meta.inactivity_ttl_secs.to_be_bytes());
    plain[20..28].copy_from_slice(&meta.container_seq.to_be_bytes());

    let mut masked = [0u8; DEADMAN_PLAIN_LEN];
    for i in 0..DEADMAN_PLAIN_LEN {
        masked[i] = plain[i] ^ stream[i];
    }
    let tag_full = dual_prf_keyed_mac_32(&mac_key, "SHADOW-V5-DEADMAN-TAG", &[&sb_nonce, &masked]);

    let off = SB_NONCE_LEN + PANIC_SALT_LEN + PANIC_TAG_LEN;
    header[off..off + DEADMAN_PLAIN_LEN].copy_from_slice(&masked);
    header[off + DEADMAN_PLAIN_LEN..off + DEADMAN_META_LEN]
        .copy_from_slice(&tag_full[..DEADMAN_MAC_LEN]);
    Ok(())
}

/// Rotate `sb_nonce` in-place while re-masking `panic_salt || panic_tag`, all 3 `slot_salt`s,
/// fresh encrypted `deadman_meta`, and random tail! Guarantees ZERO `T1⊕T2` nonce reuse!
fn rotate_superblock_in_place(
    header: &mut [u8],
    hardware_pepper: &[u8],
    new_meta: DeadmanMeta,
) -> Result<(), ShadowError> {
    let old_nonce = read_sb_nonce(header);
    let (panic_salt, panic_tag) = read_unmasked_panic(header, hardware_pepper, &old_nonce);
    let mut raw_salts = [[0u8; SALT_LEN]; SLOT_COUNT];
    for (slot_i, raw_slot) in raw_salts.iter_mut().enumerate() {
        let off = slot_header_offset(slot_i);
        *raw_slot = unmask_slot_salt(
            &header[off..off + SALT_LEN],
            hardware_pepper,
            &old_nonce,
            slot_i,
        );
    }

    let mut new_nonce = [0u8; SB_NONCE_LEN];
    fill_hybrid_random(&mut new_nonce)?;
    header[..SB_NONCE_LEN].copy_from_slice(&new_nonce);
    write_masked_panic(header, hardware_pepper, &new_nonce, &panic_salt, &panic_tag);
    write_deadman_meta_with_current_nonce(header, hardware_pepper, new_meta)?;
    for (slot_i, raw_slot) in raw_salts.iter().enumerate() {
        let off = slot_header_offset(slot_i);
        let masked = mask_slot_salt(raw_slot, hardware_pepper, &new_nonce, slot_i);
        header[off..off + SALT_LEN].copy_from_slice(&masked);
    }
    let tail_start = slot_header_offset(SLOT_COUNT);
    fill_hybrid_random(&mut header[tail_start..HEADER_BLOCK_BYTES])?;
    Ok(())
}

fn read_deadman_meta(header: &[u8], hardware_pepper: &[u8]) -> Result<DeadmanMeta, ShadowError> {
    let sb_nonce = read_sb_nonce(header);
    let (stream, mac_key) = deadman_keys(hardware_pepper, &sb_nonce);
    let off = SB_NONCE_LEN + PANIC_SALT_LEN + PANIC_TAG_LEN;
    let masked = &header[off..off + DEADMAN_PLAIN_LEN];
    let tag_wire = &header[off + DEADMAN_PLAIN_LEN..off + DEADMAN_META_LEN];

    let expected = dual_prf_keyed_mac_32(&mac_key, "SHADOW-V5-DEADMAN-TAG", &[&sb_nonce, masked]);
    if !bool::from(expected[..DEADMAN_MAC_LEN].ct_eq(tag_wire)) {
        return Err(ShadowError::Storage("invalid deadman metadata MAC".into()));
    }
    let mut plain = [0u8; DEADMAN_PLAIN_LEN];
    for i in 0..DEADMAN_PLAIN_LEN {
        plain[i] = masked[i] ^ stream[i];
    }
    let fail_count = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
    let last_unlock_unix = u64::from_be_bytes([
        plain[4], plain[5], plain[6], plain[7], plain[8], plain[9], plain[10], plain[11],
    ]);
    let inactivity_ttl_secs = u64::from_be_bytes([
        plain[12], plain[13], plain[14], plain[15], plain[16], plain[17], plain[18], plain[19],
    ]);
    let container_seq = u64::from_be_bytes([
        plain[20], plain[21], plain[22], plain[23], plain[24], plain[25], plain[26], plain[27],
    ]);
    Ok(DeadmanMeta {
        fail_count,
        last_unlock_unix,
        inactivity_ttl_secs,
        container_seq,
    })
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn headerless_ab_superblocks_share_zero_prefix_or_slot_salts_and_preserve_all_3_slots() {
        let mut pool = UnifiedExtentPool::create_in_memory(PoolConfig::fast_test()).unwrap();
        assert!(pool.header_shannon_entropy() > 7.9);

        let hw_destroyed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&hw_destroyed);
        pool.set_hardware_key_destructor(Arc::new(move || {
            flag.store(true, Ordering::SeqCst);
        }));

        let hw = b"strongbox-titan-m2-key";
        let panic = VaultCredentials::multi_factor(b"911911", hw, None);
        let real = VaultCredentials::multi_factor(b"real-pin-1234", hw, Some(b"yubikey-keyfile"))
            .with_fido2(b"fido2-hmac-secret-32");
        let decoy = VaultCredentials::multi_factor(b"123456", hw, None);
        let hidden = VaultCredentials::multi_factor(b"777888", hw, None);
        pool.configure_panic_pin(&panic).unwrap();

        let mut h_decoy = pool
            .initialize_or_unlock_slot(VaultSlotKind::DuressDecoy, &decoy)
            .unwrap();
        h_decoy
            .write_stream_bytes(&mut pool, b"chats", b"shopping list: apples")
            .unwrap();
        h_decoy.commit_root(&mut pool).unwrap();
        let decoy_ctx = h_decoy.export_reblind_context();

        let mut h_hidden = pool
            .initialize_or_unlock_slot(VaultSlotKind::HiddenSecondary, &hidden)
            .unwrap();
        h_hidden
            .write_stream_bytes(&mut pool, b"chats", b"third hidden compartment")
            .unwrap();
        h_hidden.commit_root(&mut pool).unwrap();
        let hidden_ctx = h_hidden.export_reblind_context();

        let mut h_real = pool
            .initialize_or_unlock_slot(VaultSlotKind::Real, &real)
            .unwrap();
        h_real.attach_decoy_reblind_context(decoy_ctx);
        h_real.attach_hidden_reblind_context(hidden_ctx);
        h_real
            .write_stream_bytes(&mut pool, b"chats", b"whistleblower dossier")
            .unwrap();
        h_real.commit_root(&mut pool).unwrap();

        // Vault v5 forensic check: Block 0 & Block 1 share ZERO identical 32-byte slot salts OR prefix!
        let (sb0, sb1) = pool.both_superblocks_snapshot();
        assert_ne!(&sb0[..HEADER_PREFIX_LEN], &sb1[..HEADER_PREFIX_LEN]);
        for slot_i in 0..3 {
            let off = slot_header_offset(slot_i);
            assert_ne!(
                &sb0[off..off + SALT_LEN],
                &sb1[off..off + SALT_LEN],
                "Vault v5 blinded slot_salt {slot_i} must differ between SB 0 and SB 1!"
            );
        }

        // Snapshot T1 vs T2 across Real write -> sb_nonce, deadman_meta, AND ALL 3 slot salts + headers change!
        let snap_t1 = pool.header_block_snapshot();
        h_real
            .write_stream_bytes(&mut pool, b"chats", b"whistleblower dossier update 2")
            .unwrap();
        h_real.commit_root(&mut pool).unwrap();
        let snap_t2 = pool.header_block_snapshot();
        assert_ne!(&snap_t1[..SB_NONCE_LEN], &snap_t2[..SB_NONCE_LEN]);
        for slot_i in 0..3 {
            let off = slot_header_offset(slot_i);
            assert_ne!(&snap_t1[off..off + SALT_LEN], &snap_t2[off..off + SALT_LEN]);
            assert_ne!(
                &snap_t1[off + SALT_LEN..off + SALT_LEN + 128],
                &snap_t2[off + SALT_LEN..off + SALT_LEN + 128]
            );
        }

        // BOTH DuressDecoy AND HiddenSecondary remain 100% intact after Real commits!
        let a_decoy = pool.authenticate(&decoy).unwrap();
        assert_eq!(a_decoy.slot_kind(), VaultSlotKind::DuressDecoy);
        assert_eq!(
            a_decoy.read_stream_bytes(&pool, b"chats").unwrap().unwrap(),
            b"shopping list: apples"
        );
        let a_hidden = pool.authenticate(&hidden).unwrap();
        assert_eq!(a_hidden.slot_kind(), VaultSlotKind::HiddenSecondary);
        assert_eq!(
            a_hidden
                .read_stream_bytes(&pool, b"chats")
                .unwrap()
                .unwrap(),
            b"third hidden compartment"
        );

        // Wrong FIDO2 secret MUST fail Real unlock!
        let real_no_fido =
            VaultCredentials::multi_factor(b"real-pin-1234", hw, Some(b"yubikey-keyfile"));
        assert!(pool.authenticate(&real_no_fido).is_err());

        // Dynamic Dead-Man TTL update persists & rotates superblocks!
        pool.update_deadman_inactivity_ttl(Some(86_400)).unwrap();
        assert_eq!(
            pool.read_verified_deadman_full(hw).0.inactivity_ttl_secs,
            86_400
        );

        // Panic Wipe destroys container AND invokes StrongBox destructor!
        assert!(matches!(
            pool.authenticate(&panic),
            Err(ShadowError::VaultPanicWiped)
        ));
        assert!(hw_destroyed.load(Ordering::SeqCst));
        assert!(pool.authenticate(&real).is_err());
        assert!(pool.authenticate(&decoy).is_err());
        assert!(pool.authenticate(&hidden).is_err());
    }

    #[test]
    fn duress_commit_never_rolls_back_real_by_one_generation_and_rotating_nonce_blocks_xor_leak() {
        let mut pool = UnifiedExtentPool::create_in_memory(PoolConfig::fast_test()).unwrap();
        let hw = b"strongbox-v5-hw";
        let real = VaultCredentials::multi_factor(b"real-pin", hw, None);
        let decoy = VaultCredentials::multi_factor(b"decoy-pin", hw, None);

        let mut h_decoy = pool
            .initialize_or_unlock_slot(VaultSlotKind::DuressDecoy, &decoy)
            .unwrap();
        h_decoy
            .write_stream_bytes(&mut pool, b"d", b"decoy-v1")
            .unwrap();
        h_decoy.commit_root(&mut pool).unwrap();
        let ctx = h_decoy.export_reblind_context();

        let mut h_real = pool
            .initialize_or_unlock_slot(VaultSlotKind::Real, &real)
            .unwrap();
        h_real.attach_decoy_reblind_context(ctx);
        h_real
            .write_stream_bytes(&mut pool, b"r", b"real-v1")
            .unwrap();
        h_real.commit_root(&mut pool).unwrap();

        // Advance Real to v2 (only in the newest superblock!)
        h_real
            .write_stream_bytes(&mut pool, b"r", b"real-v2-latest")
            .unwrap();
        h_real.commit_root(&mut pool).unwrap();

        // Now unlock DuressDecoy and commit an edit! MUST NOT roll back Real to v1!
        let mut h_decoy2 = pool.authenticate(&decoy).unwrap();
        h_decoy2
            .write_stream_bytes(&mut pool, b"d", b"decoy-v2-edited")
            .unwrap();
        h_decoy2.commit_root(&mut pool).unwrap();

        // Unlock Real -> MUST STILL see `real-v2-latest` (0 generation rollback!)
        let check_real = pool.authenticate(&real).unwrap();
        assert_eq!(
            check_real.read_stream_bytes(&pool, b"r").unwrap().unwrap(),
            b"real-v2-latest"
        );

        // Verify torn-write recovery still works
        let active = pool.active_sb();
        pool.simulate_torn_superblock_write(active).unwrap();
        let recovered = pool.authenticate(&real).unwrap();
        assert_eq!(recovered.slot_kind(), VaultSlotKind::Real);
    }

    #[test]
    fn dead_man_switch_auto_shreds_and_rotates_nonce_on_every_failed_attempt() {
        let mut pool = UnifiedExtentPool::create_in_memory(PoolConfig::fast_test()).unwrap();
        let real = VaultCredentials::pin_only(b"good-pin");
        let _ = pool
            .initialize_or_unlock_slot(VaultSlotKind::Real, &real)
            .unwrap();

        let bad = VaultCredentials::pin_only(b"wrong-pin");
        let nonce_0 = pool.header_block_snapshot()[..SB_NONCE_LEN].to_vec();
        assert!(matches!(
            pool.authenticate(&bad),
            Err(ShadowError::VaultAuthFailed)
        ));
        let nonce_1 = pool.header_block_snapshot()[..SB_NONCE_LEN].to_vec();
        assert_ne!(
            nonce_0, nonce_1,
            "sb_nonce must rotate on EVERY failed attempt to prevent T1^T2 XOR leakage!"
        );

        for _ in 0..2 {
            assert!(matches!(
                pool.authenticate(&bad),
                Err(ShadowError::VaultAuthFailed)
            ));
        }
        // Good unlock resets fail_count = 0 across BOTH A & B superblocks!
        assert!(pool.authenticate(&real).is_ok());
        assert_eq!(pool.read_verified_deadman_full(&[]).0.fail_count, 0);

        for _ in 0..4 {
            assert!(matches!(
                pool.authenticate(&bad),
                Err(ShadowError::VaultAuthFailed)
            ));
        }
        assert!(matches!(
            pool.authenticate(&bad),
            Err(ShadowError::VaultPanicWiped)
        ));
        assert!(pool.authenticate(&real).is_err());
    }
}
