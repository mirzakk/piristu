//! Split-Daemon Locked-Screen Background Spooler (`locked_spooler` — Vault v5 Hardened!).
//!
//! PHASE 1 FORENSIC ARMOR:
//! 1. **Fixed `2 MiB` (`2,097,152 B`) Headerless Random-Padded `spool.enc` Container:**
//!    - On disk, `spool.enc` is ALWAYS an exact `2 MiB` uniform high-entropy ciphertext blob sealed
//!      under `seal_only_pk` (`X25519 + ML-KEM-1024` + Key-Committing Triple-AEAD) with random padding.
//!    - ZERO plaintext `BlindedEpochId` on disk! Each `(epoch_id, WireEnvelope)` pair is encrypted
//!      INSIDE the authenticated payload so an AFU forensic examiner learns ZERO count/size/slot info!
//! 2. **Cold-Start Disk Drain:**
//!    - Static `drain_disk_container_only(private_keypair, spool_path)` works EVEN IF Android killed
//!      the app process while the phone was locked (no live in-RAM `LockedBackgroundSpooler` required!).
//! 3. **Immediate 3-Pass CSPRNG Wipe on Drain OR `DuressDecoy` Unlock (`wipe_spool_file_secure`):**
//!    - Shreds `spool.enc` on disk immediately upon Real drain OR when `DuressDecoy` unlocks!

use serde::{Deserialize, Serialize};
use shadow_crypto::entropy::{fill_hybrid_random, hybrid_random_array};
use shadow_crypto::kem::{HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, encapsulate};
use shadow_crypto::triple_aead::{
    TRIPLE_CASCADE_OVERHEAD, triple_cascade_open, triple_cascade_seal,
};
use shadow_transport::adapters::write_secret_file_atomic;
use shadow_transport::loopback_mixnet::MixnetFabric;
use shadow_transport::shaper::{ConstantRatePoissonShaper, ShaperConfig};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{BlindedEpochId, ShadowError, WireEnvelope};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// Hard memory bound on spooled entries captured while locked (defeats OOM DoS).
pub const MAX_SPOOLED_ENTRIES: usize = 384;

/// Exact fixed on-disk container size for `spool.enc` (2 MiB headerless uniform ciphertext!).
pub const FIXED_SPOOL_CONTAINER_BYTES: usize = 2 * 1024 * 1024;

const SPOOL_DISK_AAD: &[u8] = b"SHADOW-V5-LOCKED-SPOOL-CONTAINER-2MIB";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InnerSpoolEntry {
    epoch_id: BlindedEpochId,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 4096>")]
    wire_bytes: Vec<u8>,
}

/// Single inbound ciphertext sealed under the vault's Seal-Only PQ public key in RAM while locked.
/// `epoch_id` is encrypted INSIDE `sealed_inner` (NEVER stored in plaintext!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedSpoolEntry {
    pub kem_ct: HybridKemCiphertext,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 8192>")]
    pub sealed_inner: Vec<u8>,
}

/// Split-daemon spooler running safely while the main vault is LOCKED and RAM-zeroized!
#[derive(Debug)]
pub struct LockedBackgroundSpooler {
    seal_only_pk: HybridKemPublicKey,
    poll_epochs: Vec<BlindedEpochId>,
    shaper: ConstantRatePoissonShaper,
    spooled: Vec<SealedSpoolEntry>,
    cover_emitted_while_locked: u64,
}

impl LockedBackgroundSpooler {
    /// Arm the background spooler right before wiping the main vault on `ACTION_SCREEN_OFF`.
    pub fn arm(
        seal_only_pk: HybridKemPublicKey,
        poll_epochs: Vec<BlindedEpochId>,
        shaper_cfg: ShaperConfig,
    ) -> Self {
        Self {
            seal_only_pk,
            poll_epochs,
            shaper: ConstantRatePoissonShaper::new(shaper_cfg),
            spooled: Vec::new(),
            cover_emitted_while_locked: 0,
        }
    }

    /// Execute one background tick while the phone is locked:
    /// 1. Emits an indistinguishable `4096 B` cover envelope to a RANDOM `BlindedEpochId`!
    /// 2. Polls blinded mailboxes and seals `(epoch_id, WireEnvelope)` under `seal_only_pk`!
    pub fn run_locked_background_tick(
        &mut self,
        fabric: &dyn MixnetFabric,
    ) -> Result<bool, ShadowError> {
        let (cover, _) = self.shaper.next_wire_envelope()?;
        let random_cover_epoch = BlindedEpochId(hybrid_random_array::<32>()?);
        fabric.deposit_through_mixnet(random_cover_epoch, cover, false)?;
        self.cover_emitted_while_locked = self.cover_emitted_while_locked.saturating_add(1);

        let mut got_new = false;
        for &epoch in &self.poll_epochs {
            while self.spooled.len() < MAX_SPOOLED_ENTRIES
                && let Some(env) = fabric.fetch_once(&epoch)
            {
                let inner = InnerSpoolEntry {
                    epoch_id: epoch,
                    wire_bytes: env.as_bytes().to_vec(),
                };
                let raw_inner = Zeroizing::new(
                    postcard::to_allocvec(&inner)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                );
                let (kem_ct, key) = encapsulate(&self.seal_only_pk)?;
                let salt = hybrid_random_array::<16>()?;
                let sealed =
                    triple_cascade_seal(&key, &salt, b"SHADOW-V5-SPOOL-ENTRY", &raw_inner)?;
                let mut sealed_inner = Vec::with_capacity(16 + sealed.len());
                sealed_inner.extend_from_slice(&salt);
                sealed_inner.extend_from_slice(&sealed);
                self.spooled.push(SealedSpoolEntry {
                    kem_ct,
                    sealed_inner,
                });
                got_new = true;
            }
        }
        Ok(got_new)
    }

    /// Persist sealed spool entries into an exact `2 MiB` headerless uniform-entropy container (`0600`)!
    /// Layout: `kem_ct_len_masked || kem_ct || triple_cascade_seal(container_key, padded_entries)`
    /// padded to exactly `FIXED_SPOOL_CONTAINER_BYTES` (2,097,152 bytes) with zero plaintext metadata!
    pub fn flush_to_disk(&self, spool_path: &Path) -> Result<(), ShadowError> {
        if self.spooled.is_empty() {
            return Ok(());
        }
        let payload = postcard::to_allocvec(&self.spooled)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let (outer_kem_ct, outer_key) = encapsulate(&self.seal_only_pk)?;
        let outer_kem_bytes = postcard::to_allocvec(&outer_kem_ct)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;

        // Overhead: 4 (outer_kem_len) + outer_kem_bytes.len() + 16 (salt) + TRIPLE_CASCADE_OVERHEAD
        let header_prefix_len = 4 + outer_kem_bytes.len() + 16;
        if header_prefix_len + TRIPLE_CASCADE_OVERHEAD + 4 > FIXED_SPOOL_CONTAINER_BYTES {
            return Err(ShadowError::Storage(
                "spool container capacity error".into(),
            ));
        }
        let plain_capacity =
            FIXED_SPOOL_CONTAINER_BYTES - header_prefix_len - TRIPLE_CASCADE_OVERHEAD;
        if 4 + payload.len() > plain_capacity {
            return Err(ShadowError::Storage(
                "spool payload exceeds 2 MiB fixed container".into(),
            ));
        }

        let mut padded_plain = Zeroizing::new(vec![0u8; plain_capacity]);
        padded_plain[..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        padded_plain[4..4 + payload.len()].copy_from_slice(&payload);
        if 4 + payload.len() < plain_capacity {
            fill_hybrid_random(&mut padded_plain[4 + payload.len()..])?;
        }

        let salt = hybrid_random_array::<16>()?;
        let sealed_body = triple_cascade_seal(&outer_key, &salt, SPOOL_DISK_AAD, &padded_plain)?;

        let mut container = Vec::with_capacity(FIXED_SPOOL_CONTAINER_BYTES);
        // Mask the 4-byte KEM length with BLAKE3(salt) so even the first 4 bytes look uniformly random!
        let len_mask = blake3::derive_key("SHADOW-V5-SPOOL-LEN-MASK", &salt);
        let raw_len = (outer_kem_bytes.len() as u32).to_be_bytes();
        for i in 0..4 {
            container.push(raw_len[i] ^ len_mask[i]);
        }
        container.extend_from_slice(&salt);
        container.extend_from_slice(&outer_kem_bytes);
        container.extend_from_slice(&sealed_body);
        debug_assert_eq!(container.len(), FIXED_SPOOL_CONTAINER_BYTES);

        write_secret_file_atomic(spool_path, &container)
    }

    pub fn spooled_count(&self) -> usize {
        self.spooled.len()
    }

    pub fn cover_emitted_while_locked(&self) -> u64 {
        self.cover_emitted_while_locked
    }

    /// Securely 3-pass random-overwrite + delete `spool.enc` (called on drain OR DuressDecoy unlock!).
    pub fn wipe_spool_file_secure(spool_path: &Path) {
        if !spool_path.exists() {
            return;
        }
        if let Ok(meta) = fs::metadata(spool_path) {
            let len = usize::try_from(meta.len())
                .unwrap_or(FIXED_SPOOL_CONTAINER_BYTES)
                .clamp(64, FIXED_SPOOL_CONTAINER_BYTES);
            let mut junk = vec![0u8; len.min(64 * 1024)];
            if let Ok(mut f) = OpenOptions::new().write(true).open(spool_path) {
                for _ in 0..3 {
                    let mut remaining = len;
                    let _ = std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0));
                    while remaining > 0 {
                        let chunk = remaining.min(junk.len());
                        let _ = fill_hybrid_random(&mut junk[..chunk]);
                        let _ = f.write_all(&junk[..chunk]);
                        remaining -= chunk;
                    }
                    let _ = f.sync_all();
                }
            }
            junk.zeroize();
        }
        let _ = fs::remove_file(spool_path);
    }

    /// Cold-start disk drain: decrypts `spool.enc` directly from disk even if the app process was
    /// killed while locked (no live in-RAM `LockedBackgroundSpooler` required!), then shreds `spool.enc`!
    pub fn drain_disk_container_only(
        private_keypair: &HybridKemKeypair,
        spool_path: &Path,
    ) -> Result<Vec<(BlindedEpochId, WireEnvelope)>, ShadowError> {
        if !spool_path.exists() {
            return Ok(Vec::new());
        }
        let entries = read_sealed_disk_container(private_keypair, spool_path)?;
        Self::wipe_spool_file_secure(spool_path);
        decrypt_sealed_entries(private_keypair, entries)
    }

    /// Called ONLY after Real Vault unlock: decrypts both in-RAM and on-disk spooled ciphertexts
    /// using the private `HybridKemKeypair`, deduplicating overlaps, and securely wipes RAM + disk!
    pub fn drain_and_decrypt(
        &mut self,
        private_keypair: &HybridKemKeypair,
        spool_path: Option<&Path>,
    ) -> Result<Vec<(BlindedEpochId, WireEnvelope)>, ShadowError> {
        let mut entries = core::mem::take(&mut self.spooled);
        let mut seen_digests: HashSet<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut h = blake3::Hasher::new();
                h.update(&e.kem_ct.x25519_ephemeral_pk);
                h.update(&e.sealed_inner);
                *h.finalize().as_bytes()
            })
            .collect();
        if let Some(path) = spool_path
            && path.exists()
        {
            if let Ok(disk_entries) = read_sealed_disk_container(private_keypair, path) {
                for entry in disk_entries {
                    if entries.len() >= MAX_SPOOLED_ENTRIES {
                        break;
                    }
                    let mut h = blake3::Hasher::new();
                    h.update(&entry.kem_ct.x25519_ephemeral_pk);
                    h.update(&entry.sealed_inner);
                    if seen_digests.insert(*h.finalize().as_bytes()) {
                        entries.push(entry);
                    }
                }
            }
            Self::wipe_spool_file_secure(path);
        }
        decrypt_sealed_entries(private_keypair, entries)
    }
}

fn read_sealed_disk_container(
    private_keypair: &HybridKemKeypair,
    spool_path: &Path,
) -> Result<Vec<SealedSpoolEntry>, ShadowError> {
    let mut raw =
        fs::read(spool_path).map_err(|e| ShadowError::Storage(format!("read spool.enc: {e}")))?;
    if raw.len() != FIXED_SPOOL_CONTAINER_BYTES {
        raw.zeroize();
        return Err(ShadowError::Storage(
            "invalid spool.enc fixed container size".into(),
        ));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[4..20]);
    let len_mask = blake3::derive_key("SHADOW-V5-SPOOL-LEN-MASK", &salt);
    let mut len_bytes = [0u8; 4];
    for i in 0..4 {
        len_bytes[i] = raw[i] ^ len_mask[i];
    }
    let outer_kem_len = u32::from_be_bytes(len_bytes) as usize;
    let Some(kem_end) = 20usize.checked_add(outer_kem_len) else {
        raw.zeroize();
        return Err(ShadowError::Storage("corrupt spool.enc KEM header".into()));
    };
    if outer_kem_len == 0 || kem_end >= raw.len() {
        raw.zeroize();
        return Err(ShadowError::Storage("corrupt spool.enc KEM header".into()));
    }
    let outer_kem_ct: HybridKemCiphertext = postcard::from_bytes(&raw[20..kem_end])
        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let outer_key = private_keypair.decapsulate(&outer_kem_ct)?;
    let plain = Zeroizing::new(triple_cascade_open(
        &outer_key,
        &salt,
        SPOOL_DISK_AAD,
        &raw[kem_end..],
    )?);
    raw.zeroize();
    if plain.len() < 4 {
        return Err(ShadowError::Storage("truncated spool.enc body".into()));
    }
    let used_len = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
    let Some(used_end) = 4usize.checked_add(used_len) else {
        return Err(ShadowError::Storage(
            "invalid spool.enc payload length".into(),
        ));
    };
    if used_end > plain.len() {
        return Err(ShadowError::Storage(
            "invalid spool.enc payload length".into(),
        ));
    }
    let entries: Vec<SealedSpoolEntry> = postcard::from_bytes(&plain[4..used_end])
        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
    Ok(entries)
}

fn decrypt_sealed_entries(
    private_keypair: &HybridKemKeypair,
    entries: Vec<SealedSpoolEntry>,
) -> Result<Vec<(BlindedEpochId, WireEnvelope)>, ShadowError> {
    let mut recovered = Vec::with_capacity(entries.len());
    for mut entry in entries {
        if entry.sealed_inner.len() <= 16 {
            continue;
        }
        let key = private_keypair.decapsulate(&entry.kem_ct)?;
        let salt = &entry.sealed_inner[..16];
        let ct = &entry.sealed_inner[16..];
        let raw_inner = Zeroizing::new(triple_cascade_open(
            &key,
            salt,
            b"SHADOW-V5-SPOOL-ENTRY",
            ct,
        )?);
        entry.sealed_inner.zeroize();
        let inner: InnerSpoolEntry = postcard::from_bytes(&raw_inner)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        recovered.push((inner.epoch_id, WireEnvelope::new_checked(inner.wire_bytes)?));
    }
    Ok(recovered)
}
