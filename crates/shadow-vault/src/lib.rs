#![forbid(unsafe_code)]

//! SHADOW-Ω Forensic-Proof Local Storage Engine (Zero-Defect Hardened).
//!
//! 1. **Truly Headerless Container (`blob_cache_0.bin`, `VLN-20`):**
//!    Independent per-superblock nonces & StrongBox-keyed dead-man metadata, 0 identical bytes
//!    across A/B superblocks, ~7.99+ bits/byte Shannon entropy, optional size jitter.
//! 2. **3-Family Key-Committing Triple-AEAD Cascade (`XChaCha20-Poly1305 -> Subkeyed AES-256-GCM -> NIST SP 800-232 Ascon-AEAD128 + 256-bit Dual-PRF Commit MAC`).**
//! 3. **True Multi-Snapshot Plausible Deniability + 3-Slot (`Real` / `DuressDecoy` / `HiddenSecondary`) (`MIS-06`, `VLN-21`, `VLN-51`).**
//! 4. **NAND FTL In-Place Wipe + StrongBox Hardware Key Destruction + `PinnedSecret` Refcounted `mlock` (`MIS-05`, `VLN-22`).**
//! 5. **`k-of-n` Post-Quantum Signed Remote Emergency Kill-Pill (`FUT-13`) & Hardware Dead-Man Inactivity TTL.**
//! 6. **Streaming `.shdw` v3 Backup Export & O(1)-RAM Import (`VLN-69`).**

pub mod backup;
pub mod blob;
pub mod pool;
pub mod search;
pub mod store;

pub use backup::AirGappedBackup;
pub use blob::EncryptedBlobStore;
pub use pool::{
    HardwareKeyDestructor, POOL_BLOCK_BYTES, PoolConfig, UNIFIED_CONTAINER_FILENAME,
    UnifiedExtentPool, VaultCredentials, VaultKdfParams, VaultSlotKind,
};
pub use search::EncryptedSearchIndex;
pub use store::{
    AdminDelegationCert, ContactSessionBundle, CoreMetadataSnapshot, LinkedDeviceRecord,
    LocalMessengerStore, LocalProfileSettings, MESSAGES_PER_SHARD_PAGE, OutboxItem,
    PendingSessionResyncOffer, PendingWireOutboxEntry, PersistedPendingCompactContactAccept,
    PersistedPendingCompactGroupJoin, PersistedPendingContactInvite, PersistedPendingGroupJoinLink,
    PersistedPendingOutboundGroupJoin, PersistedRuntimeState, SiblingDeviceSession,
    SignedDeviceEntry, SignedDeviceList, VaultStateRoot,
};

use serde::{Deserialize, Serialize};
use shadow_aont::{NetworkShare, combine_multi_network, split_multi_network};
use shadow_crypto::mls::PqMlsGroupSnapshot;
use shadow_crypto::slh_dsa::{DualSignature, DualVerifyingKey};
use shadow_types::ShadowError;
use shadow_types::bounded_serde::deserialize_vec_max;
use shadow_types::model::{ChatMessage, ContactId, ConversationId, GroupId, MessageBody};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const VAULT_SCHEMA_MAGIC: &[u8; 4] = b"SHV5";
const VAULT_SCHEMA_VERSION: u32 = 5;

/// Versioned envelope around `CoreMetadataSnapshot` enabling strict forward schema migrations (Vault v5).
#[derive(Debug, Serialize, Deserialize)]
enum VersionedCoreMetadata {
    V5(Box<CoreMetadataSnapshot>),
}

/// `k-of-n` Threshold-Signed Remote Emergency Kill-Pill (`FUT-13`).
/// When a detained user's `k` trusted guardians sign a Kill-Pill targeting `target_identity_digest`,
/// receiving it over the mixnet triggers immediate vault & StrongBox destruction!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRemoteKillPill {
    pub target_identity_digest: [u8; 32],
    pub nonce: [u8; 16],
    pub expires_at_unix: u64,
    /// `(guardian_index, dual_signature)` pairs from `>= k` distinct registered guardians.
    #[serde(deserialize_with = "deserialize_vec_max::<_, (u16, DualSignature), 64>")]
    pub guardian_signatures: Vec<(u16, DualSignature)>,
}

impl SignedRemoteKillPill {
    pub fn canonical_sign_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(80);
        out.extend_from_slice(b"SHADOW-OMEGA-REMOTE-KILL-PILL-V1");
        out.extend_from_slice(&self.target_identity_digest);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out
    }

    /// Verify that `>= threshold_k` distinct registered guardians validly dual-signed this kill-pill.
    pub fn verify(
        &self,
        expected_target_digest: &[u8; 32],
        guardian_vks: &[DualVerifyingKey],
        threshold_k: u8,
        now_unix: u64,
    ) -> Result<(), ShadowError> {
        if threshold_k == 0 || guardian_vks.len() < usize::from(threshold_k) {
            return Err(ShadowError::Crypto("remote kill-pill not configured"));
        }
        if &self.target_identity_digest != expected_target_digest {
            return Err(ShadowError::Crypto("kill-pill target mismatch"));
        }
        if now_unix == 0 || self.expires_at_unix == 0 || self.expires_at_unix < now_unix {
            return Err(ShadowError::Crypto("kill-pill expired or zero timestamp"));
        }
        let msg = self.canonical_sign_bytes();
        let mut verified = BTreeSet::new();
        for (idx, sig) in &self.guardian_signatures {
            let i = usize::from(*idx);
            if i >= guardian_vks.len() || verified.contains(idx) {
                continue;
            }
            if guardian_vks[i].verify(&msg, sig).is_ok() {
                verified.insert(*idx);
            }
        }
        if verified.len() < usize::from(threshold_k) {
            return Err(ShadowError::Crypto(
                "insufficient valid guardian signatures on remote kill-pill",
            ));
        }
        Ok(())
    }
}

/// Dirty-tracking cache so `commit()` ONLY rewrites modified conversation pages/ratchets/MLS
/// shards AND physically shreds orphaned pages/contacts/groups deleted since the last commit!
#[derive(Debug, Clone, Default)]
struct IncrementalCommitTracker {
    page_hashes: BTreeMap<(ConversationId, usize), [u8; 32]>,
    conv_page_counts: BTreeMap<ConversationId, usize>,
    ratchet_hashes: BTreeMap<ContactId, [u8; 32]>,
    mls_hashes: BTreeMap<GroupId, [u8; 32]>,
    runtime_hash: Option<[u8; 32]>,
    search_hash: Option<[u8; 32]>,
}

/// Backwards-compatible in-memory facade kept for lightweight bootstrap tests.
#[derive(Debug)]
pub struct PlausibleDeniabilityVault {
    pool: UnifiedExtentPool,
}

impl PlausibleDeniabilityVault {
    pub fn create_empty(kdf: VaultKdfParams) -> Result<Self, ShadowError> {
        let cfg = PoolConfig {
            kdf,
            slab_blocks: 32,
            shuffle_cover_writes: 2,
            max_failed_attempts: 10,
            deadman_inactivity_ttl_secs: None,
            enable_size_jitter: false,
        };
        let pool = UnifiedExtentPool::create_in_memory(cfg)?;
        Ok(Self { pool })
    }

    pub fn configure_panic_pin(&mut self, panic_pin: &[u8]) -> Result<(), ShadowError> {
        self.pool
            .configure_panic_pin(&VaultCredentials::pin_only(panic_pin))
    }

    pub fn write_slot(
        &mut self,
        slot: VaultSlotKind,
        pin: &[u8],
        plaintext: &[u8],
    ) -> Result<(), ShadowError> {
        let creds = VaultCredentials::pin_only(pin);
        let mut handle = self.pool.initialize_or_unlock_slot(slot, &creds)?;
        handle.write_stream_bytes(&mut self.pool, b"default-payload", plaintext)?;
        handle.commit_root(&mut self.pool)
    }

    pub fn unlock(&mut self, pin: &[u8]) -> Result<(VaultSlotKind, Vec<u8>), ShadowError> {
        let creds = VaultCredentials::pin_only(pin);
        let handle = self.pool.authenticate(&creds)?;
        let data = handle
            .read_stream_bytes(&self.pool, b"default-payload")?
            .unwrap_or_default();
        Ok((handle.slot_kind(), data))
    }

    pub fn crypto_shred(&mut self) -> Result<(), ShadowError> {
        self.pool.crypto_shred_all()
    }
}

/// Complete disk-backed forensic vault session with sharded/paginated incremental persistence,
/// 3-slot plausible deniability (`Real` + `DuressDecoy` + `HiddenSecondary`), orphan page shredding,
/// Shamir key recovery, and O(1)-RAM streaming backups.
#[derive(Debug)]
pub struct ForensicVaultSession {
    pool: UnifiedExtentPool,
    handle: pool::UnlockedSlotHandle,
    pub store: LocalMessengerStore,
    pub search_index: EncryptedSearchIndex,
    commit_tracker: IncrementalCommitTracker,
}

impl ForensicVaultSession {
    pub fn vault_dir(&self) -> Option<&Path> {
        self.pool.container_dir()
    }

    pub fn initialize_directory(
        dir: &Path,
        config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
    ) -> Result<Self, ShadowError> {
        Self::initialize_directory_with_hidden(
            dir,
            config,
            real_creds,
            duress_creds,
            None,
            panic_creds,
        )
    }

    /// Initialize ALL 3 plausible-deniability vault slots (`Real`, `DuressDecoy` with realistic
    /// localized mundane messages, and optional `HiddenSecondary`, `MIS-06`/`PRT-26`/`VLN-51` FIXED)!
    pub fn initialize_directory_with_hidden(
        dir: &Path,
        config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        hidden_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
    ) -> Result<Self, ShadowError> {
        Self::initialize_directory_with_hidden_and_lang(
            dir,
            config,
            real_creds,
            duress_creds,
            hidden_creds,
            panic_creds,
            "tr",
        )
    }

    /// Initialize ALL 3 plausible-deniability vault slots localized to `language_code` (`"tr"` | `"en"`),
    /// ensuring Real, DuressDecoy, and HiddenSecondary compartments match the user's device locale!
    pub fn initialize_directory_with_hidden_and_lang(
        dir: &Path,
        config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        hidden_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
        language_code: &str,
    ) -> Result<Self, ShadowError> {
        Self::initialize_directory_named(
            dir,
            UNIFIED_CONTAINER_FILENAME,
            config,
            real_creds,
            duress_creds,
            hidden_creds,
            panic_creds,
            language_code,
        )
    }

    /// Initialize ALL 3 plausible-deniability vault slots under a custom Chameleon container filename
    /// and configurable initial slab size (`16 MiB` compact stealth / `64 MiB` / `256 MiB`).
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_directory_named(
        dir: &Path,
        container_filename: &str,
        config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        hidden_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
        language_code: &str,
    ) -> Result<Self, ShadowError> {
        let is_tr = language_code.eq_ignore_ascii_case("tr");
        let norm_lang = if is_tr { "tr" } else { "en" };

        let mut pool = UnifiedExtentPool::create_on_disk_named(dir, container_filename, config)?;
        if let Some(p) = panic_creds {
            pool.configure_panic_pin(p)?;
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_760_000_000);

        let mut decoy_reblind = None;
        if let Some(d) = duress_creds {
            let mut decoy_handle = pool.initialize_or_unlock_slot(VaultSlotKind::DuressDecoy, d)?;
            let decoy_store = LocalMessengerStore::new_realistic_duress_decoy(norm_lang, now_unix)?;
            let mut decoy_search = EncryptedSearchIndex::new(decoy_handle.search_subkey());
            for (&cid, list) in &decoy_store.messages_by_conv {
                for m in list {
                    if let MessageBody::Text { ref text, .. } = m.body {
                        decoy_search.index_message(cid, m.id, text);
                    }
                }
            }
            let mut decoy_tracker = IncrementalCommitTracker::default();
            save_sharded_store_and_index(
                &mut pool,
                &mut decoy_handle,
                &decoy_store,
                &decoy_search,
                &mut decoy_tracker,
            )?;
            decoy_reblind = Some(decoy_handle.export_reblind_context());
        }

        let mut hidden_reblind = None;
        if let Some(h) = hidden_creds {
            let mut hidden_handle =
                pool.initialize_or_unlock_slot(VaultSlotKind::HiddenSecondary, h)?;
            let hidden_title = if is_tr {
                "Gizli Arşiv"
            } else {
                "Hidden Archive"
            };
            let mut hidden_store = LocalMessengerStore::new_with_saved_messages(hidden_title)?;
            hidden_store.settings.language_code = norm_lang.into();
            hidden_store.settings.self_display_name = if is_tr {
                "Piristu Kullanıcısı".into()
            } else {
                "Piristu User".into()
            };
            hidden_store.settings.self_bio = if is_tr {
                "Müsait".into()
            } else {
                "Available".into()
            };
            let hidden_search = EncryptedSearchIndex::new(hidden_handle.search_subkey());
            let mut hidden_tracker = IncrementalCommitTracker::default();
            save_sharded_store_and_index(
                &mut pool,
                &mut hidden_handle,
                &hidden_store,
                &hidden_search,
                &mut hidden_tracker,
            )?;
            hidden_reblind = Some(hidden_handle.export_reblind_context());
        }

        let mut real_handle = pool.initialize_or_unlock_slot(VaultSlotKind::Real, real_creds)?;
        if let Some(ctx) = decoy_reblind {
            real_handle.attach_decoy_reblind_context(ctx);
        }
        if let Some(hctx) = hidden_reblind {
            real_handle.attach_hidden_reblind_context(hctx);
        }
        let saved_title = if is_tr {
            "Kayıtlı Mesajlar"
        } else {
            "Saved Messages"
        };
        let mut store = LocalMessengerStore::new_with_saved_messages(saved_title)?;
        store.settings.language_code = norm_lang.into();
        store.settings.self_display_name = if is_tr {
            "Piristu Kullanıcısı".into()
        } else {
            "Piristu User".into()
        };
        store.settings.self_bio = if is_tr {
            "Müsait".into()
        } else {
            "Available".into()
        };
        let search_index = EncryptedSearchIndex::new(real_handle.search_subkey());
        let mut commit_tracker = IncrementalCommitTracker::default();
        save_sharded_store_and_index(
            &mut pool,
            &mut real_handle,
            &store,
            &search_index,
            &mut commit_tracker,
        )?;

        Ok(Self {
            pool,
            handle: real_handle,
            store,
            search_index,
            commit_tracker,
        })
    }

    pub fn open_directory(
        dir: &Path,
        config: PoolConfig,
        creds: &VaultCredentials<'_>,
    ) -> Result<Self, ShadowError> {
        Self::open_directory_with_destructor(dir, config, creds, None)
    }

    /// Open an existing vault directory with an optional StrongBox `HardwareKeyDestructor` attached
    /// BEFORE `pool.authenticate(creds)` so Panic PIN, max-failed-attempts, and Dead-Man auto-shred
    /// ALWAYS synchronously destroy the hardware keystore entry too (`HIGH-2` FIX)!
    pub fn open_directory_with_destructor(
        dir: &Path,
        config: PoolConfig,
        creds: &VaultCredentials<'_>,
        hw_destructor: Option<HardwareKeyDestructor>,
    ) -> Result<Self, ShadowError> {
        Self::open_directory_named_with_destructor(
            dir,
            UNIFIED_CONTAINER_FILENAME,
            config,
            creds,
            hw_destructor,
        )
    }

    /// Open an existing vault directory using a custom Chameleon container filename (`cache_idx_0.dat`, etc.)
    /// with StrongBox `HardwareKeyDestructor` attached BEFORE authentication.
    pub fn open_directory_named_with_destructor(
        dir: &Path,
        container_filename: &str,
        config: PoolConfig,
        creds: &VaultCredentials<'_>,
        hw_destructor: Option<HardwareKeyDestructor>,
    ) -> Result<Self, ShadowError> {
        let mut pool = UnifiedExtentPool::open_on_disk_named(dir, container_filename, config)?;
        if let Some(hook) = hw_destructor {
            pool.set_hardware_key_destructor(hook);
        }
        let handle = pool.authenticate(creds)?;
        let (store, commit_tracker) = load_sharded_store(&pool, &handle)?;
        let search_index = match handle.read_stream_bytes(&pool, b"search:v2:index")? {
            Some(bytes) => EncryptedSearchIndex::from_bytes(&bytes, handle.search_subkey())?,
            None => EncryptedSearchIndex::new(handle.search_subkey()),
        };

        Ok(Self {
            pool,
            handle,
            store,
            search_index,
            commit_tracker,
        })
    }

    /// Attach a StrongBox hardware-key destruction hook for NAND-FTL-immune panic wiping (`MIS-05`)!
    pub fn set_hardware_key_destructor(&mut self, hook: HardwareKeyDestructor) {
        self.pool.set_hardware_key_destructor(hook);
    }

    pub fn active_slot(&self) -> VaultSlotKind {
        self.handle.slot_kind()
    }

    pub fn header_block_snapshot(&self) -> Vec<u8> {
        self.pool.header_block_snapshot()
    }

    pub fn both_superblocks_snapshot(&self) -> (Vec<u8>, Vec<u8>) {
        self.pool.both_superblocks_snapshot()
    }

    /// Dynamically update and persist the Dead-Man Inactivity TTL directly into BOTH A & B superblocks!
    pub fn update_deadman_inactivity_ttl(
        &mut self,
        new_ttl_secs: Option<u64>,
    ) -> Result<(), ShadowError> {
        self.pool.update_deadman_inactivity_ttl(new_ttl_secs)
    }

    /// Incrementally persist ONLY modified pages/ratchets/MLS states & shred orphaned streams!
    pub fn commit(&mut self) -> Result<(), ShadowError> {
        save_sharded_store_and_index(
            &mut self.pool,
            &mut self.handle,
            &self.store,
            &self.search_index,
            &mut self.commit_tracker,
        )
    }

    pub fn export_device_migration_and_recovery(
        &self,
        transfer_passphrase: &[u8],
        kdf: VaultKdfParams,
        recovery_threshold_k: u8,
        recovery_total_n: u8,
    ) -> Result<(Vec<u8>, Vec<NetworkShare>), ShadowError> {
        let bundle = self.export_airgapped_backup(transfer_passphrase, kdf)?;
        let shares =
            split_multi_network(transfer_passphrase, recovery_threshold_k, recovery_total_n)?;
        Ok((bundle, shares))
    }

    pub fn import_from_recovery_shares(
        &mut self,
        migration_bundle: &[u8],
        recovery_shares: &[NetworkShare],
        kdf: VaultKdfParams,
    ) -> Result<usize, ShadowError> {
        let recovered_passphrase = combine_multi_network(recovery_shares)?;
        self.import_airgapped_backup(migration_bundle, &recovered_passphrase, kdf)
    }

    pub fn put_encrypted_blob(
        &mut self,
        blob_id: shadow_types::model::AttachmentId,
        raw_bytes: &[u8],
    ) -> Result<(), ShadowError> {
        EncryptedBlobStore::put(&mut self.pool, &mut self.handle, blob_id, raw_bytes)
    }

    pub fn get_encrypted_blob(
        &self,
        blob_id: shadow_types::model::AttachmentId,
    ) -> Result<Option<Vec<u8>>, ShadowError> {
        EncryptedBlobStore::get(&self.pool, &self.handle, blob_id)
    }

    pub fn shred_encrypted_blob(
        &mut self,
        blob_id: shadow_types::model::AttachmentId,
    ) -> Result<(), ShadowError> {
        EncryptedBlobStore::shred(&mut self.pool, &mut self.handle, blob_id)
    }

    pub fn export_airgapped_backup(
        &self,
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<Vec<u8>, ShadowError> {
        AirGappedBackup::export(&self.pool, &self.handle, &self.store, passphrase, kdf)
    }

    /// Zero-OOM 64 KiB streaming `.shdw` v4 export directly into any `std::io::Write` sink (`Y3` FIX)!
    pub fn export_airgapped_backup_to_writer<W: std::io::Write>(
        &self,
        writer: &mut W,
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<(), ShadowError> {
        AirGappedBackup::export_streaming(
            &self.pool,
            &self.handle,
            &self.store,
            passphrase,
            kdf,
            writer,
        )
    }

    /// Restore a verified `.shdw` v4 backup directly into the active vault slot with O(1) RAM streaming!
    pub fn import_airgapped_backup(
        &mut self,
        backup_bytes: &[u8],
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<usize, ShadowError> {
        let mut cur = Cursor::new(backup_bytes);
        self.import_airgapped_backup_from_reader(&mut cur, passphrase, kdf)
    }

    /// Zero-OOM 64 KiB streaming `.shdw` v4 restore directly from any `std::io::Read` source (`Y3` FIX)!
    /// Stages new store/search index & shreds all stale pages/ratchets/MLS/blobs atomically before swapping `self.store`!
    pub fn import_airgapped_backup_from_reader<R: std::io::Read>(
        &mut self,
        reader: &mut R,
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<usize, ShadowError> {
        let (new_store, blob_count) = AirGappedBackup::import_streaming_into_vault(
            reader,
            passphrase,
            kdf,
            &mut self.pool,
            &mut self.handle,
        )?;
        let mut new_search = EncryptedSearchIndex::new(self.handle.search_subkey());
        let mut new_blob_ids = BTreeSet::new();
        if let Some(aid) = new_store.settings.self_avatar_blob_id {
            new_blob_ids.insert(aid);
        }
        for s in &new_store.stories {
            if let Some(ref m) = s.media_manifest {
                new_blob_ids.insert(m.attachment_id);
            }
        }
        for (&conv_id, list) in &new_store.messages_by_conv {
            for msg in list {
                let effective = match &msg.body {
                    MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
                    other => other.clone(),
                };
                match &effective {
                    MessageBody::Text { text, .. } => {
                        new_search.index_message(conv_id, msg.id, text);
                    }
                    MessageBody::Poll { question, .. } => {
                        new_search.index_message(conv_id, msg.id, question);
                    }
                    MessageBody::FileAttachment { manifest, .. }
                    | MessageBody::VoiceNote { manifest, .. } => {
                        new_blob_ids.insert(manifest.attachment_id);
                    }
                    _ => {}
                }
            }
        }
        // Collect pre-existing blob IDs absent from the restored archive so we shred them cleanly!
        let mut old_blob_ids = BTreeSet::new();
        if let Some(aid) = self.store.settings.self_avatar_blob_id {
            old_blob_ids.insert(aid);
        }
        for s in &self.store.stories {
            if let Some(ref m) = s.media_manifest {
                old_blob_ids.insert(m.attachment_id);
            }
        }
        for list in self.store.messages_by_conv.values() {
            for msg in list {
                let effective = match &msg.body {
                    MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
                    other => other.clone(),
                };
                match &effective {
                    MessageBody::FileAttachment { manifest, .. }
                    | MessageBody::VoiceNote { manifest, .. } => {
                        old_blob_ids.insert(manifest.attachment_id);
                    }
                    _ => {}
                }
            }
        }
        for orphan_blob in old_blob_ids.difference(&new_blob_ids) {
            let _ = EncryptedBlobStore::shred(&mut self.pool, &mut self.handle, *orphan_blob);
        }
        // Preserve old stream keys with zeroed hashes so `save_sharded_store_and_index`
        // rewrites ALL new streams AND physically shreds every obsolete old page/ratchet/MLS stream!
        let mut staged_tracker = self.commit_tracker.clone();
        for hash in staged_tracker.page_hashes.values_mut() {
            *hash = [0u8; 32];
        }
        for hash in staged_tracker.ratchet_hashes.values_mut() {
            *hash = [0u8; 32];
        }
        for hash in staged_tracker.mls_hashes.values_mut() {
            *hash = [0u8; 32];
        }
        staged_tracker.runtime_hash = None;
        staged_tracker.search_hash = None;

        save_sharded_store_and_index(
            &mut self.pool,
            &mut self.handle,
            &new_store,
            &new_search,
            &mut staged_tracker,
        )?;
        self.store = new_store;
        self.search_index = new_search;
        self.commit_tracker = staged_tracker;
        Ok(blob_count)
    }

    pub fn panic_shred_now(&mut self) -> Result<(), ShadowError> {
        self.pool.crypto_shred_all()
    }
}

fn save_sharded_store_and_index(
    pool: &mut UnifiedExtentPool,
    handle: &mut pool::UnlockedSlotHandle,
    store: &LocalMessengerStore,
    search_index: &EncryptedSearchIndex,
    tracker: &mut IncrementalCommitTracker,
) -> Result<(), ShadowError> {
    let mut staged_tracker = tracker.clone();
    let mut conv_page_counts = BTreeMap::new();

    for (&conv_id, msgs) in &store.messages_by_conv {
        let pages: Vec<&[ChatMessage]> = msgs.chunks(MESSAGES_PER_SHARD_PAGE).collect();
        let new_count = pages.len();
        conv_page_counts.insert(conv_id, new_count);
        for (p_idx, slice) in pages.iter().enumerate() {
            let raw = postcard::to_allocvec(&slice.to_vec())
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let hash = *blake3::hash(&raw).as_bytes();
            if staged_tracker.page_hashes.get(&(conv_id, p_idx)) != Some(&hash) {
                let key = conv_page_stream_key(conv_id, p_idx);
                handle.write_stream_bytes(pool, &key, &raw)?;
                staged_tracker.page_hashes.insert((conv_id, p_idx), hash);
            }
        }
        let prev_count = staged_tracker
            .conv_page_counts
            .get(&conv_id)
            .copied()
            .unwrap_or(0);
        for orphan_idx in new_count..prev_count {
            let key = conv_page_stream_key(conv_id, orphan_idx);
            handle.shred_stream(pool, &key)?;
            staged_tracker.page_hashes.remove(&(conv_id, orphan_idx));
        }
    }
    let deleted_convs: Vec<(ConversationId, usize)> = staged_tracker
        .conv_page_counts
        .iter()
        .filter(|(cid, _)| !conv_page_counts.contains_key(cid))
        .map(|(&cid, &cnt)| (cid, cnt))
        .collect();
    for (cid, old_cnt) in deleted_convs {
        for p_idx in 0..old_cnt {
            handle.shred_stream(pool, &conv_page_stream_key(cid, p_idx))?;
            staged_tracker.page_hashes.remove(&(cid, p_idx));
        }
    }
    staged_tracker.conv_page_counts = conv_page_counts.clone();

    let active_cids: BTreeSet<ContactId> = store.contact_sessions.keys().copied().collect();
    for (&cid, bundle) in &store.contact_sessions {
        let raw =
            postcard::to_allocvec(bundle).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let hash = *blake3::hash(&raw).as_bytes();
        if staged_tracker.ratchet_hashes.get(&cid) != Some(&hash) {
            handle.write_stream_bytes(pool, &ratchet_stream_key(cid), &raw)?;
            staged_tracker.ratchet_hashes.insert(cid, hash);
        }
    }
    let deleted_cids: Vec<ContactId> = staged_tracker
        .ratchet_hashes
        .keys()
        .filter(|cid| !active_cids.contains(cid))
        .copied()
        .collect();
    for cid in deleted_cids {
        handle.shred_stream(pool, &ratchet_stream_key(cid))?;
        staged_tracker.ratchet_hashes.remove(&cid);
    }

    let active_gids: BTreeSet<GroupId> = store.group_mls_states.keys().copied().collect();
    for (&gid, snap) in &store.group_mls_states {
        let raw =
            postcard::to_allocvec(snap).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let hash = *blake3::hash(&raw).as_bytes();
        if staged_tracker.mls_hashes.get(&gid) != Some(&hash) {
            handle.write_stream_bytes(pool, &group_mls_stream_key(gid), &raw)?;
            staged_tracker.mls_hashes.insert(gid, hash);
        }
    }
    let deleted_gids: Vec<GroupId> = staged_tracker
        .mls_hashes
        .keys()
        .filter(|gid| !active_gids.contains(gid))
        .copied()
        .collect();
    for gid in deleted_gids {
        handle.shred_stream(pool, &group_mls_stream_key(gid))?;
        staged_tracker.mls_hashes.remove(&gid);
    }

    let runtime_bytes = postcard::to_allocvec(&store.runtime)
        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let runtime_hash = *blake3::hash(&runtime_bytes).as_bytes();
    if staged_tracker.runtime_hash != Some(runtime_hash) {
        handle.write_stream_bytes(pool, b"meta:v2:runtime", &runtime_bytes)?;
        staged_tracker.runtime_hash = Some(runtime_hash);
    }

    let core_meta = CoreMetadataSnapshot {
        settings: store.settings.clone(),
        saved_messages_conv_id: store.saved_messages_conv_id,
        contacts: store.contacts.clone(),
        conversations: store.conversations.clone(),
        groups: store.groups.clone(),
        call_logs: store.call_logs.clone(),
        outbox: store.outbox.clone(),
        conv_page_counts,
        stories: store.stories.clone(),
        poll_votes: store.poll_votes.clone(),
    };
    let versioned = VersionedCoreMetadata::V5(Box::new(core_meta));
    let payload_bytes =
        postcard::to_allocvec(&versioned).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let mut framed_core = Vec::with_capacity(8 + payload_bytes.len());
    framed_core.extend_from_slice(VAULT_SCHEMA_MAGIC);
    framed_core.extend_from_slice(&VAULT_SCHEMA_VERSION.to_be_bytes());
    framed_core.extend_from_slice(&payload_bytes);
    handle.write_stream_bytes(pool, b"meta:v2:core", &framed_core)?;

    let idx_bytes = search_index.to_bytes()?;
    let idx_hash = *blake3::hash(&idx_bytes).as_bytes();
    if staged_tracker.search_hash != Some(idx_hash) {
        handle.write_stream_bytes(pool, b"search:v2:index", &idx_bytes)?;
        staged_tracker.search_hash = Some(idx_hash);
    }

    handle.commit_root(pool)?;
    *tracker = staged_tracker;
    Ok(())
}

fn decode_versioned_core_meta(bytes: &[u8]) -> Result<CoreMetadataSnapshot, ShadowError> {
    if bytes.len() >= 8 && &bytes[0..4] == VAULT_SCHEMA_MAGIC {
        let ver = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        match ver {
            VAULT_SCHEMA_VERSION => {
                let env: VersionedCoreMetadata = postcard::from_bytes(&bytes[8..])
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let VersionedCoreMetadata::V5(inner) = env;
                Ok(*inner)
            }
            other => Err(ShadowError::Storage(format!(
                "unsupported vault schema version: v{other}"
            ))),
        }
    } else {
        Err(ShadowError::Storage(
            "legacy or corrupt vault schema header".into(),
        ))
    }
}

fn load_sharded_store(
    pool: &UnifiedExtentPool,
    handle: &pool::UnlockedSlotHandle,
) -> Result<(LocalMessengerStore, IncrementalCommitTracker), ShadowError> {
    let mut tracker = IncrementalCommitTracker::default();
    let Some(core_bytes) = handle.read_stream_bytes(pool, b"meta:v2:core")? else {
        let store = LocalMessengerStore::new_with_saved_messages("Kayıtlı Mesajlar")?;
        return Ok((store, tracker));
    };
    let core = decode_versioned_core_meta(&core_bytes)?;

    let mut messages_by_conv = BTreeMap::new();
    for (&conv_id, &page_count) in &core.conv_page_counts {
        let mut all_msgs = Vec::new();
        for p_idx in 0..page_count {
            let key = conv_page_stream_key(conv_id, p_idx);
            if let Some(raw) = handle.read_stream_bytes(pool, &key)? {
                tracker
                    .page_hashes
                    .insert((conv_id, p_idx), *blake3::hash(&raw).as_bytes());
                let mut page: Vec<ChatMessage> = postcard::from_bytes(&raw)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                all_msgs.append(&mut page);
            }
        }
        messages_by_conv.insert(conv_id, all_msgs);
    }
    tracker.conv_page_counts = core.conv_page_counts.clone();

    let mut contact_sessions = BTreeMap::new();
    for &cid in core.contacts.keys() {
        let key = ratchet_stream_key(cid);
        if let Some(raw) = handle.read_stream_bytes(pool, &key)? {
            tracker
                .ratchet_hashes
                .insert(cid, *blake3::hash(&raw).as_bytes());
            let bundle: ContactSessionBundle = postcard::from_bytes(&raw)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            contact_sessions.insert(cid, bundle);
        }
    }

    let mut group_mls_states = BTreeMap::new();
    for &gid in core.groups.keys() {
        let key = group_mls_stream_key(gid);
        if let Some(raw) = handle.read_stream_bytes(pool, &key)? {
            tracker
                .mls_hashes
                .insert(gid, *blake3::hash(&raw).as_bytes());
            let snap: PqMlsGroupSnapshot = postcard::from_bytes(&raw)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            group_mls_states.insert(gid, snap);
        }
    }

    let runtime = match handle.read_stream_bytes(pool, b"meta:v2:runtime")? {
        Some(raw) => {
            tracker.runtime_hash = Some(*blake3::hash(&raw).as_bytes());
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?
        }
        None => PersistedRuntimeState::default(),
    };

    Ok((
        LocalMessengerStore {
            settings: core.settings,
            saved_messages_conv_id: core.saved_messages_conv_id,
            contacts: core.contacts,
            contact_sessions,
            conversations: core.conversations,
            messages_by_conv,
            groups: core.groups,
            group_mls_states,
            call_logs: core.call_logs,
            outbox: core.outbox,
            stories: core.stories,
            poll_votes: core.poll_votes,
            runtime,
        },
        tracker,
    ))
}

fn conv_page_stream_key(conv_id: ConversationId, page: usize) -> Vec<u8> {
    let mut k = Vec::with_capacity(48);
    k.extend_from_slice(b"conv:v2:");
    k.extend_from_slice(&conv_id.0);
    k.extend_from_slice(&(page as u32).to_be_bytes());
    k
}

fn ratchet_stream_key(cid: ContactId) -> Vec<u8> {
    let mut k = Vec::with_capacity(44);
    k.extend_from_slice(b"ratchet:v2:");
    k.extend_from_slice(&cid.0);
    k
}

fn group_mls_stream_key(gid: GroupId) -> Vec<u8> {
    let mut k = Vec::with_capacity(40);
    k.extend_from_slice(b"mls:v2:");
    k.extend_from_slice(&gid.0);
    k
}
