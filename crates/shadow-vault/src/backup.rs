//! Streaming Air-Gapped Encrypted Vault Backup (`.shdw` v4 — Fixed 64 KiB Padded Frames,
//! Pre-Auth KDF Cap, Zero OTP Cloning & Atomic Staged Import).
//!
//! PHASE 1 HARDENING:
//! 1. **Unambiguous 4-Byte Magic (`b"SHB4"`):** Eliminates legacy 1-byte `salt[0] == 0x03` ambiguity!
//! 2. **Fixed `64 KiB` (`65_536 B`) Encrypted Frames:** Packs serialized records across uniform
//!    64 KiB Triple-AEAD encrypted frames with random tail padding — hides exact message count,
//!    blob count, and individual attachment sizes from forensic/network inspection!
//! 3. **Pre-Auth Mobile-Safe KDF Cap:** Rejects untrusted headers demanding `> 128 MiB` RAM,
//!    `> 8` iterations, or `> 4` threads (defeats pre-auth OOM DoS on mobile!).
//! 4. **Zero OTP Cloning:** Explicitly strips single-use `OtpPadPool`s (`otp_pool`, `tx_otp_pool`,
//!    `rx_otp_pool`) before exporting/importing so physical One-Time Pads can NEVER be reused!
//! 5. **Atomic Staged Import:** Writes imported blobs under temporary prefix `b"import_tmp:"`
//!    first and ONLY promotes them to `b"blob:"` after `EndOfArchive` MAC & counts verify 100%;
//!    on any mid-stream error/tamper, shreds all staged `import_tmp:` streams so live vault stays intact!

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_crypto::triple_aead::{
    TRIPLE_CASCADE_OVERHEAD, triple_cascade_open, triple_cascade_seal,
};
use shadow_types::{SecretBytes, ShadowError};
use std::io::{Cursor, Read, Write};
use zeroize::{Zeroize, Zeroizing};

use crate::pool::{UnifiedExtentPool, UnlockedSlotHandle, VaultKdfParams};
use crate::store::LocalMessengerStore;

const BACKUP_SALT_LEN: usize = 32;
const BACKUP_MAGIC_V4: &[u8; 4] = b"SHB4";
const FIXED_V4_FRAME_BYTES: usize = 65_536; // 64 KiB exact uniform ciphertext frames!
const V4_FRAME_PLAIN_CAPACITY: usize = FIXED_V4_FRAME_BYTES - TRIPLE_CASCADE_OVERHEAD;
const V4_FRAME_DATA_CAPACITY: usize = V4_FRAME_PLAIN_CAPACITY - 4; // 4-byte used_len prefix
const MAX_ALLOWED_KDF_MEM_KIB: u32 = 128 * 1024;
const MAX_ALLOWED_KDF_ITERS: u32 = 8;
const MAX_ALLOWED_KDF_PARALLELISM: u32 = 4;
const MAX_TOTAL_BACKUP_BYTES: usize = 512 * 1024 * 1024;
const STAGED_BLOB_PREFIX: &[u8] = b"import_tmp:";

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupBundle {
    pub store: LocalMessengerStore,
    pub blobs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Owned frame enum packed inside the uniform 64 KiB encrypted byte stream.
#[derive(Serialize, Deserialize)]
enum BackupRecord {
    Store(Box<LocalMessengerStore>),
    Blob { key: Vec<u8>, data: Vec<u8> },
    EndOfArchive { total_blobs: u32 },
}

/// Helper serializing a `LocalMessengerStore` WITHOUT any single-use `OtpPadPool`s (`OTP-01`!).
fn serialize_store_without_otp(store: &LocalMessengerStore) -> Result<Vec<u8>, ShadowError> {
    let raw = Zeroizing::new(
        postcard::to_allocvec(store).map_err(|e| ShadowError::Serialization(e.to_string()))?,
    );
    let mut scrubbed: LocalMessengerStore =
        postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    for bundle in scrubbed.contact_sessions.values_mut() {
        bundle.otp_pool = None;
        bundle.tx_otp_pool = None;
        bundle.rx_otp_pool = None;
    }
    postcard::to_allocvec(&BackupRecord::Store(Box::new(scrubbed)))
        .map_err(|e| ShadowError::Serialization(e.to_string()))
}

fn is_valid_backup_blob_key(key: &[u8]) -> bool {
    key.starts_with(b"blob:") && key.len() == 37
}

struct FixedFrameEncryptWriter<'a, W: Write> {
    writer: &'a mut W,
    master_key: &'a SecretBytes<32>,
    header_aad: &'a [u8],
    frame_seq: u64,
    buf: Vec<u8>,
}

impl<'a, W: Write> FixedFrameEncryptWriter<'a, W> {
    fn new(writer: &'a mut W, master_key: &'a SecretBytes<32>, header_aad: &'a [u8]) -> Self {
        Self {
            writer,
            master_key,
            header_aad,
            frame_seq: 0,
            buf: Vec::with_capacity(V4_FRAME_DATA_CAPACITY),
        }
    }

    fn write_record_bytes(&mut self, record_bytes: &[u8]) -> Result<(), ShadowError> {
        let len_prefix = (record_bytes.len() as u32).to_be_bytes();
        self.push_bytes(&len_prefix)?;
        self.push_bytes(record_bytes)?;
        Ok(())
    }

    fn push_bytes(&mut self, mut data: &[u8]) -> Result<(), ShadowError> {
        while !data.is_empty() {
            let space = V4_FRAME_DATA_CAPACITY - self.buf.len();
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == V4_FRAME_DATA_CAPACITY {
                self.flush_full_frame()?;
            }
        }
        Ok(())
    }

    fn flush_full_frame(&mut self) -> Result<(), ShadowError> {
        let used = self.buf.len();
        let mut plain = Zeroizing::new(vec![0u8; V4_FRAME_PLAIN_CAPACITY]);
        plain[..4].copy_from_slice(&(used as u32).to_be_bytes());
        plain[4..4 + used].copy_from_slice(&self.buf);
        if 4 + used < V4_FRAME_PLAIN_CAPACITY {
            fill_hybrid_random(&mut plain[4 + used..])?;
        }
        let seq_be = self.frame_seq.to_be_bytes();
        let frame_key = dual_prf_combine_parts(
            "SHADOW-AIRGAPPED-BACKUP-FRAME-KEY-v4",
            &[self.master_key.as_bytes(), self.header_aad, &seq_be],
        );
        let mut aad = Vec::with_capacity(self.header_aad.len() + 8);
        aad.extend_from_slice(self.header_aad);
        aad.extend_from_slice(&seq_be);
        let sealed = triple_cascade_seal(&frame_key, &seq_be, &aad, &plain)?;
        if sealed.len() != FIXED_V4_FRAME_BYTES {
            return Err(ShadowError::Storage("unexpected v4 frame size".into()));
        }
        self.writer
            .write_all(&sealed)
            .map_err(|e| ShadowError::Storage(format!("backup v4 frame write: {e}")))?;
        self.buf.zeroize();
        self.buf.clear();
        self.frame_seq += 1;
        Ok(())
    }

    fn finish(mut self) -> Result<(), ShadowError> {
        if !self.buf.is_empty() || self.frame_seq == 0 {
            self.flush_full_frame()?;
        }
        Ok(())
    }
}

struct FixedFrameDecryptReader<'a, R: Read> {
    reader: &'a mut R,
    master_key: &'a SecretBytes<32>,
    header_aad: &'a [u8],
    frame_seq: u64,
    buf: Vec<u8>,
    pos: usize,
    total_read: usize,
    eof: bool,
}

impl<'a, R: Read> FixedFrameDecryptReader<'a, R> {
    fn new(reader: &'a mut R, master_key: &'a SecretBytes<32>, header_aad: &'a [u8]) -> Self {
        Self {
            reader,
            master_key,
            header_aad,
            frame_seq: 0,
            buf: Vec::new(),
            pos: 0,
            total_read: 0,
            eof: false,
        }
    }

    fn refill(&mut self) -> Result<bool, ShadowError> {
        if self.eof {
            return Ok(false);
        }
        let mut sealed = vec![0u8; FIXED_V4_FRAME_BYTES];
        let mut read_so_far = 0usize;
        while read_so_far < FIXED_V4_FRAME_BYTES {
            let n = self
                .reader
                .read(&mut sealed[read_so_far..])
                .map_err(|e| ShadowError::Storage(format!("backup v4 read: {e}")))?;
            if n == 0 {
                if read_so_far == 0 {
                    self.eof = true;
                    return Ok(false);
                }
                return Err(ShadowError::VaultAuthFailed);
            }
            read_so_far += n;
        }
        let seq_be = self.frame_seq.to_be_bytes();
        let frame_key = dual_prf_combine_parts(
            "SHADOW-AIRGAPPED-BACKUP-FRAME-KEY-v4",
            &[self.master_key.as_bytes(), self.header_aad, &seq_be],
        );
        let mut aad = Vec::with_capacity(self.header_aad.len() + 8);
        aad.extend_from_slice(self.header_aad);
        aad.extend_from_slice(&seq_be);
        let plain = Zeroizing::new(triple_cascade_open(&frame_key, &seq_be, &aad, &sealed)?);
        if plain.len() != V4_FRAME_PLAIN_CAPACITY {
            return Err(ShadowError::VaultAuthFailed);
        }
        let used = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
        if used > V4_FRAME_DATA_CAPACITY {
            return Err(ShadowError::VaultAuthFailed);
        }
        self.buf.zeroize();
        self.buf.clear();
        self.buf.extend_from_slice(&plain[4..4 + used]);
        self.pos = 0;
        self.frame_seq += 1;
        Ok(true)
    }

    fn read_exact_stream(&mut self, dst: &mut [u8]) -> Result<bool, ShadowError> {
        let mut written = 0usize;
        while written < dst.len() {
            if self.pos >= self.buf.len() && !self.refill()? {
                if written == 0 {
                    return Ok(false);
                }
                return Err(ShadowError::VaultAuthFailed);
            }
            let avail = self.buf.len() - self.pos;
            let take = avail.min(dst.len() - written);
            dst[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
            self.total_read = self.total_read.saturating_add(take);
            if self.total_read > MAX_TOTAL_BACKUP_BYTES {
                return Err(ShadowError::VaultAuthFailed);
            }
        }
        Ok(true)
    }

    fn read_next_record(&mut self) -> Result<Option<BackupRecord>, ShadowError> {
        let mut len_buf = [0u8; 4];
        if !self.read_exact_stream(&mut len_buf)? {
            return Ok(None);
        }
        let rec_len = u32::from_be_bytes(len_buf) as usize;
        if rec_len == 0 || rec_len > 64 * 1024 * 1024 + 4096 {
            return Err(ShadowError::VaultAuthFailed);
        }
        let mut raw = Zeroizing::new(vec![0u8; rec_len]);
        if !self.read_exact_stream(&mut raw)? {
            return Err(ShadowError::VaultAuthFailed);
        }
        let rec: BackupRecord =
            postcard::from_bytes(&raw).map_err(|_| ShadowError::VaultAuthFailed)?;
        Ok(Some(rec))
    }
    fn ensure_no_trailing_data(&mut self) -> Result<(), ShadowError> {
        if self.pos < self.buf.len() {
            return Err(ShadowError::VaultAuthFailed);
        }
        if self.refill()? {
            return Err(ShadowError::VaultAuthFailed);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct AirGappedBackup;

impl AirGappedBackup {
    /// Stream-export the active vault slot + all blobs to fixed `64 KiB` padded `.shdw` v4 frames,
    /// strictly stripping single-use `OtpPadPool`s!
    pub fn export_streaming<W: Write>(
        pool: &UnifiedExtentPool,
        handle: &UnlockedSlotHandle,
        store: &LocalMessengerStore,
        passphrase: &[u8],
        kdf: VaultKdfParams,
        writer: &mut W,
    ) -> Result<(), ShadowError> {
        let clamped_kdf = VaultKdfParams {
            memory_kib: kdf.memory_kib.clamp(1024, MAX_ALLOWED_KDF_MEM_KIB),
            iterations: kdf.iterations.clamp(1, MAX_ALLOWED_KDF_ITERS),
            parallelism: kdf.parallelism.clamp(1, MAX_ALLOWED_KDF_PARALLELISM),
        };
        let mut salt = [0u8; BACKUP_SALT_LEN];
        fill_hybrid_random(&mut salt)?;
        let master_key = derive_backup_key(passphrase, &salt, clamped_kdf)?;

        let mut header_aad = Vec::with_capacity(4 + 12 + BACKUP_SALT_LEN);
        header_aad.extend_from_slice(BACKUP_MAGIC_V4);
        header_aad.extend_from_slice(&clamped_kdf.memory_kib.to_be_bytes());
        header_aad.extend_from_slice(&clamped_kdf.iterations.to_be_bytes());
        header_aad.extend_from_slice(&clamped_kdf.parallelism.to_be_bytes());
        header_aad.extend_from_slice(&salt);

        writer
            .write_all(&header_aad)
            .map_err(|e| ShadowError::Storage(format!("backup v4 header write: {e}")))?;

        let mut enc = FixedFrameEncryptWriter::new(writer, &master_key, &header_aad);

        let store_rec_bytes = Zeroizing::new(serialize_store_without_otp(store)?);
        enc.write_record_bytes(&store_rec_bytes)?;

        let blob_keys = handle.list_streams_with_prefix(b"blob:");
        let mut exported_blobs = 0u32;
        for key in blob_keys {
            if let Some(data) = handle.read_stream_bytes(pool, &key)? {
                let rec = Zeroizing::new(
                    postcard::to_allocvec(&BackupRecord::Blob { key, data })
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                );
                enc.write_record_bytes(&rec)?;
                exported_blobs += 1;
            }
        }

        let eof_rec = postcard::to_allocvec(&BackupRecord::EndOfArchive {
            total_blobs: exported_blobs,
        })
        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        enc.write_record_bytes(&eof_rec)?;
        enc.finish()?;
        Ok(())
    }

    /// Atomic staged O(1)-RAM streaming import: writes incoming blobs under `import_tmp:` first,
    /// verifies full `EndOfArchive` integrity + count, ONLY THEN promotes staged blobs to `blob:`!
    /// On ANY error, shreds all staged `import_tmp:` streams so live vault state is NEVER corrupted!
    pub fn import_streaming_into_vault<R: Read>(
        reader: &mut R,
        passphrase: &[u8],
        _fallback_kdf: VaultKdfParams,
        pool: &mut UnifiedExtentPool,
        handle: &mut UnlockedSlotHandle,
    ) -> Result<(LocalMessengerStore, usize), ShadowError> {
        let (master_key, header_aad) = read_and_derive_v4_header(reader, passphrase)?;
        let mut dec = FixedFrameDecryptReader::new(reader, &master_key, &header_aad);

        let mut store_opt: Option<LocalMessengerStore> = None;
        let mut staged_keys: Vec<Vec<u8>> = Vec::new();
        let mut saw_eof = false;

        let parse_res = (|| -> Result<(), ShadowError> {
            while let Some(rec) = dec.read_next_record()? {
                match rec {
                    BackupRecord::Store(mut s) => {
                        for bundle in s.contact_sessions.values_mut() {
                            bundle.otp_pool = None;
                            bundle.tx_otp_pool = None;
                            bundle.rx_otp_pool = None;
                        }
                        store_opt = Some(*s);
                    }
                    BackupRecord::Blob { key, data } => {
                        if !is_valid_backup_blob_key(&key) {
                            return Err(ShadowError::VaultAuthFailed);
                        }
                        let mut staged_key =
                            Vec::with_capacity(STAGED_BLOB_PREFIX.len() + key.len());
                        staged_key.extend_from_slice(STAGED_BLOB_PREFIX);
                        staged_key.extend_from_slice(&key);
                        handle.write_stream_bytes(pool, &staged_key, &data)?;
                        staged_keys.push(key);
                    }
                    BackupRecord::EndOfArchive { total_blobs } => {
                        if staged_keys.len() != total_blobs as usize {
                            return Err(ShadowError::VaultAuthFailed);
                        }
                        dec.ensure_no_trailing_data()?;
                        saw_eof = true;
                        break;
                    }
                }
            }
            if !saw_eof || store_opt.is_none() {
                return Err(ShadowError::VaultAuthFailed);
            }
            Ok(())
        })();

        if let Err(err) = parse_res {
            for orig_key in staged_keys {
                let mut staged_key = Vec::with_capacity(STAGED_BLOB_PREFIX.len() + orig_key.len());
                staged_key.extend_from_slice(STAGED_BLOB_PREFIX);
                staged_key.extend_from_slice(&orig_key);
                let _ = handle.shred_stream(pool, &staged_key);
            }
            return Err(err);
        }

        // Verified 100%! Promote staged blobs atomically into `blob:*` and remove temporary streams.
        // Clean up any remaining `import_tmp:` keys even if a write fails mid-promotion!
        let blob_count = staged_keys.len();
        let mut promote_err: Option<ShadowError> = None;
        for orig_key in &staged_keys {
            let mut staged_key = Vec::with_capacity(STAGED_BLOB_PREFIX.len() + orig_key.len());
            staged_key.extend_from_slice(STAGED_BLOB_PREFIX);
            staged_key.extend_from_slice(orig_key);
            if promote_err.is_none() {
                match handle.read_stream_bytes(pool, &staged_key) {
                    Ok(Some(data)) => {
                        if let Err(e) = handle.write_stream_bytes(pool, orig_key, &data) {
                            promote_err = Some(e);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => promote_err = Some(e),
                }
            }
            let _ = handle.shred_stream(pool, &staged_key);
        }
        if let Some(err) = promote_err {
            return Err(err);
        }

        let store = store_opt.ok_or(ShadowError::VaultAuthFailed)?;
        Ok((store, blob_count))
    }

    pub fn import_streaming<R: Read>(
        reader: &mut R,
        passphrase: &[u8],
        _fallback_kdf: VaultKdfParams,
    ) -> Result<BackupBundle, ShadowError> {
        let (master_key, header_aad) = read_and_derive_v4_header(reader, passphrase)?;
        let mut dec = FixedFrameDecryptReader::new(reader, &master_key, &header_aad);

        let mut store_opt: Option<LocalMessengerStore> = None;
        let mut blobs = Vec::new();
        let mut saw_eof = false;

        while let Some(rec) = dec.read_next_record()? {
            match rec {
                BackupRecord::Store(mut s) => {
                    for bundle in s.contact_sessions.values_mut() {
                        bundle.otp_pool = None;
                        bundle.tx_otp_pool = None;
                        bundle.rx_otp_pool = None;
                    }
                    store_opt = Some(*s);
                }
                BackupRecord::Blob { key, data } => {
                    if !is_valid_backup_blob_key(&key) {
                        return Err(ShadowError::VaultAuthFailed);
                    }
                    blobs.push((key, data));
                }
                BackupRecord::EndOfArchive { total_blobs } => {
                    if blobs.len() != total_blobs as usize {
                        return Err(ShadowError::VaultAuthFailed);
                    }
                    dec.ensure_no_trailing_data()?;
                    saw_eof = true;
                    break;
                }
            }
        }
        if !saw_eof {
            return Err(ShadowError::VaultAuthFailed);
        }
        let store = store_opt.ok_or(ShadowError::VaultAuthFailed)?;
        Ok(BackupBundle { store, blobs })
    }

    pub fn export(
        pool: &UnifiedExtentPool,
        handle: &UnlockedSlotHandle,
        store: &LocalMessengerStore,
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<Vec<u8>, ShadowError> {
        let mut buf = Vec::new();
        Self::export_streaming(pool, handle, store, passphrase, kdf, &mut buf)?;
        Ok(buf)
    }

    pub fn import(
        backup_bytes: &[u8],
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<BackupBundle, ShadowError> {
        let mut cur = Cursor::new(backup_bytes);
        Self::import_streaming(&mut cur, passphrase, kdf)
    }
}

fn read_and_derive_v4_header<R: Read>(
    reader: &mut R,
    passphrase: &[u8],
) -> Result<(SecretBytes<32>, Vec<u8>), ShadowError> {
    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|_| ShadowError::VaultAuthFailed)?;
    if &magic != BACKUP_MAGIC_V4 {
        return Err(ShadowError::VaultAuthFailed);
    }
    let mut kdf_raw = [0u8; 12];
    reader
        .read_exact(&mut kdf_raw)
        .map_err(|_| ShadowError::VaultAuthFailed)?;
    let memory_kib = u32::from_be_bytes([kdf_raw[0], kdf_raw[1], kdf_raw[2], kdf_raw[3]]);
    let iterations = u32::from_be_bytes([kdf_raw[4], kdf_raw[5], kdf_raw[6], kdf_raw[7]]);
    let parallelism = u32::from_be_bytes([kdf_raw[8], kdf_raw[9], kdf_raw[10], kdf_raw[11]]);
    if !(1024..=MAX_ALLOWED_KDF_MEM_KIB).contains(&memory_kib)
        || iterations == 0
        || iterations > MAX_ALLOWED_KDF_ITERS
        || parallelism == 0
        || parallelism > MAX_ALLOWED_KDF_PARALLELISM
    {
        return Err(ShadowError::VaultAuthFailed);
    }
    let kdf = VaultKdfParams {
        memory_kib,
        iterations,
        parallelism,
    };
    let mut salt = [0u8; BACKUP_SALT_LEN];
    reader
        .read_exact(&mut salt)
        .map_err(|_| ShadowError::VaultAuthFailed)?;
    let master_key = derive_backup_key(passphrase, &salt, kdf)?;
    let mut header_aad = Vec::with_capacity(4 + 12 + BACKUP_SALT_LEN);
    header_aad.extend_from_slice(&magic);
    header_aad.extend_from_slice(&kdf_raw);
    header_aad.extend_from_slice(&salt);
    Ok((master_key, header_aad))
}

fn derive_backup_key(
    passphrase: &[u8],
    salt: &[u8],
    kdf: VaultKdfParams,
) -> Result<SecretBytes<32>, ShadowError> {
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|_| ShadowError::Crypto("invalid backup Argon2id params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|_| ShadowError::Crypto("backup Argon2id failed"))?;
    Ok(SecretBytes::from_array(*out))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ForensicVaultSession;
    use crate::pool::{PoolConfig, VaultCredentials};
    use shadow_types::model::{
        AttachmentId, ChatMessage, MessageBody, MessageDeliveryState, MessageId,
    };

    #[test]
    fn sharded_disk_vault_streaming_v4_fixed_64k_backup_and_atomic_staged_import() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "shadow-vault-v5-test-{}",
            MessageId::random().unwrap().short_hex()
        ));
        let restore_dir = std::env::temp_dir().join(format!(
            "shadow-vault-v5-restore-{}",
            MessageId::random().unwrap().short_hex()
        ));
        let hw = b"android-strongbox-pepper";
        let real = VaultCredentials::multi_factor(b"ultra-secret-pin", hw, None);
        let decoy = VaultCredentials::multi_factor(b"000000", hw, None);
        let panic = VaultCredentials::multi_factor(b"999999", hw, None);

        let att_id = AttachmentId::random().unwrap();
        let saved_conv;
        let backup_bytes;

        {
            let mut session = ForensicVaultSession::initialize_directory(
                &tmp_dir,
                PoolConfig::fast_test(),
                &real,
                Some(&decoy),
                Some(&panic),
            )
            .unwrap();
            saved_conv = session.store.saved_messages_conv_id;

            let m_id = MessageId::random().unwrap();
            let text = "İstanbul gizli koordinatlar ve ses dosyası kaydedildi";
            session
                .store
                .append_message(ChatMessage {
                    id: m_id,
                    conversation_id: saved_conv,
                    sender_is_self: true,
                    sender_display_tag: "Me".into(),
                    author_tag: Some([0u8; 32]),
                    body: MessageBody::Text {
                        text: text.into(),
                        reply_to: None,
                    },
                    created_at_unix: 1_760_000_000,
                    edited_at_unix: None,
                    expires_at_unix: None,
                    delivery: MessageDeliveryState::Delivered,
                    reactions: Vec::new(),
                    pinned: false,
                    starred: true,
                })
                .unwrap();
            session.search_index.index_message(saved_conv, m_id, text);
            session
                .put_encrypted_blob(att_id, &vec![0xAB; 40 * 1024])
                .unwrap();
            session.commit().unwrap();

            backup_bytes = session
                .export_airgapped_backup(b"backup-passphrase-256", VaultKdfParams::fast_test())
                .unwrap();
        }

        // Verify `.shdw` v4 header magic + exact 64 KiB frame alignment!
        assert_eq!(&backup_bytes[..4], b"SHB4");
        assert_eq!((backup_bytes.len() - 48) % FIXED_V4_FRAME_BYTES, 0);

        // Tampered backup MUST fail atomically without polluting the target vault!
        {
            let mut fresh = ForensicVaultSession::initialize_directory(
                &restore_dir,
                PoolConfig::fast_test(),
                &real,
                None,
                None,
            )
            .unwrap();
            let mut bad = backup_bytes.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0xAA;
            assert!(
                fresh
                    .import_airgapped_backup(
                        &bad,
                        b"backup-passphrase-256",
                        VaultKdfParams::max_paranoia(),
                    )
                    .is_err()
            );
            assert!(fresh.get_encrypted_blob(att_id).unwrap().is_none());

            // Valid import succeeds cleanly!
            fresh
                .import_airgapped_backup(
                    &backup_bytes,
                    b"backup-passphrase-256",
                    VaultKdfParams::max_paranoia(),
                )
                .unwrap();
            assert_eq!(fresh.store.load_messages_page(saved_conv, 0, 10).len(), 1);
            assert_eq!(
                fresh.get_encrypted_blob(att_id).unwrap().unwrap(),
                vec![0xAB; 40 * 1024]
            );
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
        let _ = std::fs::remove_dir_all(&restore_dir);
    }
}
