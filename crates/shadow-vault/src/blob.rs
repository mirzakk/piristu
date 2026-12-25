//! Encrypted Blob Store inside the scattered 16 KiB forensic `vault.pool`.
//!
//! Files, CDR-reconstructed images, videos, and Opus voice notes NEVER touch unencrypted
//! Android cache or `/sdcard`. Deleting a blob physically overwrites all of its 16 KiB blocks
//! with fresh OS CSPRNG bytes.

use crate::pool::{UnifiedExtentPool, UnlockedSlotHandle};
use shadow_types::ShadowError;
use shadow_types::model::AttachmentId;

const BLOB_STREAM_PREFIX: &[u8] = b"blob:";

#[derive(Debug)]
pub struct EncryptedBlobStore;

impl EncryptedBlobStore {
    pub fn stream_key(id: AttachmentId) -> Vec<u8> {
        let mut key = Vec::with_capacity(BLOB_STREAM_PREFIX.len() + 32);
        key.extend_from_slice(BLOB_STREAM_PREFIX);
        key.extend_from_slice(&id.0);
        key
    }

    pub fn put(
        pool: &mut UnifiedExtentPool,
        handle: &mut UnlockedSlotHandle,
        id: AttachmentId,
        bytes: &[u8],
    ) -> Result<(), ShadowError> {
        let key = Self::stream_key(id);
        handle.write_stream_bytes(pool, &key, bytes)
    }

    pub fn get(
        pool: &UnifiedExtentPool,
        handle: &UnlockedSlotHandle,
        id: AttachmentId,
    ) -> Result<Option<Vec<u8>>, ShadowError> {
        let key = Self::stream_key(id);
        handle.read_stream_bytes(pool, &key)
    }

    pub fn shred(
        pool: &mut UnifiedExtentPool,
        handle: &mut UnlockedSlotHandle,
        id: AttachmentId,
    ) -> Result<(), ShadowError> {
        let key = Self::stream_key(id);
        handle.shred_stream(pool, &key)
    }
}
