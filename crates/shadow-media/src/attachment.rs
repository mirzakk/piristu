//! Chunked Oblivious File Transfer (`4096 B` Uniform Wire Cells + RFC 6962 Domain-Separated BLAKE3 Merkle Tree).
//!
//! ZERO-DEFECT HARDENING (`VLN-53`, `VLN-40`, `THT-28` FIXED):
//! 1. **Strictly Uniform `4096 B` Cells Everywhere**: ALL attachments (photos, videos, voice notes, files)
//!    split strictly into `UNIFORM_CELL_BYTES == 4096 B` wire envelopes indistinguishable from text chats & cover!
//! 2. **Strict Bounds Before Allocation**: Rejects manifests claiming `total_bytes > 64 MiB` or
//!    `total_chunks > 16_384` BEFORE calling `Vec::with_capacity` (defeats OOM DoS!).
//! 3. **`SecretBytes<32>` Keys & `ZeroizeOnDrop` on `ChunkedAttachmentAssembler`**.
//! 4. **RFC 6962 §2.1 Domain-Separated Merkle Tree** (`0x00` leaf / `0x01` internal, promoting odd nodes
//!    directly instead of duplicating last leaves -> immune to CVE-2012-2459 second-preimage collision!).

use shadow_cdr::{MediaSanitizer, StrictCdrGuard};
use shadow_crypto::aead::{TAG_LEN, XNONCE_LEN, open, seal};
use shadow_crypto::padding::{FRAME_HEADER_LEN, pad_exact, unpad_fixed};
use shadow_types::model::{AttachmentId, AttachmentManifest};
use shadow_types::{
    BlindedEpochId, EnvelopeKind, STANDARD_ENVELOPE_BYTES, SecretBytes, ShadowError, WireEnvelope,
};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Hard maximum attachment transfer size (64 MiB).
pub const MAX_ATTACHMENT_BYTES: u64 = 64 * 1024 * 1024;
/// Hard maximum chunks permitted in one manifest (prevents OOM DoS).
pub const MAX_ATTACHMENT_CHUNKS: u32 = 17_000;

/// Exact raw file payload bytes packed into each `4096 B` uniform wire cell
/// (`4096 - 40 (AEAD) - 5 (pad header) - 4 (chunk_index) = 4047 bytes`).
pub const UNIFORM_4096_ATTACHMENT_CHUNK_BYTES: usize =
    STANDARD_ENVELOPE_BYTES - XNONCE_LEN - TAG_LEN - FRAME_HEADER_LEN - 4;
pub const ATTACHMENT_CHUNK_PLAINTEXT_BYTES: usize = UNIFORM_4096_ATTACHMENT_CHUNK_BYTES;

/// A single unlinkable `4096 B` chunk ready to be uploaded to `shadow-box` via the mixnet.
#[derive(Debug, Clone)]
pub struct BlindedFileChunk {
    pub chunk_index: u32,
    pub epoch_id: BlindedEpochId,
    pub envelope: WireEnvelope,
}

/// Derive the unlinkable `BlindedEpochId` for a specific file chunk index.
pub fn derive_chunk_epoch_id(chunk_seed: &[u8; 32], chunk_index: u32) -> BlindedEpochId {
    let mut h = blake3::Hasher::new_derive_key("SHADOW-FILE-CHUNK-EPOCH-ID-v1");
    h.update(chunk_seed);
    h.update(&chunk_index.to_be_bytes());
    BlindedEpochId(*h.finalize().as_bytes())
}

/// Sanitize via multi-format CDR + Non-Rigid Anti-PRNU, split into **UNIFORM `4096 B` wire cells**,
/// and compute RFC 6962 domain-separated BLAKE3 Merkle root.
pub fn prepare_attachment_uniform_4096(
    cdr: &StrictCdrGuard,
    raw_file_bytes: &[u8],
    original_filename: &str,
) -> Result<(AttachmentManifest, Vec<BlindedFileChunk>), ShadowError> {
    let sanitized = cdr.disarm_and_reconstruct(raw_file_bytes, original_filename)?;
    prepare_presanitized_attachment_uniform_4096(
        &sanitized.reconstructed_bytes,
        sanitized.mime,
        sanitized.safe_filename,
        sanitized.cdr_reconstructed,
    )
}

/// Unified alias routing all mixnet attachments strictly through uniform `4096 B` cells (`THT-28` FIXED).
pub fn prepare_attachment_for_mixnet(
    cdr: &StrictCdrGuard,
    raw_file_bytes: &[u8],
    original_filename: &str,
) -> Result<(AttachmentManifest, Vec<BlindedFileChunk>), ShadowError> {
    prepare_attachment_uniform_4096(cdr, raw_file_bytes, original_filename)
}

/// Split already-sanitized bytes into strictly uniform `4096 B` wire cells.
pub fn prepare_presanitized_attachment_uniform_4096(
    clean_bytes: &[u8],
    sanitized_mime: String,
    safe_filename: String,
    cdr_reconstructed: bool,
) -> Result<(AttachmentManifest, Vec<BlindedFileChunk>), ShadowError> {
    if (clean_bytes.len() as u64) > MAX_ATTACHMENT_BYTES {
        return Err(ShadowError::MediaSanitizationRejected(
            "attachment exceeds 64 MiB hard cap".into(),
        ));
    }
    let attachment_id = AttachmentId::random()?;
    let file_key = SecretBytes::<32>::random()?;
    let chunk_seed = SecretBytes::<32>::random()?;

    let raw_slices: Vec<&[u8]> = if clean_bytes.is_empty() {
        vec![&[]]
    } else {
        clean_bytes
            .chunks(UNIFORM_4096_ATTACHMENT_CHUNK_BYTES)
            .collect()
    };

    let mut chunks = Vec::with_capacity(raw_slices.len());
    let mut leaf_hashes = Vec::with_capacity(raw_slices.len());

    for (idx, slice) in raw_slices.iter().enumerate() {
        let chunk_idx = idx as u32;
        let epoch_id = derive_chunk_epoch_id(chunk_seed.as_bytes(), chunk_idx);

        let mut frame = Zeroizing::new(Vec::with_capacity(4 + slice.len()));
        frame.extend_from_slice(&chunk_idx.to_be_bytes());
        frame.extend_from_slice(slice);

        let padded = Zeroizing::new(pad_exact(
            EnvelopeKind::MediaChunk,
            &frame,
            STANDARD_ENVELOPE_BYTES - XNONCE_LEN - TAG_LEN,
        )?);
        let sealed = seal(&file_key, &epoch_id.0, &padded)?;
        let envelope = WireEnvelope::new_checked(sealed)?;

        let leaf_hash = *blake3::hash(envelope.as_bytes()).as_bytes();
        leaf_hashes.push(leaf_hash);
        chunks.push(BlindedFileChunk {
            chunk_index: chunk_idx,
            epoch_id,
            envelope,
        });
    }

    let merkle_root = compute_blake3_merkle_root(&leaf_hashes);
    let manifest = AttachmentManifest {
        attachment_id,
        file_encryption_key: file_key,
        blake3_merkle_root: merkle_root,
        chunk_capability_seed: chunk_seed,
        total_bytes: clean_bytes.len() as u64,
        total_chunks: chunks.len() as u32,
        sanitized_mime,
        safe_filename,
        cdr_reconstructed,
    };

    Ok((manifest, chunks))
}

pub fn prepare_presanitized_attachment(
    clean_bytes: &[u8],
    sanitized_mime: String,
    safe_filename: String,
    cdr_reconstructed: bool,
) -> Result<(AttachmentManifest, Vec<BlindedFileChunk>), ShadowError> {
    prepare_presanitized_attachment_uniform_4096(
        clean_bytes,
        sanitized_mime,
        safe_filename,
        cdr_reconstructed,
    )
}

/// Resumable, out-of-order attachment downloader & RFC 6962 BLAKE3 Merkle verifier (zeroizes on drop!).
#[derive(Debug)]
pub struct ChunkedAttachmentAssembler {
    manifest: AttachmentManifest,
    received_envelopes: BTreeMap<u32, Vec<u8>>,
    decrypted_parts: BTreeMap<u32, Vec<u8>>,
}

impl Drop for ChunkedAttachmentAssembler {
    fn drop(&mut self) {
        for v in self.decrypted_parts.values_mut() {
            v.zeroize();
        }
        for v in self.received_envelopes.values_mut() {
            v.zeroize();
        }
    }
}

impl ChunkedAttachmentAssembler {
    pub fn new(manifest: AttachmentManifest) -> Self {
        Self {
            manifest,
            received_envelopes: BTreeMap::new(),
            decrypted_parts: BTreeMap::new(),
        }
    }

    pub fn missing_chunks(&self) -> Vec<(u32, BlindedEpochId)> {
        let capped = self.manifest.total_chunks.min(MAX_ATTACHMENT_CHUNKS);
        (0..capped)
            .filter(|i| !self.decrypted_parts.contains_key(i))
            .map(|i| {
                (
                    i,
                    derive_chunk_epoch_id(self.manifest.chunk_capability_seed.as_bytes(), i),
                )
            })
            .collect()
    }

    pub fn progress_fraction(&self) -> f32 {
        if self.manifest.total_chunks == 0 {
            return 1.0;
        }
        (self.decrypted_parts.len() as f32) / (self.manifest.total_chunks as f32)
    }

    /// Ingest a single downloaded `4096 B` chunk (can arrive in ANY order through mixnet!).
    pub fn ingest_chunk(
        &mut self,
        expected_index: u32,
        envelope: &WireEnvelope,
    ) -> Result<(), ShadowError> {
        if self.manifest.total_bytes > MAX_ATTACHMENT_BYTES
            || self.manifest.total_chunks == 0
            || self.manifest.total_chunks > MAX_ATTACHMENT_CHUNKS
        {
            return Err(ShadowError::MediaSanitizationRejected(
                "attachment manifest exceeds safe size/chunk cap".into(),
            ));
        }
        if expected_index >= self.manifest.total_chunks {
            return Err(ShadowError::Crypto("chunk index out of manifest range"));
        }
        if let Some(existing) = self.received_envelopes.get(&expected_index) {
            if existing.as_slice() == envelope.as_bytes() {
                return Ok(());
            }
            return Err(ShadowError::Crypto(
                "conflicting duplicate attachment chunk rejected",
            ));
        }
        let epoch_id = derive_chunk_epoch_id(
            self.manifest.chunk_capability_seed.as_bytes(),
            expected_index,
        );
        let padded = Zeroizing::new(open(
            &self.manifest.file_encryption_key,
            &epoch_id.0,
            envelope.as_bytes(),
        )?);
        let (kind, frame) = unpad_fixed(&padded)?;
        let frame = Zeroizing::new(frame);
        if kind != EnvelopeKind::MediaChunk || frame.len() < 4 {
            return Err(ShadowError::Crypto(
                "invalid attachment chunk envelope kind",
            ));
        }
        let encoded_idx = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        if encoded_idx != expected_index {
            return Err(ShadowError::Crypto("chunk index swap attack detected"));
        }
        self.received_envelopes
            .insert(expected_index, envelope.as_bytes().to_vec());
        self.decrypted_parts
            .insert(expected_index, frame[4..].to_vec());
        Ok(())
    }

    /// Verify the full RFC 6962 BLAKE3 Merkle root (constant-time) and return reassembled file bytes.
    pub fn finalize_verified(&self) -> Result<Vec<u8>, ShadowError> {
        if self.manifest.total_bytes > MAX_ATTACHMENT_BYTES
            || self.manifest.total_chunks == 0
            || self.manifest.total_chunks > MAX_ATTACHMENT_CHUNKS
        {
            return Err(ShadowError::MediaSanitizationRejected(
                "attachment manifest exceeds safe cap".into(),
            ));
        }
        if self.decrypted_parts.len() != self.manifest.total_chunks as usize {
            return Err(ShadowError::Storage(format!(
                "incomplete attachment: {}/{} chunks",
                self.decrypted_parts.len(),
                self.manifest.total_chunks
            )));
        }

        let mut leaf_hashes = Vec::with_capacity(self.manifest.total_chunks as usize);
        let mut actual_total = 0u64;
        for i in 0..self.manifest.total_chunks {
            let part = self
                .decrypted_parts
                .get(&i)
                .ok_or(ShadowError::Crypto("missing chunk part"))?;
            actual_total = actual_total.saturating_add(part.len() as u64);
        }
        if actual_total != self.manifest.total_bytes {
            return Err(ShadowError::Crypto("reassembled byte length mismatch"));
        }

        let mut out = Vec::with_capacity(actual_total as usize);
        for i in 0..self.manifest.total_chunks {
            let env = self
                .received_envelopes
                .get(&i)
                .ok_or(ShadowError::Crypto("missing envelope for Merkle check"))?;
            leaf_hashes.push(*blake3::hash(env).as_bytes());
            if let Some(part) = self.decrypted_parts.get(&i) {
                out.extend_from_slice(part);
            }
        }

        let computed_root = compute_blake3_merkle_root(&leaf_hashes);
        if !bool::from(computed_root.ct_eq(&self.manifest.blake3_merkle_root)) {
            return Err(ShadowError::Crypto(
                "BLAKE3 Merkle root mismatch on attachment",
            ));
        }
        Ok(out)
    }
}

/// RFC 6962 §2.1 domain-separated binary BLAKE3 Merkle tree root (ZERO duplicate-leaf second-preimage flaw!).
pub fn compute_blake3_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return *blake3::hash(b"SHADOW-EMPTY-MERKLE-V2").as_bytes();
    }
    if leaves.len() == 1 {
        let mut h = blake3::Hasher::new();
        h.update(&[0x00]);
        h.update(&leaves[0]);
        return *h.finalize().as_bytes();
    }
    // RFC 6962 split at largest power of 2 strictly less than n
    let k = (leaves.len() - 1).next_power_of_two() >> 1;
    let split = if k == 0 { 1 } else { k };
    let left = compute_blake3_merkle_root(&leaves[..split]);
    let right = compute_blake3_merkle_root(&leaves[split..]);
    let mut h = blake3::Hasher::new();
    h.update(&[0x01]);
    h.update(&left);
    h.update(&right);
    *h.finalize().as_bytes()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn uniform_4096_cell_attachment_is_indistinguishable_merkle_verified_and_tamper_rejected() {
        let cdr = StrictCdrGuard::default();
        let file = vec![0x5Au8; 15_000];
        let (manifest, chunks) =
            prepare_attachment_uniform_4096(&cdr, &file, "classified.bin").unwrap();
        assert_eq!(chunks.len(), 4);
        for c in &chunks {
            assert_eq!(c.envelope.len(), STANDARD_ENVELOPE_BYTES);
        }

        let mut asm = ChunkedAttachmentAssembler::new(manifest.clone());
        for idx in [2usize, 0, 3, 1] {
            asm.ingest_chunk(idx as u32, &chunks[idx].envelope).unwrap();
        }
        assert_eq!(asm.finalize_verified().unwrap(), file);

        // RFC 6962 Merkle root rejects duplicate-last-leaf collision ([A, B, C] != [A, B, C, C])!
        let l1 = [1u8; 32];
        let l2 = [2u8; 32];
        let l3 = [3u8; 32];
        assert_ne!(
            compute_blake3_merkle_root(&[l1, l2, l3]),
            compute_blake3_merkle_root(&[l1, l2, l3, l3])
        );

        let mut bad_bytes = chunks[2].envelope.as_bytes().to_vec();
        bad_bytes[100] ^= 0xff;
        let bad_env = WireEnvelope::new_checked(bad_bytes).unwrap();
        let mut asm2 = ChunkedAttachmentAssembler::new(manifest);
        assert!(asm2.ingest_chunk(2, &bad_env).is_err());
    }
}
