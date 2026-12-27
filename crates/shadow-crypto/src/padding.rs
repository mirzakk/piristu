//! Fixed-Block Uniform `4096 B` Wire Cell Padding & Key-Committing Outer Mailbox AEAD Sealing
//! (`VLN-02`, `VLN-38`, `VLN-62`, `PAD-01`, `PAD-02` FIXED).
//!
//! ZERO-DEFECT HARDENING:
//! 1. **32-Bit Safe Overflow-Free `unpad_fixed` (`PAD-01`):** Uses `FRAME_HEADER_LEN.checked_add(len)`
//!    so ARMv7 32-bit devices can NEVER suffer integer wraparound panics on `len >= u32::MAX - 4`!
//! 2. **Key-Committing Outer Cell Sealing (`PAD-02`):** Every `4096 B` cell is sealed with the
//!    standardized 3-family Key-Committing AEAD Cascade (`triple_cascade_seal`: 144 B overhead,
//!    leaving `3952 B` inner plaintext capacity) under `outer_cell_key` + `epoch_id.0`!
//! 3. **Global 32 MiB Reassembler RAM Budget (`PAD-02`):** `UniformCellReassembler` tracks exact
//!    buffered fragment bytes across all active streams and evicts oldest streams (LRU/FIFO) whenever
//!    total buffered memory exceeds `MAX_REASSEMBLER_TOTAL_BYTES` (32 MiB).

use crate::entropy::fill_hybrid_random;
use crate::triple_aead::{TRIPLE_CASCADE_OVERHEAD, triple_cascade_open, triple_cascade_seal};
use shadow_types::{
    BlindedEpochId, EnvelopeKind, STANDARD_ENVELOPE_BYTES, SecretBytes, ShadowError,
    UNIFORM_CELL_BYTES, WireEnvelope,
};
use std::collections::{BTreeMap, VecDeque};

/// Overhead for `[1B kind | 4B big-endian plaintext len]`.
pub const FRAME_HEADER_LEN: usize = 5;
/// Outer Key-Committing Triple-AEAD overhead per `4096 B` wire cell (`144 B`).
pub const OUTER_CELL_AEAD_OVERHEAD: usize = TRIPLE_CASCADE_OVERHEAD;
/// Plaintext capacity inside one outer-AEAD-sealed `4096 B` wire cell (`3952 B`).
pub const OUTER_SEALED_CELL_PLAINTEXT_LEN: usize = UNIFORM_CELL_BYTES - OUTER_CELL_AEAD_OVERHEAD;
/// Magic prefix identifying a multi-cell uniform `4096 B` fragmented wire payload.
pub const UNIFORM_CELL_FRAGMENT_MAGIC: [u8; 4] = *b"SHF1";
/// Fragment header overhead inside a cell: `4B magic + 16B stream_id + 2B idx + 2B total = 24B`.
pub const UNIFORM_CELL_FRAG_HEADER_LEN: usize = 24;
/// Maximum payload chunk bytes carried inside one outer-encrypted `4096 B` fragmented cell (`3923 B`).
pub const MAX_SEALED_CELL_CHUNK: usize =
    OUTER_SEALED_CELL_PLAINTEXT_LEN - FRAME_HEADER_LEN - UNIFORM_CELL_FRAG_HEADER_LEN;
/// Maximum payload chunk bytes carried inside one unsealed `4096 B` fragmented cell (`4067 B`).
pub const MAX_UNIFORM_CELL_CHUNK: usize =
    STANDARD_ENVELOPE_BYTES - FRAME_HEADER_LEN - UNIFORM_CELL_FRAG_HEADER_LEN;
/// Hard anti-DoS cap on concurrent incomplete fragment streams held in RAM per context.
pub const MAX_ACTIVE_FRAGMENT_STREAMS: usize = 64;
/// Hard global memory cap across all buffered fragment streams (`32 MiB`, `PAD-02`).
pub const MAX_REASSEMBLER_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Maximum chunks per reassembled message (`512 * 3923 ~= 2.0 MiB`).
pub const MAX_FRAGMENT_CHUNKS: u16 = 512;

/// Pad an arbitrary plaintext frame into an exact `target_size` (`4096 B`) block with random tail.
pub fn pad_fixed(
    kind: EnvelopeKind,
    payload: &[u8],
    target_size: usize,
) -> Result<Vec<u8>, ShadowError> {
    if target_size != UNIFORM_CELL_BYTES {
        return Err(ShadowError::InvalidEnvelopeSize {
            actual: target_size,
        });
    }
    pad_exact(kind, payload, target_size)
}

/// Pad an arbitrary plaintext frame into an exact arbitrary capacity (used before AEAD sealing).
pub fn pad_exact(
    kind: EnvelopeKind,
    payload: &[u8],
    exact_size: usize,
) -> Result<Vec<u8>, ShadowError> {
    if exact_size <= FRAME_HEADER_LEN {
        return Err(ShadowError::InvalidEnvelopeSize { actual: exact_size });
    }
    let max_payload = exact_size - FRAME_HEADER_LEN;
    if payload.len() > max_payload {
        return Err(ShadowError::PayloadTooLarge {
            max: max_payload,
            actual: payload.len(),
        });
    }

    let payload_len_u32 =
        u32::try_from(payload.len()).map_err(|_| ShadowError::PayloadTooLarge {
            max: u32::MAX as usize,
            actual: payload.len(),
        })?;
    let mut out = vec![0u8; exact_size];
    out[0] = kind as u8;
    out[1..5].copy_from_slice(&payload_len_u32.to_be_bytes());
    out[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload.len()].copy_from_slice(payload);

    let pad_slice = &mut out[FRAME_HEADER_LEN + payload.len()..];
    if !pad_slice.is_empty() {
        fill_hybrid_random(pad_slice)?;
    }
    Ok(out)
}

/// Remove padding and recover `(EnvelopeKind, payload)` safely on BOTH 32-bit (ARMv7) and 64-bit targets (`PAD-01` FIXED!).
pub fn unpad_fixed(padded: &[u8]) -> Result<(EnvelopeKind, Vec<u8>), ShadowError> {
    if padded.len() <= FRAME_HEADER_LEN {
        return Err(ShadowError::InvalidEnvelopeSize {
            actual: padded.len(),
        });
    }
    let kind =
        EnvelopeKind::from_u8(padded[0]).ok_or(ShadowError::Crypto("unknown envelope kind"))?;
    let len_bytes: [u8; 4] = padded[1..5]
        .try_into()
        .map_err(|_| ShadowError::Crypto("truncated padded length header"))?;
    let len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| ShadowError::Crypto("corrupted padded length exceeds usize"))?;
    let end = FRAME_HEADER_LEN
        .checked_add(len)
        .ok_or(ShadowError::Crypto("padded length arithmetic overflow"))?;
    if end > padded.len() {
        return Err(ShadowError::Crypto("corrupted padded length"));
    }
    Ok((kind, padded[FRAME_HEADER_LEN..end].to_vec()))
}

/// Split ANY payload into **Key-Committing Triple-AEAD outer-encrypted uniform `4096 B` cells** (`VLN-02`, `PAD-02`)!
pub fn seal_into_uniform_4096_cells(
    outer_cell_key: &SecretBytes<32>,
    epoch_id: &BlindedEpochId,
    kind: EnvelopeKind,
    payload: &[u8],
) -> Result<Vec<WireEnvelope>, ShadowError> {
    let mut aad = [0u8; 48];
    aad[..16].copy_from_slice(b"SHDW-OUTER-CELL3");
    aad[16..48].copy_from_slice(&epoch_id.0);

    if payload.len() + FRAME_HEADER_LEN <= OUTER_SEALED_CELL_PLAINTEXT_LEN
        && !payload.starts_with(&UNIFORM_CELL_FRAGMENT_MAGIC)
    {
        let inner = pad_exact(kind, payload, OUTER_SEALED_CELL_PLAINTEXT_LEN)?;
        let sealed = triple_cascade_seal(outer_cell_key, &epoch_id.0, &aad, &inner)?;
        return Ok(vec![WireEnvelope::new_uniform_cell(sealed)?]);
    }

    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(MAX_SEALED_CELL_CHUNK).collect()
    };
    if chunks.len() > usize::from(MAX_FRAGMENT_CHUNKS) {
        return Err(ShadowError::PayloadTooLarge {
            max: usize::from(MAX_FRAGMENT_CHUNKS) * MAX_SEALED_CELL_CHUNK,
            actual: payload.len(),
        });
    }

    let mut stream_id = [0u8; 16];
    fill_hybrid_random(&mut stream_id)?;
    let total = chunks.len() as u16;
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, slice) in chunks.iter().enumerate() {
        let mut frag = Vec::with_capacity(UNIFORM_CELL_FRAG_HEADER_LEN + slice.len());
        frag.extend_from_slice(&UNIFORM_CELL_FRAGMENT_MAGIC);
        frag.extend_from_slice(&stream_id);
        frag.extend_from_slice(&(idx as u16).to_be_bytes());
        frag.extend_from_slice(&total.to_be_bytes());
        frag.extend_from_slice(slice);
        let inner = pad_exact(kind, &frag, OUTER_SEALED_CELL_PLAINTEXT_LEN)?;
        let sealed = triple_cascade_seal(outer_cell_key, &epoch_id.0, &aad, &inner)?;
        out.push(WireEnvelope::new_uniform_cell(sealed)?);
    }
    Ok(out)
}

/// Unseal one Key-Committing Triple-AEAD outer-encrypted `4096 B` cell.
pub fn open_uniform_4096_cell(
    outer_cell_key: &SecretBytes<32>,
    epoch_id: &BlindedEpochId,
    env: &WireEnvelope,
) -> Result<(EnvelopeKind, Vec<u8>), ShadowError> {
    let mut aad = [0u8; 48];
    aad[..16].copy_from_slice(b"SHDW-OUTER-CELL3");
    aad[16..48].copy_from_slice(&epoch_id.0);
    let inner = triple_cascade_open(outer_cell_key, &epoch_id.0, &aad, env.as_bytes())?;
    unpad_fixed(&inner)
}

/// Split an already-encrypted payload into uniform `4096 B` `WireEnvelope` cells.
pub fn split_into_uniform_4096_cells(
    kind: EnvelopeKind,
    payload: &[u8],
) -> Result<Vec<WireEnvelope>, ShadowError> {
    if payload.len() + FRAME_HEADER_LEN <= STANDARD_ENVELOPE_BYTES
        && !payload.starts_with(&UNIFORM_CELL_FRAGMENT_MAGIC)
    {
        let padded = pad_exact(kind, payload, STANDARD_ENVELOPE_BYTES)?;
        return Ok(vec![WireEnvelope::new_checked(padded)?]);
    }
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(MAX_UNIFORM_CELL_CHUNK).collect()
    };
    if chunks.len() > usize::from(MAX_FRAGMENT_CHUNKS) {
        return Err(ShadowError::PayloadTooLarge {
            max: usize::from(MAX_FRAGMENT_CHUNKS) * MAX_UNIFORM_CELL_CHUNK,
            actual: payload.len(),
        });
    }
    let mut stream_id = [0u8; 16];
    fill_hybrid_random(&mut stream_id)?;
    let total = chunks.len() as u16;
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, slice) in chunks.iter().enumerate() {
        let mut frag = Vec::with_capacity(UNIFORM_CELL_FRAG_HEADER_LEN + slice.len());
        frag.extend_from_slice(&UNIFORM_CELL_FRAGMENT_MAGIC);
        frag.extend_from_slice(&stream_id);
        frag.extend_from_slice(&(idx as u16).to_be_bytes());
        frag.extend_from_slice(&total.to_be_bytes());
        frag.extend_from_slice(slice);
        let padded = pad_exact(kind, &frag, STANDARD_ENVELOPE_BYTES)?;
        out.push(WireEnvelope::new_checked(padded)?);
    }
    Ok(out)
}

type FragmentStreamState = (EnvelopeKind, u16, usize, BTreeMap<u16, Vec<u8>>);

/// Bounded LRU/FIFO anti-DoS reassembler with global 32 MiB memory cap (`VLN-38`, `PAD-02`).
#[derive(Debug, Default)]
pub struct UniformCellReassembler {
    streams: BTreeMap<[u8; 16], FragmentStreamState>,
    lru_order: VecDeque<[u8; 16]>,
    total_buffered_bytes: usize,
}

impl UniformCellReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    /// Ingest an outer-AEAD-encrypted `4096 B` cell (authenticated BEFORE fragment buffering!).
    pub fn ingest_sealed_envelope(
        &mut self,
        outer_cell_key: &SecretBytes<32>,
        epoch_id: &BlindedEpochId,
        env: &WireEnvelope,
    ) -> Result<Option<(EnvelopeKind, Vec<u8>)>, ShadowError> {
        let (kind, raw) = open_uniform_4096_cell(outer_cell_key, epoch_id, env)?;
        self.ingest_decoded_frame(kind, raw)
    }

    /// Ingest one `WireEnvelope` cell (internal/unsealed compatibility path).
    pub fn ingest_envelope(
        &mut self,
        env: &WireEnvelope,
    ) -> Result<Option<(EnvelopeKind, Vec<u8>)>, ShadowError> {
        let (kind, raw) = unpad_fixed(env.as_bytes())?;
        self.ingest_decoded_frame(kind, raw)
    }

    fn evict_oldest_stream(&mut self) -> bool {
        if let Some(oldest) = self.lru_order.pop_front() {
            if let Some((_, _, stream_bytes, _)) = self.streams.remove(&oldest) {
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(stream_bytes);
            }
            true
        } else {
            false
        }
    }

    fn ingest_decoded_frame(
        &mut self,
        kind: EnvelopeKind,
        raw: Vec<u8>,
    ) -> Result<Option<(EnvelopeKind, Vec<u8>)>, ShadowError> {
        if raw.len() >= UNIFORM_CELL_FRAG_HEADER_LEN && raw[0..4] == UNIFORM_CELL_FRAGMENT_MAGIC {
            let mut stream_id = [0u8; 16];
            stream_id.copy_from_slice(&raw[4..20]);
            let idx = u16::from_be_bytes([raw[20], raw[21]]);
            let total = u16::from_be_bytes([raw[22], raw[23]]);
            if total == 0 || total > MAX_FRAGMENT_CHUNKS || idx >= total {
                return Err(ShadowError::Crypto("invalid uniform cell fragment header"));
            }
            let chunk_bytes = raw[UNIFORM_CELL_FRAG_HEADER_LEN..].to_vec();
            let chunk_len = chunk_bytes.len();

            if !self.streams.contains_key(&stream_id) {
                while self.streams.len() >= MAX_ACTIVE_FRAGMENT_STREAMS {
                    if !self.evict_oldest_stream() {
                        break;
                    }
                }
                self.lru_order.push_back(stream_id);
            } else {
                // Refresh LRU position on active stream touch
                self.lru_order.retain(|id| id != &stream_id);
                self.lru_order.push_back(stream_id);
            }

            while self.total_buffered_bytes.saturating_add(chunk_len) > MAX_REASSEMBLER_TOTAL_BYTES
            {
                // Avoid evicting the stream we are actively inserting into if it's the only one
                if self.lru_order.front() == Some(&stream_id) && self.streams.len() <= 1 {
                    return Err(ShadowError::PayloadTooLarge {
                        max: MAX_REASSEMBLER_TOTAL_BYTES,
                        actual: self.total_buffered_bytes.saturating_add(chunk_len),
                    });
                }
                if !self.evict_oldest_stream() {
                    break;
                }
            }

            let entry = self
                .streams
                .entry(stream_id)
                .or_insert_with(|| (kind, total, 0, BTreeMap::new()));
            if entry.0 != kind || entry.1 != total {
                return Err(ShadowError::Crypto(
                    "inconsistent uniform cell stream metadata",
                ));
            }
            // VLN-38: No-overwrite rule (rejects duplicate/poisoned chunk substitution!)
            if !entry.3.contains_key(&idx) {
                entry.2 = entry.2.saturating_add(chunk_len);
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(chunk_len);
                entry.3.insert(idx, chunk_bytes);
            }
            if entry.3.len() == usize::from(total) {
                self.lru_order.retain(|id| id != &stream_id);
                let Some((k, t, stream_bytes, parts)) = self.streams.remove(&stream_id) else {
                    return Ok(None);
                };
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(stream_bytes);
                let mut full = Vec::with_capacity(stream_bytes);
                for i in 0..t {
                    if let Some(chunk) = parts.get(&i) {
                        full.extend_from_slice(chunk);
                    }
                }
                return Ok(Some((k, full)));
            }
            return Ok(None);
        }
        Ok(Some((kind, raw)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn outer_sealed_uniform_4096_cells_hide_all_headers_and_reassemble_out_of_order() {
        let outer_key = SecretBytes::<32>::random().unwrap();
        let epoch_id = BlindedEpochId([0x77u8; 32]);
        let huge_welcome = vec![0xA7u8; 25_000];

        let cells = seal_into_uniform_4096_cells(
            &outer_key,
            &epoch_id,
            EnvelopeKind::GroupMlsWelcome,
            &huge_welcome,
        )
        .unwrap();
        assert!(cells.len() >= 7);
        for c in &cells {
            assert_eq!(c.len(), UNIFORM_CELL_BYTES);
            assert!(!c.as_bytes().windows(4).any(|w| w == b"SHF1"));
            let wrong_key = SecretBytes::<32>::random().unwrap();
            assert!(open_uniform_4096_cell(&wrong_key, &epoch_id, c).is_err());
        }

        let mut reassembler = UniformCellReassembler::new();
        let mut recovered = None;
        for c in cells.iter().rev() {
            if let Some(res) = reassembler
                .ingest_sealed_envelope(&outer_key, &epoch_id, c)
                .unwrap()
            {
                recovered = Some(res);
            }
        }
        let (kind, bytes) = recovered.expect("reassembled");
        assert_eq!(kind, EnvelopeKind::GroupMlsWelcome);
        assert_eq!(bytes, huge_welcome);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn unpad_fixed_rejects_u32_max_wraparound_without_panic() {
        let mut crafted = vec![0u8; UNIFORM_CELL_BYTES];
        crafted[0] = EnvelopeKind::DirectMessage as u8;
        // u32::MAX - 2 would overflow `5 + len` on 32-bit ARMv7 without checked_add (`PAD-01`)!
        crafted[1..5].copy_from_slice(&(u32::MAX - 2).to_be_bytes());
        assert!(unpad_fixed(&crafted).is_err());
        crafted[1..5].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(unpad_fixed(&crafted).is_err());
    }
}
