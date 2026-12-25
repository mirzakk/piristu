//! Information-Theoretic 2-Server XOR-PIR (`ItPirQuery` / `ItPirReplica`).
//!
//! ZERO-DEFECT HARDENING (`VLN-13`, `VLN-14`, `THT-24` FIXED):
//! 1. **Strict Bitmask Length Validation (`VLN-13`):** Rejects `query.bitmask.len() != query.num_slots.div_ceil(8)`
//!    BEFORE indexing `query.bitmask[idx / 8]` — eliminates unauthenticated OOB panic DoS on `shadow-box`!
//! 2. **Strict Uniform `4096 B` Slot Width (`VLN-14`):** All envelopes strictly validated at `UNIFORM_CELL_BYTES`!
//! 3. **Hybrid CSPRNG Bitmask Sampling (`THT-24`).**

use serde::{Deserialize, Serialize};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{ShadowError, UNIFORM_CELL_BYTES, WireEnvelope};

/// Single-replica bitmask query for Information-Theoretic XOR-PIR (capped at 64 KiB = 524,288 slots).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItPirQuery {
    pub num_slots: usize,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 65536>")]
    pub bitmask: Vec<u8>,
}

/// Pair of complementary random PIR queries sent to two independent `shadow-box` replicas.
#[derive(Debug, Clone)]
pub struct ItPirQueryPair {
    pub query_a: ItPirQuery,
    pub query_b: ItPirQuery,
}

/// Client-side generator & combiner for Information-Theoretic 2-Server XOR-PIR.
#[derive(Debug)]
pub struct ItPirClient;

impl ItPirClient {
    /// Generate two unconditionally random complementary bitmasks targeting `target_index` out of `num_slots`.
    pub fn build_query_pair(
        num_slots: usize,
        target_index: usize,
    ) -> Result<ItPirQueryPair, ShadowError> {
        if num_slots == 0 || target_index >= num_slots {
            return Err(ShadowError::Mailbox("invalid PIR target index".into()));
        }
        let byte_len = num_slots.div_ceil(8);
        let mut mask_a = vec![0u8; byte_len];
        fill_hybrid_random(&mut mask_a)?;

        let mut mask_b = mask_a.clone();
        mask_b[target_index / 8] ^= 1u8 << (target_index % 8);

        Ok(ItPirQueryPair {
            query_a: ItPirQuery {
                num_slots,
                bitmask: mask_a,
            },
            query_b: ItPirQuery {
                num_slots,
                bitmask: mask_b,
            },
        })
    }

    /// XOR the two independent replica responses to recover the exact `4096 B` `WireEnvelope` at `target_index`.
    pub fn combine_responses(resp_a: &[u8], resp_b: &[u8]) -> Result<WireEnvelope, ShadowError> {
        if resp_a.len() != UNIFORM_CELL_BYTES || resp_b.len() != UNIFORM_CELL_BYTES {
            return Err(ShadowError::Mailbox(
                "mismatched or non-4096B PIR response sizes".into(),
            ));
        }
        let combined: Vec<u8> = resp_a
            .iter()
            .zip(resp_b.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        WireEnvelope::new_checked(combined)
    }
}

/// Server-side XOR-PIR evaluator run independently on each `shadow-box` replica.
/// STRICTLY validates `query.bitmask.len() == query.num_slots.div_ceil(8)` (`VLN-13` FIXED!).
pub fn evaluate_it_pir_query(
    envelopes: &[WireEnvelope],
    query: &ItPirQuery,
) -> Result<Vec<u8>, ShadowError> {
    if envelopes.is_empty() || envelopes.len() != query.num_slots {
        return Err(ShadowError::Mailbox("PIR database size mismatch".into()));
    }
    let expected_mask_bytes = query.num_slots.div_ceil(8);
    if query.bitmask.len() != expected_mask_bytes {
        return Err(ShadowError::Mailbox(format!(
            "invalid PIR bitmask length: expected {expected_mask_bytes}, got {}",
            query.bitmask.len()
        )));
    }
    let mut acc = vec![0u8; UNIFORM_CELL_BYTES];
    for (idx, env) in envelopes.iter().enumerate() {
        if env.len() != UNIFORM_CELL_BYTES {
            return Err(ShadowError::InvalidEnvelopeSize { actual: env.len() });
        }
        let selected = ((query.bitmask[idx / 8] >> (idx % 8)) & 1) == 1;
        if selected {
            for (dst, src) in acc.iter_mut().zip(env.as_bytes().iter()) {
                *dst ^= *src;
            }
        }
    }
    Ok(acc)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn two_server_pir_recovers_exact_envelope_and_rejects_short_bitmask_without_panicking() {
        let db: Vec<WireEnvelope> = (0..16)
            .map(|_| WireEnvelope::dummy_standard().unwrap())
            .collect();

        // VLN-13: Empty or short bitmask MUST return Err cleanly (NEVER OOB panic!)
        let malicious = ItPirQuery {
            num_slots: 16,
            bitmask: vec![],
        };
        assert!(evaluate_it_pir_query(&db, &malicious).is_err());

        let target = 11;
        let pair = ItPirClient::build_query_pair(db.len(), target).unwrap();
        let resp_a = evaluate_it_pir_query(&db, &pair.query_a).unwrap();
        let resp_b = evaluate_it_pir_query(&db, &pair.query_b).unwrap();
        let recovered = ItPirClient::combine_responses(&resp_a, &resp_b).unwrap();
        assert_eq!(recovered, db[target]);
    }
}
