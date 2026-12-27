#![forbid(unsafe_code)]

//! Correlation-Free & Poisoned-Share-Resilient Multi-Network Split Routing (`shadow-aont`):
//! Authenticated All-or-Nothing Transform (AONT) + Verifiable `(k, n)` Shamir Secret Sharing over `GF(2^8)`.
//!
//! HONEST SECURITY MODEL (`PRT-23`):
//! Because the AONT mask and verifiable Shamir polynomial coefficients are expanded via Dual-PRF XOF
//! (`BLAKE3 XOF ⊕ SHAKE256`), security is **computational (256-bit symmetric / 128-bit post-quantum)**
//! rather than information-theoretic: an adversary observing `< k` network planes gains zero computational
//! advantage and zero cross-plane correlation tags; an adversary corrupting up to `n - k` planes is
//! detected and identified via verifiable polynomial re-evaluation!
//!
//! ZERO-DEFECT HARDENING (`VLN-41`, `VLN-65`, `PRT-23` FIXED):
//! 1. **Zero `k > 10` Panic/Underflow (`VLN-41`):** Strictly bounds `2 <= k <= m <= MAX_VERIFIABLE_SHARES (10)`.
//! 2. **Immune to Poisoned `shares[0]` (`VLN-41`):** Evaluates candidate `threshold_k` values by
//!    voting across all shares instead of blindly trusting `shares[0].threshold_k`!
//! 3. **Verified `plane_blinded_tag` + `ZeroizeOnDrop` + Bounded `y_bytes` (`PRT-23`, `VLN-65`).**
//! 4. **Cached Coefficient Expansion (`VLN-65`):** Expands Shamir coefficients ONCE per recovered secret.

use serde::{Deserialize, Serialize};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use shadow_types::bounded_serde::deserialize_bytes_max;
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const AONT_INTEGRITY_TAG_LEN: usize = 32;
const AONT_SHAMIR_SEED_LEN: usize = 32;
/// Maximum verified shares accepted per reconstruction call (`VLN-41` & `VLN-65` CPU/DoS cap).
pub const MAX_VERIFIABLE_SHARES: usize = 10;
/// Maximum single share payload length (`64 KiB`, prevents untrusted OOM DoS).
pub const MAX_SHARE_PAYLOAD_BYTES: usize = 65_536;

/// Single unlinkable network share emitted across one disjoint anonymity network plane (`ZeroizeOnDrop`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NetworkShare {
    /// Non-zero evaluation point `x` in `GF(256)` (`1..=255`).
    #[zeroize(skip)]
    pub share_x: u8,
    #[zeroize(skip)]
    pub threshold_k: u8,
    /// Per-plane unlinkable blinded tag (`DualPRF(epoch_secret, share_x, seq)` — distinct per plane!).
    #[zeroize(skip)]
    pub plane_blinded_tag: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 65536>")]
    pub y_bytes: Vec<u8>,
}

impl core::fmt::Debug for NetworkShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetworkShare")
            .field("share_x", &self.share_x)
            .field("threshold_k", &self.threshold_k)
            .field("y_len", &self.y_bytes.len())
            .finish()
    }
}

/// Derive a per-plane unlinkable tag so `< k` compromised networks CANNOT link shares of the same message!
pub fn derive_plane_blinded_tag(epoch_secret: &[u8; 32], share_x: u8, seq: u64) -> [u8; 32] {
    *dual_prf_combine_parts(
        "SHADOW-OMEGA-AONT-PLANE-TAG-v2",
        &[epoch_secret, &[share_x], &seq.to_be_bytes()],
    )
    .as_bytes()
}

fn aont_encode_with_seed(data: &[u8]) -> Result<(Vec<u8>, [u8; 32]), ShadowError> {
    if data.len() > MAX_SHARE_PAYLOAD_BYTES - 96 {
        return Err(ShadowError::PayloadTooLarge {
            max: MAX_SHARE_PAYLOAD_BYTES - 96,
            actual: data.len(),
        });
    }
    let mut k = Zeroizing::new([0u8; 32]);
    fill_hybrid_random(&mut *k)?;
    let mut shamir_poly_seed = [0u8; AONT_SHAMIR_SEED_LEN];
    fill_hybrid_random(&mut shamir_poly_seed)?;

    let integrity_tag =
        dual_prf_combine_parts("SHADOW-OMEGA-AONT-INTEGRITY-v2", &[&shamir_poly_seed, data]);
    let mut inner = Zeroizing::new(Vec::with_capacity(
        AONT_INTEGRITY_TAG_LEN + AONT_SHAMIR_SEED_LEN + data.len(),
    ));
    inner.extend_from_slice(integrity_tag.as_bytes());
    inner.extend_from_slice(&shamir_poly_seed);
    inner.extend_from_slice(data);

    let stream = Zeroizing::new(expand_dual_stream(&k, inner.len()));
    let mut c: Vec<u8> = inner
        .iter()
        .zip(stream.iter())
        .map(|(d, s)| d ^ s)
        .collect();

    let commit = dual_prf_combine_parts("SHADOW-OMEGA-AONT-COMMIT-v2", &[&c]);
    let mut k_masked = [0u8; 32];
    for i in 0..32 {
        k_masked[i] = k[i] ^ commit.as_bytes()[i];
    }

    c.extend_from_slice(&k_masked);
    Ok((c, shamir_poly_seed))
}

/// Apply Authenticated All-or-Nothing Package Transform.
pub fn aont_encode(data: &[u8]) -> Result<Vec<u8>, ShadowError> {
    let (pkg, mut poly_seed) = aont_encode_with_seed(data)?;
    poly_seed.zeroize();
    Ok(pkg)
}

fn aont_decode_with_seed(encoded: &[u8]) -> Result<(Vec<u8>, [u8; 32]), ShadowError> {
    if encoded.len() < 32 + AONT_INTEGRITY_TAG_LEN + AONT_SHAMIR_SEED_LEN {
        return Err(ShadowError::Crypto("truncated AONT package"));
    }
    let (c, k_masked) = encoded.split_at(encoded.len() - 32);
    let commit = dual_prf_combine_parts("SHADOW-OMEGA-AONT-COMMIT-v2", &[c]);
    let mut k = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        k[i] = k_masked[i] ^ commit.as_bytes()[i];
    }

    let stream = Zeroizing::new(expand_dual_stream(&k, c.len()));
    let inner: Zeroizing<Vec<u8>> = Zeroizing::new(
        c.iter()
            .zip(stream.iter())
            .map(|(ci, si)| ci ^ si)
            .collect(),
    );

    let (claimed_tag, rest) = inner.split_at(AONT_INTEGRITY_TAG_LEN);
    let (poly_seed_slice, data) = rest.split_at(AONT_SHAMIR_SEED_LEN);
    let expected_tag =
        dual_prf_combine_parts("SHADOW-OMEGA-AONT-INTEGRITY-v2", &[poly_seed_slice, data]);
    if !bool::from(claimed_tag.ct_eq(expected_tag.as_bytes())) {
        return Err(ShadowError::Crypto(
            "AONT integrity check failed (poisoned or corrupted share detected!)",
        ));
    }
    let mut poly_seed = [0u8; AONT_SHAMIR_SEED_LEN];
    poly_seed.copy_from_slice(poly_seed_slice);
    Ok((data.to_vec(), poly_seed))
}

/// Invert Authenticated AONT and verify the embedded 32B Dual-PRF integrity commitment!
pub fn aont_decode(encoded: &[u8]) -> Result<Vec<u8>, ShadowError> {
    let (out, mut k) = aont_decode_with_seed(encoded)?;
    k.zeroize();
    Ok(out)
}

/// Precompute polynomial coefficient matrix ONCE for all shares (`VLN-65` CPU optimization).
fn expand_verifiable_coeffs(
    pkg_len: usize,
    k_usize: usize,
    aont_seed_k: &[u8; 32],
) -> Zeroizing<Vec<u8>> {
    let coeff_seed = dual_prf_combine_parts(
        "SHADOW-OMEGA-VSS-SHAMIR-COEFF-SEED-v2",
        &[aont_seed_k, &[k_usize as u8]],
    );
    Zeroizing::new(expand_dual_stream(
        coeff_seed.as_bytes(),
        (k_usize - 1) * pkg_len,
    ))
}

fn evaluate_share_with_coeffs(package: &[u8], k_usize: usize, coeff_flat: &[u8], x: u8) -> Vec<u8> {
    let pkg_len = package.len();
    let mut y_bytes = vec![0u8; pkg_len];
    for (byte_pos, &secret_byte) in package.iter().enumerate() {
        let mut acc = 0u8;
        for deg in (1..k_usize).rev() {
            let a_deg = coeff_flat[(deg - 1) * pkg_len + byte_pos];
            acc = gf256_mul(acc ^ a_deg, x);
        }
        y_bytes[byte_pos] = acc ^ secret_byte;
    }
    y_bytes
}

/// Split `payload` via Authenticated AONT + Verifiable `(threshold_k, total_n)` Shamir over `GF(256)`
/// with distinct unlinkable per-plane blinded tags (ZERO shared cross-network correlation ID!).
pub fn split_multi_network_blinded(
    payload: &[u8],
    threshold_k: u8,
    total_n: u8,
    epoch_secret: &[u8; 32],
    seq: u64,
) -> Result<Vec<NetworkShare>, ShadowError> {
    if threshold_k < 2 || total_n < threshold_k || usize::from(total_n) > MAX_VERIFIABLE_SHARES {
        return Err(ShadowError::Crypto(
            "invalid Shamir (k, n) parameters (must satisfy 2 <= k <= n <= 10)",
        ));
    }

    let (package, mut aont_seed_k) = aont_encode_with_seed(payload)?;
    let package = Zeroizing::new(package);
    let k_usize = usize::from(threshold_k);
    let coeffs = expand_verifiable_coeffs(package.len(), k_usize, &aont_seed_k);

    let mut shares = Vec::with_capacity(usize::from(total_n));
    for share_idx in 1..=total_n {
        let x = share_idx;
        let y_bytes = evaluate_share_with_coeffs(&package, k_usize, &coeffs, x);
        shares.push(NetworkShare {
            share_x: x,
            threshold_k,
            plane_blinded_tag: derive_plane_blinded_tag(epoch_secret, x, seq),
            y_bytes,
        });
    }

    aont_seed_k.zeroize();
    Ok(shares)
}

/// Convenience wrapper generating an ephemeral blinding secret for standalone AONT tests.
pub fn split_multi_network(
    payload: &[u8],
    threshold_k: u8,
    total_n: u8,
) -> Result<Vec<NetworkShare>, ShadowError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    fill_hybrid_random(&mut *secret)?;
    split_multi_network_blinded(payload, threshold_k, total_n, &secret, 0)
}

/// Reconstruct from `>= k` shares WITH automatic poisoned-share elimination (`VLN-41` & `VLN-65` FIXED!)
/// AND optional `plane_blinded_tag` verification (`PRT-23`).
/// Returns `(recovered_payload, poisoned_share_x_list)`.
pub fn combine_verified_subsets_with_tags(
    shares: &[NetworkShare],
    expected_epoch_secret: Option<&[u8; 32]>,
    seq: u64,
) -> Result<(Vec<u8>, Vec<u8>), ShadowError> {
    if shares.is_empty() {
        return Err(ShadowError::Crypto("no shares provided"));
    }
    let m = shares.len().min(MAX_VERIFIABLE_SHARES);
    let window = &shares[..m];

    // Never blindly trust `shares[0].threshold_k` (which a Byzantine plane 0 could poison).
    // When `expected_epoch_secret` is provided, admit ONLY shares whose `plane_blinded_tag` matches `(sec, share_x, seq)`!
    let mut k_votes: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
    for (idx, s) in window.iter().enumerate() {
        let tag_ok = match expected_epoch_secret {
            Some(sec) => {
                let exp_tag = derive_plane_blinded_tag(sec, s.share_x, seq);
                bool::from(s.plane_blinded_tag.ct_eq(&exp_tag))
            }
            None => true,
        };
        if tag_ok
            && usize::from(s.threshold_k) >= 2
            && usize::from(s.threshold_k) <= m
            && s.y_bytes.len() <= MAX_SHARE_PAYLOAD_BYTES
            && s.share_x != 0
        {
            k_votes.entry(s.threshold_k).or_default().push(idx);
        }
    }
    let mut candidates: Vec<(u8, Vec<usize>)> = k_votes
        .into_iter()
        .filter(|(k_u8, idxs)| idxs.len() >= usize::from(*k_u8))
        .collect();
    candidates.sort_by_key(|a| std::cmp::Reverse(a.1.len()));

    for (k_u8, valid_idxs) in candidates {
        let k = usize::from(k_u8);
        let pool_len = valid_idxs.len();
        if k < 2 || k > pool_len {
            continue;
        }
        let mut comb: Vec<usize> = (0..k).collect();
        loop {
            let subset_refs: Vec<&NetworkShare> =
                comb.iter().map(|&ci| &window[valid_idxs[ci]]).collect();
            if let Ok((plain, package, mut aont_seed_k)) = reconstruct_exact_k(&subset_refs) {
                let package = Zeroizing::new(package);
                let coeffs = expand_verifiable_coeffs(package.len(), k, &aont_seed_k);
                let mut poisoned = Vec::new();
                for candidate in window {
                    let tag_ok = match expected_epoch_secret {
                        Some(sec) => {
                            let exp_tag = derive_plane_blinded_tag(sec, candidate.share_x, seq);
                            bool::from(candidate.plane_blinded_tag.ct_eq(&exp_tag))
                        }
                        None => true,
                    };
                    let y_ok = candidate.threshold_k == k_u8
                        && candidate.share_x != 0
                        && candidate.y_bytes.len() == package.len()
                        && {
                            let expected_y =
                                evaluate_share_with_coeffs(&package, k, &coeffs, candidate.share_x);
                            bool::from(candidate.y_bytes.as_slice().ct_eq(expected_y.as_slice()))
                        };
                    if !tag_ok || !y_ok {
                        poisoned.push(candidate.share_x);
                    }
                }
                aont_seed_k.zeroize();
                return Ok((plain, poisoned));
            }

            let mut i = k;
            while i > 0 && comb[i - 1] == i - 1 + pool_len - k {
                i -= 1;
            }
            if i == 0 {
                break;
            }
            comb[i - 1] += 1;
            for j in i..k {
                comb[j] = comb[j - 1] + 1;
            }
        }
    }

    Err(ShadowError::Crypto(
        "all share subsets failed AONT authentication (too many poisoned networks)",
    ))
}

/// Reconstruct from `>= k` shares WITH automatic poisoned-share elimination (`VLN-41` fixed).
pub fn combine_verified_subsets(
    shares: &[NetworkShare],
) -> Result<(Vec<u8>, Vec<u8>), ShadowError> {
    combine_verified_subsets_with_tags(shares, None, 0)
}

/// Reconstruct original `payload` from ANY `>= threshold_k` shares (resilient against poisoned shares!).
pub fn combine_multi_network(shares: &[NetworkShare]) -> Result<Vec<u8>, ShadowError> {
    let (plain, _poisoned) = combine_verified_subsets(shares)?;
    Ok(plain)
}

type VerifiedAontOutput = (Vec<u8>, Vec<u8>, [u8; 32]);

fn reconstruct_exact_k(active: &[&NetworkShare]) -> Result<VerifiedAontOutput, ShadowError> {
    let k = active.len();
    let pkg_len = active[0].y_bytes.len();
    let threshold = usize::from(active[0].threshold_k);
    if k != threshold || pkg_len == 0 || pkg_len > MAX_SHARE_PAYLOAD_BYTES {
        return Err(ShadowError::Crypto("invalid exact subset size"));
    }

    for (i, s) in active.iter().enumerate() {
        if s.share_x == 0 || s.y_bytes.len() != pkg_len || usize::from(s.threshold_k) != threshold {
            return Err(ShadowError::Crypto("inconsistent Shamir share metadata"));
        }
        for prev in &active[..i] {
            if prev.share_x == s.share_x {
                return Err(ShadowError::Crypto("duplicate Shamir share_x coordinate"));
            }
        }
    }

    let mut lagrange_at_zero = vec![0u8; k];
    for i in 0..k {
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..k {
            if i != j {
                num = gf256_mul(num, active[j].share_x);
                den = gf256_mul(den, active[j].share_x ^ active[i].share_x);
            }
        }
        lagrange_at_zero[i] = gf256_mul(num, gf256_inv(den));
    }

    let mut package = vec![0u8; pkg_len];
    for (byte_pos, pkg_byte) in package.iter_mut().enumerate() {
        let mut acc = 0u8;
        for i in 0..k {
            acc ^= gf256_mul(active[i].y_bytes[byte_pos], lagrange_at_zero[i]);
        }
        *pkg_byte = acc;
    }

    let res = aont_decode_with_seed(&package);
    match res {
        Ok((plain, seed_k)) => Ok((plain, package, seed_k)),
        Err(e) => {
            package.zeroize();
            Err(e)
        }
    }
}

fn expand_dual_stream(key: &[u8; 32], len: usize) -> Vec<u8> {
    let mut b3 = blake3::Hasher::new_derive_key("SHADOW-OMEGA-AONT-B3-STREAM-v2");
    b3.update(key);
    let mut b3_reader = b3.finalize_xof();
    b3.reset();
    let mut b3_out = vec![0u8; len];
    b3_reader.fill(&mut b3_out);

    let mut shake = Shake256::default();
    shake.update(b"SHADOW-OMEGA-AONT-SHAKE-STREAM-v2");
    shake.update(key);
    let mut s_reader = shake.finalize_xof();
    let mut s_chunk = [0u8; 256];
    for out_chunk in b3_out.chunks_mut(256) {
        let n = out_chunk.len();
        s_reader.read(&mut s_chunk[..n]);
        for i in 0..n {
            out_chunk[i] ^= s_chunk[i];
        }
    }
    s_chunk.zeroize();
    b3_out
}

fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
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

fn gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) == 1 {
            res = gf256_mul(res, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn unlinkable_3_of_5_aont_survives_poisoned_share0_threshold_and_verifies_plane_tags() {
        let secret = b"Byzantine plane 0 corrupts threshold_k=255 AND plane 3 flips tag!";
        let epoch_key = [0x42u8; 32];
        let mut shares = split_multi_network_blinded(secret, 3, 5, &epoch_key, 99).unwrap();

        // VLN-41: Poison share[0].threshold_k = 255 (previously panicked or DoSed recovery!)
        shares[0].threshold_k = 255;
        // PRT-23: Corrupt share[3].plane_blinded_tag
        shares[3].plane_blinded_tag[0] ^= 0xFF;

        let (recovered, poisoned) =
            combine_verified_subsets_with_tags(&shares, Some(&epoch_key), 99).unwrap();
        assert_eq!(recovered, secret);
        assert!(poisoned.contains(&1)); // share_x = 1 (shares[0])
        assert!(poisoned.contains(&4)); // share_x = 4 (shares[3])
    }
}
