//! Keyed & Domain-Separated Dual-PRF Cryptographic Combiner (`BLAKE3 ⊕ NIST SP 800-185 KMAC256`).
//!
//! ZERO-DEFECT HARDENING (`PRT-35`, `VLN-61`, `CRYPTO-06` FIXED):
//! - Uses **standardized NIST SP 800-185 `KMAC256`** (`tiny-keccak`) paired with `BLAKE3`
//!   (`derive_key` / `keyed_hash`) with strict `u64` length framing on every input and explicit
//!   `Zeroizing` stack buffers.
//! - `dual_prf_combine_parts` performs an independent **Keccak Extract-then-Expand** step: first
//!   extracting a uniform 256-bit secret PRK via `SHA3-256` across all length-framed input parts,
//!   then keying `NIST SP 800-185 KMAC256(key = prk, customization = domain_context)` — ensuring
//!   KMAC256 is ALWAYS keyed by secret entropy (never by a public domain label) and remains 100%
//!   cryptographically independent of the `BLAKE3` branch!
//! - Provides `dual_prf_nested_combine(ctx, k1, k2)` implementing the formal Dual-PRF combiner
//!   `PRF_1(k1, ctx || k2) ⊕ PRF_2(k2, ctx || k1)` (secure if EITHER `k1` OR `k2` is secret AND
//!   if EITHER `BLAKE3` OR `KMAC256` remains a PRF).

use sha3::{Digest, Sha3_256};
use shadow_types::SecretBytes;
use tiny_keccak::{Hasher as _, Kmac};
use zeroize::{Zeroize, Zeroizing};

/// Derive a 32-byte secret key combining `BLAKE3::derive_key` and `NIST SP 800-185 KMAC256`.
pub fn dual_prf_derive_32(domain_context: &str, ikm: &[u8]) -> SecretBytes<32> {
    dual_prf_combine_parts(domain_context, &[ikm])
}

/// Multi-input Dual-PRF combiner binding multiple independent cryptographic secrets & transcript
/// with strict `u64` length framing on BOTH `BLAKE3` and Extract-then-Expand `KMAC256` + stack zeroization.
pub fn dual_prf_combine_parts(domain_context: &str, parts: &[&[u8]]) -> SecretBytes<32> {
    let mut b3 = blake3::Hasher::new_derive_key(domain_context);
    b3.update(&(parts.len() as u64).to_be_bytes());

    // Branch 2 (Pure Keccak): Extract a secret 256-bit PRK from all input parts first so KMAC256's
    // key parameter is ALWAYS secret entropy and `domain_context` occupies KMAC's customization slot!
    let mut sha3_extract = Sha3_256::new();
    sha3_extract.update(b"SHADOW-OMEGA-DUAL-PRF-KMAC-EXTRACT-v4:");
    sha3_extract.update((domain_context.len() as u64).to_be_bytes());
    sha3_extract.update(domain_context.as_bytes());
    sha3_extract.update((parts.len() as u64).to_be_bytes());
    for part in parts {
        let len_be = (part.len() as u64).to_be_bytes();
        b3.update(&len_be);
        b3.update(part);
        sha3_extract.update(len_be);
        sha3_extract.update(part);
    }
    let kmac_prk = Zeroizing::new(<[u8; 32]>::from(sha3_extract.finalize()));

    let mut kmac = Kmac::v256(&*kmac_prk, domain_context.as_bytes());
    kmac.update(b"SHADOW-OMEGA-DUAL-PRF-KMAC256-EXPAND-v4:");
    kmac.update(&(domain_context.len() as u64).to_be_bytes());
    kmac.update(domain_context.as_bytes());
    kmac.update(&(parts.len() as u64).to_be_bytes());

    for part in parts {
        let len_be = (part.len() as u64).to_be_bytes();
        kmac.update(&len_be);
        kmac.update(part);
    }

    let d_b3 = Zeroizing::new(*b3.finalize().as_bytes());
    b3.reset();
    let mut d_kmac = Zeroizing::new([0u8; 32]);
    kmac.finalize(&mut *d_kmac);

    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = d_b3[i] ^ d_kmac[i];
    }
    SecretBytes::from_array(*out)
}

/// True Keyed Dual-PRF MAC (`BLAKE3::new_keyed(key) ⊕ NIST SP 800-185 KMAC256(key, context, parts)`).
pub fn dual_prf_keyed_mac_32(
    key: &SecretBytes<32>,
    domain_context: &str,
    parts: &[&[u8]],
) -> [u8; 32] {
    let mut b3 = blake3::Hasher::new_keyed(key.as_bytes());
    b3.update(b"SHADOW-KEYED-DUAL-PRF-v3:");
    b3.update(&(domain_context.len() as u64).to_be_bytes());
    b3.update(domain_context.as_bytes());
    b3.update(&(parts.len() as u64).to_be_bytes());

    let mut kmac = Kmac::v256(key.as_bytes(), domain_context.as_bytes());
    kmac.update(b"SHADOW-KEYED-DUAL-PRF-v3:");
    kmac.update(&(domain_context.len() as u64).to_be_bytes());
    kmac.update(domain_context.as_bytes());
    kmac.update(&(parts.len() as u64).to_be_bytes());

    for part in parts {
        let len_be = (part.len() as u64).to_be_bytes();
        b3.update(&len_be);
        b3.update(part);
        kmac.update(&len_be);
        kmac.update(part);
    }

    let d_b3 = Zeroizing::new(*b3.finalize().as_bytes());
    b3.reset();
    let mut d_kmac = Zeroizing::new([0u8; 32]);
    kmac.finalize(&mut *d_kmac);

    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = d_b3[i] ^ d_kmac[i];
    }
    out
}

/// Formal Nested Dual-PRF Combiner (`PRF_1(k1, ctx || 0x01 || k2 || info) ⊕ PRF_2(k2, ctx || 0x02 || k1 || info)`):
/// Distinct role separators guarantee non-cancellation even if `k1 == k2` (reflection resilience),
/// while preserving PRF security if AT LEAST ONE of `(k1, k2)` is secret/uniform AND AT LEAST ONE
/// of `(BLAKE3, KMAC256)` is a secure PRF.
pub fn dual_prf_nested_combine(
    domain_context: &str,
    k1: &SecretBytes<32>,
    k2: &SecretBytes<32>,
    info: &[&[u8]],
) -> SecretBytes<32> {
    let mut parts_1 = Vec::with_capacity(info.len() + 2);
    parts_1.push(&[0x01u8][..]);
    parts_1.push(k2.as_bytes().as_slice());
    parts_1.extend_from_slice(info);
    let mut p1 = Zeroizing::new(dual_prf_keyed_mac_32(k1, domain_context, &parts_1));

    let mut parts_2 = Vec::with_capacity(info.len() + 2);
    parts_2.push(&[0x02u8][..]);
    parts_2.push(k1.as_bytes().as_slice());
    parts_2.extend_from_slice(info);
    let mut p2 = Zeroizing::new(dual_prf_keyed_mac_32(k2, domain_context, &parts_2));

    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = p1[i] ^ p2[i];
    }
    p1.zeroize();
    p2.zeroize();
    SecretBytes::from_array(*out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn dual_prf_kmac256_and_nested_combiner_are_deterministic_and_domain_separated() {
        let k1 = dual_prf_derive_32("CTX-A", b"secret");
        let k2 = dual_prf_derive_32("CTX-A", b"secret");
        let k3 = dual_prf_derive_32("CTX-B", b"secret");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);

        let m1 = dual_prf_keyed_mac_32(&k1, "MAC-A", &[b"hello", b"world"]);
        let m2 = dual_prf_keyed_mac_32(&k1, "MAC-A", &[b"hell", b"oworld"]);
        assert_ne!(
            m1, m2,
            "u64 length-framing must prevent concatenation ambiguity"
        );

        let n1 = dual_prf_nested_combine("NEST-A", &k1, &k3, &[b"info"]);
        let n2 = dual_prf_nested_combine("NEST-A", &k1, &k3, &[b"info"]);
        let n3 = dual_prf_nested_combine("NEST-B", &k1, &k3, &[b"info"]);
        assert_eq!(n1, n2);
        assert_ne!(n1, n3);
    }
}
