//! Standardized 3-Family Key-Committing Quantum-Resistant AEAD Cascade (`VLN-39`, `PRT-22`, `CRYPTO-05` FIXED):
//! `XChaCha20-Poly1305` (256-bit ARX) -> `Subkeyed AES-256-GCM` (256-bit SPN, 192-bit salt) ->
//! `NIST SP 800-232 Ascon-AEAD128` (128-bit Audited Sponge Permutation) + `256-bit Key-Committing Dual-PRF MAC`.
//!
//! Honest Cipher Strength Accounting (`CRYPTO-05`):
//! - Layer 1 (`XChaCha20-Poly1305`): 256-bit key, 192-bit nonce, 128-bit Poly1305 tag.
//! - Layer 2 (`Subkeyed AES-256-GCM`): 256-bit unique per-message subkey derived from 192-bit salt + 96-bit nonce.
//! - Layer 3 (`NIST SP 800-232 Ascon-AEAD128`): 128-bit per-message subkey derived from 256-bit `k_ascon` + 128-bit nonce.
//! - Layer 4 (`256-bit Key-Committing Dual-PRF MAC`): `BLAKE3-keyed ⊕ NIST SP 800-185 KMAC256` (full 128-bit PQ Grover security).
//! - All intermediate key & plaintext buffers are wrapped in `Zeroizing`.

use crate::aead::{TAG_LEN, XNONCE_LEN, open, seal};
use crate::dual_prf::{dual_prf_combine_parts, dual_prf_keyed_mac_32};
use crate::entropy::fill_hybrid_random;
use aes_gcm::{
    Aes256Gcm, Nonce as AesNonce,
    aead::{Aead as AesAead, KeyInit as AesKeyInit, Payload as AesPayload},
};
use ascon_aead::{AsconAead128, AsconAead128Key, AsconAead128Nonce, aead::Payload as AsconPayload};
use shadow_types::{SecretBytes, ShadowError};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Extended 192-bit per-message salt used to derive a unique AES-256-GCM subkey + 96-bit nonce.
pub const AES_EXT_SALT_LEN: usize = 24;
/// Standard NIST SP 800-232 Ascon-AEAD128 nonce length (128 bits).
pub const ASCON_NONCE_LEN: usize = 16;
/// Outer 256-bit key-committing Grover-resistant Dual-PRF authentication tag length.
pub const COMMIT_MAC_LEN: usize = 32;

/// Total byte overhead of `triple_cascade_seal`:
/// - Layer 1 (`XChaCha20-Poly1305`): 24B nonce + 16B tag = 40 B
/// - Layer 2 (`Subkeyed AES-256-GCM`): 24B ext-salt + 16B tag = 40 B
/// - Layer 3 (`NIST SP 800-232 Ascon-AEAD128`): 16B nonce + 16B tag = 32 B
/// - Outer Key-Committing Dual-PRF MAC: 32 B
///
/// Total = 144 bytes.
pub const TRIPLE_CASCADE_OVERHEAD: usize = (XNONCE_LEN + TAG_LEN)
    + (AES_EXT_SALT_LEN + TAG_LEN)
    + (ASCON_NONCE_LEN + TAG_LEN)
    + COMMIT_MAC_LEN;

struct CascadeKeys {
    k_xchacha: SecretBytes<32>,
    k_aes_master: SecretBytes<32>,
    k_ascon: SecretBytes<32>,
    k_commit_mac: SecretBytes<32>,
}

fn derive_cascade_keys(master_key: &SecretBytes<32>, tweak: &[u8]) -> CascadeKeys {
    let k_xchacha = dual_prf_combine_parts(
        "SHADOW-OMEGA-TRIPLE-v3-L1-XCHACHA20",
        &[master_key.as_bytes(), tweak],
    );
    let k_aes_master = dual_prf_combine_parts(
        "SHADOW-OMEGA-TRIPLE-v3-L2-AES256GCM",
        &[master_key.as_bytes(), tweak],
    );
    let k_ascon = dual_prf_combine_parts(
        "SHADOW-OMEGA-TRIPLE-v3-L3-ASCON-SP800-232",
        &[master_key.as_bytes(), tweak],
    );
    let k_commit_mac = dual_prf_combine_parts(
        "SHADOW-OMEGA-TRIPLE-v3-L4-COMMIT-MAC256",
        &[
            master_key.as_bytes(),
            tweak,
            k_xchacha.as_bytes(),
            k_aes_master.as_bytes(),
            k_ascon.as_bytes(),
        ],
    );
    CascadeKeys {
        k_xchacha,
        k_aes_master,
        k_ascon,
        k_commit_mac,
    }
}

fn derive_aes_subkey_and_nonce(
    k_aes_master: &SecretBytes<32>,
    ext_salt: &[u8; AES_EXT_SALT_LEN],
) -> (SecretBytes<32>, [u8; 12]) {
    let subkey = dual_prf_combine_parts(
        "SHADOW-AES256GCM-SUBKEY-192B-v3",
        &[k_aes_master.as_bytes(), ext_salt],
    );
    let nonce_mat = dual_prf_combine_parts(
        "SHADOW-AES256GCM-NONCE-192B-v3",
        &[k_aes_master.as_bytes(), ext_salt],
    );
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_mat.as_bytes()[..12]);
    (subkey, nonce)
}

/// Seal `plaintext` through 3 audited cipher families + 256-bit Key-Committing Dual-PRF MAC:
/// `XChaCha20-Poly1305` (ARX) -> `Subkeyed AES-256-GCM` (SPN) -> `Ascon-AEAD128` (NIST SP 800-232 Sponge) -> `256b Keyed Dual-PRF MAC`.
pub fn triple_cascade_seal(
    master_key: &SecretBytes<32>,
    tweak: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, ShadowError> {
    let keys = derive_cascade_keys(master_key, tweak);

    // Layer 1: XChaCha20-Poly1305 (256-bit ARX, 192-bit nonce)
    let c1 = Zeroizing::new(seal(&keys.k_xchacha, aad, plaintext)?);

    // Layer 2: Subkeyed AES-256-GCM (192-bit salt -> unique per-message 256-bit AES key + 96-bit nonce)
    let mut aes_salt = [0u8; AES_EXT_SALT_LEN];
    fill_hybrid_random(&mut aes_salt)?;
    let (aes_subkey, aes_nonce) = derive_aes_subkey_and_nonce(&keys.k_aes_master, &aes_salt);
    let aes = Aes256Gcm::new(aes_subkey.as_bytes().into());
    let aes_ct = Zeroizing::new(
        aes.encrypt(&AesNonce::from(aes_nonce), AesPayload { msg: &c1, aad })
            .map_err(|_| ShadowError::Crypto("AES-256-GCM middle cascade seal failed"))?,
    );

    let mut c2 = Zeroizing::new(Vec::with_capacity(AES_EXT_SALT_LEN + aes_ct.len()));
    c2.extend_from_slice(&aes_salt);
    c2.extend_from_slice(&aes_ct);

    // Layer 3: NIST SP 800-232 Ascon-AEAD128 (audited sponge permutation, 128-bit key derived + 128-bit nonce)
    let mut ascon_nonce_bytes = [0u8; ASCON_NONCE_LEN];
    fill_hybrid_random(&mut ascon_nonce_bytes)?;
    let ascon_subkey = dual_prf_combine_parts(
        "SHADOW-ASCON128-SUBKEY-v3",
        &[keys.k_ascon.as_bytes(), &ascon_nonce_bytes],
    );
    let ascon_key_raw = Zeroizing::new({
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&ascon_subkey.as_bytes()[..16]);
        arr
    });
    let ascon_key = AsconAead128Key::try_from(ascon_key_raw.as_slice())
        .map_err(|_| ShadowError::Crypto("invalid Ascon-AEAD128 key"))?;
    let ascon = AsconAead128::new(&ascon_key);
    let ascon_nonce = AsconAead128Nonce::from(ascon_nonce_bytes);
    let ascon_ct = ascon
        .encrypt(&ascon_nonce, AsconPayload { msg: &c2, aad })
        .map_err(|_| ShadowError::Crypto("Ascon-AEAD128 outer cascade seal failed"))?;

    let mut body = Vec::with_capacity(ASCON_NONCE_LEN + ascon_ct.len() + COMMIT_MAC_LEN);
    body.extend_from_slice(&ascon_nonce_bytes);
    body.extend_from_slice(&ascon_ct);

    // Layer 4: Outer 256-bit Key-Committing Dual-PRF MAC (BLAKE3-keyed XOR KMAC-SHA3-512)
    let mac = dual_prf_keyed_mac_32(
        &keys.k_commit_mac,
        "SHADOW-TRIPLE-CASCADE-COMMIT-TAG-v3",
        &[tweak, aad, &body],
    );
    body.extend_from_slice(&mac);
    Ok(body)
}

/// Open a Standardized 3-Family Key-Committing AEAD Cascade, verifying the 256-bit outer
/// key-committing MAC FIRST in constant time before peeling Ascon -> AES-256-GCM -> XChaCha20!
pub fn triple_cascade_open(
    master_key: &SecretBytes<32>,
    tweak: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, ShadowError> {
    if sealed.len() < TRIPLE_CASCADE_OVERHEAD {
        return Err(ShadowError::Crypto("triple cascade ciphertext truncated"));
    }
    let keys = derive_cascade_keys(master_key, tweak);

    let mac_offset = sealed.len() - COMMIT_MAC_LEN;
    let body = &sealed[..mac_offset];
    let claimed_mac = &sealed[mac_offset..];

    // Step 1: Verify 256-bit Key-Committing Dual-PRF MAC in constant time!
    let expected_mac = dual_prf_keyed_mac_32(
        &keys.k_commit_mac,
        "SHADOW-TRIPLE-CASCADE-COMMIT-TAG-v3",
        &[tweak, aad, body],
    );
    if !bool::from(expected_mac.ct_eq(claimed_mac)) {
        return Err(ShadowError::Crypto(
            "triple cascade key-committing MAC failed",
        ));
    }

    // Step 2: Peel Layer 3 (NIST SP 800-232 Ascon-AEAD128)
    let (ascon_nonce_slice, ascon_ct) = body.split_at(ASCON_NONCE_LEN);
    let ascon_nonce_bytes: [u8; ASCON_NONCE_LEN] = ascon_nonce_slice
        .try_into()
        .map_err(|_| ShadowError::Crypto("invalid Ascon nonce"))?;
    let ascon_subkey = dual_prf_combine_parts(
        "SHADOW-ASCON128-SUBKEY-v3",
        &[keys.k_ascon.as_bytes(), &ascon_nonce_bytes],
    );
    let ascon_key_raw = Zeroizing::new({
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&ascon_subkey.as_bytes()[..16]);
        arr
    });
    let ascon_key = AsconAead128Key::try_from(ascon_key_raw.as_slice())
        .map_err(|_| ShadowError::Crypto("invalid Ascon-AEAD128 key"))?;
    let ascon = AsconAead128::new(&ascon_key);
    let c2 = Zeroizing::new(
        ascon
            .decrypt(
                &AsconAead128Nonce::from(ascon_nonce_bytes),
                AsconPayload { msg: ascon_ct, aad },
            )
            .map_err(|_| ShadowError::Crypto("Ascon-AEAD128 outer auth failed"))?,
    );

    if c2.len() < AES_EXT_SALT_LEN + TAG_LEN + XNONCE_LEN + TAG_LEN {
        return Err(ShadowError::Crypto("middle cascade layer truncated"));
    }

    // Step 3: Peel Layer 2 (Subkeyed AES-256-GCM)
    let (aes_salt_slice, aes_ct) = c2.split_at(AES_EXT_SALT_LEN);
    let aes_salt: [u8; AES_EXT_SALT_LEN] = aes_salt_slice
        .try_into()
        .map_err(|_| ShadowError::Crypto("invalid AES ext salt"))?;
    let (aes_subkey, aes_nonce) = derive_aes_subkey_and_nonce(&keys.k_aes_master, &aes_salt);
    let aes = Aes256Gcm::new(aes_subkey.as_bytes().into());
    let c1 = Zeroizing::new(
        aes.decrypt(&AesNonce::from(aes_nonce), AesPayload { msg: aes_ct, aad })
            .map_err(|_| ShadowError::Crypto("AES-256-GCM middle auth failed"))?,
    );

    // Step 4: Peel Layer 1 (XChaCha20-Poly1305)
    open(&keys.k_xchacha, aad, &c1)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn triple_standardized_pq_cipher_cascade_roundtrip_and_tamper_rejection() {
        let key = SecretBytes::<32>::random().unwrap();
        let msg = b"unbreakable XChaCha20 + Subkeyed-AES256GCM + NIST-Ascon128 + 256b CommitMAC";
        let ct = triple_cascade_seal(&key, b"tweak-1", b"aad-omega", msg).unwrap();
        assert_eq!(ct.len(), msg.len() + TRIPLE_CASCADE_OVERHEAD);

        let pt = triple_cascade_open(&key, b"tweak-1", b"aad-omega", &ct).unwrap();
        assert_eq!(pt, msg);

        let mut bad = ct.clone();
        bad[20] ^= 0x80;
        assert!(triple_cascade_open(&key, b"tweak-1", b"aad-omega", &bad).is_err());
        assert!(triple_cascade_open(&key, b"tweak-1", b"wrong-aad", &ct).is_err());
        assert!(triple_cascade_open(&key, b"wrong-tweak", b"aad-omega", &ct).is_err());
    }
}
