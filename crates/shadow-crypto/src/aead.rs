//! Constant-time XChaCha20-Poly1305 AEAD and Dual-PRF KDF (`PRT-35` dead `cascade_seal` removed;
//! full 3-family standardized PQ AEAD cascade lives in `triple_aead`).

use crate::dual_prf::dual_prf_derive_32;
use crate::entropy::fill_hybrid_random;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use shadow_types::{SecretBytes, ShadowError};

/// Size of an XChaCha20-Poly1305 extended nonce (192 bits).
pub const XNONCE_LEN: usize = 24;

/// Size of an AES-256-GCM standard nonce (96 bits).
pub const AES_NONCE_LEN: usize = 12;

/// Size of 128-bit AEAD authentication tags (Poly1305, GHASH, Ascon).
pub const TAG_LEN: usize = 16;

/// Derive a 32-byte key from arbitrary secret input material using Dual-PRF (`BLAKE3 ⊕ SHA3-512`).
pub fn kdf_derive_32(domain_context: &str, input_key_material: &[u8]) -> SecretBytes<32> {
    dual_prf_derive_32(domain_context, input_key_material)
}

/// Encrypt plaintext with XChaCha20-Poly1305 using a fresh 192-bit hybrid CSPRNG nonce.
/// Output format: `[24-byte nonce || ciphertext || 16-byte Poly1305 tag]`.
pub fn seal(key: &SecretBytes<32>, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, ShadowError> {
    let mut nonce_bytes = [0u8; XNONCE_LEN];
    fill_hybrid_random(&mut nonce_bytes)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ShadowError::Crypto("XChaCha20-Poly1305 seal failed"))?;

    let mut out = Vec::with_capacity(XNONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt `[24-byte nonce || ciphertext || 16-byte tag]` with XChaCha20-Poly1305.
pub fn open(key: &SecretBytes<32>, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, ShadowError> {
    if sealed.len() < XNONCE_LEN + TAG_LEN {
        return Err(ShadowError::Crypto("ciphertext truncated"));
    }
    let (nonce_bytes, ct) = sealed.split_at(XNONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XNonce::try_from(nonce_bytes)
        .map_err(|_| ShadowError::Crypto("invalid XChaCha20 nonce length"))?;
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map_err(|_| ShadowError::Crypto("XChaCha20-Poly1305 authentication failed"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_tamper_rejection() {
        let key = SecretBytes::<32>::random().expect("rng");
        let aad = b"shadow-v2-header";
        let pt = b"top secret state-resistant payload";

        let sealed = seal(&key, aad, pt).expect("seal");
        let opened = open(&key, aad, &sealed).expect("open");
        assert_eq!(opened, pt);

        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(open(&key, aad, &tampered).is_err());
        assert!(open(&key, b"wrong-aad", &sealed).is_err());
    }
}
