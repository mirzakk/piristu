//! Hybrid Post-Quantum KEM (`X25519 + ML-KEM-1024`, NIST Level 5).
//!
//! ZERO-DEFECT HARDENING (`VLN-60`, `VLN-61`, `PRT-35`, `THT-11`, `THT-24`, `VLN-38` FIXED):
//! - Rejects ALL non-contributory / low-order X25519 points via `was_contributory()` (RFC 7748 §6.1)!
//! - Routes ML-KEM encapsulation & keygen through `HybridCryptoRng` / `hybrid_random_array`!
//! - Combines secrets via length-framed Dual-PRF (`BLAKE3 ⊕ SHA3-512`)!
//! - Zeroizes temporary ML-KEM `dk_arr` / `ss` buffers via `Zeroizing`!
//! - Bounded deserialization prevents varint OOM attacks!

use crate::dual_prf::{dual_prf_combine_parts, dual_prf_derive_32};
use crate::entropy::{fill_hybrid_random, hybrid_random_array};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{SecretBytes, ShadowError};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const HYBRID_KEM_DOMAIN: &str = "SHADOW-v2-HYBRID-KEM-X25519-MLKEM1024";

/// Perform contributory-checked RFC 7748 X25519 Diffie-Hellman (rejects low-order points!).
pub fn contributory_x25519_dh(
    secret: &[u8; 32],
    peer_pk: &[u8; 32],
) -> Result<SecretBytes<32>, ShadowError> {
    let s = X25519StaticSecret::from(*secret);
    let p = X25519PublicKey::from(*peer_pk);
    let shared = s.diffie_hellman(&p);
    if !shared.was_contributory() {
        return Err(ShadowError::Crypto(
            "rejected non-contributory low-order X25519 public key",
        ));
    }
    Ok(SecretBytes::from_array(shared.to_bytes()))
}

/// Public key bundle for `X25519 + ML-KEM-1024` hybrid key encapsulation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub x25519: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub ml_kem_1024: Vec<u8>,
}

impl core::fmt::Debug for HybridKemPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridKemPublicKey")
            .field("x25519_len", &self.x25519.len())
            .field("ml_kem_1024_len", &self.ml_kem_1024.len())
            .finish()
    }
}

/// Serializable secret keypair backup (for encrypted vault storage ONLY, bounded deserialization).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemSecretExport {
    pub x25519_secret: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 4096>")]
    pub ml_kem_secret: Vec<u8>,
    #[zeroize(skip)]
    pub public: HybridKemPublicKey,
}

impl core::fmt::Debug for HybridKemSecretExport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridKemSecretExport")
            .field("public", &self.public)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Secret keypair for `X25519 + ML-KEM-1024` (zeroized automatically on drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemKeypair {
    x25519_secret: [u8; 32],
    ml_kem_secret: Vec<u8>,
    #[zeroize(skip)]
    public: HybridKemPublicKey,
}

impl core::fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("public", &self.public)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Encapsulated hybrid ciphertext transmitted over the mixnet.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    pub x25519_ephemeral_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub ml_kem_1024_ct: Vec<u8>,
}

impl core::fmt::Debug for HybridKemCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridKemCiphertext")
            .field("x25519_ephemeral_len", &self.x25519_ephemeral_pk.len())
            .field("ml_kem_1024_ct_len", &self.ml_kem_1024_ct.len())
            .finish()
    }
}

impl HybridKemKeypair {
    /// Generate a fresh `X25519 + ML-KEM-1024` (NIST Level 5) keypair from hybrid entropy pool.
    pub fn generate() -> Result<Self, ShadowError> {
        let mut x_secret_bytes = [0u8; 32];
        fill_hybrid_random(&mut x_secret_bytes)?;
        let x_static = X25519StaticSecret::from(x_secret_bytes);
        let x_public = X25519PublicKey::from(&x_static).to_bytes();

        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        fill_hybrid_random(&mut *d)?;
        fill_hybrid_random(&mut *z)?;
        let (ek, dk) = ml_kem_1024::KG::keygen_from_seed(*d, *z);
        let ml_pub = ek.into_bytes().to_vec();
        let dk_arr = Zeroizing::new(dk.into_bytes());

        Ok(Self {
            x25519_secret: x_secret_bytes,
            ml_kem_secret: dk_arr.to_vec(),
            public: HybridKemPublicKey {
                x25519: x_public,
                ml_kem_1024: ml_pub,
            },
        })
    }

    /// Deterministic RFC 9420 `DeriveKeyPair(node_secret)` for `TreeKEM` shared ancestor nodes!
    pub fn derive_from_seed(node_secret: &[u8; 32]) -> Self {
        let x_sec = dual_prf_derive_32("SHADOW-TREEKEM-NODE-X25519-v2", node_secret);
        let ml_d = dual_prf_derive_32("SHADOW-TREEKEM-NODE-MLKEM-D-v2", node_secret);
        let ml_z = dual_prf_derive_32("SHADOW-TREEKEM-NODE-MLKEM-Z-v2", node_secret);

        let x_secret_bytes = *x_sec.as_bytes();
        let x_static = X25519StaticSecret::from(x_secret_bytes);
        let x_public = X25519PublicKey::from(&x_static).to_bytes();

        let (ek, dk) = ml_kem_1024::KG::keygen_from_seed(*ml_d.as_bytes(), *ml_z.as_bytes());
        let dk_arr = Zeroizing::new(dk.into_bytes());
        Self {
            x25519_secret: x_secret_bytes,
            ml_kem_secret: dk_arr.to_vec(),
            public: HybridKemPublicKey {
                x25519: x_public,
                ml_kem_1024: ek.into_bytes().to_vec(),
            },
        }
    }

    pub fn export_for_vault(&self) -> HybridKemSecretExport {
        HybridKemSecretExport {
            x25519_secret: self.x25519_secret,
            ml_kem_secret: self.ml_kem_secret.clone(),
            public: self.public.clone(),
        }
    }

    pub fn from_vault_export(export: HybridKemSecretExport) -> Self {
        Self {
            x25519_secret: export.x25519_secret,
            ml_kem_secret: export.ml_kem_secret.clone(),
            public: export.public.clone(),
        }
    }

    /// Validated vault restoration checking X25519 public/secret consistency & ML-KEM-1024 key lengths.
    pub fn try_from_vault_export(export: HybridKemSecretExport) -> Result<Self, ShadowError> {
        let derived_x_pk =
            X25519PublicKey::from(&X25519StaticSecret::from(export.x25519_secret)).to_bytes();
        if derived_x_pk != export.public.x25519 {
            return Err(ShadowError::Crypto(
                "HybridKem X25519 secret/public mismatch in vault export",
            ));
        }
        if export.ml_kem_secret.len() != ml_kem_1024::DK_LEN
            || export.public.ml_kem_1024.len() != ml_kem_1024::EK_LEN
        {
            return Err(ShadowError::Crypto(
                "HybridKem ML-KEM-1024 length mismatch in vault export",
            ));
        }
        Ok(Self::from_vault_export(export))
    }

    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public
    }

    pub fn x25519_dh(&self, peer_x25519_pk: &[u8; 32]) -> Result<SecretBytes<32>, ShadowError> {
        contributory_x25519_dh(&self.x25519_secret, peer_x25519_pk)
    }

    /// Decapsulate ONLY the ML-KEM-1024 ciphertext (used by SPQR chunked PQ ratchet).
    pub fn decapsulate_ml_kem_only(
        &self,
        ml_ct_bytes: &[u8],
    ) -> Result<SecretBytes<32>, ShadowError> {
        let dk_arr: Zeroizing<[u8; ml_kem_1024::DK_LEN]> =
            Zeroizing::new(self.ml_kem_secret.as_slice().try_into().map_err(|_| {
                ShadowError::Crypto("invalid ML-KEM-1024 decapsulation key length")
            })?);
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr)
            .map_err(|_| ShadowError::Crypto("invalid ML-KEM-1024 decapsulation key"))?;
        let ct_arr: [u8; ml_kem_1024::CT_LEN] = ml_ct_bytes
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid ML-KEM-1024 ciphertext length"))?;
        let ml_ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| ShadowError::Crypto("invalid ML-KEM-1024 ciphertext"))?;
        let ss = Zeroizing::new(
            dk.try_decaps(&ml_ct)
                .map_err(|_| ShadowError::Crypto("ML-KEM-1024 decapsulation failed"))?
                .into_bytes(),
        );
        Ok(SecretBytes::from_array(*ss))
    }

    /// Decapsulate both classical X25519 (contributory-checked) and post-quantum ML-KEM-1024
    /// and combine them via length-framed Dual-PRF (`BLAKE3 ⊕ SHA3-512`).
    pub fn decapsulate(&self, ct: &HybridKemCiphertext) -> Result<SecretBytes<32>, ShadowError> {
        let ss_x25519 = self.x25519_dh(&ct.x25519_ephemeral_pk)?;
        let ss_mlkem = self.decapsulate_ml_kem_only(&ct.ml_kem_1024_ct)?;
        let combined = combine_hybrid_secret(
            ss_x25519.as_bytes(),
            ss_mlkem.as_bytes(),
            &self.public,
            &ct.x25519_ephemeral_pk,
            &ct.ml_kem_1024_ct,
        );
        Ok(combined)
    }
}

/// Encapsulate ONLY an ML-KEM-1024 shared secret driven strictly by hybrid entropy (`THT-24`).
pub fn encapsulate_ml_kem_only(
    ml_ek_bytes: &[u8],
) -> Result<(Vec<u8>, SecretBytes<32>), ShadowError> {
    let ek_arr: [u8; ml_kem_1024::EK_LEN] = ml_ek_bytes
        .try_into()
        .map_err(|_| ShadowError::Crypto("invalid ML-KEM-1024 public key length"))?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|_| ShadowError::Crypto("invalid ML-KEM-1024 public key"))?;
    let seed = Zeroizing::new(hybrid_random_array::<32>()?);
    let (ss, ct) = ek.encaps_from_seed(&seed);
    let ss_arr = Zeroizing::new(ss.into_bytes());
    Ok((ct.into_bytes().to_vec(), SecretBytes::from_array(*ss_arr)))
}

/// Encapsulate a fresh hybrid shared secret to a recipient's `HybridKemPublicKey`.
pub fn encapsulate(
    peer_pk: &HybridKemPublicKey,
) -> Result<(HybridKemCiphertext, SecretBytes<32>), ShadowError> {
    let eph_bytes = Zeroizing::new(hybrid_random_array::<32>()?);
    let eph_secret = X25519StaticSecret::from(*eph_bytes);
    let eph_pk = X25519PublicKey::from(&eph_secret).to_bytes();
    let ss_x25519 = contributory_x25519_dh(&eph_bytes, &peer_pk.x25519)?;

    let (ml_ct, ss_mlkem) = encapsulate_ml_kem_only(&peer_pk.ml_kem_1024)?;
    let combined = combine_hybrid_secret(
        ss_x25519.as_bytes(),
        ss_mlkem.as_bytes(),
        peer_pk,
        &eph_pk,
        &ml_ct,
    );

    Ok((
        HybridKemCiphertext {
            x25519_ephemeral_pk: eph_pk,
            ml_kem_1024_ct: ml_ct,
        },
        combined,
    ))
}

fn combine_hybrid_secret(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    peer_pk: &HybridKemPublicKey,
    eph_pk: &[u8; 32],
    ml_ct: &[u8],
) -> SecretBytes<32> {
    dual_prf_combine_parts(
        HYBRID_KEM_DOMAIN,
        &[
            ss_x25519,
            ss_mlkem,
            &peer_pk.x25519,
            &peer_pk.ml_kem_1024,
            eph_pk,
            ml_ct,
        ],
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_x25519_mlkem1024_roundtrip_and_rejects_low_order_point() {
        let bob = HybridKemKeypair::generate().expect("keygen");
        let (ct, alice_ss) = encapsulate(bob.public_key()).expect("encaps");
        let bob_ss = bob.decapsulate(&ct).expect("decaps");
        assert_eq!(alice_ss, bob_ss);

        // RFC 7748 low-order all-zero point MUST be rejected!
        let mut bad_pk = bob.public_key().clone();
        bad_pk.x25519 = [0u8; 32];
        assert!(encapsulate(&bad_pk).is_err());
    }
}
