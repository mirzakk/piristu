//! Dual Post-Quantum Signatures:
//! 1. **Stateless Hash-Based Root/Long-Term Signatures:** `Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f`
//!    (`DualSigningKeypair` — used for Root Identity, Prekey Bundles, TUF, Directory, Remote Kill-Pill).
//! 2. **Compact Post-Quantum Lattice Signatures:** `Ed25519 + NIST FIPS 204 ML-DSA-87`
//!    (`HybridPqSigningKeypair` — ~4.6 KB compact PQ signature for PQXDH init binding, PQ-MLS commits,
//!    LeaveProposals, Welcomes, and Group PTT; reduces 13-cell SLH-DSA overhead down to 2 cells!).
//!
//! ZERO-DEFECT HARDENING (`PRT-35`, `THT-24`, `VLN-60`, `VLN-61`, `VLN-38` FIXED):
//! - Domain separation applied strictly to BOTH classical and PQ components!
//! - All keygen and hedged signing route through ratcheting `HybridCryptoRng`!
//! - Strict Ed25519 verification (`verify_strict`) combined branchlessly (`&`) with PQ verification!
//! - Temporary secret key arrays wrapped in `Zeroizing` + bounded deserialization!

use crate::entropy::{HybridCryptoRng, fill_hybrid_random};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{
    KeyGen as MlDsaKeyGen, SerDes as MlDsaSerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier,
};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{KeyGen as _, SerDes, Signer as SlhSigner, Verifier as SlhVerifier};
use serde::{Deserialize, Serialize};
use shadow_types::ShadowError;
use shadow_types::bounded_serde::deserialize_bytes_max;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DUAL_SIG_CONTEXT: &[u8] = b"SHADOW-OMEGA-DUAL-SIG-v2";
const HYBRID_MLDSA_CONTEXT: &[u8] = b"SHADOW-OMEGA-MLDSA87-SIG-v3";

/// Public verification bundle holding both `Ed25519` and `FIPS 205 SLH-DSA-SHAKE-256f` public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualVerifyingKey {
    pub ed25519_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 128>")]
    pub slh_dsa_pk: Vec<u8>,
}

/// Dual signature requiring BOTH `Ed25519` AND `SLH-DSA-SHAKE-256f` verification to pass!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualSignature {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub ed25519_sig: Vec<u8>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 65536>")]
    pub slh_dsa_sig: Vec<u8>,
}

/// Secret signing keypair (`Ed25519 + FIPS 205 SLH-DSA-SHAKE-256f`, `ZeroizeOnDrop`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DualSigningKeypair {
    ed_seed: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 256>")]
    slh_sk_bytes: Vec<u8>,
    #[zeroize(skip)]
    pub public: DualVerifyingKey,
}

impl core::fmt::Debug for DualSigningKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DualSigningKeypair")
            .field("ed25519_pk", &self.public.ed25519_pk)
            .field("slh_dsa_pk_len", &self.public.slh_dsa_pk.len())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

fn domain_prefixed_ed_message(ctx: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ctx.len() + 8 + message.len());
    out.extend_from_slice(ctx);
    out.extend_from_slice(&(message.len() as u64).to_be_bytes());
    out.extend_from_slice(message);
    out
}

impl DualSigningKeypair {
    /// Generate a fresh `Ed25519 + SLH-DSA-SHAKE-256f` (NIST Category 5) dual signing keypair.
    pub fn generate() -> Result<Self, ShadowError> {
        let mut ed_seed = [0u8; 32];
        fill_hybrid_random(&mut ed_seed)?;
        Self::generate_from_ed_seed(ed_seed)
    }

    /// Generate a `DualSigningKeypair` bound to an existing conversation `Ed25519` seed.
    pub fn generate_from_ed_seed(ed_seed: [u8; 32]) -> Result<Self, ShadowError> {
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed25519_pk = ed_sk.verifying_key().to_bytes();

        let mut rng = HybridCryptoRng;
        let (slh_pk, slh_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng)
            .map_err(|_| ShadowError::Crypto("SLH-DSA-SHAKE-256f keygen failed"))?;
        let slh_sk_arr = Zeroizing::new(slh_sk.into_bytes());

        Ok(Self {
            ed_seed,
            slh_sk_bytes: slh_sk_arr.to_vec(),
            public: DualVerifyingKey {
                ed25519_pk,
                slh_dsa_pk: slh_pk.into_bytes().to_vec(),
            },
        })
    }

    /// Sign `message` with BOTH domain-separated `Ed25519` AND `FIPS 205 SLH-DSA-SHAKE-256f`.
    pub fn sign(&self, message: &[u8]) -> Result<DualSignature, ShadowError> {
        let ed_sk = SigningKey::from_bytes(&self.ed_seed);
        let ed_msg = domain_prefixed_ed_message(DUAL_SIG_CONTEXT, message);
        let ed_sig = ed_sk.sign(&ed_msg).to_bytes().to_vec();

        let sk_arr: Zeroizing<[u8; slh_dsa_shake_256f::SK_LEN]> = Zeroizing::new(
            self.slh_sk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| ShadowError::Crypto("invalid SLH-DSA secret key length"))?,
        );
        let slh_sk = slh_dsa_shake_256f::PrivateKey::try_from_bytes(*sk_arr)
            .map_err(|_| ShadowError::Crypto("invalid SLH-DSA secret key"))?;
        let mut rng = HybridCryptoRng;
        let slh_sig = slh_sk
            .try_sign_with_rng(&mut rng, message, DUAL_SIG_CONTEXT, true)
            .map_err(|_| ShadowError::Crypto("SLH-DSA signing failed"))?;

        Ok(DualSignature {
            ed25519_sig: ed_sig,
            slh_dsa_sig: slh_sig.to_vec(),
        })
    }
}

impl DualVerifyingKey {
    /// Compute a 32-byte pinning digest committing to BOTH Ed25519 and SLH-DSA public keys.
    pub fn digest(&self) -> [u8; 32] {
        *crate::dual_prf::dual_prf_combine_parts(
            "SHADOW-DUAL-VK-DIGEST-v2",
            &[&self.ed25519_pk, &self.slh_dsa_pk],
        )
        .as_bytes()
    }

    /// Strictly verify BOTH domain-separated `Ed25519` AND `FIPS 205 SLH-DSA-SHAKE-256f`
    /// combining both verification outcomes without short-circuiting.
    pub fn verify(&self, message: &[u8], sig: &DualSignature) -> Result<(), ShadowError> {
        let ed_vk = VerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|_| ShadowError::Crypto("invalid Ed25519 public key"))?;
        let ed_sig_arr: [u8; 64] = sig
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid Ed25519 signature length"))?;
        let ed_msg = domain_prefixed_ed_message(DUAL_SIG_CONTEXT, message);
        let ed_ok = u8::from(
            ed_vk
                .verify_strict(&ed_msg, &EdSignature::from_bytes(&ed_sig_arr))
                .is_ok(),
        );

        let pk_arr: [u8; slh_dsa_shake_256f::PK_LEN] = self
            .slh_dsa_pk
            .as_slice()
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid SLH-DSA public key length"))?;
        let slh_pk = slh_dsa_shake_256f::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| ShadowError::Crypto("invalid SLH-DSA public key"))?;
        let slh_sig_arr: [u8; slh_dsa_shake_256f::SIG_LEN] = sig
            .slh_dsa_sig
            .as_slice()
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid SLH-DSA signature length"))?;
        let slh_ok = u8::from(slh_pk.verify(message, &slh_sig_arr, DUAL_SIG_CONTEXT));

        if (ed_ok & slh_ok) == 1 {
            Ok(())
        } else {
            Err(ShadowError::Crypto(
                "Ed25519 + SLH-DSA-SHAKE-256f dual verification failed",
            ))
        }
    }
}

// =========================================================================
// Compact Post-Quantum Hybrid Signatures (`Ed25519 + NIST FIPS 204 ML-DSA-87`)
// =========================================================================

/// Public verification bundle holding `Ed25519` + compact `NIST FIPS 204 ML-DSA-87` (`2,592 B` PK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPqVerifyingKey {
    pub ed25519_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 4096>")]
    pub ml_dsa_pk: Vec<u8>,
}

/// Compact Post-Quantum Hybrid Signature (`64 B Ed25519 + 4,627 B ML-DSA-87`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPqSignature {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub ed25519_sig: Vec<u8>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 8192>")]
    pub ml_dsa_sig: Vec<u8>,
}

/// Compact Post-Quantum Hybrid Signing Keypair (`Ed25519 + ML-DSA-87`, `ZeroizeOnDrop`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridPqSigningKeypair {
    ed_seed: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 8192>")]
    ml_dsa_sk_bytes: Vec<u8>,
    #[zeroize(skip)]
    pub public: HybridPqVerifyingKey,
}

impl core::fmt::Debug for HybridPqSigningKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HybridPqSigningKeypair")
            .field("ed25519_pk", &self.public.ed25519_pk)
            .field("ml_dsa_pk_len", &self.public.ml_dsa_pk.len())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

impl HybridPqSigningKeypair {
    /// Generate a fresh `Ed25519 + FIPS 204 ML-DSA-87` (NIST Category 5) compact PQ signing keypair.
    pub fn generate() -> Result<Self, ShadowError> {
        let mut ed_seed = [0u8; 32];
        fill_hybrid_random(&mut ed_seed)?;
        Self::generate_from_ed_seed(ed_seed)
    }

    /// Generate a `HybridPqSigningKeypair` bound to an existing `Ed25519` seed.
    pub fn generate_from_ed_seed(ed_seed: [u8; 32]) -> Result<Self, ShadowError> {
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed25519_pk = ed_sk.verifying_key().to_bytes();

        let mut rng = HybridCryptoRng;
        let (ml_pk, ml_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut rng)
            .map_err(|_| ShadowError::Crypto("ML-DSA-87 keygen failed"))?;
        let ml_sk_arr = Zeroizing::new(ml_sk.into_bytes());

        Ok(Self {
            ed_seed,
            ml_dsa_sk_bytes: ml_sk_arr.to_vec(),
            public: HybridPqVerifyingKey {
                ed25519_pk,
                ml_dsa_pk: ml_pk.into_bytes().to_vec(),
            },
        })
    }

    /// Sign `message` with BOTH domain-separated `Ed25519` AND `FIPS 204 ML-DSA-87`.
    pub fn sign(&self, message: &[u8]) -> Result<HybridPqSignature, ShadowError> {
        let ed_sk = SigningKey::from_bytes(&self.ed_seed);
        let ed_msg = domain_prefixed_ed_message(HYBRID_MLDSA_CONTEXT, message);
        let ed_sig = ed_sk.sign(&ed_msg).to_bytes().to_vec();

        let sk_arr: Zeroizing<[u8; ml_dsa_87::SK_LEN]> = Zeroizing::new(
            self.ml_dsa_sk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| ShadowError::Crypto("invalid ML-DSA-87 secret key length"))?,
        );
        let ml_sk = ml_dsa_87::PrivateKey::try_from_bytes(*sk_arr)
            .map_err(|_| ShadowError::Crypto("invalid ML-DSA-87 secret key"))?;
        let mut rng = HybridCryptoRng;
        let ml_sig = ml_sk
            .try_sign_with_rng(&mut rng, message, HYBRID_MLDSA_CONTEXT)
            .map_err(|_| ShadowError::Crypto("ML-DSA-87 signing failed"))?;

        Ok(HybridPqSignature {
            ed25519_sig: ed_sig,
            ml_dsa_sig: ml_sig.to_vec(),
        })
    }
}

impl HybridPqVerifyingKey {
    /// Compute a 32-byte pinning digest committing to BOTH Ed25519 and ML-DSA-87 public keys.
    pub fn digest(&self) -> [u8; 32] {
        *crate::dual_prf::dual_prf_combine_parts(
            "SHADOW-HYBRID-MLDSA-VK-DIGEST-v3",
            &[&self.ed25519_pk, &self.ml_dsa_pk],
        )
        .as_bytes()
    }

    /// Verify BOTH `Ed25519` (`verify_strict`) AND `FIPS 204 ML-DSA-87` without short-circuiting.
    pub fn verify(&self, message: &[u8], sig: &HybridPqSignature) -> Result<(), ShadowError> {
        let ed_vk = VerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|_| ShadowError::Crypto("invalid Ed25519 public key"))?;
        let ed_sig_arr: [u8; 64] = sig
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid Ed25519 signature length"))?;
        let ed_msg = domain_prefixed_ed_message(HYBRID_MLDSA_CONTEXT, message);
        let ed_ok = u8::from(
            ed_vk
                .verify_strict(&ed_msg, &EdSignature::from_bytes(&ed_sig_arr))
                .is_ok(),
        );

        let pk_arr: [u8; ml_dsa_87::PK_LEN] = self
            .ml_dsa_pk
            .as_slice()
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid ML-DSA-87 public key length"))?;
        let ml_pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| ShadowError::Crypto("invalid ML-DSA-87 public key"))?;
        let ml_sig_arr: [u8; ml_dsa_87::SIG_LEN] = sig
            .ml_dsa_sig
            .as_slice()
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid ML-DSA-87 signature length"))?;
        let ml_ok = u8::from(ml_pk.verify(message, &ml_sig_arr, HYBRID_MLDSA_CONTEXT));

        if (ed_ok & ml_ok) == 1 {
            Ok(())
        } else {
            Err(ShadowError::Crypto(
                "Ed25519 + ML-DSA-87 hybrid verification failed",
            ))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn dual_ed25519_plus_fips205_slh_dsa_sign_and_verify() {
        let signer = DualSigningKeypair::generate().unwrap();
        let msg = b"authenticate prekey bundle against infinite algebraic quantum advances";
        let sig = signer.sign(msg).unwrap();
        assert!(signer.public.verify(msg, &sig).is_ok());

        let mut bad_slh = sig.clone();
        bad_slh.slh_dsa_sig[10] ^= 0x01;
        assert!(signer.public.verify(msg, &bad_slh).is_err());

        let mut bad_ed = sig;
        bad_ed.ed25519_sig[0] ^= 0x01;
        assert!(signer.public.verify(msg, &bad_ed).is_err());
    }

    #[test]
    fn compact_ed25519_plus_fips204_ml_dsa_87_sign_and_verify() {
        let signer = HybridPqSigningKeypair::generate().unwrap();
        let msg = b"compact FIPS 204 ML-DSA-87 PQ-MLS group commit";
        let sig = signer.sign(msg).unwrap();
        assert_eq!(sig.ml_dsa_sig.len(), ml_dsa_87::SIG_LEN);
        assert!(signer.public.verify(msg, &sig).is_ok());

        let mut bad_ml = sig.clone();
        bad_ml.ml_dsa_sig[0] ^= 0xFF;
        assert!(signer.public.verify(msg, &bad_ml).is_err());

        let mut bad_ed = sig;
        bad_ed.ed25519_sig[0] ^= 0xFF;
        assert!(signer.public.verify(msg, &bad_ed).is_err());
    }
}
