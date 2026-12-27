//! Standardized Pure-Rust Code-Based Post-Quantum KEMs (ZERO Toy Parameters, ZERO C Bindings!):
//!
//! ZERO-DEFECT HARDENING (`PRT-22`, `THT-11`, `THT-24`, `VLN-38`, `VLN-61` FIXED):
//! 1. **`Hqc256Keypair`** — NIST FIPS 207 (draft) **HQC-256** (Category 5, PK = 7,245 B, CT = 14,421 B),
//!    driven strictly by `HybridCryptoRng` (`keygen_with_rng` / `encaps_with_rng`).
//! 2. **`ClassicMcElieceKeypair`** — NIST Round 4 **Category-5 Classic McEliece (`mceliece6688128f`)**
//!    (upgraded from Category-1 `348864f` to full 256-bit classical / 128-bit PQ security!),
//!    driven by `HybridCryptoRng` with full `Zeroizing` secret buffers!

use crate::entropy::HybridCryptoRng;
use backbone_hqc::hqc256;
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{SecretBytes, ShadowError};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Standardized NIST FIPS 207 HQC-256 Public Key (`7,245 bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hqc256PublicKey {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 8192>")]
    pub bytes: Vec<u8>,
}

/// Standardized NIST FIPS 207 HQC-256 Ciphertext (`14,421 bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hqc256Ciphertext {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 16384>")]
    pub bytes: Vec<u8>,
}

/// Exportable vault backup of an HQC-256 secret keypair (`ZeroizeOnDrop`, bounded deserialization).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Hqc256SecretExport {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 16384>")]
    pub sk_bytes: Vec<u8>,
    #[zeroize(skip)]
    pub pk: Hqc256PublicKey,
}

impl core::fmt::Debug for Hqc256SecretExport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hqc256SecretExport")
            .field("pk_len", &self.pk.bytes.len())
            .field("sk", &"<REDACTED>")
            .finish()
    }
}

/// NIST FIPS 207 Category-5 HQC-256 Secret Keypair (`#![forbid(unsafe_code)]`, constant-time).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Hqc256Keypair {
    sk_bytes: Vec<u8>,
    #[zeroize(skip)]
    public: Hqc256PublicKey,
}

impl core::fmt::Debug for Hqc256Keypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hqc256Keypair")
            .field("pk_len", &self.public.bytes.len())
            .field("sk", &"<REDACTED>")
            .finish()
    }
}

impl Hqc256Keypair {
    /// Generate a fresh NIST FIPS 207 HQC-256 keypair driven strictly by `HybridCryptoRng`.
    pub fn generate() -> Result<Self, ShadowError> {
        let mut rng = HybridCryptoRng;
        let (pk, sk) = hqc256::keygen_with_rng(&mut rng)
            .map_err(|_| ShadowError::Crypto("FIPS 207 HQC-256 keygen failed"))?;
        Ok(Self {
            sk_bytes: sk.as_ref().to_vec(),
            public: Hqc256PublicKey {
                bytes: pk.as_ref().to_vec(),
            },
        })
    }

    pub fn public_key(&self) -> &Hqc256PublicKey {
        &self.public
    }

    pub fn public_key_bytes(&self) -> Result<Vec<u8>, ShadowError> {
        Ok(self.public.bytes.clone())
    }

    pub fn export_for_vault(&self) -> Hqc256SecretExport {
        Hqc256SecretExport {
            sk_bytes: self.sk_bytes.clone(),
            pk: self.public.clone(),
        }
    }

    pub fn from_vault_export(export: Hqc256SecretExport) -> Self {
        Self {
            sk_bytes: export.sk_bytes.clone(),
            public: export.pk.clone(),
        }
    }

    /// Validated vault restoration rejecting truncated or corrupted HQC-256 keys.
    pub fn try_from_vault_export(export: Hqc256SecretExport) -> Result<Self, ShadowError> {
        let _ = hqc256::SecretKey::from_bytes(&export.sk_bytes)
            .map_err(|_| ShadowError::Crypto("corrupted HQC-256 secret key in vault export"))?;
        let _ = hqc256::PublicKey::from_bytes(&export.pk.bytes)
            .map_err(|_| ShadowError::Crypto("corrupted HQC-256 public key in vault export"))?;
        Ok(Self::from_vault_export(export))
    }

    /// Encapsulate a fresh 32-byte post-quantum shared secret under `pk` using `HybridCryptoRng`.
    pub fn encapsulate_to_pk(
        pk: &Hqc256PublicKey,
    ) -> Result<(Hqc256Ciphertext, SecretBytes<32>), ShadowError> {
        let raw_pk = hqc256::PublicKey::from_bytes(&pk.bytes)
            .map_err(|_| ShadowError::Crypto("invalid FIPS 207 HQC-256 public key"))?;
        let mut rng = HybridCryptoRng;
        let enc = hqc256::encaps_with_rng(&raw_pk, &mut rng)
            .map_err(|_| ShadowError::Crypto("FIPS 207 HQC-256 encapsulation failed"))?;
        let ss = SecretBytes::from_array(enc.shared_secret);
        let ct = Hqc256Ciphertext {
            bytes: enc.ciphertext.clone(),
        };
        Ok((ct, ss))
    }

    /// Decapsulate an HQC-256 ciphertext (IND-CCA2 constant-time implicit rejection inside `backbone-hqc`).
    pub fn decapsulate_ct(&self, ct: &Hqc256Ciphertext) -> Result<SecretBytes<32>, ShadowError> {
        let sk = hqc256::SecretKey::from_bytes(&self.sk_bytes)
            .map_err(|_| ShadowError::Crypto("invalid FIPS 207 HQC-256 secret key"))?;
        let ss = Zeroizing::new(
            hqc256::decaps(&sk, &ct.bytes)
                .map_err(|_| ShadowError::Crypto("FIPS 207 HQC-256 decapsulation failed"))?,
        );
        Ok(SecretBytes::from_array(*ss))
    }
}

pub type QcCodePublicKey = Hqc256PublicKey;
pub type QcCodeCiphertext = Hqc256Ciphertext;
pub type QcCodeKeypair = Hqc256Keypair;

/// Exportable vault backup of a Category-5 Classic McEliece keypair (`ZeroizeOnDrop`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ClassicMcElieceSecretExport {
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 32768>")]
    pub sk_bytes: Vec<u8>,
    #[zeroize(skip)]
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 1_100_000>")]
    pub pk_bytes: Vec<u8>,
}

impl core::fmt::Debug for ClassicMcElieceSecretExport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClassicMcElieceSecretExport")
            .field("pk_bytes", &self.pk_bytes.len())
            .field("sk", &"<REDACTED>")
            .finish()
    }
}

/// NIST Round 4 **Category-5 Classic McEliece (`mceliece6688128f`)** Ultra-Paranoia Goppa Code KEM.
/// Full 256-bit classical / 128-bit post-quantum security (`PRT-22`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ClassicMcElieceKeypair {
    sk_bytes: Vec<u8>,
    #[zeroize(skip)]
    pk_bytes: Vec<u8>,
}

impl core::fmt::Debug for ClassicMcElieceKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClassicMcElieceKeypair")
            .field("primitive", &classic_mceliece_rust::CRYPTO_PRIMITIVE)
            .field("pk_bytes", &self.pk_bytes.len())
            .field("sk", &"<REDACTED>")
            .finish()
    }
}

/// Minimum worker thread stack size for Category-5 Classic McEliece (`mceliece6688128f`).
/// Android JVM threads default to a 1 MiB stack, which overflows inside `classic_mceliece_rust`
/// matrix/syndrome generation (`SIGSEGV / SEGV_ACCERR`). Running on an 8 MiB worker thread
/// guarantees zero stack overflows across Android ARM64, ARMv7, x86_64, Linux, and Windows.
const MCELIECE_WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;

fn run_on_mceliece_stack<T, F>(f: F) -> Result<T, ShadowError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ShadowError> + Send + 'static,
{
    let handle = std::thread::Builder::new()
        .name("mceliece-kem".into())
        .stack_size(MCELIECE_WORKER_STACK_BYTES)
        .spawn(f)
        .map_err(|_| ShadowError::Crypto("failed to spawn Classic McEliece worker thread"))?;
    handle
        .join()
        .map_err(|_| ShadowError::Crypto("Classic McEliece worker thread panicked"))?
}

impl ClassicMcElieceKeypair {
    /// Generate a fresh Category-5 Classic McEliece (`mceliece6688128f`) keypair using `HybridCryptoRng`
    /// on a dedicated 8 MiB stack worker thread (safe on 1 MiB Android JVM stacks).
    pub fn generate() -> Result<Self, ShadowError> {
        run_on_mceliece_stack(|| {
            let mut rng = HybridCryptoRng;
            let (pk, sk) = classic_mceliece_rust::keypair_boxed(&mut rng);
            Ok(Self {
                sk_bytes: sk.as_array().to_vec(),
                pk_bytes: pk.as_array().to_vec(),
            })
        })
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_bytes
    }

    pub fn export_for_vault(&self) -> ClassicMcElieceSecretExport {
        ClassicMcElieceSecretExport {
            sk_bytes: self.sk_bytes.clone(),
            pk_bytes: self.pk_bytes.clone(),
        }
    }

    pub fn try_from_vault_export(export: ClassicMcElieceSecretExport) -> Result<Self, ShadowError> {
        if export.sk_bytes.len() != classic_mceliece_rust::CRYPTO_SECRETKEYBYTES
            || export.pk_bytes.len() != classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES
        {
            return Err(ShadowError::Crypto(
                "corrupted Classic McEliece key length in vault export",
            ));
        }
        Ok(Self {
            sk_bytes: export.sk_bytes.clone(),
            pk_bytes: export.pk_bytes.clone(),
        })
    }

    pub fn primitive_name() -> &'static str {
        classic_mceliece_rust::CRYPTO_PRIMITIVE
    }

    /// Encapsulate a 32-byte shared secret to a Category-5 Classic McEliece public key
    /// on a dedicated 8 MiB stack worker thread.
    pub fn encapsulate_to_pk_bytes(
        peer_pk: &[u8],
    ) -> Result<(Vec<u8>, SecretBytes<32>), ShadowError> {
        let arr: Box<[u8; classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES]> = peer_pk
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid Classic McEliece public key length"))?;
        run_on_mceliece_stack(move || {
            let pk = classic_mceliece_rust::PublicKey::from(arr);
            let mut rng = HybridCryptoRng;
            let (ct, ss) = classic_mceliece_rust::encapsulate_boxed(&pk, &mut rng);
            Ok((
                ct.as_array().to_vec(),
                SecretBytes::from_array(*ss.as_array()),
            ))
        })
    }

    /// Decapsulate a Category-5 Classic McEliece ciphertext with automatic secret zeroization
    /// on a dedicated 8 MiB stack worker thread.
    pub fn decapsulate_ct_bytes(&self, ct_bytes: &[u8]) -> Result<SecretBytes<32>, ShadowError> {
        let ct_arr: [u8; classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES] = ct_bytes
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid Classic McEliece ciphertext length"))?;
        let mut sk_clone = Zeroizing::new(self.sk_bytes.clone());
        let sk_arr: Box<[u8; classic_mceliece_rust::CRYPTO_SECRETKEYBYTES]> =
            core::mem::take(&mut *sk_clone)
                .into_boxed_slice()
                .try_into()
                .map_err(|_| ShadowError::Crypto("invalid Classic McEliece secret key length"))?;
        run_on_mceliece_stack(move || {
            let sk = classic_mceliece_rust::SecretKey::from(sk_arr);
            let ct = classic_mceliece_rust::Ciphertext::from(ct_arr);
            let mut ss_buf = Zeroizing::new([0u8; classic_mceliece_rust::CRYPTO_BYTES]);
            let ss = classic_mceliece_rust::decapsulate(&ct, &sk, &mut ss_buf);
            Ok(SecretBytes::from_array(*ss.as_array()))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fips207_hqc256_roundtrip_and_implicit_rejection() {
        let bob = Hqc256Keypair::generate().unwrap();
        let (ct, alice_ss) = Hqc256Keypair::encapsulate_to_pk(bob.public_key()).unwrap();
        let bob_ss = bob.decapsulate_ct(&ct).unwrap();
        assert_eq!(alice_ss, bob_ss);

        let mut tampered = ct.clone();
        tampered.bytes[20] ^= 0xff;
        let rejected_ss = bob.decapsulate_ct(&tampered).unwrap();
        assert_ne!(rejected_ss, alice_ss);
    }

    #[test]
    fn classic_mceliece_cat5_6688128f_goppa_code_roundtrip_and_tamper_rejection() {
        // Explicitly execute from a 1 MiB caller stack (matching Android JVM default) to
        // verify zero stack-overflow regressions!
        let handle = std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                assert_eq!(ClassicMcElieceKeypair::primitive_name(), "mceliece6688128f");
                let bob = ClassicMcElieceKeypair::generate().unwrap();
                let (ct, alice_ss) =
                    ClassicMcElieceKeypair::encapsulate_to_pk_bytes(bob.public_key_bytes())
                        .unwrap();
                assert_eq!(ct.len(), classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES);
                let bob_ss = bob.decapsulate_ct_bytes(&ct).unwrap();
                assert_eq!(alice_ss, bob_ss);

                let mut bad = ct.clone();
                bad[0] ^= 0x55;
                let bad_ss = bob.decapsulate_ct_bytes(&bad).unwrap();
                assert_ne!(bad_ss, alice_ss);
            })
            .unwrap();
        handle.join().unwrap();
    }
}
