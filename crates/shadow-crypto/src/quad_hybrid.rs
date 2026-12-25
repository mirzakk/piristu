//! Quad-Assumption Post-Quantum + Information-Theoretic OTP Hybrid Key Establishment (`SHADOW-Ω`).
//!
//! ZERO-DEFECT HARDENING (`VLN-36`, `VLN-63`, `MIS-18`, `THT-11`, `FUT-01`, `CRYPTO-02`, `CRYPTO-04` FIXED):
//! 1. **Key-Confirmation MAC Before OTP Burn (`CRYPTO-02`):**
//!    `OmegaHandshakeCapsule` carries a 256-bit `key_confirmation_mac` derived from all computational
//!    KEM shared secrets (`X25519 + ML-KEM-1024 + HQC-256 [+ Classic McEliece]`). `decapsulate_omega`
//!    verifies this MAC in constant time BEFORE calling `pool.consume_at_offset_and_shred()` so
//!    forged/unauthenticated capsules NEVER destroy physical OTP pads!
//! 2. **Bounded Classic McEliece PK + Strict Suite & Expiry Checks (`CRYPTO-04`):**
//!    `mceliece_pk` uses `deserialize_bytes_max::<_, 1_048_576>`, `cipher_suite_id` is strictly
//!    checked against `mceliece_pk.is_some()`, and `expires_at_unix` is enforced fail-closed!
//! 3. **Fail-Closed OTP Policy (`VLN-36`):** Never silently downgrades when an OTP pool is provided.

use crate::code_kem::{ClassicMcElieceKeypair, Hqc256Ciphertext, Hqc256Keypair, Hqc256PublicKey};
use crate::dual_prf::{dual_prf_combine_parts, dual_prf_keyed_mac_32};
use crate::kem::{HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, encapsulate};
use crate::otp::OtpPadPool;
use crate::slh_dsa::{DualSignature, DualSigningKeypair, DualVerifyingKey};
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{CipherSuiteId, PROTOCOL_VERSION_V2, SecretBytes, ShadowError};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default Omega prekey bundle validity window (7 days).
pub const DEFAULT_OMEGA_BUNDLE_TTL_SECS: u64 = 7 * 86_400;

fn current_unix_secs() -> Result<u64, ShadowError> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ShadowError::Crypto("system clock before UNIX_EPOCH; fail-closed"))?
        .as_secs();
    if secs == 0 {
        return Err(ShadowError::Crypto("system clock returned 0; fail-closed"));
    }
    Ok(secs)
}

fn deserialize_opt_mceliece_pk<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct OptBytes(#[serde(deserialize_with = "deserialize_bytes_max::<_, 1_048_576>")] Vec<u8>);
    Option::<OptBytes>::deserialize(deserializer).map(|opt| opt.map(|v| v.0))
}

fn deserialize_opt_mceliece_ct<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct OptBytes(#[serde(deserialize_with = "deserialize_bytes_max::<_, 512>")] Vec<u8>);
    Option::<OptBytes>::deserialize(deserializer).map(|opt| opt.map(|v| v.0))
}

/// Public bundle authenticated by `Ed25519 + FIPS 205 SLH-DSA-SHAKE-256f`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmegaPrekeyBundle {
    pub protocol_version: u16,
    pub cipher_suite_id: CipherSuiteId,
    pub identity_vk: DualVerifyingKey,
    pub curve_and_lattice_pk: HybridKemPublicKey,
    pub code_based_pk: Hqc256PublicKey,
    /// Optional Category-5 Classic McEliece public key (`mceliece6688128f`, <= 1 MiB bounded!).
    #[serde(default, deserialize_with = "deserialize_opt_mceliece_pk")]
    pub mceliece_pk: Option<Vec<u8>>,
    /// Mandatory non-zero Unix expiry timestamp (`CRYPTO-04`).
    pub expires_at_unix: u64,
    pub dual_signature: DualSignature,
}

/// Responder private state for `SHADOW-Ω` Quad-Assumption handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OmegaResponderState {
    pub identity: DualSigningKeypair,
    pub hybrid_kem: HybridKemKeypair,
    pub code_kem: Hqc256Keypair,
    pub mceliece_kem: Option<ClassicMcElieceKeypair>,
    #[zeroize(skip)]
    pub bundle: OmegaPrekeyBundle,
}

impl core::fmt::Debug for OmegaResponderState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OmegaResponderState")
            .field("identity_vk", &self.bundle.identity_vk.ed25519_pk)
            .field("has_mceliece", &self.mceliece_kem.is_some())
            .finish()
    }
}

/// Initiator capsule carrying ciphertexts across all computational KEMs, optional OTP offset,
/// AND a 256-bit `key_confirmation_mac` verified BEFORE burning any responder OTP bytes (`CRYPTO-02`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmegaHandshakeCapsule {
    pub protocol_version: u16,
    pub cipher_suite_id: CipherSuiteId,
    pub curve_and_lattice_ct: HybridKemCiphertext,
    pub code_based_ct: Hqc256Ciphertext,
    #[serde(default, deserialize_with = "deserialize_opt_mceliece_ct")]
    pub mceliece_ct: Option<Vec<u8>>,
    pub otp_offset_used: Option<u64>,
    pub key_confirmation_mac: [u8; 32],
}

fn validate_suite_consistency(suite: CipherSuiteId, has_mceliece: bool) -> Result<(), ShadowError> {
    match (suite, has_mceliece) {
        (CipherSuiteId::OmegaQuadHybridV2, false)
        | (CipherSuiteId::OmegaUltraMcElieceOtpV2, true)
        | (CipherSuiteId::OmegaCryptoAgileV3, _) => Ok(()),
        _ => Err(ShadowError::Crypto(
            "cipher_suite_id inconsistent with Classic McEliece presence",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_capsule_confirmation_mac(
    protocol_version: u16,
    suite: CipherSuiteId,
    transcript: &[u8],
    ss_curve_lattice: &SecretBytes<32>,
    ss_code: &SecretBytes<32>,
    ss_mceliece: Option<&SecretBytes<32>>,
    curve_and_lattice_ct: &HybridKemCiphertext,
    code_based_ct: &Hqc256Ciphertext,
    mceliece_ct: Option<&[u8]>,
    otp_offset_used: Option<u64>,
) -> [u8; 32] {
    let mc_ss_slice: &[u8] = ss_mceliece.map_or(b"", |s| s.as_bytes().as_slice());
    let mc_ct_slice: &[u8] = mceliece_ct.unwrap_or(b"");
    let (otp_flag, otp_off_bytes) = match otp_offset_used {
        Some(off) => ([1u8], off.to_be_bytes()),
        None => ([0u8], [0u8; 8]),
    };
    let mac_key = dual_prf_combine_parts(
        "SHADOW-OMEGA-CAPSULE-CONFIRM-KEY-v3",
        &[
            ss_curve_lattice.as_bytes(),
            ss_code.as_bytes(),
            mc_ss_slice,
            transcript,
        ],
    );
    dual_prf_keyed_mac_32(
        &mac_key,
        "SHADOW-OMEGA-CAPSULE-CONFIRM-MAC-v3",
        &[
            &protocol_version.to_be_bytes(),
            &suite.as_u16().to_be_bytes(),
            &curve_and_lattice_ct.x25519_ephemeral_pk,
            &curve_and_lattice_ct.ml_kem_1024_ct,
            &code_based_ct.bytes,
            mc_ct_slice,
            &otp_flag,
            &otp_off_bytes,
            transcript,
        ],
    )
}

impl OmegaResponderState {
    pub fn generate() -> Result<Self, ShadowError> {
        Self::generate_with_mceliece(false)
    }

    pub fn generate_with_mceliece(enable_cat5_mceliece: bool) -> Result<Self, ShadowError> {
        let exp = current_unix_secs()?.saturating_add(DEFAULT_OMEGA_BUNDLE_TTL_SECS);
        Self::generate_with_expiry(enable_cat5_mceliece, exp)
    }

    pub fn generate_with_expiry(
        enable_cat5_mceliece: bool,
        expires_at_unix: u64,
    ) -> Result<Self, ShadowError> {
        if expires_at_unix == 0 {
            return Err(ShadowError::Crypto(
                "Omega bundle expires_at_unix must be non-zero",
            ));
        }
        let identity = DualSigningKeypair::generate()?;
        let hybrid_kem = HybridKemKeypair::generate()?;
        let code_kem = Hqc256Keypair::generate()?;
        let code_pk = code_kem.public_key().clone();
        let (mceliece_kem, mceliece_pk, suite) = if enable_cat5_mceliece {
            let mc = ClassicMcElieceKeypair::generate()?;
            let pk = mc.public_key_bytes().to_vec();
            (Some(mc), Some(pk), CipherSuiteId::OmegaUltraMcElieceOtpV2)
        } else {
            (None, None, CipherSuiteId::OmegaQuadHybridV2)
        };

        let transcript = bundle_sign_bytes(
            PROTOCOL_VERSION_V2,
            suite,
            &identity.public,
            hybrid_kem.public_key(),
            &code_pk,
            mceliece_pk.as_deref(),
            expires_at_unix,
        );
        let dual_signature = identity.sign(&transcript)?;

        let bundle = OmegaPrekeyBundle {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: suite,
            identity_vk: identity.public.clone(),
            curve_and_lattice_pk: hybrid_kem.public_key().clone(),
            code_based_pk: code_pk,
            mceliece_pk,
            expires_at_unix,
            dual_signature,
        };

        Ok(Self {
            identity,
            hybrid_kem,
            code_kem,
            mceliece_kem,
            bundle,
        })
    }

    /// Responder verifies expiry, suite consistency, computational KEMs, AND `key_confirmation_mac`
    /// BEFORE consuming a single byte from `otp_pool` (`CRYPTO-02`, `CRYPTO-04`, `VLN-36` FIXED!).
    pub fn decapsulate_omega(
        &self,
        capsule: &OmegaHandshakeCapsule,
        otp_pool: Option<&mut OtpPadPool>,
    ) -> Result<SecretBytes<32>, ShadowError> {
        let now = current_unix_secs()?;
        if self.bundle.expires_at_unix == 0 || now > self.bundle.expires_at_unix {
            return Err(ShadowError::Crypto("Omega responder prekey bundle expired"));
        }
        if capsule.protocol_version != self.bundle.protocol_version
            || capsule.cipher_suite_id != self.bundle.cipher_suite_id
        {
            return Err(ShadowError::Crypto(
                "mismatched Omega protocol version or cipher suite",
            ));
        }
        validate_suite_consistency(capsule.cipher_suite_id, capsule.mceliece_ct.is_some())?;

        let ss_curve_lattice = self.hybrid_kem.decapsulate(&capsule.curve_and_lattice_ct)?;
        let ss_code = self.code_kem.decapsulate_ct(&capsule.code_based_ct)?;
        let ss_mceliece = match (&self.mceliece_kem, &capsule.mceliece_ct) {
            (Some(mc), Some(ct)) => Some(mc.decapsulate_ct_bytes(ct)?),
            (None, None) => None,
            (Some(_), None) => {
                return Err(ShadowError::Crypto(
                    "downgrade rejected: missing Category-5 Classic McEliece ciphertext",
                ));
            }
            (None, Some(_)) => {
                return Err(ShadowError::Crypto(
                    "unexpected Classic McEliece ciphertext",
                ));
            }
        };

        let transcript = bundle_sign_bytes(
            self.bundle.protocol_version,
            self.bundle.cipher_suite_id,
            &self.bundle.identity_vk,
            &self.bundle.curve_and_lattice_pk,
            &self.bundle.code_based_pk,
            self.bundle.mceliece_pk.as_deref(),
            self.bundle.expires_at_unix,
        );

        // CRYPTO-02 FIX: Verify computational KEM key-confirmation MAC BEFORE burning ANY OTP bytes!
        let expected_mac = compute_capsule_confirmation_mac(
            capsule.protocol_version,
            capsule.cipher_suite_id,
            &transcript,
            &ss_curve_lattice,
            &ss_code,
            ss_mceliece.as_ref(),
            &capsule.curve_and_lattice_ct,
            &capsule.code_based_ct,
            capsule.mceliece_ct.as_deref(),
            capsule.otp_offset_used,
        );
        if !bool::from(expected_mac.ct_eq(&capsule.key_confirmation_mac)) {
            return Err(ShadowError::Crypto(
                "Omega capsule key_confirmation_mac failed (physical OTP pool preserved)",
            ));
        }

        let mut otp_bytes = [0u8; 32];
        let otp_flag: &[u8];
        let otp_off_bytes: [u8; 8];
        match (capsule.otp_offset_used, otp_pool) {
            (Some(off), Some(pool)) => {
                let mut slice = pool.consume_at_offset_and_shred(off, 32)?;
                otp_bytes.copy_from_slice(&slice);
                slice.zeroize();
                otp_flag = &[1u8];
                otp_off_bytes = off.to_be_bytes();
            }
            (None, None) => {
                otp_flag = &[0u8];
                otp_off_bytes = [0u8; 8];
            }
            (None, Some(_)) => {
                return Err(ShadowError::Crypto(
                    "OTP downgrade rejected: local policy holds OTP pool but peer omitted otp_offset_used",
                ));
            }
            (Some(_), None) => {
                return Err(ShadowError::Crypto("capsule requires physical OTP pool"));
            }
        }

        let master = combine_omega_master(
            &transcript,
            &ss_curve_lattice,
            &ss_code,
            ss_mceliece.as_ref(),
            otp_flag,
            &otp_off_bytes,
            &otp_bytes,
            capsule,
        );
        otp_bytes.zeroize();
        Ok(master)
    }
}

/// Initiator verifies `Ed25519 + FIPS 205 SLH-DSA` dual signature, expiry, and suite consistency,
/// encapsulates across all computational KEMs, computes `key_confirmation_mac`, and mixes physical
/// `OtpPadPool` entropy fail-closed.
pub fn encapsulate_omega(
    peer_bundle: &OmegaPrekeyBundle,
    otp_pool: Option<&mut OtpPadPool>,
) -> Result<(OmegaHandshakeCapsule, SecretBytes<32>), ShadowError> {
    if peer_bundle.protocol_version != PROTOCOL_VERSION_V2 {
        return Err(ShadowError::Crypto("unsupported Omega protocol version"));
    }
    let now = current_unix_secs()?;
    if peer_bundle.expires_at_unix == 0 || now > peer_bundle.expires_at_unix {
        return Err(ShadowError::Crypto("peer Omega prekey bundle expired"));
    }
    validate_suite_consistency(
        peer_bundle.cipher_suite_id,
        peer_bundle.mceliece_pk.is_some(),
    )?;

    let transcript = bundle_sign_bytes(
        peer_bundle.protocol_version,
        peer_bundle.cipher_suite_id,
        &peer_bundle.identity_vk,
        &peer_bundle.curve_and_lattice_pk,
        &peer_bundle.code_based_pk,
        peer_bundle.mceliece_pk.as_deref(),
        peer_bundle.expires_at_unix,
    );
    peer_bundle
        .identity_vk
        .verify(&transcript, &peer_bundle.dual_signature)?;

    let (curve_and_lattice_ct, ss_curve_lattice) = encapsulate(&peer_bundle.curve_and_lattice_pk)?;
    let (code_based_ct, ss_code) = Hqc256Keypair::encapsulate_to_pk(&peer_bundle.code_based_pk)?;
    let (mceliece_ct, ss_mceliece) = if let Some(ref mc_pk) = peer_bundle.mceliece_pk {
        let (ct, ss) = ClassicMcElieceKeypair::encapsulate_to_pk_bytes(mc_pk)?;
        (Some(ct), Some(ss))
    } else {
        (None, None)
    };

    let mut otp_bytes = [0u8; 32];
    let (otp_offset_used, otp_flag, otp_off_bytes) = if let Some(pool) = otp_pool {
        if pool.remaining_bytes() < 32 {
            return Err(ShadowError::Crypto(
                "strict Shannon OTP pool exhausted (< 32 bytes remaining); refusing silent downgrade",
            ));
        }
        let (off, secret) = pool.consume_32_for_kdf()?;
        otp_bytes.copy_from_slice(secret.as_bytes());
        (Some(off), &[1u8][..], off.to_be_bytes())
    } else {
        (None, &[0u8][..], [0u8; 8])
    };

    let key_confirmation_mac = compute_capsule_confirmation_mac(
        peer_bundle.protocol_version,
        peer_bundle.cipher_suite_id,
        &transcript,
        &ss_curve_lattice,
        &ss_code,
        ss_mceliece.as_ref(),
        &curve_and_lattice_ct,
        &code_based_ct,
        mceliece_ct.as_deref(),
        otp_offset_used,
    );

    let capsule = OmegaHandshakeCapsule {
        protocol_version: peer_bundle.protocol_version,
        cipher_suite_id: peer_bundle.cipher_suite_id,
        curve_and_lattice_ct,
        code_based_ct,
        mceliece_ct,
        otp_offset_used,
        key_confirmation_mac,
    };

    let master = combine_omega_master(
        &transcript,
        &ss_curve_lattice,
        &ss_code,
        ss_mceliece.as_ref(),
        otp_flag,
        &otp_off_bytes,
        &otp_bytes,
        &capsule,
    );
    otp_bytes.zeroize();

    Ok((capsule, master))
}

#[allow(clippy::too_many_arguments)]
fn combine_omega_master(
    transcript: &[u8],
    ss_curve_lattice: &SecretBytes<32>,
    ss_code: &SecretBytes<32>,
    ss_mceliece: Option<&SecretBytes<32>>,
    otp_flag: &[u8],
    otp_off_bytes: &[u8; 8],
    otp_bytes: &[u8; 32],
    capsule: &OmegaHandshakeCapsule,
) -> SecretBytes<32> {
    let mc_ss_slice: &[u8] = ss_mceliece.map_or(b"", |s| s.as_bytes().as_slice());
    let mc_ct_slice: &[u8] = capsule.mceliece_ct.as_deref().unwrap_or(b"");
    let otp_mat: &[u8] = if otp_flag == [1u8] { otp_bytes } else { b"" };

    dual_prf_combine_parts(
        "SHADOW-OMEGA-QUAD-HYBRID-MASTER-v3",
        &[
            &capsule.protocol_version.to_be_bytes(),
            &capsule.cipher_suite_id.as_u16().to_be_bytes(),
            ss_curve_lattice.as_bytes(),
            ss_code.as_bytes(),
            mc_ss_slice,
            otp_flag,
            otp_off_bytes,
            otp_mat,
            &capsule.curve_and_lattice_ct.x25519_ephemeral_pk,
            &capsule.curve_and_lattice_ct.ml_kem_1024_ct,
            &capsule.code_based_ct.bytes,
            mc_ct_slice,
            &capsule.key_confirmation_mac,
            transcript,
        ],
    )
}

fn bundle_sign_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    identity_vk: &DualVerifyingKey,
    hl: &HybridKemPublicKey,
    code: &Hqc256PublicKey,
    mceliece_pk: Option<&[u8]>,
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"SHADOW-OMEGA-PREKEY-v4");
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&suite.as_u16().to_be_bytes());
    out.extend_from_slice(&identity_vk.ed25519_pk);
    out.extend_from_slice(&(identity_vk.slh_dsa_pk.len() as u64).to_be_bytes());
    out.extend_from_slice(&identity_vk.slh_dsa_pk);
    out.extend_from_slice(&hl.x25519);
    out.extend_from_slice(&(hl.ml_kem_1024.len() as u64).to_be_bytes());
    out.extend_from_slice(&hl.ml_kem_1024);
    out.extend_from_slice(&(code.bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(&code.bytes);
    if let Some(mc) = mceliece_pk {
        out.push(1);
        out.extend_from_slice(&(mc.len() as u64).to_be_bytes());
        out.extend_from_slice(mc);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn quad_assumption_verifies_confirmation_mac_before_burning_otp_pool() {
        let bob = OmegaResponderState::generate_with_mceliece(true).unwrap();
        let (mut otp_a, mut otp_b) = OtpPadPool::generate_shared_pair(64).unwrap();

        let (capsule, alice_key) = encapsulate_omega(&bob.bundle, Some(&mut otp_a)).unwrap();
        assert!(capsule.otp_offset_used.is_some());
        assert!(capsule.mceliece_ct.is_some());

        // CRYPTO-02: Forged/tampered KEM capsule MUST fail key_confirmation_mac WITHOUT burning Bob's OTP!
        let mut forged = capsule.clone();
        forged.code_based_ct.bytes[0] ^= 0xFF;
        assert!(bob.decapsulate_omega(&forged, Some(&mut otp_b)).is_err());
        assert_eq!(
            otp_b.remaining_bytes(),
            64,
            "forged capsule must NOT consume a single byte of responder OTP pool"
        );

        // Legitimate capsule still succeeds cleanly!
        let bob_key = bob.decapsulate_omega(&capsule, Some(&mut otp_b)).unwrap();
        assert_eq!(alice_key, bob_key);
        assert_eq!(otp_b.remaining_bytes(), 32);

        // Downgrade stripping otp_offset_used while responder has OTP pool MUST fail closed!
        let mut downgraded = capsule;
        downgraded.otp_offset_used = None;
        assert!(
            bob.decapsulate_omega(&downgraded, Some(&mut otp_b))
                .is_err()
        );

        // Exhausting OTP pool MUST fail closed!
        let _ = otp_a.consume_32_for_kdf().unwrap();
        assert!(encapsulate_omega(&bob.bundle, Some(&mut otp_a)).is_err());
    }
}
