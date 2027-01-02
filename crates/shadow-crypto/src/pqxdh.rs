//! Full Quad-Assumption PQXDH (`X25519 + ML-KEM-1024 + PQ-OPK ML-KEM-1024 + FIPS 207 HQC-256` +
//! `Ed25519 + FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256f`).
//!
//! ZERO-DEFECT HARDENING (`VLN-03`, `VLN-32`, `VLN-60`, `VLN-61`, `VLN-63`, `PQXDH-01`, `PQXDH-02`, `RAT-02` FIXED):
//! 1. **Initiator Post-Quantum Binding (`PQXDH-01` FIXED):**
//!    `PqxdhInitMessage` carries BOTH `initiator_dual_verifying_key` (`Ed25519 + SLH-DSA`) AND
//!    `initiator_hybrid_pq_vk` (`Ed25519 + ML-DSA-87`), signs the binding transcript with BOTH
//!    `Ed25519` AND `ML-DSA-87` (`initiator_pq_binding_signature`), AND binds BOTH PQ public keys
//!    into `initiator_binding_sign_bytes` AND `transcript_hash` — eliminating classical MITM PQ key swap!
//! 2. **Post-Quantum One-Time Prekey (`PQ-OPK`) + Authenticate-Before-Burn + Replay Cache (`PQXDH-02` FIXED):**
//!    Responder publishes a single-use `ML-KEM-1024` `one_time_pq_ek` alongside `one_time_dh_pk`.
//!    `respond_pqxdh` checks `expires_at_unix`, checks `consumed_init_digests` replay cache, verifies
//!    ALL initiator signatures, and decapsulates ALL KEMs BEFORE atomically consuming `one_time_x_secret`
//!    and `one_time_pq_kp` — forged packets can NEVER burn responder OPKs!
//! 3. **Signal §4.2 Independent 5-Key Ratchet Bootstrap (`RAT-02` FIXED):**
//!    Derives 5 strictly independent keys: `header_key_a_to_b`, `next_header_key_a_to_b`,
//!    `header_key_b_to_a`, `next_header_key_b_to_a`, and `init_resp_chain_key`!

use crate::code_kem::{Hqc256Ciphertext, Hqc256Keypair, Hqc256PublicKey, Hqc256SecretExport};
use crate::dual_prf::dual_prf_combine_parts;
use crate::entropy::hybrid_random_array;
use crate::kem::{
    HybridKemKeypair, HybridKemPublicKey, HybridKemSecretExport, contributory_x25519_dh,
    encapsulate_ml_kem_only,
};
use crate::slh_dsa::{
    DualSignature, DualSigningKeypair, DualVerifyingKey, HybridPqSignature, HybridPqSigningKeypair,
    HybridPqVerifyingKey,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::{deserialize_bytes_max, deserialize_vec_max};
use shadow_types::{CipherSuiteId, PROTOCOL_VERSION_V2, SecretBytes, ShadowError};
use std::collections::VecDeque;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const PQXDH_DOMAIN: &str = "SHADOW-OMEGA-v4-QUAD-PQXDH-X25519-MLKEM1024-PQOPK-HQC256-MLDSA-SLHDSA";

/// Default prekey lifetime: 7 days (never `0` = never-expiring!).
pub const DEFAULT_PREKEY_TTL_SECS: u64 = 7 * 86_400;

/// Cap on replayed `init_msg_digest` entries retained on a single `ResponderPrekeyState`.
const MAX_CONSUMED_INIT_DIGESTS: usize = 64;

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

fn deserialize_opt_bytes_2048<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct OptBytes(#[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")] Vec<u8>);
    Option::<OptBytes>::deserialize(deserializer).map(|opt| opt.map(|v| v.0))
}

/// Vault-serializable export of a per-conversation/group identity keypair (`ZeroizeOnDrop`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ConversationIdentityExport {
    pub ed_seed: [u8; 32],
    pub x_secret: [u8; 32],
    #[zeroize(skip)]
    pub verifying_key: [u8; 32],
    #[zeroize(skip)]
    pub dh_public_key: [u8; 32],
    /// Persistent PQ `Ed25519 + SLH-DSA-SHAKE-256f` keypair bound to `ed_seed` (`VLN-03`).
    #[serde(default)]
    pub dual_signing_keypair: Option<DualSigningKeypair>,
    /// Persistent compact PQ `Ed25519 + ML-DSA-87` keypair bound to `ed_seed` (`PQXDH-01`, `MLS-03`).
    #[serde(default)]
    pub hybrid_pq_signing_keypair: Option<HybridPqSigningKeypair>,
}

impl core::fmt::Debug for ConversationIdentityExport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConversationIdentityExport")
            .field("verifying_key", &self.verifying_key)
            .field("has_dual_pq", &self.dual_signing_keypair.is_some())
            .field("has_ml_dsa", &self.hybrid_pq_signing_keypair.is_some())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Per-conversation local identity keypair (`Ed25519 + FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256f + X25519`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ConversationIdentityKeypair {
    ed_seed: [u8; 32],
    x_secret: [u8; 32],
    dual_signing: DualSigningKeypair,
    hybrid_pq_signing: HybridPqSigningKeypair,
    #[zeroize(skip)]
    pub verifying_key: [u8; 32],
    #[zeroize(skip)]
    pub dh_public_key: [u8; 32],
}

impl core::fmt::Debug for ConversationIdentityKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConversationIdentityKeypair")
            .field("verifying_key", &self.verifying_key)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

impl ConversationIdentityKeypair {
    pub fn generate() -> Result<Self, ShadowError> {
        let ed_seed = hybrid_random_array::<32>()?;
        let x_secret = hybrid_random_array::<32>()?;

        let dual_signing = DualSigningKeypair::generate_from_ed_seed(ed_seed)?;
        let hybrid_pq_signing = HybridPqSigningKeypair::generate_from_ed_seed(ed_seed)?;
        let verifying_key = dual_signing.public.ed25519_pk;
        let x_static = X25519StaticSecret::from(x_secret);
        let dh_public_key = X25519PublicKey::from(&x_static).to_bytes();

        Ok(Self {
            ed_seed,
            x_secret,
            dual_signing,
            hybrid_pq_signing,
            verifying_key,
            dh_public_key,
        })
    }

    pub fn dual_signing_keypair(&self) -> &DualSigningKeypair {
        &self.dual_signing
    }

    pub fn dual_verifying_key(&self) -> &DualVerifyingKey {
        &self.dual_signing.public
    }

    pub fn hybrid_pq_signing_keypair(&self) -> &HybridPqSigningKeypair {
        &self.hybrid_pq_signing
    }

    pub fn hybrid_pq_verifying_key(&self) -> &HybridPqVerifyingKey {
        &self.hybrid_pq_signing.public
    }

    pub fn export_for_vault(&self) -> ConversationIdentityExport {
        ConversationIdentityExport {
            ed_seed: self.ed_seed,
            x_secret: self.x_secret,
            verifying_key: self.verifying_key,
            dh_public_key: self.dh_public_key,
            dual_signing_keypair: Some(self.dual_signing.clone()),
            hybrid_pq_signing_keypair: Some(self.hybrid_pq_signing.clone()),
        }
    }

    pub fn try_from_vault_export(exp: &ConversationIdentityExport) -> Result<Self, ShadowError> {
        let derived_vk = SigningKey::from_bytes(&exp.ed_seed)
            .verifying_key()
            .to_bytes();
        if derived_vk != exp.verifying_key {
            return Err(ShadowError::Crypto(
                "vault export ed_seed does not match verifying_key",
            ));
        }
        let derived_dh = X25519PublicKey::from(&X25519StaticSecret::from(exp.x_secret)).to_bytes();
        if derived_dh != exp.dh_public_key {
            return Err(ShadowError::Crypto(
                "vault export x_secret does not match dh_public_key",
            ));
        }
        let dual_signing = match exp.dual_signing_keypair.clone() {
            Some(d) => {
                if d.public.ed25519_pk != derived_vk {
                    return Err(ShadowError::Crypto(
                        "vault export dual_signing_keypair ed25519_pk mismatch",
                    ));
                }
                d
            }
            None => DualSigningKeypair::generate_from_ed_seed(exp.ed_seed)?,
        };
        let hybrid_pq_signing = match exp.hybrid_pq_signing_keypair.clone() {
            Some(h) => {
                if h.public.ed25519_pk != derived_vk {
                    return Err(ShadowError::Crypto(
                        "vault export hybrid_pq_signing_keypair ed25519_pk mismatch",
                    ));
                }
                h
            }
            None => HybridPqSigningKeypair::generate_from_ed_seed(exp.ed_seed)?,
        };
        Ok(Self {
            ed_seed: exp.ed_seed,
            x_secret: exp.x_secret,
            dual_signing,
            hybrid_pq_signing,
            verifying_key: derived_vk,
            dh_public_key: derived_dh,
        })
    }

    pub fn from_vault_export(exp: &ConversationIdentityExport) -> Self {
        let dual_signing = exp.dual_signing_keypair.clone().unwrap_or_else(|| {
            DualSigningKeypair::generate_from_ed_seed(exp.ed_seed)
                .unwrap_or_else(|_| std::process::abort())
        });
        let hybrid_pq_signing = exp.hybrid_pq_signing_keypair.clone().unwrap_or_else(|| {
            HybridPqSigningKeypair::generate_from_ed_seed(exp.ed_seed)
                .unwrap_or_else(|_| std::process::abort())
        });
        Self {
            ed_seed: exp.ed_seed,
            x_secret: exp.x_secret,
            dual_signing,
            hybrid_pq_signing,
            verifying_key: exp.verifying_key,
            dh_public_key: exp.dh_public_key,
        }
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signing = SigningKey::from_bytes(&self.ed_seed);
        signing.sign(message).to_bytes()
    }

    pub fn sign_dual(&self, message: &[u8]) -> Result<DualSignature, ShadowError> {
        self.dual_signing.sign(message)
    }

    pub fn sign_hybrid_pq(&self, message: &[u8]) -> Result<HybridPqSignature, ShadowError> {
        self.hybrid_pq_signing.sign(message)
    }

    /// Strict Ed25519 signature verification (`verify_strict`, `VLN-60`).
    pub fn verify(
        verifying_key: &[u8; 32],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ShadowError> {
        let vk = VerifyingKey::from_bytes(verifying_key)
            .map_err(|_| ShadowError::Crypto("invalid Ed25519 verifying key"))?;
        let sig_arr: [u8; 64] = signature
            .try_into()
            .map_err(|_| ShadowError::Crypto("invalid Ed25519 signature length"))?;
        vk.verify_strict(message, &Signature::from_bytes(&sig_arr))
            .map_err(|_| ShadowError::Crypto("Ed25519 strict signature verification failed"))
    }

    /// Contributory-checked X25519 Diffie-Hellman (`VLN-60`).
    pub fn dh(&self, peer_pk: &[u8; 32]) -> Result<SecretBytes<32>, ShadowError> {
        contributory_x25519_dh(&self.x_secret, peer_pk)
    }
}

/// Signed public prekey bundle published inside a QR code or single-use `shadow://invite/...`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPrekeyBundle {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    #[serde(default)]
    pub cipher_suite_id: CipherSuiteId,
    pub identity_verifying_key: [u8; 32],
    pub identity_dh_pk: [u8; 32],
    pub signed_prekey_hybrid: HybridKemPublicKey,
    pub signed_prekey_hqc256: Option<Hqc256PublicKey>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub prekey_signature: Vec<u8>,
    pub dual_verifying_key: Option<DualVerifyingKey>,
    pub dual_signature: Option<DualSignature>,
    #[serde(default)]
    pub hybrid_pq_verifying_key: Option<HybridPqVerifyingKey>,
    pub one_time_dh_pk: Option<[u8; 32]>,
    /// Single-use Post-Quantum One-Time Prekey (`ML-KEM-1024` EK — `PQXDH-02`).
    #[serde(default, deserialize_with = "deserialize_opt_bytes_2048")]
    pub one_time_pq_ek: Option<Vec<u8>>,
    pub expires_at_unix: u64,
}

fn default_proto_v2() -> u16 {
    PROTOCOL_VERSION_V2
}

/// Vault-serializable persistence snapshot of `ResponderPrekeyState`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ResponderPrekeyExport {
    pub identity: ConversationIdentityExport,
    pub signed_prekey: HybridKemSecretExport,
    pub signed_prekey_hqc256: Option<Hqc256SecretExport>,
    pub one_time_x_secret: Option<[u8; 32]>,
    #[serde(default)]
    pub one_time_pq_kp: Option<HybridKemSecretExport>,
    #[zeroize(skip)]
    #[serde(default, deserialize_with = "deserialize_vec_max::<_, [u8; 32], 64>")]
    pub consumed_init_digests: Vec<[u8; 32]>,
    #[zeroize(skip)]
    pub bundle: SignedPrekeyBundle,
}

impl core::fmt::Debug for ResponderPrekeyExport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponderPrekeyExport")
            .field("expires_at_unix", &self.bundle.expires_at_unix)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Private state retained by the responder until the initiator's first handshake arrives.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ResponderPrekeyState {
    pub identity: ConversationIdentityKeypair,
    pub signed_prekey: HybridKemKeypair,
    pub signed_prekey_hqc256: Option<Hqc256Keypair>,
    pub one_time_x_secret: Option<[u8; 32]>,
    pub one_time_pq_kp: Option<HybridKemKeypair>,
    #[zeroize(skip)]
    consumed_init_digests: VecDeque<[u8; 32]>,
    #[zeroize(skip)]
    pub bundle: SignedPrekeyBundle,
}

impl core::fmt::Debug for ResponderPrekeyState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponderPrekeyState")
            .field("has_hqc256", &self.signed_prekey_hqc256.is_some())
            .field("has_slh_dsa", &self.bundle.dual_signature.is_some())
            .field("has_opk", &self.one_time_x_secret.is_some())
            .field("has_pq_opk", &self.one_time_pq_kp.is_some())
            .finish()
    }
}

impl ResponderPrekeyState {
    /// Generate a full Quad-Hybrid + PQ-OPK + Dual-Signed prekey bundle with 7-day expiry.
    pub fn generate(with_one_time_prekey: bool) -> Result<Self, ShadowError> {
        let exp = current_unix_secs()?.saturating_add(DEFAULT_PREKEY_TTL_SECS);
        Self::generate_with_expiry(with_one_time_prekey, exp, true)
    }

    pub fn generate_with_expiry(
        with_one_time_prekey: bool,
        expires_at_unix: u64,
        include_hqc_and_slh_dsa: bool,
    ) -> Result<Self, ShadowError> {
        let identity = ConversationIdentityKeypair::generate()?;
        Self::generate_for_identity(
            identity,
            with_one_time_prekey,
            expires_at_unix,
            include_hqc_and_slh_dsa,
        )
    }

    /// Generate a fresh Quad-Hybrid prekey bundle signed by an EXISTING pinned `ConversationIdentityKeypair`
    /// (used for authenticated `SessionResync` & Signal Sesame companion-device handshakes!).
    pub fn generate_for_identity(
        identity: ConversationIdentityKeypair,
        with_one_time_prekey: bool,
        expires_at_unix: u64,
        include_hqc_and_slh_dsa: bool,
    ) -> Result<Self, ShadowError> {
        if expires_at_unix == 0 {
            return Err(ShadowError::Crypto(
                "prekey expires_at_unix must be non-zero (fail-closed expiry policy)",
            ));
        }
        let signed_prekey = HybridKemKeypair::generate()?;
        let signed_prekey_hqc256 = if include_hqc_and_slh_dsa {
            Some(Hqc256Keypair::generate()?)
        } else {
            None
        };

        let (one_time_x_secret, one_time_dh_pk, one_time_pq_kp, one_time_pq_ek) =
            if with_one_time_prekey {
                let s = hybrid_random_array::<32>()?;
                let pk = X25519PublicKey::from(&X25519StaticSecret::from(s)).to_bytes();
                let pq_opk = HybridKemKeypair::generate()?;
                let pq_ek = pq_opk.public_key().ml_kem_1024.clone();
                (Some(s), Some(pk), Some(pq_opk), Some(pq_ek))
            } else {
                (None, None, None, None)
            };

        let hqc_pk = signed_prekey_hqc256
            .as_ref()
            .map(|k| k.public_key().clone());
        let suite = CipherSuiteId::OmegaQuadHybridV2;
        let hybrid_pq_vk = identity.hybrid_pq_verifying_key().clone();
        let sig_msg = prekey_sign_transcript(
            PROTOCOL_VERSION_V2,
            suite,
            &identity.verifying_key,
            &identity.dh_public_key,
            signed_prekey.public_key(),
            hqc_pk.as_ref(),
            Some(&hybrid_pq_vk),
            one_time_dh_pk.as_ref(),
            one_time_pq_ek.as_deref(),
            expires_at_unix,
        );
        let sig = identity.sign(&sig_msg).to_vec();

        let (dual_verifying_key, dual_signature) = if include_hqc_and_slh_dsa {
            let dsig = identity.sign_dual(&sig_msg)?;
            (Some(identity.dual_verifying_key().clone()), Some(dsig))
        } else {
            (None, None)
        };

        let bundle = SignedPrekeyBundle {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: suite,
            identity_verifying_key: identity.verifying_key,
            identity_dh_pk: identity.dh_public_key,
            signed_prekey_hybrid: signed_prekey.public_key().clone(),
            signed_prekey_hqc256: hqc_pk,
            prekey_signature: sig,
            dual_verifying_key,
            dual_signature,
            hybrid_pq_verifying_key: Some(hybrid_pq_vk),
            one_time_dh_pk,
            one_time_pq_ek,
            expires_at_unix,
        };

        Ok(Self {
            identity,
            signed_prekey,
            signed_prekey_hqc256,
            one_time_x_secret,
            one_time_pq_kp,
            consumed_init_digests: VecDeque::new(),
            bundle,
        })
    }

    pub fn export_for_vault(&self) -> ResponderPrekeyExport {
        ResponderPrekeyExport {
            identity: self.identity.export_for_vault(),
            signed_prekey: self.signed_prekey.export_for_vault(),
            signed_prekey_hqc256: self
                .signed_prekey_hqc256
                .as_ref()
                .map(Hqc256Keypair::export_for_vault),
            one_time_x_secret: self.one_time_x_secret,
            one_time_pq_kp: self
                .one_time_pq_kp
                .as_ref()
                .map(HybridKemKeypair::export_for_vault),
            consumed_init_digests: self.consumed_init_digests.iter().copied().collect(),
            bundle: self.bundle.clone(),
        }
    }

    pub fn from_vault_export(exp: &ResponderPrekeyExport) -> Self {
        Self {
            identity: ConversationIdentityKeypair::from_vault_export(&exp.identity),
            signed_prekey: HybridKemKeypair::from_vault_export(exp.signed_prekey.clone()),
            signed_prekey_hqc256: exp
                .signed_prekey_hqc256
                .clone()
                .map(Hqc256Keypair::from_vault_export),
            one_time_x_secret: exp.one_time_x_secret,
            one_time_pq_kp: exp
                .one_time_pq_kp
                .clone()
                .map(HybridKemKeypair::from_vault_export),
            consumed_init_digests: exp
                .consumed_init_digests
                .iter()
                .copied()
                .take(MAX_CONSUMED_INIT_DIGESTS)
                .collect(),
            bundle: exp.bundle.clone(),
        }
    }
}

/// Initial handshake message sent by the initiator (`X25519 + ML-KEM-1024 + PQ-OPK + HQC-256`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqxdhInitMessage {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    #[serde(default)]
    pub cipher_suite_id: CipherSuiteId,
    pub initiator_verifying_key: [u8; 32],
    pub initiator_identity_dh_pk: [u8; 32],
    pub initiator_ephemeral_dh_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub ml_kem_1024_ct: Vec<u8>,
    pub hqc_256_ct: Option<Hqc256Ciphertext>,
    /// Ciphertext encapsulated to Responder's single-use `PQ-OPK` (`ML-KEM-1024` — `PQXDH-02`).
    #[serde(default, deserialize_with = "deserialize_opt_bytes_2048")]
    pub pq_opk_ct: Option<Vec<u8>>,
    pub used_one_time_prekey: bool,
    pub target_spk_x25519: [u8; 32],
    #[serde(default, deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub initiator_binding_signature: Vec<u8>,
    /// Initiator's persistent `Ed25519 + SLH-DSA-SHAKE-256f` key (bound into signature & transcript — `PQXDH-01`!).
    #[serde(default)]
    pub initiator_dual_verifying_key: Option<DualVerifyingKey>,
    /// Initiator's persistent `Ed25519 + ML-DSA-87` verifying key (bound into signature & transcript — `PQXDH-01`!).
    #[serde(default)]
    pub initiator_hybrid_pq_vk: Option<HybridPqVerifyingKey>,
    /// Mandatory Post-Quantum `Ed25519 + ML-DSA-87` binding signature by initiator (`PQXDH-01` FIXED!).
    #[serde(default)]
    pub initiator_pq_binding_signature: Option<HybridPqSignature>,
}

/// Shared cryptographic outputs derived identically by initiator and responder via Dual-PRF.
/// `RAT-02` FIXED: 5 strictly independent ratchet bootstrap keys (`hk_a2b`, `nhk_a2b`, `hk_b2a`, `nhk_b2a`, `init_resp_ck`)!
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqxdhSessionSecrets {
    pub root_key: SecretBytes<32>,
    pub header_key_a_to_b: SecretBytes<32>,
    pub next_header_key_a_to_b: SecretBytes<32>,
    pub header_key_b_to_a: SecretBytes<32>,
    pub next_header_key_b_to_a: SecretBytes<32>,
    pub init_resp_chain_key: SecretBytes<32>,
    pub mailbox_seed_a_to_b: SecretBytes<32>,
    pub mailbox_seed_b_to_a: SecretBytes<32>,
    #[zeroize(skip)]
    pub transcript_hash: [u8; 32],
}

impl core::fmt::Debug for PqxdhSessionSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqxdhSessionSecrets")
            .field("transcript_hash", &self.transcript_hash)
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Verify BOTH `Ed25519` (`verify_strict`) AND identity-bound `FIPS 205 SLH-DSA-SHAKE-256f`
/// over prekey bundle with fail-closed wall-clock expiry check (`VLN-03`, `VLN-63`).
pub fn verify_prekey_bundle(bundle: &SignedPrekeyBundle) -> Result<(), ShadowError> {
    let now = current_unix_secs()?;
    verify_prekey_bundle_at(bundle, now)
}

pub fn verify_prekey_bundle_at(
    bundle: &SignedPrekeyBundle,
    now_unix: u64,
) -> Result<(), ShadowError> {
    if bundle.protocol_version != PROTOCOL_VERSION_V2 {
        return Err(ShadowError::Crypto("unsupported PQXDH protocol version"));
    }
    if now_unix == 0 || bundle.expires_at_unix == 0 {
        return Err(ShadowError::Crypto(
            "fail-closed prekey expiry check: zero timestamp rejected",
        ));
    }
    if now_unix > bundle.expires_at_unix {
        return Err(ShadowError::Crypto(
            "prekey bundle expired (rotation enforced)",
        ));
    }
    if let Some(ref hpq) = bundle.hybrid_pq_verifying_key
        && hpq.ed25519_pk != bundle.identity_verifying_key
    {
        return Err(ShadowError::Crypto(
            "PQ identity binding violation: hybrid_pq_verifying_key.ed25519_pk != identity_verifying_key",
        ));
    }

    let msg = prekey_sign_transcript(
        bundle.protocol_version,
        bundle.cipher_suite_id,
        &bundle.identity_verifying_key,
        &bundle.identity_dh_pk,
        &bundle.signed_prekey_hybrid,
        bundle.signed_prekey_hqc256.as_ref(),
        bundle.hybrid_pq_verifying_key.as_ref(),
        bundle.one_time_dh_pk.as_ref(),
        bundle.one_time_pq_ek.as_deref(),
        bundle.expires_at_unix,
    );
    ConversationIdentityKeypair::verify(
        &bundle.identity_verifying_key,
        &msg,
        &bundle.prekey_signature,
    )?;

    let (Some(dvk), Some(dsig)) = (&bundle.dual_verifying_key, &bundle.dual_signature) else {
        return Err(ShadowError::Crypto(
            "downgrade rejected: mandatory FIPS 205 SLH-DSA dual signature missing",
        ));
    };
    if dvk.ed25519_pk != bundle.identity_verifying_key {
        return Err(ShadowError::Crypto(
            "PQ identity binding violation: dual_verifying_key.ed25519_pk != identity_verifying_key",
        ));
    }
    dvk.verify(&msg, dsig)?;
    if bundle.signed_prekey_hqc256.is_none() {
        return Err(ShadowError::Crypto(
            "downgrade rejected: mandatory FIPS 207 HQC-256 prekey missing",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn initiator_binding_sign_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    init_vk: &[u8; 32],
    init_slh_pk: &[u8],
    init_mldsa_pk: &[u8],
    init_dh_pk: &[u8; 32],
    init_eph_pk: &[u8; 32],
    target_spk_x25519: &[u8; 32],
    bob_id_vk: &[u8; 32],
    bob_slh_pk: &[u8],
    ml_ct: &[u8],
    hqc_ct: &[u8],
    pq_opk_ct: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(280);
    out.extend_from_slice(b"SHADOW-PQXDH-INIT-BIND-v4");
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&suite.as_u16().to_be_bytes());
    out.extend_from_slice(init_vk);
    out.extend_from_slice(init_dh_pk);
    out.extend_from_slice(init_eph_pk);
    out.extend_from_slice(target_spk_x25519);
    out.extend_from_slice(bob_id_vk);
    // PQXDH-01 FIX: Commit to BOTH initiator PQ public keys (SLH-DSA + ML-DSA), Bob's SLH-DSA key,
    // and ALL three KEM ciphertexts (ML-KEM-1024 + HQC-256 + PQ-OPK)!
    let digest = dual_prf_combine_parts(
        "SHADOW-PQXDH-INIT-BIND-DIGEST-v4",
        &[
            init_slh_pk,
            init_mldsa_pk,
            bob_slh_pk,
            ml_ct,
            hqc_ct,
            pq_opk_ct,
        ],
    );
    out.extend_from_slice(digest.as_bytes());
    out
}

fn init_message_replay_digest(init_msg: &PqxdhInitMessage) -> [u8; 32] {
    let hqc_ct = init_msg
        .hqc_256_ct
        .as_ref()
        .map_or(b"".as_slice(), |c| c.bytes.as_slice());
    let pq_opk_ct = init_msg.pq_opk_ct.as_deref().unwrap_or(b"");
    *dual_prf_combine_parts(
        "SHADOW-PQXDH-REPLAY-DIGEST-v4",
        &[
            &init_msg.initiator_verifying_key,
            &init_msg.initiator_ephemeral_dh_pk,
            &init_msg.ml_kem_1024_ct,
            hqc_ct,
            pq_opk_ct,
        ],
    )
    .as_bytes()
}

/// Initiator (Alice) side of Quad-Hybrid PQXDH (`X25519 + ML-KEM-1024 + PQ-OPK + HQC-256`).
pub fn initiate_pqxdh(
    alice_identity: &ConversationIdentityKeypair,
    bob_bundle: &SignedPrekeyBundle,
) -> Result<(PqxdhInitMessage, PqxdhSessionSecrets), ShadowError> {
    verify_prekey_bundle(bob_bundle)?;

    let ek_bytes = Zeroizing::new(hybrid_random_array::<32>()?);
    let ek_secret = X25519StaticSecret::from(*ek_bytes);
    let ek_pk = X25519PublicKey::from(&ek_secret).to_bytes();

    let dh1 = alice_identity.dh(&bob_bundle.signed_prekey_hybrid.x25519)?;
    let dh2 = contributory_x25519_dh(&ek_bytes, &bob_bundle.identity_dh_pk)?;
    let dh3 = contributory_x25519_dh(&ek_bytes, &bob_bundle.signed_prekey_hybrid.x25519)?;
    let dh4 = match bob_bundle.one_time_dh_pk {
        Some(opk) => Some(contributory_x25519_dh(&ek_bytes, &opk)?),
        None => None,
    };

    let (ml_ct, ss_pq_lattice) =
        encapsulate_ml_kem_only(&bob_bundle.signed_prekey_hybrid.ml_kem_1024)?;

    let (pq_opk_ct, ss_pq_opk) = match bob_bundle.one_time_pq_ek.as_deref() {
        Some(ek) => {
            let (ct, ss) = encapsulate_ml_kem_only(ek)?;
            (Some(ct), Some(ss))
        }
        None => (None, None),
    };

    let hqc_pk = bob_bundle
        .signed_prekey_hqc256
        .as_ref()
        .ok_or(ShadowError::Crypto(
            "mandatory FIPS 207 HQC-256 prekey missing",
        ))?;
    let (hqc_ct, ss_pq_code) = Hqc256Keypair::encapsulate_to_pk(hqc_pk)?;

    let bob_slh_pk = bob_bundle
        .dual_verifying_key
        .as_ref()
        .map_or(b"".as_slice(), |k| k.slh_dsa_pk.as_slice());
    let bind_msg = initiator_binding_sign_bytes(
        bob_bundle.protocol_version,
        bob_bundle.cipher_suite_id,
        &alice_identity.verifying_key,
        &alice_identity.dual_verifying_key().slh_dsa_pk,
        &alice_identity.hybrid_pq_verifying_key().ml_dsa_pk,
        &alice_identity.dh_public_key,
        &ek_pk,
        &bob_bundle.signed_prekey_hybrid.x25519,
        &bob_bundle.identity_verifying_key,
        bob_slh_pk,
        &ml_ct,
        &hqc_ct.bytes,
        pq_opk_ct.as_deref().unwrap_or(b""),
    );
    let initiator_binding_signature = alice_identity.sign(&bind_msg).to_vec();
    let initiator_pq_binding_signature = alice_identity.sign_hybrid_pq(&bind_msg)?;

    let init_msg = PqxdhInitMessage {
        protocol_version: bob_bundle.protocol_version,
        cipher_suite_id: bob_bundle.cipher_suite_id,
        initiator_verifying_key: alice_identity.verifying_key,
        initiator_identity_dh_pk: alice_identity.dh_public_key,
        initiator_ephemeral_dh_pk: ek_pk,
        ml_kem_1024_ct: ml_ct,
        hqc_256_ct: Some(hqc_ct),
        pq_opk_ct,
        used_one_time_prekey: dh4.is_some(),
        target_spk_x25519: bob_bundle.signed_prekey_hybrid.x25519,
        initiator_binding_signature,
        initiator_dual_verifying_key: Some(alice_identity.dual_verifying_key().clone()),
        initiator_hybrid_pq_vk: Some(alice_identity.hybrid_pq_verifying_key().clone()),
        initiator_pq_binding_signature: Some(initiator_pq_binding_signature),
    };

    let secrets = derive_session_secrets(
        &dh1,
        &dh2,
        &dh3,
        dh4.as_ref(),
        &ss_pq_lattice,
        ss_pq_opk.as_ref(),
        &ss_pq_code,
        &init_msg,
        bob_bundle,
    );
    Ok((init_msg, secrets))
}

/// Responder (Bob) side of Quad-Hybrid PQXDH (`PQXDH-01`, `PQXDH-02` FIXED!).
/// Enforces prekey expiry, replay protection, mandatory `ML-DSA-87` + `Ed25519` initiator binding
/// (covering `slh_dsa_pk` & `ml_dsa_pk`), AND verifies everything BEFORE burning single-use OPKs!
pub fn respond_pqxdh(
    bob_state: &mut ResponderPrekeyState,
    init_msg: &PqxdhInitMessage,
) -> Result<PqxdhSessionSecrets, ShadowError> {
    let now = current_unix_secs()?;
    if bob_state.bundle.expires_at_unix == 0 || now > bob_state.bundle.expires_at_unix {
        return Err(ShadowError::Crypto(
            "responder prekey bundle expired (fail-closed)",
        ));
    }
    if init_msg.protocol_version != bob_state.bundle.protocol_version
        || init_msg.cipher_suite_id != bob_state.bundle.cipher_suite_id
    {
        return Err(ShadowError::Crypto(
            "mismatched PQXDH version or cipher suite",
        ));
    }
    if init_msg.target_spk_x25519 != bob_state.bundle.signed_prekey_hybrid.x25519 {
        return Err(ShadowError::Crypto("mismatched target signed prekey"));
    }

    // PQXDH-02: Reject replayed init messages (even when bundle has no OPK)!
    let init_digest = init_message_replay_digest(init_msg);
    if bob_state.consumed_init_digests.contains(&init_digest) {
        return Err(ShadowError::Crypto(
            "replayed PQXDH init message rejected by responder replay cache",
        ));
    }

    let (Some(hqc_kp), Some(hqc_ct)) = (&bob_state.signed_prekey_hqc256, &init_msg.hqc_256_ct)
    else {
        return Err(ShadowError::Crypto(
            "downgrade rejected: mandatory FIPS 207 HQC-256 prekey or ciphertext missing",
        ));
    };

    // PQXDH-01 FIX: Require BOTH initiator_dual_verifying_key AND initiator_hybrid_pq_vk + ML-DSA-87 sig!
    let init_dvk = init_msg
        .initiator_dual_verifying_key
        .as_ref()
        .ok_or(ShadowError::Crypto(
            "downgrade rejected: missing initiator_dual_verifying_key",
        ))?;
    if init_dvk.ed25519_pk != init_msg.initiator_verifying_key {
        return Err(ShadowError::Crypto(
            "initiator dual_verifying_key does not match initiator_verifying_key",
        ));
    }
    let init_hpq_vk = init_msg
        .initiator_hybrid_pq_vk
        .as_ref()
        .ok_or(ShadowError::Crypto(
            "downgrade rejected: missing initiator_hybrid_pq_vk (ML-DSA-87)",
        ))?;
    if init_hpq_vk.ed25519_pk != init_msg.initiator_verifying_key {
        return Err(ShadowError::Crypto(
            "initiator hybrid_pq_vk does not match initiator_verifying_key",
        ));
    }
    let init_pq_sig =
        init_msg
            .initiator_pq_binding_signature
            .as_ref()
            .ok_or(ShadowError::Crypto(
                "downgrade rejected: missing initiator ML-DSA-87 binding signature",
            ))?;

    let bob_slh_pk = bob_state
        .bundle
        .dual_verifying_key
        .as_ref()
        .map_or(b"".as_slice(), |k| k.slh_dsa_pk.as_slice());
    let bind_msg = initiator_binding_sign_bytes(
        init_msg.protocol_version,
        init_msg.cipher_suite_id,
        &init_msg.initiator_verifying_key,
        &init_dvk.slh_dsa_pk,
        &init_hpq_vk.ml_dsa_pk,
        &init_msg.initiator_identity_dh_pk,
        &init_msg.initiator_ephemeral_dh_pk,
        &init_msg.target_spk_x25519,
        &bob_state.bundle.identity_verifying_key,
        bob_slh_pk,
        &init_msg.ml_kem_1024_ct,
        &hqc_ct.bytes,
        init_msg.pq_opk_ct.as_deref().unwrap_or(b""),
    );
    ConversationIdentityKeypair::verify(
        &init_msg.initiator_verifying_key,
        &bind_msg,
        &init_msg.initiator_binding_signature,
    )?;
    init_hpq_vk.verify(&bind_msg, init_pq_sig)?;

    // Perform ALL DH & KEM computations BEFORE consuming single-use OPKs (`PQXDH-02` FIXED)!
    let dh1 = bob_state
        .signed_prekey
        .x25519_dh(&init_msg.initiator_identity_dh_pk)?;
    let dh2 = bob_state.identity.dh(&init_msg.initiator_ephemeral_dh_pk)?;
    let dh3 = bob_state
        .signed_prekey
        .x25519_dh(&init_msg.initiator_ephemeral_dh_pk)?;

    let dh4 = if init_msg.used_one_time_prekey {
        let opk_ref = bob_state
            .one_time_x_secret
            .as_ref()
            .ok_or(ShadowError::Crypto(
                "one-time prekey missing or already consumed (replay rejected)",
            ))?;
        Some(contributory_x25519_dh(
            opk_ref,
            &init_msg.initiator_ephemeral_dh_pk,
        )?)
    } else if bob_state.bundle.one_time_dh_pk.is_some() {
        return Err(ShadowError::Crypto(
            "OPK downgrade rejected: bundle advertised one_time_dh_pk but initiator omitted it",
        ));
    } else {
        None
    };

    let ss_pq_opk = match (&bob_state.one_time_pq_kp, &init_msg.pq_opk_ct) {
        (Some(pq_kp), Some(ct)) => Some(pq_kp.decapsulate_ml_kem_only(ct)?),
        (None, None) => {
            if bob_state.bundle.one_time_pq_ek.is_some() {
                return Err(ShadowError::Crypto(
                    "PQ-OPK already consumed (replay rejected)",
                ));
            }
            None
        }
        (Some(_), None) => {
            return Err(ShadowError::Crypto(
                "PQ-OPK downgrade rejected: bundle advertised one_time_pq_ek but initiator omitted pq_opk_ct",
            ));
        }
        (None, Some(_)) => {
            return Err(ShadowError::Crypto(
                "PQ-OPK missing or already consumed (replay rejected)",
            ));
        }
    };

    let ss_pq_lattice = bob_state
        .signed_prekey
        .decapsulate_ml_kem_only(&init_msg.ml_kem_1024_ct)?;
    let ss_pq_code = hqc_kp.decapsulate_ct(hqc_ct)?;

    // ALL signature checks, DH checks, and KEM decapsulations PASSED -> NOW atomically burn OPKs & record replay digest!
    if let Some(mut burned_x) = bob_state.one_time_x_secret.take() {
        burned_x.zeroize();
    }
    let _ = bob_state.one_time_pq_kp.take(); // ZeroizeOnDrop
    while bob_state.consumed_init_digests.len() >= MAX_CONSUMED_INIT_DIGESTS {
        bob_state.consumed_init_digests.pop_front();
    }
    bob_state.consumed_init_digests.push_back(init_digest);

    Ok(derive_session_secrets(
        &dh1,
        &dh2,
        &dh3,
        dh4.as_ref(),
        &ss_pq_lattice,
        ss_pq_opk.as_ref(),
        &ss_pq_code,
        init_msg,
        &bob_state.bundle,
    ))
}

#[allow(clippy::too_many_arguments)]
fn prekey_sign_transcript(
    protocol_version: u16,
    suite: CipherSuiteId,
    id_vk: &[u8; 32],
    id_dh_pk: &[u8; 32],
    spk: &HybridKemPublicKey,
    hqc_pk: Option<&Hqc256PublicKey>,
    hybrid_pq_vk: Option<&HybridPqVerifyingKey>,
    one_time_dh_pk: Option<&[u8; 32]>,
    one_time_pq_ek: Option<&[u8]>,
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512 + spk.ml_kem_1024.len());
    out.extend_from_slice(b"SHADOW-OMEGA-QUAD-PQXDH-SPK-SIG-v4");
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&suite.as_u16().to_be_bytes());
    out.extend_from_slice(id_vk);
    out.extend_from_slice(id_dh_pk);
    out.extend_from_slice(&spk.x25519);
    out.extend_from_slice(&(spk.ml_kem_1024.len() as u64).to_be_bytes());
    out.extend_from_slice(&spk.ml_kem_1024);
    if let Some(h) = hqc_pk {
        out.push(1);
        out.extend_from_slice(&(h.bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(&h.bytes);
    } else {
        out.push(0);
    }
    if let Some(hpq) = hybrid_pq_vk {
        out.push(1);
        out.extend_from_slice(&(hpq.ml_dsa_pk.len() as u64).to_be_bytes());
        out.extend_from_slice(&hpq.ml_dsa_pk);
    } else {
        out.push(0);
    }
    if let Some(opk) = one_time_dh_pk {
        out.push(1);
        out.extend_from_slice(opk);
    } else {
        out.push(0);
    }
    if let Some(pq_ek) = one_time_pq_ek {
        out.push(1);
        out.extend_from_slice(&(pq_ek.len() as u64).to_be_bytes());
        out.extend_from_slice(pq_ek);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn derive_session_secrets(
    dh1: &SecretBytes<32>,
    dh2: &SecretBytes<32>,
    dh3: &SecretBytes<32>,
    dh4: Option<&SecretBytes<32>>,
    ss_pq_lattice: &SecretBytes<32>,
    ss_pq_opk: Option<&SecretBytes<32>>,
    ss_pq_code: &SecretBytes<32>,
    init_msg: &PqxdhInitMessage,
    bob_bundle: &SignedPrekeyBundle,
) -> PqxdhSessionSecrets {
    let hqc_pk_slice: &[u8] = bob_bundle
        .signed_prekey_hqc256
        .as_ref()
        .map_or(b"", |k| k.bytes.as_slice());
    let hqc_ct_slice: &[u8] = init_msg
        .hqc_256_ct
        .as_ref()
        .map_or(b"", |c| c.bytes.as_slice());
    let bob_slh_pk: &[u8] = bob_bundle
        .dual_verifying_key
        .as_ref()
        .map_or(b"", |k| k.slh_dsa_pk.as_slice());
    let init_slh_pk: &[u8] = init_msg
        .initiator_dual_verifying_key
        .as_ref()
        .map_or(b"", |k| k.slh_dsa_pk.as_slice());
    let init_mldsa_pk: &[u8] = init_msg
        .initiator_hybrid_pq_vk
        .as_ref()
        .map_or(b"", |k| k.ml_dsa_pk.as_slice());
    let opk_slice: &[u8] = bob_bundle
        .one_time_dh_pk
        .as_ref()
        .map_or(b"", |k| k.as_slice());
    let pq_opk_ek_slice: &[u8] = bob_bundle.one_time_pq_ek.as_deref().unwrap_or(b"");
    let pq_opk_ct_slice: &[u8] = init_msg.pq_opk_ct.as_deref().unwrap_or(b"");

    let transcript_secret = dual_prf_combine_parts(
        PQXDH_DOMAIN,
        &[
            &init_msg.protocol_version.to_be_bytes(),
            &init_msg.cipher_suite_id.as_u16().to_be_bytes(),
            &init_msg.initiator_verifying_key,
            init_slh_pk,
            init_mldsa_pk,
            &init_msg.initiator_identity_dh_pk,
            &init_msg.initiator_ephemeral_dh_pk,
            &bob_bundle.identity_verifying_key,
            bob_slh_pk,
            &bob_bundle.identity_dh_pk,
            &bob_bundle.signed_prekey_hybrid.x25519,
            &bob_bundle.signed_prekey_hybrid.ml_kem_1024,
            &init_msg.ml_kem_1024_ct,
            hqc_pk_slice,
            hqc_ct_slice,
            opk_slice,
            pq_opk_ek_slice,
            pq_opk_ct_slice,
            &bob_bundle.expires_at_unix.to_be_bytes(),
        ],
    );
    let transcript_hash = *transcript_secret.as_bytes();

    let d4_slice: &[u8] = dh4.map_or(b"", |d| d.as_bytes().as_slice());
    let pq_opk_ss_slice: &[u8] = ss_pq_opk.map_or(b"", |s| s.as_bytes().as_slice());

    let master = dual_prf_combine_parts(
        "SHADOW-OMEGA-QUAD-PQXDH-MASTER-v4",
        &[
            dh1.as_bytes(),
            dh2.as_bytes(),
            dh3.as_bytes(),
            d4_slice,
            ss_pq_lattice.as_bytes(),
            pq_opk_ss_slice,
            ss_pq_code.as_bytes(),
            &transcript_hash,
        ],
    );

    let root_key = dual_prf_combine_parts("SHADOW-PQXDH-ROOT-KEY-v4", &[master.as_bytes()]);
    let header_key_a_to_b =
        dual_prf_combine_parts("SHADOW-PQXDH-HDR-A-TO-B-v4", &[master.as_bytes()]);
    let next_header_key_a_to_b =
        dual_prf_combine_parts("SHADOW-PQXDH-NHDR-A-TO-B-v4", &[master.as_bytes()]);
    let header_key_b_to_a =
        dual_prf_combine_parts("SHADOW-PQXDH-HDR-B-TO-A-v4", &[master.as_bytes()]);
    let next_header_key_b_to_a =
        dual_prf_combine_parts("SHADOW-PQXDH-NHDR-B-TO-A-v4", &[master.as_bytes()]);
    let init_resp_chain_key =
        dual_prf_combine_parts("SHADOW-PQXDH-INIT-RESP-CK-v4", &[master.as_bytes()]);
    let mailbox_seed_a_to_b =
        dual_prf_combine_parts("SHADOW-PQXDH-MBOX-A-TO-B-v4", &[master.as_bytes()]);
    let mailbox_seed_b_to_a =
        dual_prf_combine_parts("SHADOW-PQXDH-MBOX-B-TO-A-v4", &[master.as_bytes()]);

    PqxdhSessionSecrets {
        root_key,
        header_key_a_to_b,
        next_header_key_a_to_b,
        header_key_b_to_a,
        next_header_key_b_to_a,
        init_resp_chain_key,
        mailbox_seed_a_to_b,
        mailbox_seed_b_to_a,
        transcript_hash,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn quad_pqxdh_binds_initiator_slh_dsa_pk_and_protects_pq_opk_from_unauthenticated_burn() {
        let alice = ConversationIdentityKeypair::generate().unwrap();
        let mut bob = ResponderPrekeyState::generate(true).unwrap();
        assert!(bob.bundle.one_time_pq_ek.is_some());

        let (init_msg, alice_sec) = initiate_pqxdh(&alice, &bob.bundle).unwrap();

        // PQXDH-01: MITM swapping initiator_dual_verifying_key.slh_dsa_pk MUST fail WITHOUT burning Bob's OPKs!
        let mut mitm_swap = init_msg.clone();
        let attacker = ConversationIdentityKeypair::generate().unwrap();
        if let Some(ref mut dvk) = mitm_swap.initiator_dual_verifying_key {
            dvk.slh_dsa_pk = attacker.dual_verifying_key().slh_dsa_pk.clone();
        }
        assert!(respond_pqxdh(&mut bob, &mitm_swap).is_err());
        // PQXDH-02: Bob's OPKs MUST still be intact after rejecting forged init!
        assert!(bob.one_time_x_secret.is_some());
        assert!(bob.one_time_pq_kp.is_some());

        // Legitimate init succeeds & produces identical independent 5-key bootstrap!
        let bob_sec = respond_pqxdh(&mut bob, &init_msg).unwrap();
        assert_eq!(alice_sec.root_key, bob_sec.root_key);
        assert_eq!(alice_sec.transcript_hash, bob_sec.transcript_hash);
        assert_ne!(
            alice_sec.header_key_b_to_a,
            alice_sec.next_header_key_b_to_a
        );
        assert_ne!(alice_sec.header_key_b_to_a, alice_sec.init_resp_chain_key);

        // Replaying same init_msg MUST fail!
        assert!(respond_pqxdh(&mut bob, &init_msg).is_err());
    }
}
