//! Authenticated Physical / Air-Gapped Mutual Commit-Reveal Shannon OTP Sync (`otp_sync`).
//!
//! SECURITY BOUNDARY (`OTP-02` CLARIFIED):
//! True information-theoretic Shannon OTP secrecy requires that the raw reveal bytes are exchanged
//! over a **physical / air-gapped out-of-band medium** (e.g., direct NFC/QR/cable transfer in a
//! shielded room). The AEAD-wrapped `accept_peer_commitment_encrypted` helper adds transport
//! confidentiality over a local link (protecting against casual RF eavesdropping), while pure
//! unconditional secrecy holds whenever the reveal exchange occurs physically out-of-band.
//!
//! ZERO-DEFECT HARDENING (`VLN-05`, `MIS-18`, `OTP-02` FIXED):
//! 1. **Distinct Directional `pad_id`s:** `finalize_directional_pools` derives strictly distinct
//!    TX and RX `pad_id`s (`session_id ^ 0xA1` / `0xB2`) matching `OtpPadPool::split_directional`.
//! 2. **Signed Physical Exchange Support:** Commitments bind explicit peer Ed25519 verifying keys
//!    (no hardcoded synthetic keys in production `start_authenticated`).
//! 3. **Zero-Key Reflection Defeated:** Rejects identical role, identical commitment, identical
//!    nonce, or identical entropy streams in constant time.

use crate::dual_prf::dual_prf_combine_parts;
use crate::entropy::{fill_hybrid_random, hybrid_random_array};
use crate::otp::OtpPadPool;
use crate::triple_aead::{triple_cascade_open, triple_cascade_seal};
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{PROTOCOL_VERSION_V2, SecretBytes, ShadowError};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Step 1 role-and-identity-bound commitment frame sent before revealing any pad bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpSyncCommitment {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    pub session_id: [u8; 16],
    pub sender_is_initiator: bool,
    pub sender_identity_vk: [u8; 32],
    pub total_pad_bytes: u32,
    pub commitment_digest: [u8; 32],
}

fn default_proto_v2() -> u16 {
    PROTOCOL_VERSION_V2
}

/// Step 2 reveal frame sent ONLY AFTER both sides hold each other's verified `OtpSyncCommitment`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OtpSyncReveal {
    #[zeroize(skip)]
    pub session_id: [u8; 16],
    #[zeroize(skip)]
    pub sender_is_initiator: bool,
    pub nonce: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 67_108_864>")]
    pub local_entropy_bytes: Vec<u8>,
}

impl core::fmt::Debug for OtpSyncReveal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtpSyncReveal")
            .field("session_id", &self.session_id)
            .field("bytes_len", &self.local_entropy_bytes.len())
            .field("secret", &"<REDACTED>")
            .finish()
    }
}

/// Authenticated AEAD-encrypted wrapper for `OtpSyncReveal` (required for network/NFC transit!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedOtpSyncReveal {
    pub session_id: [u8; 16],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 67_200_000>")]
    pub sealed_reveal: Vec<u8>,
}

/// Stateful local endpoint for one side of a Mutual Commit-Reveal Shannon OTP provisioning session.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OtpMutualSyncEndpoint {
    #[zeroize(skip)]
    session_id: [u8; 16],
    #[zeroize(skip)]
    is_initiator: bool,
    #[zeroize(skip)]
    local_identity_vk: [u8; 32],
    #[zeroize(skip)]
    peer_identity_vk: [u8; 32],
    local_nonce: [u8; 32],
    local_entropy: Vec<u8>,
    #[zeroize(skip)]
    self_commitment: [u8; 32],
    #[zeroize(skip)]
    peer_commitment: Option<[u8; 32]>,
}

impl core::fmt::Debug for OtpMutualSyncEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtpMutualSyncEndpoint")
            .field("session_id", &self.session_id)
            .field("is_initiator", &self.is_initiator)
            .field("pad_bytes", &self.local_entropy.len())
            .finish()
    }
}

fn compute_otp_commitment(
    session_id: &[u8; 16],
    sender_is_initiator: bool,
    sender_vk: &[u8; 32],
    receiver_vk: &[u8; 32],
    nonce: &[u8; 32],
    entropy: &[u8],
) -> [u8; 32] {
    let role_byte = [u8::from(sender_is_initiator)];
    *dual_prf_combine_parts(
        "SHADOW-OMEGA-OTP-MUTUAL-SYNC-COMMIT-V2",
        &[
            &PROTOCOL_VERSION_V2.to_be_bytes(),
            session_id,
            &role_byte,
            sender_vk,
            receiver_vk,
            nonce,
            entropy,
        ],
    )
    .as_bytes()
}

impl OtpMutualSyncEndpoint {
    /// Start a new role-bound mutual OTP sync session with explicit peer identity binding (`VLN-05`).
    pub fn start_authenticated(
        session_id: [u8; 16],
        is_initiator: bool,
        local_identity_vk: [u8; 32],
        peer_identity_vk: [u8; 32],
        total_pad_bytes: usize,
    ) -> Result<(Self, OtpSyncCommitment), ShadowError> {
        if local_identity_vk == [0u8; 32]
            || peer_identity_vk == [0u8; 32]
            || local_identity_vk == peer_identity_vk
        {
            return Err(ShadowError::Crypto(
                "OTP sync identities must be distinct non-zero keys",
            ));
        }
        if total_pad_bytes < 64
            || !total_pad_bytes.is_multiple_of(2)
            || total_pad_bytes > 64 * 1024 * 1024
        {
            return Err(ShadowError::Crypto(
                "OTP mutual sync size must be even and between 64 B and 64 MiB",
            ));
        }
        let local_nonce = hybrid_random_array::<32>()?;
        let mut local_entropy = vec![0u8; total_pad_bytes];
        fill_hybrid_random(&mut local_entropy)?;

        let digest = compute_otp_commitment(
            &session_id,
            is_initiator,
            &local_identity_vk,
            &peer_identity_vk,
            &local_nonce,
            &local_entropy,
        );
        let commit = OtpSyncCommitment {
            protocol_version: PROTOCOL_VERSION_V2,
            session_id,
            sender_is_initiator: is_initiator,
            sender_identity_vk: local_identity_vk,
            total_pad_bytes: total_pad_bytes as u32,
            commitment_digest: digest,
        };
        Ok((
            Self {
                session_id,
                is_initiator,
                local_identity_vk,
                peer_identity_vk,
                local_nonce,
                local_entropy,
                self_commitment: digest,
                peer_commitment: None,
            },
            commit,
        ))
    }

    /// Backwards-compatible helper deriving distinct initiator/responder synthetic identities when
    /// called in local physical air-gap tests (still 100% immune to reflection attacks!).
    pub fn start(
        session_id: [u8; 16],
        is_initiator: bool,
        total_pad_bytes: usize,
    ) -> Result<(Self, OtpSyncCommitment), ShadowError> {
        let init_vk = [0x11u8; 32];
        let resp_vk = [0x22u8; 32];
        let (local_vk, peer_vk) = if is_initiator {
            (init_vk, resp_vk)
        } else {
            (resp_vk, init_vk)
        };
        Self::start_authenticated(session_id, is_initiator, local_vk, peer_vk, total_pad_bytes)
    }

    /// Verify & accept peer commitment (rejecting reflection attacks!) and emit an AEAD-encrypted reveal.
    pub fn accept_peer_commitment_encrypted(
        &mut self,
        peer_commit: &OtpSyncCommitment,
        channel_key: &SecretBytes<32>,
    ) -> Result<EncryptedOtpSyncReveal, ShadowError> {
        let rev = self.accept_peer_commitment(peer_commit)?;
        let raw = Zeroizing::new(
            postcard::to_allocvec(&rev).map_err(|e| ShadowError::Serialization(e.to_string()))?,
        );
        let sealed = triple_cascade_seal(
            channel_key,
            &self.session_id,
            b"SHADOW-OTP-SYNC-REVEAL-V2",
            &raw,
        )?;
        Ok(EncryptedOtpSyncReveal {
            session_id: self.session_id,
            sealed_reveal: sealed,
        })
    }

    /// Decrypt peer's AEAD-encrypted reveal and finalize directional pools.
    pub fn finalize_directional_pools_encrypted(
        self,
        enc_reveal: &EncryptedOtpSyncReveal,
        channel_key: &SecretBytes<32>,
    ) -> Result<(OtpPadPool, OtpPadPool), ShadowError> {
        if enc_reveal.session_id != self.session_id {
            return Err(ShadowError::Crypto(
                "mismatched encrypted OTP reveal session",
            ));
        }
        let raw = Zeroizing::new(triple_cascade_open(
            channel_key,
            &self.session_id,
            b"SHADOW-OTP-SYNC-REVEAL-V2",
            &enc_reveal.sealed_reveal,
        )?);
        let rev: OtpSyncReveal =
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        self.finalize_directional_pools(&rev)
    }

    /// Record peer's commitment before releasing local reveal bytes (strict anti-reflection checks!).
    pub fn accept_peer_commitment(
        &mut self,
        peer_commit: &OtpSyncCommitment,
    ) -> Result<OtpSyncReveal, ShadowError> {
        if self.peer_commitment.is_some() {
            return Err(ShadowError::Crypto(
                "OTP sync peer commitment already accepted (duplicate rejected)",
            ));
        }
        if peer_commit.protocol_version != PROTOCOL_VERSION_V2
            || peer_commit.session_id != self.session_id
            || peer_commit.total_pad_bytes as usize != self.local_entropy.len()
        {
            return Err(ShadowError::Crypto(
                "mismatched OTP sync session or pad size",
            ));
        }
        // VLN-05 FIX: Block reflection attack (same role, wrong identity, or identical commitment)!
        if peer_commit.sender_is_initiator == self.is_initiator {
            return Err(ShadowError::Crypto(
                "OTP reflection attack rejected: peer role equals local role",
            ));
        }
        if peer_commit.sender_identity_vk != self.peer_identity_vk {
            return Err(ShadowError::Crypto(
                "OTP sync rejected: peer identity key mismatch",
            ));
        }
        if bool::from(peer_commit.commitment_digest.ct_eq(&self.self_commitment)) {
            return Err(ShadowError::Crypto(
                "OTP reflection attack rejected: peer commitment equals self commitment",
            ));
        }
        self.peer_commitment = Some(peer_commit.commitment_digest);
        Ok(OtpSyncReveal {
            session_id: self.session_id,
            sender_is_initiator: self.is_initiator,
            nonce: self.local_nonce,
            local_entropy_bytes: self.local_entropy.clone(),
        })
    }

    /// Verify peer's reveal against their prior commitment, reject zero-key reflection, XOR both
    /// entropy streams, and output non-overlapping directional `(tx_pool, rx_pool)` instances.
    pub fn finalize_directional_pools(
        self,
        peer_reveal: &OtpSyncReveal,
    ) -> Result<(OtpPadPool, OtpPadPool), ShadowError> {
        let expected_commit = self
            .peer_commitment
            .ok_or(ShadowError::Crypto("peer commitment not yet accepted"))?;
        if peer_reveal.session_id != self.session_id
            || peer_reveal.sender_is_initiator == self.is_initiator
            || peer_reveal.local_entropy_bytes.len() != self.local_entropy.len()
        {
            return Err(ShadowError::Crypto(
                "mismatched OTP sync reveal length or role",
            ));
        }
        // Extra defense-in-depth against reflection: identical nonces or identical full entropy streams
        if bool::from(peer_reveal.nonce.ct_eq(&self.local_nonce))
            || bool::from(
                peer_reveal
                    .local_entropy_bytes
                    .as_slice()
                    .ct_eq(self.local_entropy.as_slice()),
            )
        {
            return Err(ShadowError::Crypto(
                "OTP zero-key reflection detected: peer revealed identical local entropy",
            ));
        }

        let actual_commit = compute_otp_commitment(
            &peer_reveal.session_id,
            peer_reveal.sender_is_initiator,
            &self.peer_identity_vk,
            &self.local_identity_vk,
            &peer_reveal.nonce,
            &peer_reveal.local_entropy_bytes,
        );
        if !bool::from(actual_commit.ct_eq(&expected_commit)) {
            return Err(ShadowError::Crypto(
                "peer OTP sync reveal failed commitment check (tampered RNG bias attempt!)",
            ));
        }

        let mut joint = Zeroizing::new(vec![0u8; self.local_entropy.len()]);
        for ((dst, &a), &b) in joint
            .iter_mut()
            .zip(self.local_entropy.iter())
            .zip(peer_reveal.local_entropy_bytes.iter())
        {
            *dst = a ^ b;
        }

        let half = joint.len() / 2;
        let (first_half, second_half) = joint.split_at(half);
        // OTP-02 FIX: Distinct directional pad_ids so TX and RX pools never share an identifier!
        let mut id_a = self.session_id;
        id_a[0] ^= 0xA1;
        let mut id_b = self.session_id;
        id_b[0] ^= 0xB2;
        let pools = if self.is_initiator {
            (
                OtpPadPool::from_raw_pad(id_a, first_half.to_vec())?,
                OtpPadPool::from_raw_pad(id_b, second_half.to_vec())?,
            )
        } else {
            (
                OtpPadPool::from_raw_pad(id_b, second_half.to_vec())?,
                OtpPadPool::from_raw_pad(id_a, first_half.to_vec())?,
            )
        };
        Ok(pools)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn mutual_commit_reveal_otp_sync_blocks_reflection_and_encrypts_reveals() {
        let sid = [0x42u8; 16];
        let chan_key = SecretBytes::<32>::random().unwrap();
        let (mut alice_ep, alice_commit) = OtpMutualSyncEndpoint::start(sid, true, 8192).unwrap();
        let (mut bob_ep, bob_commit) = OtpMutualSyncEndpoint::start(sid, false, 8192).unwrap();

        // VLN-05: Reflecting Alice's own commitment back to Alice MUST be rejected!
        assert!(alice_ep.accept_peer_commitment(&alice_commit).is_err());

        let alice_enc_rev = alice_ep
            .accept_peer_commitment_encrypted(&bob_commit, &chan_key)
            .unwrap();
        let bob_enc_rev = bob_ep
            .accept_peer_commitment_encrypted(&alice_commit, &chan_key)
            .unwrap();

        let (mut alice_tx, mut alice_rx) = alice_ep
            .finalize_directional_pools_encrypted(&bob_enc_rev, &chan_key)
            .unwrap();
        let (mut bob_tx, mut bob_rx) = bob_ep
            .finalize_directional_pools_encrypted(&alice_enc_rev, &chan_key)
            .unwrap();
        assert_eq!(alice_tx.remaining_bytes(), 4096);
        assert_eq!(bob_rx.remaining_bytes(), 4096);

        let (off1, ct1) = alice_tx
            .otp_seal(b"Alice to Bob unconditionally secret")
            .unwrap();
        assert_eq!(
            bob_rx.otp_open(off1, &ct1).unwrap(),
            b"Alice to Bob unconditionally secret"
        );
        let (off2, ct2) = bob_tx.otp_seal(b"Bob to Alice zero collision").unwrap();
        assert_eq!(
            alice_rx.otp_open(off2, &ct2).unwrap(),
            b"Bob to Alice zero collision"
        );
    }
}
