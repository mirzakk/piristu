//! Cryptographic Plausible Deniability (DAKE / OTR-Style Designated-Verifier Message Auth).
//!
//! ZERO-DEFECT HARDENING (`VLN-60`, `PRT-35` FIXED):
//! - Uses keyed Dual-PRF MAC (`BLAKE3-keyed ⊕ KMAC-SHA3-512`)!
//! - `DeniableMacTag` implements `PartialEq` strictly in constant time (`subtle::ConstantTimeEq`)!

use crate::dual_prf::dual_prf_keyed_mac_32;
use shadow_types::SecretBytes;
use subtle::ConstantTimeEq;

/// Designated-verifier deniable MAC tag (symmetric, mutually forgeable, constant-time `Eq`).
#[derive(Debug, Clone, Copy)]
pub struct DeniableMacTag(pub [u8; 32]);

impl PartialEq for DeniableMacTag {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for DeniableMacTag {}

/// Compute a deniable symmetric authenticator bound to the shared session key and transcript.
pub fn compute_deniable_mac(
    shared_session_secret: &SecretBytes<32>,
    transcript_context: &[u8],
    message_bytes: &[u8],
) -> DeniableMacTag {
    let tag = dual_prf_keyed_mac_32(
        shared_session_secret,
        "SHADOW-OMEGA-DAKE-DENIABLE-MAC-v2",
        &[transcript_context, message_bytes],
    );
    DeniableMacTag(tag)
}

/// Constant-time verification of a deniable designated-verifier MAC.
pub fn verify_deniable_mac(
    shared_session_secret: &SecretBytes<32>,
    transcript_context: &[u8],
    message_bytes: &[u8],
    candidate: &DeniableMacTag,
) -> bool {
    let expected = compute_deniable_mac(shared_session_secret, transcript_context, message_bytes);
    expected == *candidate
}

/// Explicitly demonstrates third-party forgeability (for deniability verification tests).
pub fn simulate_forged_transcript_mac(
    revealed_session_secret: &SecretBytes<32>,
    transcript_context: &[u8],
    forged_message: &[u8],
) -> DeniableMacTag {
    compute_deniable_mac(revealed_session_secret, transcript_context, forged_message)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn dake_mac_authenticates_peers_and_is_forgeable_for_cryptographic_deniability() {
        let shared = SecretBytes::<32>::random().unwrap();
        let ctx = b"session-transcript-42";
        let real_tag = compute_deniable_mac(&shared, ctx, b"real message");
        assert!(verify_deniable_mac(
            &shared,
            ctx,
            b"real message",
            &real_tag
        ));
        assert!(!verify_deniable_mac(&shared, ctx, b"tampered", &real_tag));

        let forged_tag = simulate_forged_transcript_mac(&shared, ctx, b"forged statement");
        assert!(verify_deniable_mac(
            &shared,
            ctx,
            b"forged statement",
            &forged_tag
        ));
    }
}
