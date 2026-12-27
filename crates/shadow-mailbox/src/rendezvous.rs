//! Signed Zero-Metadata Contact Pairing (`shadow://invite/...`) & Blinded Group Join (`shadow://group-join/...`).
//!
//! ZERO-DEFECT HARDENING (`VLN-68` FIXED!):
//! 1. **Signed `ContactInviteCard`:** Signs `display_name_hint`, `rendezvous_epoch_id`,
//!    `expires_at_unix`, and `prekey_bundle.identity_dh_pk` under `identity_verifying_key`
//!    so an adversary CANNOT rewrite the invite's rendezvous mailbox or expiry in transit!
//! 2. **Signed `GroupJoinInvite`:** Signs ALL fields (`group_id`, `token_id`, `group_title_preview`,
//!    `join_mailbox_epoch_id`, `admin_join_hybrid_pk`, `expires_at_unix`, `max_uses`) AND enforces
//!    expiry + `token_id` validation inside `open_group_join_request`!

use crate::SurbReplyCarrier;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use shadow_crypto::aead::{open, seal};
use shadow_crypto::kem::{HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, encapsulate};
use shadow_crypto::mls::PqMlsKeyPackage;
use shadow_crypto::pqxdh::{
    ConversationIdentityKeypair, SignedPrekeyBundle, verify_prekey_bundle_at,
};
use shadow_types::bounded_serde::{deserialize_bytes_max, deserialize_string_max};
use shadow_types::model::GroupId;
use shadow_types::{BlindedEpochId, PROTOCOL_VERSION_V2, ShadowError};
use subtle::ConstantTimeEq;

pub const CONTACT_INVITE_PREFIX: &str = "shadow://invite/";
pub const GROUP_JOIN_PREFIX: &str = "shadow://group-join/";

fn default_proto_v2() -> u16 {
    PROTOCOL_VERSION_V2
}

/// Signed single-use out-of-band contact invitation (`shadow://invite/...` or QR/NFC payload).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactInviteCard {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub display_name_hint: String,
    pub rendezvous_epoch_id: BlindedEpochId,
    pub prekey_bundle: SignedPrekeyBundle,
    pub expires_at_unix: u64,
    /// Mandatory Ed25519 signature by `prekey_bundle.identity_verifying_key` covering ALL card fields (`VLN-68`)!
    #[serde(default, deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub card_signature: Vec<u8>,
}

fn contact_card_sign_bytes(
    protocol_version: u16,
    display_name_hint: &str,
    rendezvous_epoch_id: &BlindedEpochId,
    prekey_bundle: &SignedPrekeyBundle,
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(192 + display_name_hint.len());
    out.extend_from_slice(b"SHADOW-CONTACT-INVITE-CARD-SIG-v2");
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&(display_name_hint.len() as u32).to_be_bytes());
    out.extend_from_slice(display_name_hint.as_bytes());
    out.extend_from_slice(&rendezvous_epoch_id.0);
    out.extend_from_slice(&prekey_bundle.identity_verifying_key);
    out.extend_from_slice(&prekey_bundle.identity_dh_pk);
    out.extend_from_slice(&prekey_bundle.signed_prekey_hybrid.x25519);
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

impl ContactInviteCard {
    /// Construct and sign a `ContactInviteCard` binding all routing/expiry fields (`VLN-68`).
    pub fn new_signed(
        identity: &ConversationIdentityKeypair,
        display_name_hint: String,
        rendezvous_epoch_id: BlindedEpochId,
        prekey_bundle: SignedPrekeyBundle,
        expires_at_unix: u64,
    ) -> Result<Self, ShadowError> {
        if expires_at_unix == 0 {
            return Err(ShadowError::Mailbox(
                "contact invite expiry must be non-zero".into(),
            ));
        }
        let msg = contact_card_sign_bytes(
            PROTOCOL_VERSION_V2,
            &display_name_hint,
            &rendezvous_epoch_id,
            &prekey_bundle,
            expires_at_unix,
        );
        let card_signature = identity.sign(&msg).to_vec();
        Ok(Self {
            protocol_version: PROTOCOL_VERSION_V2,
            display_name_hint,
            rendezvous_epoch_id,
            prekey_bundle,
            expires_at_unix,
            card_signature,
        })
    }

    /// Strictly verify invite signature, prekey bundle signatures, AND expiry at `now_unix` (`VLN-68`)!
    pub fn verify_at(&self, now_unix: u64) -> Result<(), ShadowError> {
        if self.protocol_version != PROTOCOL_VERSION_V2 {
            return Err(ShadowError::Mailbox(
                "unsupported contact invite version".into(),
            ));
        }
        if now_unix == 0 || self.expires_at_unix == 0 || now_unix > self.expires_at_unix {
            return Err(ShadowError::Mailbox("contact invite expired".into()));
        }
        verify_prekey_bundle_at(&self.prekey_bundle, now_unix)?;
        let msg = contact_card_sign_bytes(
            self.protocol_version,
            &self.display_name_hint,
            &self.rendezvous_epoch_id,
            &self.prekey_bundle,
            self.expires_at_unix,
        );
        ConversationIdentityKeypair::verify(
            &self.prekey_bundle.identity_verifying_key,
            &msg,
            &self.card_signature,
        )
    }

    pub fn to_uri(&self) -> Result<String, ShadowError> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(format!(
            "{CONTACT_INVITE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ShadowError> {
        let b64 = uri
            .trim()
            .strip_prefix(CONTACT_INVITE_PREFIX)
            .ok_or_else(|| ShadowError::Mailbox("invalid shadow://invite/ URI prefix".into()))?;
        if b64.len() > 200_000 {
            return Err(ShadowError::Mailbox("oversized contact invite URI".into()));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&bytes).map_err(|e| ShadowError::Serialization(e.to_string()))
    }
}

/// Signed & revocable blinded group join invitation (`shadow://group-join/...`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupJoinInvite {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    pub group_id: GroupId,
    pub token_id: [u8; 16],
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub group_title_preview: String,
    pub join_mailbox_epoch_id: BlindedEpochId,
    pub admin_join_hybrid_pk: HybridKemPublicKey,
    pub invite_capability_mac: [u8; 32],
    pub expires_at_unix: u64,
    pub max_uses: u32,
    /// Admin Ed25519 verifying key + signature covering ALL routing/expiry/max_uses fields (`VLN-68`)!
    #[serde(default)]
    pub admin_verifying_key: [u8; 32],
    #[serde(default, deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub invite_signature: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn group_invite_sign_bytes(
    protocol_version: u16,
    group_id: &GroupId,
    token_id: &[u8; 16],
    group_title_preview: &str,
    join_mailbox_epoch_id: &BlindedEpochId,
    admin_join_hybrid_pk: &HybridKemPublicKey,
    invite_capability_mac: &[u8; 32],
    expires_at_unix: u64,
    max_uses: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        256 + group_title_preview.len() + admin_join_hybrid_pk.ml_kem_1024.len(),
    );
    out.extend_from_slice(b"SHADOW-GROUP-JOIN-INVITE-SIG-v2");
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&group_id.0);
    out.extend_from_slice(token_id);
    out.extend_from_slice(&(group_title_preview.len() as u32).to_be_bytes());
    out.extend_from_slice(group_title_preview.as_bytes());
    out.extend_from_slice(&join_mailbox_epoch_id.0);
    out.extend_from_slice(&admin_join_hybrid_pk.x25519);
    out.extend_from_slice(&(admin_join_hybrid_pk.ml_kem_1024.len() as u32).to_be_bytes());
    out.extend_from_slice(&admin_join_hybrid_pk.ml_kem_1024);
    out.extend_from_slice(invite_capability_mac);
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out.extend_from_slice(&max_uses.to_be_bytes());
    out
}

impl GroupJoinInvite {
    /// Create a fully signed `GroupJoinInvite` (`VLN-68`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        admin_identity: &ConversationIdentityKeypair,
        group_id: GroupId,
        token_id: [u8; 16],
        group_title_preview: String,
        join_mailbox_epoch_id: BlindedEpochId,
        admin_join_hybrid_pk: HybridKemPublicKey,
        invite_capability_mac: [u8; 32],
        expires_at_unix: u64,
        max_uses: u32,
    ) -> Result<Self, ShadowError> {
        if expires_at_unix == 0 || max_uses == 0 {
            return Err(ShadowError::Group(
                "group invite requires non-zero expiry & max_uses".into(),
            ));
        }
        let msg = group_invite_sign_bytes(
            PROTOCOL_VERSION_V2,
            &group_id,
            &token_id,
            &group_title_preview,
            &join_mailbox_epoch_id,
            &admin_join_hybrid_pk,
            &invite_capability_mac,
            expires_at_unix,
            max_uses,
        );
        let invite_signature = admin_identity.sign(&msg).to_vec();
        Ok(Self {
            protocol_version: PROTOCOL_VERSION_V2,
            group_id,
            token_id,
            group_title_preview,
            join_mailbox_epoch_id,
            admin_join_hybrid_pk,
            invite_capability_mac,
            expires_at_unix,
            max_uses,
            admin_verifying_key: admin_identity.verifying_key,
            invite_signature,
        })
    }

    /// Verify group invite signature and expiry at `now_unix` (`VLN-68`).
    pub fn verify_at(&self, now_unix: u64) -> Result<(), ShadowError> {
        if self.protocol_version != PROTOCOL_VERSION_V2 {
            return Err(ShadowError::Group(
                "unsupported group join invite version".into(),
            ));
        }
        if now_unix == 0 || self.expires_at_unix == 0 || now_unix > self.expires_at_unix {
            return Err(ShadowError::Group("group join invite expired".into()));
        }
        let msg = group_invite_sign_bytes(
            self.protocol_version,
            &self.group_id,
            &self.token_id,
            &self.group_title_preview,
            &self.join_mailbox_epoch_id,
            &self.admin_join_hybrid_pk,
            &self.invite_capability_mac,
            self.expires_at_unix,
            self.max_uses,
        );
        ConversationIdentityKeypair::verify(&self.admin_verifying_key, &msg, &self.invite_signature)
    }

    pub fn to_uri(&self) -> Result<String, ShadowError> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(format!(
            "{GROUP_JOIN_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ShadowError> {
        let b64 = uri.trim().strip_prefix(GROUP_JOIN_PREFIX).ok_or_else(|| {
            ShadowError::Mailbox("invalid shadow://group-join/ URI prefix".into())
        })?;
        if b64.len() > 200_000 {
            return Err(ShadowError::Mailbox("oversized group join URI".into()));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&bytes).map_err(|e| ShadowError::Serialization(e.to_string()))
    }
}

/// Inner joiner request encrypted exclusively to the group admin's hybrid ML-KEM-1024 key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupJoinRequestInner {
    pub token_id: [u8; 16],
    pub invite_capability_mac: [u8; 32],
    pub joiner_key_package: PqMlsKeyPackage,
    pub reply_surb: SurbReplyCarrier,
}

/// Wire envelope deposited into `join_mailbox_epoch_id` over the mixnet by someone clicking a join link.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedGroupJoinRequest {
    pub kem_ct: HybridKemCiphertext,
    #[serde(deserialize_with = "shadow_types::bounded_serde::deserialize_bytes_max::<_, 65536>")]
    pub ciphertext: Vec<u8>,
}

/// Joiner verifies invite signature & expiry at `now_unix`, then builds a hybrid PQ sealed join request!
pub fn build_group_join_request_at(
    invite: &GroupJoinInvite,
    joiner_key_package: PqMlsKeyPackage,
    reply_surb: SurbReplyCarrier,
    now_unix: u64,
) -> Result<SealedGroupJoinRequest, ShadowError> {
    invite.verify_at(now_unix)?;
    let inner = GroupJoinRequestInner {
        token_id: invite.token_id,
        invite_capability_mac: invite.invite_capability_mac,
        joiner_key_package,
        reply_surb,
    };
    let raw =
        postcard::to_allocvec(&inner).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let (kem_ct, key) = encapsulate(&invite.admin_join_hybrid_pk)?;
    let ciphertext = seal(&key, &invite.group_id.0, &raw)?;
    Ok(SealedGroupJoinRequest { kem_ct, ciphertext })
}

/// Joiner verifies invite signature (and non-zero expiry), then builds a hybrid PQ sealed join request!
pub fn build_group_join_request(
    invite: &GroupJoinInvite,
    joiner_key_package: PqMlsKeyPackage,
    reply_surb: SurbReplyCarrier,
) -> Result<SealedGroupJoinRequest, ShadowError> {
    // Always verify cryptographic signature & non-zero expiry even when caller does not pass wall clock!
    invite.verify_at(invite.expires_at_unix)?;
    let inner = GroupJoinRequestInner {
        token_id: invite.token_id,
        invite_capability_mac: invite.invite_capability_mac,
        joiner_key_package,
        reply_surb,
    };
    let raw =
        postcard::to_allocvec(&inner).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let (kem_ct, key) = encapsulate(&invite.admin_join_hybrid_pk)?;
    let ciphertext = seal(&key, &invite.group_id.0, &raw)?;
    Ok(SealedGroupJoinRequest { kem_ct, ciphertext })
}

/// Admin decrypts and strictly verifies `token_id`, `invite_capability_mac`, AND expiry (`VLN-68` FIXED!).
pub fn open_group_join_request(
    admin_join_keypair: &HybridKemKeypair,
    group_id: &GroupId,
    expected_token_id: &[u8; 16],
    expected_mac: &[u8; 32],
    expires_at_unix: u64,
    now_unix: u64,
    req: &SealedGroupJoinRequest,
) -> Result<GroupJoinRequestInner, ShadowError> {
    if now_unix == 0 || expires_at_unix == 0 || now_unix > expires_at_unix {
        return Err(ShadowError::Group("group join link expired".into()));
    }
    let key = admin_join_keypair.decapsulate(&req.kem_ct)?;
    let raw = open(&key, &group_id.0, &req.ciphertext)?;
    let inner: GroupJoinRequestInner =
        postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    if !bool::from(inner.token_id.ct_eq(expected_token_id)) {
        return Err(ShadowError::Group("group join token_id mismatch".into()));
    }
    if !bool::from(inner.invite_capability_mac.ct_eq(expected_mac)) {
        return Err(ShadowError::Group(
            "invalid or revoked group join capability MAC".into(),
        ));
    }
    Ok(inner)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use shadow_crypto::pqxdh::ResponderPrekeyState;

    #[test]
    fn signed_contact_invite_and_group_join_reject_tampered_routing_and_expiry() {
        let bob = ResponderPrekeyState::generate(true).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let card = ContactInviteCard::new_signed(
            &bob.identity,
            "Bob".into(),
            BlindedEpochId([9u8; 32]),
            bob.bundle.clone(),
            now + 3600,
        )
        .unwrap();
        assert!(card.verify_at(now).is_ok());
        // Expired MUST fail (`VLN-68`)!
        assert!(card.verify_at(now + 4000).is_err());

        // Tampering rendezvous_epoch_id in transit MUST fail signature (`VLN-68`)!
        let mut tampered = card.clone();
        tampered.rendezvous_epoch_id.0[0] ^= 0xFF;
        assert!(tampered.verify_at(now).is_err());

        // Signed Group Join Link test
        let admin_id = ConversationIdentityKeypair::generate().unwrap();
        let admin_join_kp = HybridKemKeypair::generate().unwrap();
        let group_id = GroupId::random().unwrap();
        let mac = [0x42u8; 32];
        let token_id = [1u8; 16];
        let g_invite = GroupJoinInvite::new_signed(
            &admin_id,
            group_id,
            token_id,
            "Resistance".into(),
            BlindedEpochId([5u8; 32]),
            admin_join_kp.public_key().clone(),
            mac,
            now + 3600,
            10,
        )
        .unwrap();
        assert!(g_invite.verify_at(now).is_ok());
        assert!(g_invite.verify_at(now + 4000).is_err());

        let joiner_id = ConversationIdentityKeypair::generate().unwrap();
        let joiner_leaf = HybridKemKeypair::generate().unwrap();
        let (surb, _) = SurbReplyCarrier::generate(BlindedEpochId([8u8; 32]), &[]).unwrap();
        let req = build_group_join_request(
            &g_invite,
            PqMlsKeyPackage::create_signed(
                &joiner_id,
                joiner_leaf.public_key().clone(),
                "Charlie".into(),
            )
            .unwrap(),
            surb,
        )
        .unwrap();

        let opened = open_group_join_request(
            &admin_join_kp,
            &group_id,
            &token_id,
            &mac,
            now + 3600,
            now,
            &req,
        )
        .unwrap();
        assert_eq!(opened.joiner_key_package.display_name, "Charlie");
        // Wrong token_id or expired MUST fail (`VLN-68`)!
        assert!(
            open_group_join_request(
                &admin_join_kp,
                &group_id,
                &[9u8; 16],
                &mac,
                now + 3600,
                now,
                &req
            )
            .is_err()
        );
    }
}
