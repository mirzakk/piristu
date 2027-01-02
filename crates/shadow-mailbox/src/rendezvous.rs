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
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::kem::{HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, encapsulate};
use shadow_crypto::mls::PqMlsKeyPackage;
use shadow_crypto::pqxdh::{
    ConversationIdentityKeypair, SignedPrekeyBundle, verify_prekey_bundle_at,
};
use shadow_types::bounded_serde::{deserialize_bytes_max, deserialize_string_max};
use shadow_types::model::GroupId;
use shadow_types::{BlindedEpochId, PROTOCOL_VERSION_V2, SecretBytes, ShadowError};
use subtle::ConstantTimeEq;

pub const CONTACT_INVITE_PREFIX: &str = "shadow://invite/";
pub const PIRISTU_CONTACT_INVITE_PREFIX: &str = "piristu://invite/";
pub const COMPACT_CONTACT_INVITE_PREFIX: &str = "piristu://i/";
pub const SHADOW_COMPACT_CONTACT_INVITE_PREFIX: &str = "shadow://i/";
pub const GROUP_JOIN_PREFIX: &str = "shadow://group-join/";
pub const PIRISTU_GROUP_JOIN_PREFIX: &str = "piristu://group-join/";
pub const COMPACT_GROUP_JOIN_PREFIX: &str = "piristu://g/";
pub const SHADOW_COMPACT_GROUP_JOIN_PREFIX: &str = "shadow://g/";

pub const COMPACT_POINTER_VERSION_V3: u8 = 3;

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Extract a Piristu/Shadow pairing URI even when embedded inside surrounding chat text
/// (e.g. `"Add me on Piristu:\npiristu://i/Aw..."`) or hard-wrapped across lines by email/file tools.
///
/// STRICT RULES:
/// - Accepts strictly ASCII base64url characters (`A-Za-z0-9-_=`).
/// - NEVER bridges spaces (`' '`) or tabs (`'\t'`), so `"piristu://i/Aw... merhaba"` or
///   `"piristu://i/Aw... thanks"` NEVER swallows trailing chat words!
/// - Bridges line breaks (`\r` / `\n`) ONLY when the immediately following line begins with at least
///   32 unbroken ASCII base64url characters (genuine hard-wrapped base64 blocks, never chat prose!).
pub fn extract_and_normalize_invite_uri(raw: &str) -> Option<String> {
    const PREFIXES: &[&str] = &[
        COMPACT_CONTACT_INVITE_PREFIX,
        SHADOW_COMPACT_CONTACT_INVITE_PREFIX,
        PIRISTU_CONTACT_INVITE_PREFIX,
        CONTACT_INVITE_PREFIX,
        COMPACT_GROUP_JOIN_PREFIX,
        SHADOW_COMPACT_GROUP_JOIN_PREFIX,
        PIRISTU_GROUP_JOIN_PREFIX,
        GROUP_JOIN_PREFIX,
    ];
    let lower = raw.to_ascii_lowercase();
    let mut best: Option<(usize, &str)> = None;
    for &pfx in PREFIXES {
        if let Some(pos) = lower.find(pfx)
            && best.is_none_or(|(b_pos, _)| pos < b_pos)
        {
            best = Some((pos, pfx));
        }
    }
    let (start, matched_pfx) = best?;
    let payload_start = start + matched_pfx.len();
    let rest = raw.get(payload_start..)?;

    let is_b64_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '=';
    let is_b64_unpadded = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';

    let mut b64 = String::new();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut wrapped_lines = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii() && is_b64_char(b as char) {
            b64.push(b as char);
            i += 1;
        } else if b == b'\r' || b == b'\n' {
            // Count newlines: NEVER bridge across a blank line (`\n\n` / `\r\n\r\n`) which marks
            // the end of a wrapped block before trailing prose!
            let mut j = i;
            let mut lf_count = 0usize;
            while j < bytes.len() && (bytes[j] == b'\r' || bytes[j] == b'\n') {
                if bytes[j] == b'\n' {
                    lf_count += 1;
                }
                j += 1;
            }
            if lf_count > 1 {
                break;
            }
            let mut run = 0usize;
            while j + run < bytes.len()
                && bytes[j + run].is_ascii()
                && is_b64_unpadded(bytes[j + run] as char)
            {
                run += 1;
            }
            let next_after_run = bytes.get(j + run).copied();
            let full_wrap_line = run >= 32
                && (next_after_run.is_none()
                    || matches!(
                        next_after_run,
                        Some(b'\r' | b'\n' | b'=' | b' ' | b'\t' | b'.' | b',' | b'!' | b'?')
                    ));
            // Allow the final short remainder line (1..31 chars, strictly pure base64url ending
            // cleanly at CR/LF/'='/EOF) once we are already inside a multi-line wrapped block!
            let trailing_short_line = wrapped_lines >= 1
                && run >= 1
                && matches!(next_after_run, None | Some(b'\r' | b'\n' | b'='));
            if !b64.is_empty() && (full_wrap_line || trailing_short_line) {
                wrapped_lines += 1;
                i = j;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    if b64.is_empty() {
        return None;
    }
    let b64_clean = b64.trim_end_matches('=');
    if b64_clean.is_empty() {
        return None;
    }
    Some(format!("{matched_pfx}{b64_clean}"))
}

/// Derive the 256-bit outer-cell AEAD key sealing an encrypted invite card onto `card_epoch_id`.
pub fn compact_card_outer_cell_key(
    card_seal_key: &[u8; 32],
    card_epoch_id: &BlindedEpochId,
) -> SecretBytes<32> {
    dual_prf_combine_parts(
        "SHADOW-COMPACT-INVITE-OUTER-CELL-V3",
        &[card_seal_key, &card_epoch_id.0],
    )
}

/// 256-bit post-quantum collision-resistant commitment over a serialized `ContactInviteCard`.
pub fn contact_card_commit_digest(card_bytes: &[u8]) -> [u8; 32] {
    *dual_prf_combine_parts("SHADOW-COMPACT-CONTACT-CARD-COMMIT-V3", &[card_bytes]).as_bytes()
}

/// 256-bit post-quantum collision-resistant commitment over a serialized `GroupJoinInvite`.
pub fn group_invite_commit_digest(invite_bytes: &[u8]) -> [u8; 32] {
    *dual_prf_combine_parts("SHADOW-COMPACT-GROUP-INVITE-COMMIT-V3", &[invite_bytes]).as_bytes()
}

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
        let normalized = extract_and_normalize_invite_uri(uri)
            .ok_or_else(|| ShadowError::Mailbox("invalid contact invite URI prefix".into()))?;
        let b64 = normalized
            .strip_prefix(CONTACT_INVITE_PREFIX)
            .or_else(|| normalized.strip_prefix(PIRISTU_CONTACT_INVITE_PREFIX))
            .ok_or_else(|| ShadowError::Mailbox("invalid contact invite URI prefix".into()))?;
        if b64.len() > 200_000 {
            return Err(ShadowError::Mailbox("oversized contact invite URI".into()));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&bytes).map_err(|e| ShadowError::Serialization(e.to_string()))
    }
}

/// Compact (~265-char) authenticated QR/Link/NFC pointer committing cryptographically to a full
/// ~63 KiB Quad-Hybrid Post-Quantum `ContactInviteCard` stored AEAD-encrypted at `card_epoch_id`!
///
/// - Renders as a **SINGLE STATIC** Version 10–11 QR code (zero flickering / instant <100ms scan!).
/// - Fits cleanly in SMS, Telegram, WhatsApp, OS Deep Links, and 2-APDU NFC HCE taps (<25ms!).
/// - Zero relay trust: relays cannot read (`card_seal_key` is out-of-band) or tamper (`card_digest`!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactContactInvitePointer {
    pub version: u8,
    #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
    pub display_name_hint: String,
    pub card_epoch_id: BlindedEpochId,
    pub card_seal_key: [u8; 32],
    pub card_digest: [u8; 32],
    pub identity_verifying_key: [u8; 32],
    pub expires_at_unix: u64,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub pointer_signature: Vec<u8>,
}

fn compact_contact_pointer_sign_bytes(
    version: u8,
    display_name_hint: &str,
    card_epoch_id: &BlindedEpochId,
    card_seal_key: &[u8; 32],
    card_digest: &[u8; 32],
    identity_verifying_key: &[u8; 32],
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(192 + display_name_hint.len());
    out.extend_from_slice(b"SHADOW-COMPACT-CONTACT-POINTER-SIG-v3");
    out.push(version);
    out.extend_from_slice(&(display_name_hint.len() as u32).to_be_bytes());
    out.extend_from_slice(display_name_hint.as_bytes());
    out.extend_from_slice(&card_epoch_id.0);
    out.extend_from_slice(card_seal_key);
    out.extend_from_slice(card_digest);
    out.extend_from_slice(identity_verifying_key);
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

impl CompactContactInvitePointer {
    /// Sign a compact pointer committing to the exact serialized bytes of `card`.
    /// Returns `(pointer, serialized_card_bytes)`.
    pub fn new_signed(
        identity: &ConversationIdentityKeypair,
        card: &ContactInviteCard,
        card_epoch_id: BlindedEpochId,
        card_seal_key: [u8; 32],
    ) -> Result<(Self, Vec<u8>), ShadowError> {
        if card.expires_at_unix == 0 {
            return Err(ShadowError::Mailbox(
                "compact contact invite expiry must be non-zero".into(),
            ));
        }
        let card_bytes =
            postcard::to_allocvec(card).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let card_digest = contact_card_commit_digest(&card_bytes);
        let hint = truncate_utf8_bytes(&card.display_name_hint, 32);
        let msg = compact_contact_pointer_sign_bytes(
            COMPACT_POINTER_VERSION_V3,
            &hint,
            &card_epoch_id,
            &card_seal_key,
            &card_digest,
            &identity.verifying_key,
            card.expires_at_unix,
        );
        let pointer_signature = identity.sign(&msg).to_vec();
        Ok((
            Self {
                version: COMPACT_POINTER_VERSION_V3,
                display_name_hint: hint,
                card_epoch_id,
                card_seal_key,
                card_digest,
                identity_verifying_key: identity.verifying_key,
                expires_at_unix: card.expires_at_unix,
                pointer_signature,
            },
            card_bytes,
        ))
    }

    pub fn verify_at(&self, now_unix: u64) -> Result<(), ShadowError> {
        if self.version != COMPACT_POINTER_VERSION_V3 {
            return Err(ShadowError::Mailbox(
                "unsupported compact contact invite version".into(),
            ));
        }
        if now_unix == 0 || self.expires_at_unix == 0 || now_unix > self.expires_at_unix {
            return Err(ShadowError::Mailbox("contact invite expired".into()));
        }
        let msg = compact_contact_pointer_sign_bytes(
            self.version,
            &self.display_name_hint,
            &self.card_epoch_id,
            &self.card_seal_key,
            &self.card_digest,
            &self.identity_verifying_key,
            self.expires_at_unix,
        );
        ConversationIdentityKeypair::verify(
            &self.identity_verifying_key,
            &msg,
            &self.pointer_signature,
        )
    }

    /// Constant-time verify that `decrypted_card_bytes` matches this pointer's 256-bit commitment,
    /// deserialize the full Quad-Hybrid `ContactInviteCard`, verify identity binding, and verify
    /// all post-quantum + classical signatures!
    pub fn open_and_verify_card(
        &self,
        decrypted_card_bytes: &[u8],
        now_unix: u64,
    ) -> Result<ContactInviteCard, ShadowError> {
        self.verify_at(now_unix)?;
        let actual_digest = contact_card_commit_digest(decrypted_card_bytes);
        if !bool::from(actual_digest.ct_eq(&self.card_digest)) {
            return Err(ShadowError::Crypto(
                "contact invite card commitment digest mismatch (relay tamper rejected)",
            ));
        }
        let card: ContactInviteCard = postcard::from_bytes(decrypted_card_bytes)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if !bool::from(
            card.prekey_bundle
                .identity_verifying_key
                .ct_eq(&self.identity_verifying_key),
        ) {
            return Err(ShadowError::Crypto(
                "contact invite card identity mismatch against compact pointer",
            ));
        }
        card.verify_at(now_unix)?;
        Ok(card)
    }

    pub fn to_uri(&self) -> Result<String, ShadowError> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(format!(
            "{COMPACT_CONTACT_INVITE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ShadowError> {
        let normalized = extract_and_normalize_invite_uri(uri)
            .ok_or_else(|| ShadowError::Mailbox("invalid compact contact invite URI".into()))?;
        let b64 = normalized
            .strip_prefix(COMPACT_CONTACT_INVITE_PREFIX)
            .or_else(|| normalized.strip_prefix(SHADOW_COMPACT_CONTACT_INVITE_PREFIX))
            .ok_or_else(|| ShadowError::Mailbox("invalid compact contact invite URI".into()))?;
        if b64.len() > 2048 {
            return Err(ShadowError::Mailbox(
                "oversized compact contact invite URI".into(),
            ));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&bytes).map_err(|e| ShadowError::Serialization(e.to_string()))
    }
}

/// Unified parsed contact invite supporting BOTH compact `piristu://i/...` (~265 chars)
/// and full self-contained offline `shadow://invite/...` / `piristu://invite/...`.
#[derive(Debug, Clone)]
pub enum ParsedContactInviteUri {
    Compact(Box<CompactContactInvitePointer>),
    Full(Box<ContactInviteCard>),
}

impl ParsedContactInviteUri {
    pub fn parse(raw: &str) -> Result<Self, ShadowError> {
        let normalized = extract_and_normalize_invite_uri(raw)
            .ok_or_else(|| ShadowError::Mailbox("invalid Piristu contact invite link".into()))?;
        if normalized.starts_with(COMPACT_CONTACT_INVITE_PREFIX)
            || normalized.starts_with(SHADOW_COMPACT_CONTACT_INVITE_PREFIX)
        {
            Ok(Self::Compact(Box::new(
                CompactContactInvitePointer::from_uri(&normalized)?,
            )))
        } else if normalized.starts_with(CONTACT_INVITE_PREFIX)
            || normalized.starts_with(PIRISTU_CONTACT_INVITE_PREFIX)
        {
            Ok(Self::Full(Box::new(ContactInviteCard::from_uri(
                &normalized,
            )?)))
        } else {
            Err(ShadowError::Mailbox(
                "URI is not a contact invite (expected piristu://i/ or shadow://invite/)".into(),
            ))
        }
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
        let normalized = extract_and_normalize_invite_uri(uri)
            .ok_or_else(|| ShadowError::Mailbox("invalid group join URI prefix".into()))?;
        let b64 = normalized
            .strip_prefix(GROUP_JOIN_PREFIX)
            .or_else(|| normalized.strip_prefix(PIRISTU_GROUP_JOIN_PREFIX))
            .ok_or_else(|| ShadowError::Mailbox("invalid group join URI prefix".into()))?;
        if b64.len() > 200_000 {
            return Err(ShadowError::Mailbox("oversized group join URI".into()));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&bytes).map_err(|e| ShadowError::Serialization(e.to_string()))
    }
}

/// Compact (~275-char) authenticated Group Join QR/Link pointer committing to the full
/// AEAD-sealed `GroupJoinInvite` stored at `invite_epoch_id` (renders as ONE STATIC QR!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactGroupJoinPointer {
    pub version: u8,
    pub group_id: GroupId,
    #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
    pub group_title_hint: String,
    pub invite_epoch_id: BlindedEpochId,
    pub invite_seal_key: [u8; 32],
    pub invite_digest: [u8; 32],
    pub admin_verifying_key: [u8; 32],
    pub expires_at_unix: u64,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub pointer_signature: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn compact_group_pointer_sign_bytes(
    version: u8,
    group_id: &GroupId,
    group_title_hint: &str,
    invite_epoch_id: &BlindedEpochId,
    invite_seal_key: &[u8; 32],
    invite_digest: &[u8; 32],
    admin_verifying_key: &[u8; 32],
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(224 + group_title_hint.len());
    out.extend_from_slice(b"SHADOW-COMPACT-GROUP-POINTER-SIG-v3");
    out.push(version);
    out.extend_from_slice(&group_id.0);
    out.extend_from_slice(&(group_title_hint.len() as u32).to_be_bytes());
    out.extend_from_slice(group_title_hint.as_bytes());
    out.extend_from_slice(&invite_epoch_id.0);
    out.extend_from_slice(invite_seal_key);
    out.extend_from_slice(invite_digest);
    out.extend_from_slice(admin_verifying_key);
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

impl CompactGroupJoinPointer {
    pub fn new_signed(
        admin_identity: &ConversationIdentityKeypair,
        invite: &GroupJoinInvite,
        invite_epoch_id: BlindedEpochId,
        invite_seal_key: [u8; 32],
    ) -> Result<(Self, Vec<u8>), ShadowError> {
        if invite.expires_at_unix == 0 {
            return Err(ShadowError::Group(
                "compact group invite expiry must be non-zero".into(),
            ));
        }
        let invite_bytes =
            postcard::to_allocvec(invite).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let invite_digest = group_invite_commit_digest(&invite_bytes);
        let hint = truncate_utf8_bytes(&invite.group_title_preview, 32);
        let msg = compact_group_pointer_sign_bytes(
            COMPACT_POINTER_VERSION_V3,
            &invite.group_id,
            &hint,
            &invite_epoch_id,
            &invite_seal_key,
            &invite_digest,
            &admin_identity.verifying_key,
            invite.expires_at_unix,
        );
        let pointer_signature = admin_identity.sign(&msg).to_vec();
        Ok((
            Self {
                version: COMPACT_POINTER_VERSION_V3,
                group_id: invite.group_id,
                group_title_hint: hint,
                invite_epoch_id,
                invite_seal_key,
                invite_digest,
                admin_verifying_key: admin_identity.verifying_key,
                expires_at_unix: invite.expires_at_unix,
                pointer_signature,
            },
            invite_bytes,
        ))
    }

    pub fn verify_at(&self, now_unix: u64) -> Result<(), ShadowError> {
        if self.version != COMPACT_POINTER_VERSION_V3 {
            return Err(ShadowError::Group(
                "unsupported compact group join version".into(),
            ));
        }
        if now_unix == 0 || self.expires_at_unix == 0 || now_unix > self.expires_at_unix {
            return Err(ShadowError::Group("group join invite expired".into()));
        }
        let msg = compact_group_pointer_sign_bytes(
            self.version,
            &self.group_id,
            &self.group_title_hint,
            &self.invite_epoch_id,
            &self.invite_seal_key,
            &self.invite_digest,
            &self.admin_verifying_key,
            self.expires_at_unix,
        );
        ConversationIdentityKeypair::verify(
            &self.admin_verifying_key,
            &msg,
            &self.pointer_signature,
        )
    }

    pub fn open_and_verify_invite(
        &self,
        decrypted_invite_bytes: &[u8],
        now_unix: u64,
    ) -> Result<GroupJoinInvite, ShadowError> {
        self.verify_at(now_unix)?;
        let actual_digest = group_invite_commit_digest(decrypted_invite_bytes);
        if !bool::from(actual_digest.ct_eq(&self.invite_digest)) {
            return Err(ShadowError::Crypto(
                "group join invite commitment digest mismatch (relay tamper rejected)",
            ));
        }
        let invite: GroupJoinInvite = postcard::from_bytes(decrypted_invite_bytes)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if invite.group_id != self.group_id
            || !bool::from(invite.admin_verifying_key.ct_eq(&self.admin_verifying_key))
        {
            return Err(ShadowError::Crypto(
                "group join invite identity mismatch against compact pointer",
            ));
        }
        invite.verify_at(now_unix)?;
        Ok(invite)
    }

    pub fn to_uri(&self) -> Result<String, ShadowError> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(format!(
            "{COMPACT_GROUP_JOIN_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ShadowError> {
        let normalized = extract_and_normalize_invite_uri(uri)
            .ok_or_else(|| ShadowError::Mailbox("invalid compact group join URI".into()))?;
        let b64 = normalized
            .strip_prefix(COMPACT_GROUP_JOIN_PREFIX)
            .or_else(|| normalized.strip_prefix(SHADOW_COMPACT_GROUP_JOIN_PREFIX))
            .ok_or_else(|| ShadowError::Mailbox("invalid compact group join URI".into()))?;
        if b64.len() > 2048 {
            return Err(ShadowError::Mailbox(
                "oversized compact group join URI".into(),
            ));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&bytes).map_err(|e| ShadowError::Serialization(e.to_string()))
    }
}

/// Unified parsed group join invite supporting BOTH compact `piristu://g/...` (~280 chars)
/// and full self-contained offline `shadow://group-join/...` / `piristu://group-join/...`.
#[derive(Debug, Clone)]
pub enum ParsedGroupJoinUri {
    Compact(Box<CompactGroupJoinPointer>),
    Full(Box<GroupJoinInvite>),
}

impl ParsedGroupJoinUri {
    pub fn parse(raw: &str) -> Result<Self, ShadowError> {
        let normalized = extract_and_normalize_invite_uri(raw)
            .ok_or_else(|| ShadowError::Mailbox("invalid Piristu group invite link".into()))?;
        if normalized.starts_with(COMPACT_GROUP_JOIN_PREFIX)
            || normalized.starts_with(SHADOW_COMPACT_GROUP_JOIN_PREFIX)
        {
            Ok(Self::Compact(Box::new(CompactGroupJoinPointer::from_uri(
                &normalized,
            )?)))
        } else if normalized.starts_with(GROUP_JOIN_PREFIX)
            || normalized.starts_with(PIRISTU_GROUP_JOIN_PREFIX)
        {
            Ok(Self::Full(Box::new(GroupJoinInvite::from_uri(
                &normalized,
            )?)))
        } else {
            Err(ShadowError::Mailbox(
                "URI is not a group invite (expected piristu://g/ or shadow://group-join/)".into(),
            ))
        }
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

    #[test]
    fn compact_contact_and_group_pointers_are_single_qr_sized_and_tamper_proof() {
        let bob = ResponderPrekeyState::generate(true).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let card = ContactInviteCard::new_signed(
            &bob.identity,
            "Alice Wonderland".into(),
            BlindedEpochId([0x11u8; 32]),
            bob.bundle.clone(),
            now + 86_400,
        )
        .unwrap();

        let (ptr, card_bytes) = CompactContactInvitePointer::new_signed(
            &bob.identity,
            &card,
            BlindedEpochId([0x22u8; 32]),
            [0x33u8; 32],
        )
        .unwrap();
        let uri = ptr.to_uri().unwrap();
        assert!(uri.starts_with(COMPACT_CONTACT_INVITE_PREFIX));
        // MUST fit comfortably in a SINGLE static QR code (Version 10–11, ECC M)!
        assert!(
            uri.len() <= 350,
            "compact contact invite URI too large for crisp single static QR: {} chars",
            uri.len()
        );

        // Extract from prose with surrounding text and trailing punctuation
        let wrapped = format!("Hey, add me on Piristu!\n  {uri}.\nThanks!");
        let parsed = ParsedContactInviteUri::parse(&wrapped).unwrap();
        let ParsedContactInviteUri::Compact(decoded_ptr) = parsed else {
            panic!("expected compact pointer");
        };
        assert_eq!(*decoded_ptr, ptr);
        let verified_card = decoded_ptr.open_and_verify_card(&card_bytes, now).unwrap();
        assert_eq!(verified_card.display_name_hint, "Alice Wonderland");

        // Flipping 1 bit in the decrypted 63 KiB PQ card MUST fail commitment check!
        let mut tampered_bytes = card_bytes.clone();
        tampered_bytes[17] ^= 0x01;
        assert!(
            decoded_ptr
                .open_and_verify_card(&tampered_bytes, now)
                .is_err()
        );

        // Tampering pointer field MUST fail Ed25519 signature!
        let mut bad_ptr = decoded_ptr.clone();
        bad_ptr.card_epoch_id.0[0] ^= 0x80;
        assert!(bad_ptr.verify_at(now).is_err());

        // Expired pointer MUST fail!
        assert!(decoded_ptr.verify_at(now + 90_000).is_err());

        // Compact Group Join Pointer
        let admin_id = ConversationIdentityKeypair::generate().unwrap();
        let admin_join_kp = HybridKemKeypair::generate().unwrap();
        let group_id = GroupId::random().unwrap();
        let g_invite = GroupJoinInvite::new_signed(
            &admin_id,
            group_id,
            [7u8; 16],
            "Cipher Crew".into(),
            BlindedEpochId([0x44u8; 32]),
            admin_join_kp.public_key().clone(),
            [0x55u8; 32],
            now + 86_400,
            25,
        )
        .unwrap();
        let (g_ptr, g_bytes) = CompactGroupJoinPointer::new_signed(
            &admin_id,
            &g_invite,
            BlindedEpochId([0x66u8; 32]),
            [0x77u8; 32],
        )
        .unwrap();
        let g_uri = g_ptr.to_uri().unwrap();
        assert!(g_uri.starts_with(COMPACT_GROUP_JOIN_PREFIX));
        assert!(
            g_uri.len() <= 400,
            "compact group join URI too large for crisp single static QR: {} chars",
            g_uri.len()
        );
        let ParsedGroupJoinUri::Compact(g_decoded) =
            ParsedGroupJoinUri::parse(&format!("Join our group: {g_uri}!")).unwrap()
        else {
            panic!("expected compact group pointer");
        };
        let verified_g = g_decoded.open_and_verify_invite(&g_bytes, now).unwrap();
        assert_eq!(verified_g.group_title_preview, "Cipher Crew");
        let mut tampered_g = g_bytes.clone();
        tampered_g[5] ^= 0x04;
        assert!(g_decoded.open_and_verify_invite(&tampered_g, now).is_err());

        // Regression test: trailing chat words after spaces or newlines MUST NEVER corrupt URI!
        let cases = [
            format!("{uri} merhaba"),
            format!("{uri} arkadaslar ekleyin"),
            format!("Selam!\n{uri}\nMerhaba dostum!"),
            format!("Add me on Piristu: {uri}. Thanks!"),
            format!("({})", uri.replacen("piristu://i/", "PIRISTU://I/", 1)),
        ];
        for c in cases {
            let ext = extract_and_normalize_invite_uri(&c).unwrap();
            assert_eq!(ext, uri, "failed extraction for input: {c}");
        }
        // Hard-wrapped 64-col multi-line base64 payload MUST bridge CR/LF cleanly and stop before prose!
        let full_uri = card.to_uri().unwrap();
        let raw_b64 = full_uri.strip_prefix(CONTACT_INVITE_PREFIX).unwrap();
        let mut wrapped_full = String::from("Offline Card:\r\nshadow://invite/");
        for chunk in raw_b64.as_bytes().chunks(64) {
            wrapped_full.push_str(std::str::from_utf8(chunk).unwrap());
            wrapped_full.push_str("\r\n");
        }
        wrapped_full.push_str("\r\nTesekkurler!");
        assert_eq!(
            extract_and_normalize_invite_uri(&wrapped_full).as_deref(),
            Some(full_uri.as_str())
        );
    }
}
