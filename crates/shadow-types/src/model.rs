//! Full Modern Messenger Domain Models (DM, Contacts, Groups, Files, Voice Notes, Live Calls, HUD).
//!
//! SECURITY INVARIANTS (`TYPES-01`, `TYPES-02` HARDENED):
//! 1. Local identifiers (`ContactId`, `ConversationId`, `MessageId`, `GroupId`, `CallId`)
//!    are random 256-bit local tokens stored ONLY inside the encrypted vault — never global user IDs.
//! 2. `MessageBody::BundledWithControl` wraps a non-recursive `FlatMessageBody` so nested
//!    control-bundling stack-overflow DoS is IMPOSSIBLE at compile time AND deserialization time!
//! 3. Every untrusted `String` and `Vec` field uses `bounded_serde` deserializers (`deserialize_string_max`,
//!    `deserialize_vec_max`, `deserialize_bytes_max`) to defeat varint OOM attacks.
//! 4. Sensitive message/conversation/link structs implement `Zeroize` + `ZeroizeOnDrop` so plaintext
//!    drafts, message bodies, and invite URIs are scrubbed from RAM immediately on drop!

use crate::bounded_serde::{deserialize_bytes_max, deserialize_string_max, deserialize_vec_max};
use crate::{CipherSuiteId, PROTOCOL_VERSION_V2, SecretBytes, fill_random_bytes};
use core::fmt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 256-bit local random identifier for a saved contact (never transmitted globally).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ContactId(pub [u8; 32]);

/// 256-bit local random identifier for a DM, Group, or Saved Messages thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConversationId(pub [u8; 32]);

/// 256-bit random message identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageId(pub [u8; 32]);

/// 256-bit random group identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GroupId(pub [u8; 32]);

/// 256-bit random voice call session identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CallId(pub [u8; 32]);

/// 256-bit random attachment/blob identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AttachmentId(pub [u8; 32]);

macro_rules! impl_random_id {
    ($t:ty) => {
        impl $t {
            pub fn random() -> Result<Self, crate::ShadowError> {
                let mut bytes = [0u8; 32];
                fill_random_bytes(&mut bytes)?;
                Ok(Self(bytes))
            }

            pub fn short_hex(&self) -> String {
                format!(
                    "{:02x}{:02x}{:02x}{:02x}",
                    self.0[0], self.0[1], self.0[2], self.0[3]
                )
            }
        }
    };
}

impl_random_id!(ContactId);
impl_random_id!(ConversationId);
impl_random_id!(MessageId);
impl_random_id!(GroupId);
impl_random_id!(CallId);
impl_random_id!(AttachmentId);

fn deserialize_opt_string_max<'de, D, const MAX: usize>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct BoundedStr<const M: usize>(
        #[serde(deserialize_with = "deserialize_string_max::<_, M>")] String,
    );
    Option::<BoundedStr<MAX>>::deserialize(deserializer).map(|o| o.map(|s| s.0))
}

fn deserialize_opt_bytes_max<'de, D, const MAX: usize>(
    deserializer: D,
) -> Result<Option<Vec<u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct BoundedBytes<const M: usize>(
        #[serde(deserialize_with = "deserialize_bytes_max::<_, M>")] Vec<u8>,
    );
    Option::<BoundedBytes<MAX>>::deserialize(deserializer).map(|o| o.map(|b| b.0))
}

fn deserialize_bounded_string_vec<'de, D, const MAX_ITEMS: usize, const MAX_LEN: usize>(
    deserializer: D,
) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct BoundedStr<const M: usize>(
        #[serde(deserialize_with = "deserialize_string_max::<_, M>")] String,
    );
    let items = deserialize_vec_max::<D, BoundedStr<MAX_LEN>, MAX_ITEMS>(deserializer)?;
    Ok(items.into_iter().map(|s| s.0).collect())
}

/// Trust verification level established for a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationLevel {
    /// Connected via remote one-time invite link; MITM not yet verified out-of-band.
    Unverified,
    /// Verified via in-person QR / NFC key exchange.
    QrNfcVerified,
    /// Verified via zero-knowledge Socialist Millionaire Protocol (SMP) shared secret.
    SmpVerified,
}

/// Locally persisted contact record (stored exclusively inside `shadow-vault`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactRecord {
    pub id: ContactId,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub display_name: String,
    #[serde(default, deserialize_with = "deserialize_opt_string_max::<_, 256>")]
    pub local_nickname: Option<String>,
    #[serde(default, deserialize_with = "deserialize_string_max::<_, 4096>")]
    pub local_notes: String,
    pub avatar_blob_id: Option<AttachmentId>,
    /// Deferred avatar manifest stored without auto-fetching (Careless Whisper guard!).
    #[serde(default)]
    pub avatar_manifest: Option<AttachmentManifest>,
    pub identity_verifying_key: [u8; 32],
    /// Pinned Post-Quantum `FIPS 205 SLH-DSA-SHAKE-256f` public key (if exchanged/verified).
    #[serde(default, deserialize_with = "deserialize_opt_bytes_max::<_, 128>")]
    pub pq_slh_dsa_pk: Option<Vec<u8>>,
    /// Pinned compact `FIPS 204 ML-DSA-87` public key (if exchanged/verified).
    #[serde(default, deserialize_with = "deserialize_opt_bytes_max::<_, 4096>")]
    pub pq_ml_dsa_pk: Option<Vec<u8>>,
    /// Cryptographic digest of the peer's full `DualVerifyingKey` for compact pinning.
    #[serde(default)]
    pub pq_dual_verifying_key_digest: Option<[u8; 32]>,
    pub verification: VerificationLevel,
    #[serde(deserialize_with = "deserialize_string_max::<_, 512>")]
    pub sas_fingerprint: String,
    pub default_disappearing_secs: Option<u64>,
    pub added_at_unix: u64,
    pub blocked: bool,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default, deserialize_with = "deserialize_string_max::<_, 1024>")]
    pub bio: String,
    /// True once background NIST Category-5 Classic McEliece 6688128f E2E ratchet upgrade has completed (`D1b`)!
    #[serde(default)]
    pub quad_hybrid_mceliece_verified: bool,
}

/// Kind of local conversation thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConversationKind {
    /// Personal encrypted notepad ("Kayıtlı Mesajlar").
    SavedMessages,
    /// 1-on-1 PQXDH + SPQR Triple Ratchet Direct Message.
    DirectMessage { contact_id: ContactId },
    /// PQ-MLS TreeKEM Metadata-Private Group Chat.
    Group { group_id: GroupId },
}

/// Conversation summary stored locally inside `shadow-vault` (`ZeroizeOnDrop`).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ConversationRecord {
    #[zeroize(skip)]
    pub id: ConversationId,
    #[zeroize(skip)]
    pub kind: ConversationKind,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub title: String,
    #[zeroize(skip)]
    pub pinned: bool,
    #[zeroize(skip)]
    pub archived: bool,
    #[zeroize(skip)]
    pub muted: bool,
    #[zeroize(skip)]
    pub unread_count: u32,
    #[serde(default, deserialize_with = "deserialize_opt_string_max::<_, 16384>")]
    pub draft_text: Option<String>,
    #[zeroize(skip)]
    pub disappearing_ttl_secs: Option<u64>,
    #[zeroize(skip)]
    pub last_activity_unix: u64,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub last_preview: String,
    /// RAM-Only / Burn-After-Read mode: messages/media in this chat NEVER touch disk!
    #[serde(default)]
    #[zeroize(skip)]
    pub ephemeral_ram_only: bool,
}

/// Manifest describing an encrypted, BLAKE3-Merkle-verified chunked attachment (`4096 B` wire cells).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentManifest {
    #[zeroize(skip)]
    pub attachment_id: AttachmentId,
    pub file_encryption_key: SecretBytes<32>,
    #[zeroize(skip)]
    pub blake3_merkle_root: [u8; 32],
    pub chunk_capability_seed: SecretBytes<32>,
    #[zeroize(skip)]
    pub total_bytes: u64,
    #[zeroize(skip)]
    pub total_chunks: u32,
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub sanitized_mime: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub safe_filename: String,
    #[zeroize(skip)]
    pub cdr_reconstructed: bool,
}

impl fmt::Debug for AttachmentManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentManifest")
            .field("attachment_id", &self.attachment_id)
            .field("file_encryption_key", &"<REDACTED>")
            .field("chunk_capability_seed", &"<REDACTED>")
            .field("total_bytes", &self.total_bytes)
            .field("total_chunks", &self.total_chunks)
            .field("sanitized_mime", &self.sanitized_mime)
            .field("safe_filename", &self.safe_filename)
            .field("cdr_reconstructed", &self.cdr_reconstructed)
            .finish()
    }
}

/// Versioned wire envelope wrapper for crypto-agile message evolution (`MIS-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedMessageFrame {
    pub protocol_version: u16,
    pub cipher_suite_id: CipherSuiteId,
    pub body: MessageBody,
}

impl VersionedMessageFrame {
    pub fn new(body: MessageBody) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: CipherSuiteId::OmegaQuadHybridV2,
            body,
        }
    }
}

/// Non-recursive primary message body carried inside `MessageBody::BundledWithControl` (`TYPES-01` FIXED!).
/// Eliminates nested `BundledWithControl` stack-overflow DoS at the Rust type level!
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum FlatMessageBody {
    Text {
        #[serde(deserialize_with = "deserialize_string_max::<_, 32768>")]
        text: String,
        #[zeroize(skip)]
        reply_to: Option<MessageId>,
    },
    Edit {
        #[zeroize(skip)]
        target: MessageId,
        #[serde(deserialize_with = "deserialize_string_max::<_, 32768>")]
        new_text: String,
    },
    Reaction {
        #[zeroize(skip)]
        target: MessageId,
        #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
        emoji: String,
        #[zeroize(skip)]
        remove: bool,
    },
    Delete {
        #[zeroize(skip)]
        target: MessageId,
        #[zeroize(skip)]
        for_everyone: bool,
    },
    VoiceNote {
        manifest: AttachmentManifest,
        #[zeroize(skip)]
        duration_ms: u32,
        #[serde(deserialize_with = "deserialize_bytes_max::<_, 256>")]
        waveform_peaks_64: Vec<u8>,
        #[zeroize(skip)]
        anonymized_voice: bool,
    },
    FileAttachment {
        manifest: AttachmentManifest,
        #[serde(default, deserialize_with = "deserialize_opt_string_max::<_, 4096>")]
        caption: Option<String>,
    },
    ProfileUpdate {
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        display_name: String,
        #[serde(default, deserialize_with = "deserialize_string_max::<_, 1024>")]
        bio: String,
        avatar_manifest: Option<AttachmentManifest>,
        #[zeroize(skip)]
        disappearing_ttl_secs: Option<u64>,
    },
    GroupInvite {
        #[serde(deserialize_with = "deserialize_string_max::<_, 131072>")]
        group_join_uri: String,
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        group_title_preview: String,
    },
    Poll {
        #[serde(deserialize_with = "deserialize_string_max::<_, 1024>")]
        question: String,
        #[serde(deserialize_with = "deserialize_bounded_string_vec::<_, 16, 256>")]
        options: Vec<String>,
        #[zeroize(skip)]
        multi_select: bool,
    },
    PollVote {
        #[zeroize(skip)]
        poll_id: MessageId,
        #[serde(deserialize_with = "deserialize_bytes_max::<_, 16>")]
        selected_options: Vec<u8>,
    },
    SharedContact {
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        display_name: String,
        #[serde(deserialize_with = "deserialize_string_max::<_, 131072>")]
        invite_uri: String,
    },
    StoryUpdate {
        #[zeroize(skip)]
        story_id: MessageId,
        #[serde(deserialize_with = "deserialize_string_max::<_, 2048>")]
        text: String,
        #[zeroize(skip)]
        bg_palette: u8,
        media_manifest: Option<AttachmentManifest>,
        #[zeroize(skip)]
        expires_at_unix: u64,
    },
}

impl FlatMessageBody {
    /// Convert a flat primary body into a top-level `MessageBody`.
    pub fn to_message_body(&self) -> MessageBody {
        match self {
            Self::Text { text, reply_to } => MessageBody::Text {
                text: text.clone(),
                reply_to: *reply_to,
            },
            Self::Edit { target, new_text } => MessageBody::Edit {
                target: *target,
                new_text: new_text.clone(),
            },
            Self::Reaction {
                target,
                emoji,
                remove,
            } => MessageBody::Reaction {
                target: *target,
                emoji: emoji.clone(),
                remove: *remove,
            },
            Self::Delete {
                target,
                for_everyone,
            } => MessageBody::Delete {
                target: *target,
                for_everyone: *for_everyone,
            },
            Self::VoiceNote {
                manifest,
                duration_ms,
                waveform_peaks_64,
                anonymized_voice,
            } => MessageBody::VoiceNote {
                manifest: manifest.clone(),
                duration_ms: *duration_ms,
                waveform_peaks_64: waveform_peaks_64.clone(),
                anonymized_voice: *anonymized_voice,
            },
            Self::FileAttachment { manifest, caption } => MessageBody::FileAttachment {
                manifest: manifest.clone(),
                caption: caption.clone(),
            },
            Self::ProfileUpdate {
                display_name,
                bio,
                avatar_manifest,
                disappearing_ttl_secs,
            } => MessageBody::ProfileUpdate {
                display_name: display_name.clone(),
                bio: bio.clone(),
                avatar_manifest: avatar_manifest.clone(),
                disappearing_ttl_secs: *disappearing_ttl_secs,
            },
            Self::GroupInvite {
                group_join_uri,
                group_title_preview,
            } => MessageBody::GroupInvite {
                group_join_uri: group_join_uri.clone(),
                group_title_preview: group_title_preview.clone(),
            },
            Self::Poll {
                question,
                options,
                multi_select,
            } => MessageBody::Poll {
                question: question.clone(),
                options: options.clone(),
                multi_select: *multi_select,
            },
            Self::PollVote {
                poll_id,
                selected_options,
            } => MessageBody::PollVote {
                poll_id: *poll_id,
                selected_options: selected_options.clone(),
            },
            Self::SharedContact {
                display_name,
                invite_uri,
            } => MessageBody::SharedContact {
                display_name: display_name.clone(),
                invite_uri: invite_uri.clone(),
            },
            Self::StoryUpdate {
                story_id,
                text,
                bg_palette,
                media_manifest,
                expires_at_unix,
            } => MessageBody::StoryUpdate {
                story_id: *story_id,
                text: text.clone(),
                bg_palette: *bg_palette,
                media_manifest: media_manifest.clone(),
                expires_at_unix: *expires_at_unix,
            },
        }
    }

    /// Backwards-compatible alias converting into a top-level `MessageBody` while zeroizing `self` on drop.
    pub fn into_message_body(self) -> MessageBody {
        self.to_message_body()
    }
}

impl fmt::Debug for FlatMessageBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_message_body().fmt(f)
    }
}

/// Rich message payload encrypted end-to-end inside fixed `4096 B` wire envelopes (`ZeroizeOnDrop`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub enum MessageBody {
    Text {
        #[serde(deserialize_with = "deserialize_string_max::<_, 32768>")]
        text: String,
        #[zeroize(skip)]
        reply_to: Option<MessageId>,
    },
    Edit {
        #[zeroize(skip)]
        target: MessageId,
        #[serde(deserialize_with = "deserialize_string_max::<_, 32768>")]
        new_text: String,
    },
    Reaction {
        #[zeroize(skip)]
        target: MessageId,
        #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
        emoji: String,
        #[zeroize(skip)]
        remove: bool,
    },
    Delete {
        #[zeroize(skip)]
        target: MessageId,
        #[zeroize(skip)]
        for_everyone: bool,
    },
    VoiceNote {
        manifest: AttachmentManifest,
        #[zeroize(skip)]
        duration_ms: u32,
        #[serde(deserialize_with = "deserialize_bytes_max::<_, 256>")]
        waveform_peaks_64: Vec<u8>,
        #[zeroize(skip)]
        anonymized_voice: bool,
    },
    FileAttachment {
        manifest: AttachmentManifest,
        #[serde(default, deserialize_with = "deserialize_opt_string_max::<_, 4096>")]
        caption: Option<String>,
    },
    ProfileUpdate {
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        display_name: String,
        #[serde(default, deserialize_with = "deserialize_string_max::<_, 1024>")]
        bio: String,
        avatar_manifest: Option<AttachmentManifest>,
        #[zeroize(skip)]
        disappearing_ttl_secs: Option<u64>,
    },
    GroupInvite {
        #[serde(deserialize_with = "deserialize_string_max::<_, 131072>")]
        group_join_uri: String,
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        group_title_preview: String,
    },
    /// End-to-end encrypted in-chat poll (DM or Group).
    Poll {
        #[serde(deserialize_with = "deserialize_string_max::<_, 1024>")]
        question: String,
        #[serde(deserialize_with = "deserialize_bounded_string_vec::<_, 16, 256>")]
        options: Vec<String>,
        #[zeroize(skip)]
        multi_select: bool,
    },
    /// Encrypted poll vote referencing a `Poll` message ID.
    PollVote {
        #[zeroize(skip)]
        poll_id: MessageId,
        #[serde(deserialize_with = "deserialize_bytes_max::<_, 16>")]
        selected_options: Vec<u8>,
    },
    /// One-tap shared contact card inside chat.
    SharedContact {
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        display_name: String,
        #[serde(deserialize_with = "deserialize_string_max::<_, 131072>")]
        invite_uri: String,
    },
    /// 24-hour end-to-end encrypted status / story update distributed to contacts.
    StoryUpdate {
        #[zeroize(skip)]
        story_id: MessageId,
        #[serde(deserialize_with = "deserialize_string_max::<_, 2048>")]
        text: String,
        #[zeroize(skip)]
        bg_palette: u8,
        media_manifest: Option<AttachmentManifest>,
        #[zeroize(skip)]
        expires_at_unix: u64,
    },
    /// Piggybacked strictly inside already-scheduled constant-rate mixnet envelopes (zero extra bursts).
    PiggybackedControl {
        #[serde(deserialize_with = "deserialize_vec_max::<_, MessageId, 128>")]
        #[zeroize(skip)]
        delivered_up_to: Vec<MessageId>,
        #[serde(deserialize_with = "deserialize_vec_max::<_, MessageId, 128>")]
        #[zeroize(skip)]
        read_up_to: Vec<MessageId>,
        #[zeroize(skip)]
        is_typing: bool,
    },
    /// Composite bundle carrying a FLAT primary body PLUS piggybacked controls inside the EXACT SAME 4096B cell (`TYPES-01` FIXED!).
    BundledWithControl {
        primary: Box<FlatMessageBody>,
        #[serde(deserialize_with = "deserialize_vec_max::<_, MessageId, 128>")]
        #[zeroize(skip)]
        delivered_up_to: Vec<MessageId>,
        #[serde(deserialize_with = "deserialize_vec_max::<_, MessageId, 128>")]
        #[zeroize(skip)]
        read_up_to: Vec<MessageId>,
        #[zeroize(skip)]
        is_typing: bool,
    },
}

impl MessageBody {
    /// Extract non-recursive `FlatMessageBody` if this variant is a primary content body.
    pub fn to_flat(&self) -> Option<FlatMessageBody> {
        match self {
            Self::Text { text, reply_to } => Some(FlatMessageBody::Text {
                text: text.clone(),
                reply_to: *reply_to,
            }),
            Self::Edit { target, new_text } => Some(FlatMessageBody::Edit {
                target: *target,
                new_text: new_text.clone(),
            }),
            Self::Reaction {
                target,
                emoji,
                remove,
            } => Some(FlatMessageBody::Reaction {
                target: *target,
                emoji: emoji.clone(),
                remove: *remove,
            }),
            Self::Delete {
                target,
                for_everyone,
            } => Some(FlatMessageBody::Delete {
                target: *target,
                for_everyone: *for_everyone,
            }),
            Self::VoiceNote {
                manifest,
                duration_ms,
                waveform_peaks_64,
                anonymized_voice,
            } => Some(FlatMessageBody::VoiceNote {
                manifest: manifest.clone(),
                duration_ms: *duration_ms,
                waveform_peaks_64: waveform_peaks_64.clone(),
                anonymized_voice: *anonymized_voice,
            }),
            Self::FileAttachment { manifest, caption } => Some(FlatMessageBody::FileAttachment {
                manifest: manifest.clone(),
                caption: caption.clone(),
            }),
            Self::ProfileUpdate {
                display_name,
                bio,
                avatar_manifest,
                disappearing_ttl_secs,
            } => Some(FlatMessageBody::ProfileUpdate {
                display_name: display_name.clone(),
                bio: bio.clone(),
                avatar_manifest: avatar_manifest.clone(),
                disappearing_ttl_secs: *disappearing_ttl_secs,
            }),
            Self::GroupInvite {
                group_join_uri,
                group_title_preview,
            } => Some(FlatMessageBody::GroupInvite {
                group_join_uri: group_join_uri.clone(),
                group_title_preview: group_title_preview.clone(),
            }),
            Self::Poll {
                question,
                options,
                multi_select,
            } => Some(FlatMessageBody::Poll {
                question: question.clone(),
                options: options.clone(),
                multi_select: *multi_select,
            }),
            Self::PollVote {
                poll_id,
                selected_options,
            } => Some(FlatMessageBody::PollVote {
                poll_id: *poll_id,
                selected_options: selected_options.clone(),
            }),
            Self::SharedContact {
                display_name,
                invite_uri,
            } => Some(FlatMessageBody::SharedContact {
                display_name: display_name.clone(),
                invite_uri: invite_uri.clone(),
            }),
            Self::StoryUpdate {
                story_id,
                text,
                bg_palette,
                media_manifest,
                expires_at_unix,
            } => Some(FlatMessageBody::StoryUpdate {
                story_id: *story_id,
                text: text.clone(),
                bg_palette: *bg_palette,
                media_manifest: media_manifest.clone(),
                expires_at_unix: *expires_at_unix,
            }),
            Self::BundledWithControl { primary, .. } => Some((**primary).clone()),
            Self::PiggybackedControl { .. } => None,
        }
    }
}

impl fmt::Debug for MessageBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { reply_to, .. } => f
                .debug_struct("MessageBody::Text")
                .field("text", &"<REDACTED>")
                .field("reply_to", reply_to)
                .finish(),
            Self::Edit { target, .. } => f
                .debug_struct("MessageBody::Edit")
                .field("target", target)
                .field("new_text", &"<REDACTED>")
                .finish(),
            Self::Reaction {
                target,
                emoji,
                remove,
            } => f
                .debug_struct("MessageBody::Reaction")
                .field("target", target)
                .field("emoji", emoji)
                .field("remove", remove)
                .finish(),
            Self::Delete {
                target,
                for_everyone,
            } => f
                .debug_struct("MessageBody::Delete")
                .field("target", target)
                .field("for_everyone", for_everyone)
                .finish(),
            Self::VoiceNote {
                manifest,
                duration_ms,
                anonymized_voice,
                ..
            } => f
                .debug_struct("MessageBody::VoiceNote")
                .field("manifest", manifest)
                .field("duration_ms", duration_ms)
                .field("anonymized_voice", anonymized_voice)
                .finish(),
            Self::FileAttachment { manifest, .. } => f
                .debug_struct("MessageBody::FileAttachment")
                .field("manifest", manifest)
                .finish(),
            Self::ProfileUpdate {
                avatar_manifest,
                disappearing_ttl_secs,
                ..
            } => f
                .debug_struct("MessageBody::ProfileUpdate")
                .field("avatar_manifest", avatar_manifest)
                .field("disappearing_ttl_secs", disappearing_ttl_secs)
                .finish(),
            Self::GroupInvite {
                group_title_preview,
                ..
            } => f
                .debug_struct("MessageBody::GroupInvite")
                .field("group_join_uri", &"<REDACTED>")
                .field("group_title_preview", group_title_preview)
                .finish(),
            Self::Poll {
                options,
                multi_select,
                ..
            } => f
                .debug_struct("MessageBody::Poll")
                .field("options_count", &options.len())
                .field("multi_select", multi_select)
                .finish(),
            Self::PollVote {
                poll_id,
                selected_options,
            } => f
                .debug_struct("MessageBody::PollVote")
                .field("poll_id", poll_id)
                .field("selected_options", selected_options)
                .finish(),
            Self::SharedContact { display_name, .. } => f
                .debug_struct("MessageBody::SharedContact")
                .field("display_name", display_name)
                .field("invite_uri", &"<REDACTED>")
                .finish(),
            Self::StoryUpdate {
                story_id,
                media_manifest,
                expires_at_unix,
                ..
            } => f
                .debug_struct("MessageBody::StoryUpdate")
                .field("story_id", story_id)
                .field("media_manifest", media_manifest)
                .field("expires_at_unix", expires_at_unix)
                .finish(),
            Self::PiggybackedControl {
                delivered_up_to,
                read_up_to,
                is_typing,
            } => f
                .debug_struct("MessageBody::PiggybackedControl")
                .field("delivered_count", &delivered_up_to.len())
                .field("read_count", &read_up_to.len())
                .field("is_typing", is_typing)
                .finish(),
            Self::BundledWithControl {
                primary,
                delivered_up_to,
                read_up_to,
                is_typing,
            } => f
                .debug_struct("MessageBody::BundledWithControl")
                .field("primary", primary)
                .field("delivered_count", &delivered_up_to.len())
                .field("read_count", &read_up_to.len())
                .field("is_typing", is_typing)
                .finish(),
        }
    }
}

/// Delivery lifecycle state of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageDeliveryState {
    QueuedInOutbox,
    SentToMixnet,
    Delivered,
    Read,
    Failed,
}

/// Single emoji reaction entry attached to a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ReactionEntry {
    #[zeroize(skip)]
    pub sender_tag: [u8; 32],
    #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
    pub emoji: String,
}

/// Complete persisted chat message record stored inside the encrypted block pool (`ZeroizeOnDrop`).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ChatMessage {
    #[zeroize(skip)]
    pub id: MessageId,
    #[zeroize(skip)]
    pub conversation_id: ConversationId,
    #[zeroize(skip)]
    pub sender_is_self: bool,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub sender_display_tag: String,
    /// Cryptographically bound sender identity tag persisted across restarts (`VLN-54` fail-closed auth).
    #[serde(default)]
    #[zeroize(skip)]
    pub author_tag: Option<[u8; 32]>,
    pub body: MessageBody,
    #[zeroize(skip)]
    pub created_at_unix: u64,
    #[zeroize(skip)]
    pub edited_at_unix: Option<u64>,
    #[zeroize(skip)]
    pub expires_at_unix: Option<u64>,
    #[zeroize(skip)]
    pub delivery: MessageDeliveryState,
    #[serde(deserialize_with = "deserialize_vec_max::<_, ReactionEntry, 256>")]
    pub reactions: Vec<ReactionEntry>,
    #[zeroize(skip)]
    pub pinned: bool,
    #[zeroize(skip)]
    pub starred: bool,
}

/// Role inside a PQ-MLS group (cryptographically signed inside GroupContext).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupRole {
    Owner,
    Admin,
    Member,
}

/// Group participant metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMemberRecord {
    pub leaf_index: u32,
    pub verifying_key: [u8; 32],
    #[serde(default, deserialize_with = "deserialize_opt_bytes_max::<_, 128>")]
    pub pq_slh_dsa_pk: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "deserialize_opt_bytes_max::<_, 4096>")]
    pub pq_ml_dsa_pk: Option<Vec<u8>>,
    #[serde(default)]
    pub pq_dual_verifying_key_digest: Option<[u8; 32]>,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub display_name: String,
    pub role: GroupRole,
    pub joined_at_unix: u64,
}

/// Active revocable blinded group join link metadata (`shadow://group-join/...`, `ZeroizeOnDrop`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GroupJoinLinkRecord {
    #[zeroize(skip)]
    pub token_id: [u8; 16],
    #[serde(deserialize_with = "deserialize_string_max::<_, 131072>")]
    pub join_uri: String,
    #[zeroize(skip)]
    pub expires_at_unix: u64,
    #[zeroize(skip)]
    pub max_uses: u32,
    #[zeroize(skip)]
    pub current_uses: u32,
    #[zeroize(skip)]
    pub revoked: bool,
}

impl fmt::Debug for GroupJoinLinkRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupJoinLinkRecord")
            .field("token_id", &self.token_id)
            .field("join_uri", &"<REDACTED>")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("max_uses", &self.max_uses)
            .field("current_uses", &self.current_uses)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Complete persisted PQ-MLS group metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMetadata {
    pub group_id: GroupId,
    pub conversation_id: ConversationId,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub title: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 1024>")]
    pub description: String,
    pub avatar_blob_id: Option<AttachmentId>,
    pub epoch: u64,
    #[serde(deserialize_with = "deserialize_vec_max::<_, GroupMemberRecord, 4096>")]
    pub members: Vec<GroupMemberRecord>,
    #[serde(deserialize_with = "deserialize_vec_max::<_, GroupJoinLinkRecord, 128>")]
    pub join_links: Vec<GroupJoinLinkRecord>,
    pub disappearing_ttl_secs: Option<u64>,
    /// Banned peer verifying keys prevented from re-joining via existing join links!
    #[serde(default, deserialize_with = "deserialize_vec_max::<_, [u8; 32], 1024>")]
    pub banned_verifying_keys: Vec<[u8; 32]>,
}

/// Live 5-Hop Mixnet CBR voice call operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallMode {
    /// Continuous full-duplex CBR mixnet voice (~1.5-3.0s mixnet latency, VAD disabled).
    FullDuplexCbr,
    /// Seamless push-to-talk walkie-talkie over the exact same constant-rate CBR stream.
    PushToTalkCbr,
    /// Ultra-low-bitrate Codec2 (700-1200 bps) delayed walkie-talkie invisible inside 4096B cover!
    Codec2InvisibleCbr,
}

/// Live voice call status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallStatus {
    DialingOverMixnet,
    Ringing,
    Connected,
    Busy,
    Ended,
    Rejected,
    Missed,
}

/// Persisted local voice call log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallSessionRecord {
    pub call_id: CallId,
    pub contact_id: ContactId,
    pub outgoing: bool,
    pub mode: CallMode,
    pub status: CallStatus,
    pub voice_anonymized: bool,
    #[serde(deserialize_with = "deserialize_string_max::<_, 512>")]
    pub sas_words: String,
    pub started_at_unix: u64,
    pub duration_secs: u64,
}

/// Honest real-time MAX-PARANOIA network status snapshot displayed in the Android HUD (`THT-11`, `FUT-05`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkHudSnapshot {
    pub backend_name: String,
    pub dpi_obfuscation: String,
    pub active_hops: Vec<String>,
    pub real_envelopes_emitted: u64,
    pub cover_envelopes_emitted: u64,
    pub quarantined_nodes: usize,
    pub delegate_connected: bool,
    pub blackout_dtn_ready: bool,
    #[serde(default)]
    pub real_mixnet_hops: usize,
    #[serde(default)]
    pub active_planes: usize,
    #[serde(default)]
    pub pir_omr_enabled: bool,
    #[serde(default)]
    pub anonymity_set_estimate: u32,
    #[serde(default)]
    pub estimated_rtt_ms: u32,
}

/// Consumer-facing self profile & appearance preferences persisted inside the encrypted vault.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelfProfileView {
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub display_name: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 1024>")]
    pub bio: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub handle: String,
    pub avatar_blob_id: Option<AttachmentId>,
    pub avatar_color_seed: u8,
    #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
    pub theme_mode: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
    pub accent_palette: String,
    pub font_scale: f32,
    pub expert_mode_enabled: bool,
    #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
    pub camouflage_launcher_mode: String,
    pub default_disappearing_secs: Option<u64>,
    pub voice_anonymizer_default: bool,
    #[serde(default)]
    pub hide_notification_previews: bool,
    #[serde(default)]
    pub call_vibration_enabled: bool,
    #[serde(default)]
    pub auto_lock_timeout_secs: u64,
    #[serde(default, deserialize_with = "deserialize_string_max::<_, 16>")]
    pub language_code: String,
    #[serde(default)]
    pub usb_wipe_when_locked: bool,
    #[serde(default)]
    pub deadman_inactivity_ttl_secs: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_string_max::<_, 32>")]
    pub voice_codec_mode: String,
    #[serde(default)]
    pub use_secure_keyboard_default: bool,
    #[serde(default)]
    pub allow_plaintext_media_export: bool,
    #[serde(default)]
    pub global_zero_server_enabled: bool,
    #[serde(default, deserialize_with = "deserialize_string_max::<_, 32>")]
    pub global_net_profile: String,
    #[serde(default, deserialize_with = "deserialize_string_max::<_, 32>")]
    pub global_pluggable_transport: String,
}

/// 24-hour encrypted status / story record persisted locally until automatic crypto-shredding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoryItemRecord {
    pub story_id: MessageId,
    pub author_contact_id: Option<ContactId>,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub author_name: String,
    pub is_self: bool,
    #[serde(deserialize_with = "deserialize_string_max::<_, 2048>")]
    pub text: String,
    pub bg_palette: u8,
    pub media_manifest: Option<AttachmentManifest>,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub viewed: bool,
}

/// Custom user-defined chat folder (Telegram / WhatsApp style).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatFolderRecord {
    #[serde(deserialize_with = "deserialize_string_max::<_, 64>")]
    pub folder_id: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub title: String,
    pub include_dms: bool,
    pub include_groups: bool,
    pub unread_only: bool,
    #[serde(deserialize_with = "deserialize_vec_max::<_, ConversationId, 256>")]
    pub pinned_conv_ids: Vec<ConversationId>,
}

/// Aggregated starred message DTO across all conversations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StarredMessageView {
    pub conversation_id: ConversationId,
    pub conversation_title: String,
    pub message: ChatMessage,
}

/// Aggregated vote tally for an in-chat poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollTallyView {
    pub poll_id: MessageId,
    pub option_counts: Vec<u32>,
    pub total_votes: u32,
    pub self_selected: Vec<u8>,
}

/// Shared media or file item extracted for the Chat Info Media/Files gallery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationMediaItem {
    pub message_id: MessageId,
    pub created_at_unix: u64,
    pub sender_name: String,
    pub kind: String,
    pub manifest: AttachmentManifest,
    pub caption: Option<String>,
}

/// Real local encrypted vault storage telemetry shown in Profile -> Veri ve Yedekleme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStatsView {
    pub conversation_count: usize,
    pub contact_count: usize,
    pub message_count: usize,
    pub media_item_count: usize,
    pub active_story_count: usize,
    pub total_media_bytes: u64,
}
