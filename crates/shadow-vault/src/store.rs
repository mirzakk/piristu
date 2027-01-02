//! Sharded & Paginated Local Encrypted Messenger Store (`SHADOW-Ω` Zero-Defect).
//!
//! ZERO-DEFECT HARDENING (`VLN-06`, `VLN-40`, `VLN-69` FIXED):
//! - `ContactSessionBundle` no longer derives `Clone` (honoring `VLN-06`: `OtpPadPool` is strictly
//!   move-only and NEVER duplicated in RAM!).
//! - `LinkedDeviceRecord::sync_key` wrapped in `SecretBytes<32>` with redacted `Debug` & `ZeroizeOnDrop`!
//! - `LocalProfileSettings::camouflage_unlock_code` redacted in `Debug`!
//! - Explicit versioned schema fields for live mixnodes, directory/TUF anti-rollback epochs,
//!   USB-lock policy, Dead-Man TTL, Remote Kill-Pill guardians, and LEO/NTN latency profile!

use serde::{Deserialize, Serialize};
use shadow_crypto::kem::HybridKemSecretExport;
use shadow_crypto::mls::PqMlsGroupSnapshot;
use shadow_crypto::otp::OtpPadPool;
use shadow_crypto::pqxdh::{ConversationIdentityExport, ResponderPrekeyExport};
use shadow_crypto::ratchet::TripleRatchetSnapshot;
use shadow_crypto::slh_dsa::DualSigningKeypair;
use shadow_types::model::{
    AttachmentId, CallId, CallSessionRecord, ChatFolderRecord, ChatMessage, ContactId,
    ContactRecord, ConversationId, ConversationKind, ConversationRecord, GroupId, GroupMetadata,
    MessageBody, MessageId, PollTallyView, ReactionEntry, StoryItemRecord,
};
use shadow_types::{BlindedEpochId, SecretBytes, ShadowError};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Messages stored per independent encrypted conversation page inside `blob_cache_0.bin`.
pub const MESSAGES_PER_SHARD_PAGE: usize = 100;

/// Summary of conversation, attachments, and messages purged when deleting a contact.
pub type DeletedContactReport = (Option<ConversationId>, Vec<AttachmentId>, Vec<MessageId>);

/// Encrypted cryptographic session state stored per contact (sharded stream `ratchet:v2:<hex>`).
/// Intentionally does NOT implement `Clone` so `OtpPadPool` can NEVER be duplicated (`VLN-06` FIXED)!
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ContactSessionBundle {
    pub ratchet: TripleRatchetSnapshot,
    pub tx_mailbox_secret: [u8; 32],
    #[zeroize(skip)]
    pub tx_mailbox_epoch: u64,
    pub rx_mailbox_secret: [u8; 32],
    #[zeroize(skip)]
    pub rx_mailbox_epoch: u64,
    #[zeroize(skip)]
    pub rx_consumed_epochs: BTreeSet<u64>,
    #[zeroize(skip)]
    pub unacked_outbound: Vec<(u64, Vec<u8>)>,
    #[zeroize(skip)]
    pub transcript_hash: [u8; 32],
    pub otp_pool: Option<OtpPadPool>,
    pub tx_otp_pool: Option<OtpPadPool>,
    pub rx_otp_pool: Option<OtpPadPool>,
    /// Own per-contact Ed25519 + ML-DSA-87 conversation identity for authenticated `SessionResync` & multi-device (`Y2`/`Y3`).
    #[serde(default)]
    pub self_contact_identity: Option<ConversationIdentityExport>,
    /// Consecutive ratchet decryption failures counter (`Y3` automatic `SessionResyncOffer` trigger at >= 3!).
    #[serde(default)]
    #[zeroize(skip)]
    pub consecutive_decrypt_failures: u8,
    /// True once E2E Category-5 Classic McEliece 6688128f secret has been mixed into this ratchet (`D1b`).
    #[serde(default)]
    #[zeroize(skip)]
    pub quad_hybrid_mceliece_verified: bool,
}

impl core::fmt::Debug for ContactSessionBundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ContactSessionBundle")
            .field("tx_epoch", &self.tx_mailbox_epoch)
            .field("rx_epoch", &self.rx_mailbox_epoch)
            .field("ooo_consumed", &self.rx_consumed_epochs.len())
            .finish()
    }
}

/// Persisted pending single-use contact invite (`piristu://i/...` + offline `piristu://invite/...`) surviving lock!
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PersistedPendingContactInvite {
    #[zeroize(skip)]
    pub rendezvous_epoch_id: BlindedEpochId,
    pub responder_state: ResponderPrekeyExport,
    #[serde(default)]
    #[zeroize(skip)]
    pub card_epoch_id: Option<BlindedEpochId>,
    #[serde(default)]
    pub card_seal_key: Option<[u8; 32]>,
    #[serde(default)]
    #[zeroize(skip)]
    pub compact_uri: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub offline_full_uri: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub sealed_card_cells: Vec<Vec<u8>>,
    #[serde(default)]
    #[zeroize(skip)]
    pub last_card_publish_unix: u64,
}

impl core::fmt::Debug for PersistedPendingContactInvite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PersistedPendingContactInvite")
            .field("rendezvous_epoch_id", &self.rendezvous_epoch_id)
            .field("has_compact_card", &self.card_epoch_id.is_some())
            .finish()
    }
}

/// Persisted compact contact invite scanned/pasted while anonymity network was still bootstrapping.
/// Automatically resolves to a full Quad-Hybrid PQXDH contact as soon as the card cells arrive!
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PersistedPendingCompactContactAccept {
    #[zeroize(skip)]
    pub pointer_uri: String,
    #[zeroize(skip)]
    pub display_name_hint: String,
    #[zeroize(skip)]
    pub local_nickname: Option<String>,
    #[zeroize(skip)]
    pub verified_in_person_qr: bool,
    #[zeroize(skip)]
    pub card_epoch_id: BlindedEpochId,
    pub card_seal_key: [u8; 32],
    #[zeroize(skip)]
    pub expires_at_unix: u64,
}

impl core::fmt::Debug for PersistedPendingCompactContactAccept {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PersistedPendingCompactContactAccept")
            .field("display_name_hint", &self.display_name_hint)
            .field("card_epoch_id", &self.card_epoch_id)
            .finish()
    }
}

/// Persisted compact group join link scanned/pasted while anonymity network was still bootstrapping.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PersistedPendingCompactGroupJoin {
    #[zeroize(skip)]
    pub pointer_uri: String,
    #[zeroize(skip)]
    pub group_id: GroupId,
    #[zeroize(skip)]
    pub group_title_hint: String,
    #[zeroize(skip)]
    pub invite_epoch_id: BlindedEpochId,
    pub invite_seal_key: [u8; 32],
    #[zeroize(skip)]
    pub expires_at_unix: u64,
}

impl core::fmt::Debug for PersistedPendingCompactGroupJoin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PersistedPendingCompactGroupJoin")
            .field("group_id", &self.group_id)
            .field("group_title_hint", &self.group_title_hint)
            .finish()
    }
}

/// Persisted revocable group join link (`piristu://g/...` + offline `piristu://group-join/...`) surviving lock!
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PersistedPendingGroupJoinLink {
    #[zeroize(skip)]
    pub group_id: GroupId,
    #[zeroize(skip)]
    pub token_id: [u8; 16],
    #[zeroize(skip)]
    pub join_mailbox_epoch_id: BlindedEpochId,
    pub admin_join_keypair: HybridKemSecretExport,
    pub expected_mac: [u8; 32],
    #[zeroize(skip)]
    pub expires_at_unix: u64,
    #[zeroize(skip)]
    pub max_uses: u32,
    #[zeroize(skip)]
    pub used_count: u32,
    #[zeroize(skip)]
    pub revoked: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub invite_epoch_id: Option<BlindedEpochId>,
    #[serde(default)]
    #[zeroize(skip)]
    pub compact_uri: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub offline_full_uri: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub sealed_invite_cells: Vec<Vec<u8>>,
    #[serde(default)]
    #[zeroize(skip)]
    pub last_invite_publish_unix: u64,
    /// Optional creator-signed delegation certificate authorizing a promoted `Admin` to admit new joiners
    /// while the original creator is offline (`D2` — preserves strict `MLS-02` cryptographic pinning!).
    #[serde(default)]
    #[zeroize(skip)]
    pub admin_delegation_cert: Option<AdminDelegationCert>,
}

/// Cryptographic delegation certificate signed by a group link's creator authorizing another `Admin`
/// to sign MLS `Welcome` messages for joiners using that link (`D2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminDelegationCert {
    pub group_id: GroupId,
    pub creator_vk: [u8; 32],
    pub delegated_admin_vk: [u8; 32],
    pub expires_at_unix: u64,
    pub signature: Vec<u8>,
}

/// Signed descriptor of an authorized companion device (`Y2` Signal Sesame multi-device fan-out).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedDeviceEntry {
    pub device_id: [u8; 16],
    pub device_name: String,
    pub rendezvous_epoch_id: BlindedEpochId,
    pub prekey_bundle: shadow_crypto::pqxdh::SignedPrekeyBundle,
}

/// Device manifest signed by the user's primary identity so contacts verify and fan-out to sibling devices (`Y2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedDeviceList {
    pub list_seq: u64,
    pub primary_vk: [u8; 32],
    pub devices: Vec<SignedDeviceEntry>,
    pub signature: Vec<u8>,
}

/// Independent per-sibling-device PQXDH + TripleRatchet session (`Y2`: zero ratchet collision, no OTP cloning).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SiblingDeviceSession {
    pub ratchet: TripleRatchetSnapshot,
    pub tx_mailbox_secret: [u8; 32],
    #[zeroize(skip)]
    pub tx_mailbox_epoch: u64,
    pub rx_mailbox_secret: [u8; 32],
    #[zeroize(skip)]
    pub rx_mailbox_epoch: u64,
    #[zeroize(skip)]
    pub rx_consumed_epochs: BTreeSet<u64>,
    #[zeroize(skip)]
    pub transcript_hash: [u8; 32],
}

impl core::fmt::Debug for SiblingDeviceSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SiblingDeviceSession")
            .field("tx_epoch", &self.tx_mailbox_epoch)
            .field("rx_epoch", &self.rx_mailbox_epoch)
            .finish()
    }
}

/// Persisted pending outbound `SessionResyncOffer` awaiting peer `SessionResyncAccept` (`Y3`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingSessionResyncOffer {
    #[zeroize(skip)]
    pub contact_id: ContactId,
    #[zeroize(skip)]
    pub resync_nonce: [u8; 16],
    pub responder_state: ResponderPrekeyExport,
    #[zeroize(skip)]
    pub created_at_unix: u64,
}

impl core::fmt::Debug for PendingSessionResyncOffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingSessionResyncOffer")
            .field("contact_id", &self.contact_id)
            .field("created_at_unix", &self.created_at_unix)
            .finish()
    }
}

impl core::fmt::Debug for PersistedPendingGroupJoinLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PersistedPendingGroupJoinLink")
            .field("group_id", &self.group_id)
            .field("used_count", &self.used_count)
            .finish()
    }
}

/// Persisted outbound group join awaiting admin Welcome over SURB (survives screen-off lock!).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PersistedPendingOutboundGroupJoin {
    #[zeroize(skip)]
    pub reply_epoch_id: BlindedEpochId,
    pub joiner_leaf_keypair: HybridKemSecretExport,
    /// Pinned inviting admin's Ed25519 verifying key from signed `GroupJoinInvite` (`MLS-02`).
    #[serde(default)]
    #[zeroize(skip)]
    pub expected_inviter_vk: [u8; 32],
    /// Joiner's own Ed25519 verifying key for this group (`MLS-02`).
    #[serde(default)]
    #[zeroize(skip)]
    pub expected_self_vk: [u8; 32],
    /// Retained one-time Sphinx SURB reply encryption key (`THT-12` end-to-end enforcement).
    #[serde(default)]
    pub surb_reply_key: Option<[u8; 32]>,
}

impl core::fmt::Debug for PersistedPendingOutboundGroupJoin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PersistedPendingOutboundGroupJoin")
            .field("reply_epoch_id", &self.reply_epoch_id)
            .finish()
    }
}

/// Linked companion device record for end-to-end encrypted multi-device sync (`VLN-69` redacted secrets!).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LinkedDeviceRecord {
    #[zeroize(skip)]
    pub device_id: [u8; 16],
    #[zeroize(skip)]
    pub device_name: String,
    #[zeroize(skip)]
    pub linked_at_unix: u64,
    pub sync_epoch_seed: SecretBytes<32>,
    pub sync_key: SecretBytes<32>,
    #[zeroize(skip)]
    pub last_sync_seq: u64,
}

impl core::fmt::Debug for LinkedDeviceRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkedDeviceRecord")
            .field("device_name", &self.device_name)
            .field("last_sync_seq", &self.last_sync_seq)
            .field("sync_secrets", &"<REDACTED>")
            .finish()
    }
}

/// Complete runtime cryptographic state persisted inside `meta:v2:runtime` — ZERO screen-off amnesia!
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedRuntimeState {
    pub group_identities: BTreeMap<GroupId, ConversationIdentityExport>,
    pub pending_contact_invites: Vec<PersistedPendingContactInvite>,
    pub pending_group_join_links: Vec<PersistedPendingGroupJoinLink>,
    pub pending_outbound_joins: Vec<PersistedPendingOutboundGroupJoin>,
    pub group_seen_counts: BTreeMap<GroupId, usize>,
    pub offline_airgap_outbox: Vec<(BlindedEpochId, Vec<u8>, bool)>,
    pub timezone_flattening_outbox: Vec<(u64, BlindedEpochId, Vec<u8>, bool)>,
    pub linked_devices: Vec<LinkedDeviceRecord>,
    pub dual_signing_identity: Option<DualSigningKeypair>,
    /// Persisted consensus directory anti-rollback epoch (`MIS-02`).
    pub directory_last_epoch: u64,
    /// Persisted TUF binary transparency anti-rollback release version (`MIS-07`).
    pub tuf_last_version: u64,
    /// Persisted RFC 6962 Binary Transparency log size checkpoint (`MIS-07`).
    #[serde(default)]
    pub tuf_last_log_size: u64,
    /// Persisted RFC 6962 Binary Transparency log root hash checkpoint (`MIS-07`).
    #[serde(default)]
    pub tuf_last_log_root: Option<[u8; 32]>,
    /// Persisted `k-of-n` Remote Emergency Kill-Pill guardian PQ public keys (`FUT-13`).
    pub kill_pill_guardian_vks: Vec<Vec<u8>>,
    pub kill_pill_threshold_k: u8,
    /// Persisted anti-replay sequences for linked companion devices (multi-device sync).
    #[serde(default)]
    pub applied_sync_seqs: BTreeMap<[u8; 16], u64>,
    /// Persisted Air-Gap isolation role (`0=Online, 1=OfflineAirGappedVault, 2=UntrustedOnlineCarrier`).
    #[serde(default)]
    pub airgap_role_code: u8,
    /// Persisted 32-byte pairwise Air-Gap MAC key (`shadow-airgap` production mandatory!).
    #[serde(default)]
    pub airgap_integrity_key: Option<[u8; 32]>,
    /// Persisted monotonic Air-Gap transfer bundle sequence number (anti-replay!).
    #[serde(default)]
    pub airgap_last_seq: u64,
    /// Persisted sealed envelopes queued atomically before network transmission (zero RAM/disk crypto drift!).
    #[serde(default)]
    pub pending_network_outbox: Vec<PendingWireOutboxEntry>,
    /// Compact `piristu://i/...` contact invites awaiting anonymity-network card delivery.
    #[serde(default)]
    pub pending_compact_contact_accepts: Vec<PersistedPendingCompactContactAccept>,
    /// Compact `piristu://g/...` group invites awaiting anonymity-network invite delivery.
    #[serde(default)]
    pub pending_compact_group_joins: Vec<PersistedPendingCompactGroupJoin>,
    /// Unique identifier for THIS device (`Y2` Signal Sesame multi-device).
    #[serde(default)]
    pub own_device_id: Option<[u8; 16]>,
    /// Independent sub-identity & rendezvous mailbox for THIS companion device (`Y2`).
    #[serde(default)]
    pub own_sibling_rendezvous_epoch_id: Option<BlindedEpochId>,
    #[serde(default)]
    pub own_sibling_responder_state: Option<ResponderPrekeyExport>,
    /// Authorized sibling devices registered by this vault's primary device (`Y2`).
    #[serde(default)]
    pub registered_sibling_entries: Vec<SignedDeviceEntry>,
    #[serde(default)]
    pub device_list_seq: u64,
    /// Verified sibling device lists received from contacts (`Y2`).
    #[serde(default)]
    pub peer_device_lists: BTreeMap<ContactId, SignedDeviceList>,
    /// Independent per-sibling-device PQXDH + TripleRatchet sessions (`Y2`: zero ratchet collision!).
    #[serde(default)]
    pub peer_sibling_sessions: BTreeMap<(ContactId, [u8; 16]), SiblingDeviceSession>,
    /// Pending outbound `SessionResyncOffer` handshakes (`Y3`).
    #[serde(default)]
    pub pending_session_resyncs: Vec<PendingSessionResyncOffer>,
    /// Anti-replay set of processed `SessionResync` nonces (`Y3`).
    #[serde(default)]
    pub seen_resync_nonces: Vec<[u8; 16]>,
    /// Persisted in-progress & recent over-the-network Group DC-Net rounds (`D1a` — survives lock/screen-off!).
    #[serde(default)]
    pub group_dcnet_rounds_blob: BTreeMap<(GroupId, u64), Vec<u8>>,
}

/// Atomically persisted sealed wire cell awaiting mixnet/multi-plane emission (`service.rs` zero-drift outbox!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingWireOutboxEntry {
    pub epoch_id: BlindedEpochId,
    pub envelope_bytes: Vec<u8>,
    pub fanout: bool,
    pub queued_at_unix: u64,
}

/// Persistent offline outbox item queued while device has no connectivity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxItem {
    pub message_id: MessageId,
    pub conversation_id: ConversationId,
    pub created_at_unix: u64,
    pub serialized_payload: Vec<u8>,
}

/// User-configurable local app profile & stealth settings (`VLN-69` redacts unlock code in Debug).
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalProfileSettings {
    pub self_display_name: String,
    pub self_bio: String,
    pub self_handle: String,
    pub self_avatar_blob_id: Option<AttachmentId>,
    pub avatar_color_seed: u8,
    pub theme_mode: String,
    pub accent_palette: String,
    pub font_scale: f32,
    pub expert_security_hud_enabled: bool,
    pub hide_notification_previews: bool,
    pub call_vibration_enabled: bool,
    pub auto_lock_timeout_secs: u64,
    pub custom_folders: Vec<ChatFolderRecord>,
    pub camouflage_launcher_mode: String,
    pub camouflage_unlock_code: String,
    pub camouflage_notes_trigger: String,
    pub default_disappearing_secs: Option<u64>,
    pub forbidden_jurisdictions: Vec<String>,
    pub voice_anonymizer_default: bool,
    pub delegate_endpoint: Option<String>,
    pub box_endpoints: Vec<String>,
    pub mixnode_endpoints: Vec<String>,
    pub directory_endpoint: Option<String>,
    pub dpi_obfuscation_mode: String,
    pub latency_profile: String,
    pub language_code: String,
    pub enable_timezone_flattening: bool,
    pub enable_5plane_aont_split: bool,
    pub usb_wipe_when_locked: bool,
    pub deadman_inactivity_ttl_secs: Option<u64>,
    #[serde(default)]
    pub live_enable_dpi_wrapper: bool,
    #[serde(default = "default_true")]
    pub live_enable_background_cover: bool,
    #[serde(default)]
    pub live_enable_pir_omr: bool,
    /// Serverless Global Multi-Network profile (`max_paranoia` | `balanced` | `tor_only` | `custom` | `hybrid`).
    #[serde(default = "default_global_profile")]
    pub global_net_profile: String,
    /// Selected Tor pluggable transport (`direct_tor` | `snowflake` | `webtunnel` | `conjure` | `obfs4` | `xtls_reality`).
    #[serde(default = "default_pt_mode")]
    pub global_pluggable_transport: String,
    /// User-imported custom bridge lines (obfs4 / WebTunnel / Snowflake / Conjure / XTLS REALITY).
    #[serde(default)]
    pub global_bridge_lines: Vec<String>,
    /// Optional Nym Mainnet gateway URI (`wss://...`) when user supplies a `zk-nym` credential.
    #[serde(default)]
    pub global_nym_gateway_uri: Option<String>,
    /// Whether Serverless Global Multi-Network (`Tor + I2P + Veilid + BEP-44`) is active by default.
    #[serde(default)]
    pub global_zero_server_enabled: bool,
    /// Voice codec mode (`codec2_700c` | `codec2_1200` | `adpcm_cbr`).
    #[serde(default = "default_voice_codec")]
    pub voice_codec_mode: String,
    /// Built-in Zero-Log Private Keyboard (EN/TR + symbols) enabled by default in all chats!
    #[serde(default = "default_true")]
    pub use_secure_keyboard_default: bool,
    /// Zero-Export default: plaintext saves to `/Downloads` are LOCKED unless explicitly unlocked in settings!
    #[serde(default)]
    pub allow_plaintext_media_export: bool,
    /// Persisted Air-Gap isolation role (`AllInOneHardened` | `OfflineAirGappedVault` | `OnlineUntrustedCarrier`).
    #[serde(default = "default_isolation_role")]
    pub airgap_isolation_role: String,
}

fn default_true() -> bool {
    true
}

fn default_global_profile() -> String {
    "max_paranoia".into()
}

fn default_pt_mode() -> String {
    "direct_tor".into()
}

fn default_voice_codec() -> String {
    "codec2_700c".into()
}

fn default_isolation_role() -> String {
    "AllInOneHardened".into()
}

impl core::fmt::Debug for LocalProfileSettings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalProfileSettings")
            .field("self_display_name", &self.self_display_name)
            .field("camouflage_launcher_mode", &self.camouflage_launcher_mode)
            .field("camouflage_unlock_code", &"<REDACTED>")
            .field("camouflage_notes_trigger", &"<REDACTED>")
            .field("dpi_obfuscation_mode", &self.dpi_obfuscation_mode)
            .field("language_code", &self.language_code)
            .finish()
    }
}

impl Default for LocalProfileSettings {
    fn default() -> Self {
        Self {
            self_display_name: "SHADOW Kullanıcısı".into(),
            self_bio: "Müsait".into(),
            self_handle: String::new(),
            self_avatar_blob_id: None,
            avatar_color_seed: 0,
            theme_mode: "dark".into(),
            accent_palette: "ocean".into(),
            font_scale: 1.0,
            expert_security_hud_enabled: false,
            hide_notification_previews: true,
            call_vibration_enabled: true,
            auto_lock_timeout_secs: 60,
            custom_folders: Vec::new(),
            camouflage_launcher_mode: "SHADOW".into(),
            camouflage_unlock_code: "1337*42=".into(),
            camouflage_notes_trigger: "#shadow-open".into(),
            default_disappearing_secs: None,
            forbidden_jurisdictions: Vec::new(),
            voice_anonymizer_default: true,
            delegate_endpoint: None,
            box_endpoints: Vec::new(),
            mixnode_endpoints: Vec::new(),
            directory_endpoint: None,
            dpi_obfuscation_mode: "AmneziaWg".into(),
            latency_profile: "Terrestrial".into(),
            language_code: "tr".into(),
            enable_timezone_flattening: false,
            enable_5plane_aont_split: true,
            usb_wipe_when_locked: false,
            deadman_inactivity_ttl_secs: None,
            live_enable_dpi_wrapper: true,
            live_enable_background_cover: true,
            live_enable_pir_omr: true,
            global_net_profile: default_global_profile(),
            global_pluggable_transport: default_pt_mode(),
            global_bridge_lines: Vec::new(),
            global_nym_gateway_uri: None,
            global_zero_server_enabled: false,
            voice_codec_mode: default_voice_codec(),
            use_secure_keyboard_default: true,
            allow_plaintext_media_export: false,
            airgap_isolation_role: default_isolation_role(),
        }
    }
}

/// Compact core metadata persisted in `meta:v2:core` (excludes bulky message history & ratchets!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreMetadataSnapshot {
    pub settings: LocalProfileSettings,
    pub saved_messages_conv_id: ConversationId,
    pub contacts: BTreeMap<ContactId, ContactRecord>,
    pub conversations: BTreeMap<ConversationId, ConversationRecord>,
    pub groups: BTreeMap<GroupId, GroupMetadata>,
    pub call_logs: Vec<CallSessionRecord>,
    pub outbox: Vec<OutboxItem>,
    pub conv_page_counts: BTreeMap<ConversationId, usize>,
    pub stories: Vec<StoryItemRecord>,
    pub poll_votes: BTreeMap<MessageId, BTreeMap<[u8; 32], Vec<u8>>>,
}

pub type VaultStateRoot = LocalMessengerStore;

/// Full structured local database backed by sharded/paginated streams in `blob_cache_0.bin`.
#[derive(Debug, Serialize, Deserialize)]
pub struct LocalMessengerStore {
    pub settings: LocalProfileSettings,
    pub saved_messages_conv_id: ConversationId,
    pub contacts: BTreeMap<ContactId, ContactRecord>,
    pub contact_sessions: BTreeMap<ContactId, ContactSessionBundle>,
    pub conversations: BTreeMap<ConversationId, ConversationRecord>,
    pub messages_by_conv: BTreeMap<ConversationId, Vec<ChatMessage>>,
    pub groups: BTreeMap<GroupId, GroupMetadata>,
    pub group_mls_states: BTreeMap<GroupId, PqMlsGroupSnapshot>,
    pub call_logs: Vec<CallSessionRecord>,
    pub outbox: Vec<OutboxItem>,
    pub stories: Vec<StoryItemRecord>,
    pub poll_votes: BTreeMap<MessageId, BTreeMap<[u8; 32], Vec<u8>>>,
    pub runtime: PersistedRuntimeState,
}

impl LocalMessengerStore {
    pub fn new_with_saved_messages(saved_title: &str) -> Result<Self, ShadowError> {
        let saved_id = ConversationId::random()?;
        let mut conversations = BTreeMap::new();
        conversations.insert(
            saved_id,
            ConversationRecord {
                id: saved_id,
                kind: ConversationKind::SavedMessages,
                title: saved_title.to_string(),
                pinned: true,
                archived: false,
                muted: false,
                unread_count: 0,
                draft_text: None,
                disappearing_ttl_secs: None,
                last_activity_unix: 0,
                last_preview: String::new(),
                ephemeral_ram_only: false,
            },
        );
        let mut messages_by_conv = BTreeMap::new();
        messages_by_conv.insert(saved_id, Vec::new());

        Ok(Self {
            settings: LocalProfileSettings::default(),
            saved_messages_conv_id: saved_id,
            contacts: BTreeMap::new(),
            contact_sessions: BTreeMap::new(),
            conversations,
            messages_by_conv,
            groups: BTreeMap::new(),
            group_mls_states: BTreeMap::new(),
            call_logs: Vec::new(),
            outbox: Vec::new(),
            stories: Vec::new(),
            poll_votes: BTreeMap::new(),
            runtime: PersistedRuntimeState::default(),
        })
    }

    /// Create a realistic, mundane localized `DuressDecoy` vault (`PRT-26` — eliminates empty-decoy forensic tell!).
    pub fn new_realistic_duress_decoy(
        language_code: &str,
        now_unix: u64,
    ) -> Result<Self, ShadowError> {
        let is_tr = language_code.eq_ignore_ascii_case("tr");
        let saved_title = if is_tr { "Notlarım" } else { "My Notes" };
        let mut store = Self::new_with_saved_messages(saved_title)?;
        store.settings.language_code = if is_tr { "tr".into() } else { "en".into() };
        store.settings.self_display_name = if is_tr { "Mert".into() } else { "Alex".into() };

        let note_samples: &[(&str, u64)] = if is_tr {
            &[
                (
                    "Market listesi: süt, yumurta, zeytin, ekmek, domates",
                    86_400 * 3,
                ),
                ("Elektrik faturası son ödeme Cuma günü unutma", 86_400 * 2),
                ("Pazartesi 10:30 diş hekimi randevusu - Kadıköy", 86_400),
                ("Araba muayenesi için randevu alınacak", 3600 * 6),
            ]
        } else {
            &[
                (
                    "Grocery list: milk, eggs, bread, olive oil, tomatoes",
                    86_400 * 3,
                ),
                ("Electricity bill due Friday afternoon", 86_400 * 2),
                ("Monday 10:30 dentist appointment downtown", 86_400),
                ("Book annual car inspection before end of month", 3600 * 6),
            ]
        };

        let saved_id = store.saved_messages_conv_id;
        for &(text, age_secs) in note_samples {
            let ts = now_unix.saturating_sub(age_secs);
            let _ = store.append_message(ChatMessage {
                id: MessageId::random()?,
                conversation_id: saved_id,
                sender_is_self: true,
                sender_display_tag: store.settings.self_display_name.clone(),
                author_tag: Some([0u8; 32]),
                body: MessageBody::Text {
                    text: text.to_string(),
                    reply_to: None,
                },
                created_at_unix: ts,
                edited_at_unix: None,
                expires_at_unix: None,
                delivery: shadow_types::model::MessageDeliveryState::Delivered,
                reactions: Vec::new(),
                pinned: false,
                starred: false,
            });
        }
        Ok(store)
    }

    pub fn upsert_contact_and_dm(
        &mut self,
        contact: ContactRecord,
        session: Option<ContactSessionBundle>,
    ) -> Result<ConversationId, ShadowError> {
        let contact_id = contact.id;
        let title = contact
            .local_nickname
            .clone()
            .unwrap_or_else(|| contact.display_name.clone());
        self.contacts.insert(contact_id, contact);
        if let Some(s) = session {
            self.contact_sessions.insert(contact_id, s);
        }

        if let Some(existing) = self.conversations.values().find(|c| {
            matches!(
                c.kind,
                ConversationKind::DirectMessage { contact_id: cid } if cid == contact_id
            )
        }) {
            return Ok(existing.id);
        }

        let conv_id = ConversationId::random()?;
        self.conversations.insert(
            conv_id,
            ConversationRecord {
                id: conv_id,
                kind: ConversationKind::DirectMessage { contact_id },
                title,
                pinned: false,
                archived: false,
                muted: false,
                unread_count: 0,
                draft_text: None,
                disappearing_ttl_secs: self.settings.default_disappearing_secs,
                last_activity_unix: 0,
                last_preview: String::new(),
                ephemeral_ram_only: false,
            },
        );
        self.messages_by_conv.insert(conv_id, Vec::new());
        Ok(conv_id)
    }

    pub fn append_message(&mut self, msg: ChatMessage) -> Result<(), ShadowError> {
        let conv = self
            .conversations
            .get_mut(&msg.conversation_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        conv.last_activity_unix = conv.last_activity_unix.max(msg.created_at_unix);
        conv.last_preview = message_preview(&msg.body);
        if !msg.sender_is_self {
            conv.unread_count = conv.unread_count.saturating_add(1);
        }

        self.messages_by_conv
            .entry(msg.conversation_id)
            .or_default()
            .push(msg);
        Ok(())
    }

    pub fn apply_reaction(
        &mut self,
        conv_id: ConversationId,
        target_msg: MessageId,
        sender_tag: [u8; 32],
        emoji: String,
        remove: bool,
    ) -> Result<(), ShadowError> {
        let list = self
            .messages_by_conv
            .get_mut(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        let msg = list
            .iter_mut()
            .find(|m| m.id == target_msg)
            .ok_or_else(|| ShadowError::NotFound("message".into()))?;

        if remove {
            msg.reactions
                .retain(|r| !(r.sender_tag == sender_tag && r.emoji == emoji));
        } else if !msg
            .reactions
            .iter()
            .any(|r| r.sender_tag == sender_tag && r.emoji == emoji)
        {
            // CRITICAL-4 FIX: Enforce `deserialize_vec_max::<_, ReactionEntry, 256>` cap so
            // vault deserialization can NEVER brick on unlock!
            while msg.reactions.len() >= 256 {
                msg.reactions.remove(0);
            }
            msg.reactions.push(ReactionEntry { sender_tag, emoji });
        }
        Ok(())
    }

    pub fn edit_message_text(
        &mut self,
        conv_id: ConversationId,
        target_msg: MessageId,
        new_text: String,
        edited_at_unix: u64,
    ) -> Result<(), ShadowError> {
        let list = self
            .messages_by_conv
            .get_mut(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        let msg = list
            .iter_mut()
            .find(|m| m.id == target_msg)
            .ok_or_else(|| ShadowError::NotFound("message".into()))?;
        match &mut msg.body {
            MessageBody::Text { text, .. } => {
                *text = new_text;
                msg.edited_at_unix = Some(edited_at_unix);
            }
            MessageBody::BundledWithControl { primary, .. } => {
                if let shadow_types::model::FlatMessageBody::Text { text, .. } = primary.as_mut() {
                    *text = new_text;
                    msg.edited_at_unix = Some(edited_at_unix);
                }
            }
            _ => {}
        }
        // Forensic preview hygiene: recompute `conv.last_preview` immediately!
        self.recompute_conversation_preview(conv_id);
        Ok(())
    }

    pub fn delete_message(
        &mut self,
        conv_id: ConversationId,
        target_msg: MessageId,
    ) -> Option<AttachmentId> {
        let list = self.messages_by_conv.get_mut(&conv_id)?;
        let pos = list.iter().position(|m| m.id == target_msg)?;
        let removed = list.remove(pos);
        let att = extract_attachment_id(&removed.body);
        // Forensic preview hygiene: deleted text MUST NEVER linger in `conv.last_preview`!
        self.recompute_conversation_preview(conv_id);
        att
    }

    pub fn recompute_conversation_preview(&mut self, conv_id: ConversationId) {
        let new_preview = self
            .messages_by_conv
            .get(&conv_id)
            .and_then(|list| list.last())
            .map(|m| message_preview(&m.body))
            .unwrap_or_default();
        if let Some(conv) = self.conversations.get_mut(&conv_id) {
            conv.last_preview = new_preview;
        }
    }

    /// Purge expired messages & stories, returning `(blobs_to_shred, purged_msg_ids_by_conv)`
    /// so callers can ALSO remove every expired message from `search_index` AND recompute previews!
    pub fn purge_expired_messages_detailed(
        &mut self,
        now_unix: u64,
    ) -> (Vec<AttachmentId>, Vec<(ConversationId, MessageId)>) {
        let mut blobs_to_shred = Vec::new();
        let mut purged_ids = Vec::new();
        let mut touched_convs = Vec::new();
        for (&conv_id, list) in self.messages_by_conv.iter_mut() {
            let before = list.len();
            list.retain(|m| {
                let expired = m.expires_at_unix.is_some_and(|exp| now_unix >= exp);
                if expired {
                    purged_ids.push((conv_id, m.id));
                    if let Some(att) = extract_attachment_id(&m.body) {
                        blobs_to_shred.push(att);
                    }
                }
                !expired
            });
            if list.len() != before {
                touched_convs.push(conv_id);
            }
        }
        for cid in touched_convs {
            self.recompute_conversation_preview(cid);
        }
        self.stories.retain(|s| {
            let expired = now_unix >= s.expires_at_unix;
            if expired && let Some(ref m) = s.media_manifest {
                blobs_to_shred.push(m.attachment_id);
            }
            !expired
        });
        (blobs_to_shred, purged_ids)
    }

    pub fn purge_expired_messages(&mut self, now_unix: u64) -> Vec<AttachmentId> {
        self.purge_expired_messages_detailed(now_unix).0
    }

    pub fn upsert_story(&mut self, story: StoryItemRecord) {
        if let Some(existing) = self
            .stories
            .iter_mut()
            .find(|s| s.story_id == story.story_id)
        {
            *existing = story;
        } else {
            self.stories.push(story);
        }
    }

    pub fn mark_story_viewed(&mut self, story_id: MessageId) -> bool {
        if let Some(s) = self.stories.iter_mut().find(|s| s.story_id == story_id) {
            s.viewed = true;
            return true;
        }
        false
    }

    pub fn delete_story(&mut self, story_id: MessageId) -> Option<AttachmentId> {
        let pos = self.stories.iter().position(|s| s.story_id == story_id)?;
        let removed = self.stories.remove(pos);
        removed.media_manifest.map(|m| m.attachment_id)
    }

    pub fn record_poll_vote(
        &mut self,
        poll_id: MessageId,
        voter_tag: [u8; 32],
        selected_options: Vec<u8>,
    ) {
        self.poll_votes
            .entry(poll_id)
            .or_default()
            .insert(voter_tag, selected_options);
    }

    pub fn poll_tally(&self, poll_id: MessageId, option_count: usize) -> PollTallyView {
        let mut counts = vec![0u32; option_count];
        let mut total_votes = 0u32;
        let mut self_selected = Vec::new();
        if let Some(voters) = self.poll_votes.get(&poll_id) {
            for (voter, picks) in voters {
                if *voter == [0u8; 32] {
                    self_selected = picks.clone();
                }
                for &opt in picks {
                    let idx = usize::from(opt);
                    if idx < counts.len() {
                        counts[idx] = counts[idx].saturating_add(1);
                        total_votes = total_votes.saturating_add(1);
                    }
                }
            }
        }
        PollTallyView {
            poll_id,
            option_counts: counts,
            total_votes,
            self_selected,
        }
    }

    pub fn load_messages_page(
        &self,
        conv_id: ConversationId,
        offset_from_end: usize,
        limit: usize,
    ) -> Vec<ChatMessage> {
        let Some(list) = self.messages_by_conv.get(&conv_id) else {
            return Vec::new();
        };
        let end = list.len().saturating_sub(offset_from_end);
        let start = end.saturating_sub(limit);
        list[start..end].to_vec()
    }

    pub fn upsert_group(
        &mut self,
        meta: GroupMetadata,
        mls_snapshot: PqMlsGroupSnapshot,
    ) -> ConversationId {
        let conv_id = meta.conversation_id;
        let title = meta.title.clone();
        let group_id = meta.group_id;
        let ttl = meta.disappearing_ttl_secs;
        self.groups.insert(group_id, meta);
        self.group_mls_states.insert(group_id, mls_snapshot);

        self.conversations
            .entry(conv_id)
            .or_insert(ConversationRecord {
                id: conv_id,
                kind: ConversationKind::Group { group_id },
                title,
                pinned: false,
                archived: false,
                muted: false,
                unread_count: 0,
                draft_text: None,
                disappearing_ttl_secs: ttl,
                last_activity_unix: 0,
                last_preview: String::new(),
                ephemeral_ram_only: false,
            });
        self.messages_by_conv.entry(conv_id).or_default();
        conv_id
    }

    pub fn record_call(&mut self, call: CallSessionRecord) {
        self.call_logs.push(call);
    }

    pub fn update_call_status(
        &mut self,
        call_id: CallId,
        status: shadow_types::model::CallStatus,
        duration_secs: u64,
    ) {
        if let Some(c) = self.call_logs.iter_mut().find(|c| c.call_id == call_id) {
            c.status = status;
            c.duration_secs = duration_secs;
        }
    }

    pub fn delete_conversation_data(
        &mut self,
        conv_id: ConversationId,
    ) -> Result<(Vec<AttachmentId>, Vec<MessageId>), ShadowError> {
        if conv_id == self.saved_messages_conv_id {
            return Err(ShadowError::Storage(
                "cannot delete Saved Messages system conversation".into(),
            ));
        }
        let conv = self
            .conversations
            .remove(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        let msgs = self.messages_by_conv.remove(&conv_id).unwrap_or_default();
        let mut blobs = Vec::new();
        let mut msg_ids = Vec::with_capacity(msgs.len());
        for m in &msgs {
            msg_ids.push(m.id);
            self.poll_votes.remove(&m.id);
            if let Some(att) = extract_attachment_id(&m.body) {
                blobs.push(att);
            }
        }
        self.outbox.retain(|item| item.conversation_id != conv_id);
        if let ConversationKind::Group { group_id } = conv.kind {
            self.groups.remove(&group_id);
            self.group_mls_states.remove(&group_id);
            self.runtime.group_identities.remove(&group_id);
            self.runtime.group_seen_counts.remove(&group_id);
            self.runtime
                .pending_group_join_links
                .retain(|link| link.group_id != group_id);
        }
        Ok((blobs, msg_ids))
    }

    pub fn delete_contact_completely(
        &mut self,
        contact_id: ContactId,
    ) -> Result<DeletedContactReport, ShadowError> {
        self.contacts
            .remove(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact".into()))?;
        self.contact_sessions.remove(&contact_id);
        let dm_conv_id = self
            .conversations
            .values()
            .find(|c| {
                matches!(
                    c.kind,
                    ConversationKind::DirectMessage { contact_id: cid } if cid == contact_id
                )
            })
            .map(|c| c.id);
        if let Some(cid) = dm_conv_id {
            let (blobs, msg_ids) = self.delete_conversation_data(cid)?;
            Ok((Some(cid), blobs, msg_ids))
        } else {
            Ok((None, Vec::new(), Vec::new()))
        }
    }
}

fn extract_attachment_id(body: &MessageBody) -> Option<AttachmentId> {
    match body {
        MessageBody::VoiceNote { manifest, .. } => Some(manifest.attachment_id),
        MessageBody::FileAttachment { manifest, .. } => Some(manifest.attachment_id),
        MessageBody::BundledWithControl { primary, .. } => {
            extract_attachment_id(&primary.clone().into_message_body())
        }
        _ => None,
    }
}

fn message_preview(body: &MessageBody) -> String {
    match body {
        MessageBody::Text { text, .. } => text.chars().take(64).collect(),
        MessageBody::VoiceNote { duration_ms, .. } => {
            format!("Sesli mesaj ({:.1} sn)", (*duration_ms as f64) / 1000.0)
        }
        MessageBody::FileAttachment { manifest, .. } => {
            format!("Dosya: {}", manifest.safe_filename)
        }
        MessageBody::GroupInvite {
            group_title_preview,
            ..
        } => format!("Grup daveti: {group_title_preview}"),
        MessageBody::Poll { question, .. } => format!("Anket: {question}"),
        MessageBody::SharedContact { display_name, .. } => format!("Kişi: {display_name}"),
        MessageBody::StoryUpdate { .. } => "Durum güncellendi".into(),
        MessageBody::BundledWithControl { primary, .. } => {
            message_preview(&primary.clone().into_message_body())
        }
        _ => "[Güncelleme]".into(),
    }
}
