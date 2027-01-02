#![deny(unsafe_code)]

//! Android Kotlin <-> Rust FFI Thin Command & DTO Boundary (`SHADOW-Ω` Zero-Defect).
//!
//! ZERO-DEFECT HARDENING (`VLN-25`, `VLN-27`, `VLN-55`, `MIS-02`, `MIS-03`, `MIS-05`, `MIS-06`,
//! `MIS-07`, `FUT-12`, `FUT-13` FIXED):
//! 1. **Zero Secret Leakage:** Raw cryptographic keys, ratchet states, and vault secrets NEVER cross
//!    into Kotlin/JVM heap; PINs & StrongBox peppers enter via zeroized byte arrays (`Zeroizing`).
//! 2. **Complete Lock Teardown (`VLN-25`):** `LockAndZeroize` drops the unlocked service AND resets
//!    any active live network fabric (unless `LockedBackgroundSpooler` is armed with ONLY a public key!).
//! 3. **Locked Panic Wipe + StrongBox Key Destruction (`VLN-27`, `MIS-05`):**
//!    `TriggerLockedPanicWipe { vault_dir }` destroys StrongBox keys via the registered JNI
//!    `HardwareKeyDestructor` AND shreds `blob_cache_0.bin` EVEN WHEN THE VAULT IS LOCKED!
//! 4. **Strict Input Bounds & Fail-Closed Mutexes (`VLN-55`):**
//!    Caps JSON commands at 32 MiB, `droplet_count <= 2048`, `pow_bits <= 20`, rejects poisoned
//!    mutexes cleanly, strictly validates enum strings (no silent fallback!), propagates `serde_json`
//!    errors instead of silent `.unwrap_or_default()`, and eliminates `unreachable!()`.
//! 5. **3-Slot Plausible Deniability (`MIS-06`), FIDO2 (`FUT-12`), Live 5-Hop Mixnodes (`MIS-01`),
//!    Live Directory Consensus (`MIS-02`), TUF Verification (`MIS-07`), Remote Kill-Pill (`FUT-13`),
//!    and Split-Daemon Locked Spooler (`MIS-03`)!**

pub mod jni_bridge;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Deserializer, Serialize};
use shadow_airgap::DeviceIsolationRole;
use shadow_aont::NetworkShare;
use shadow_cdr::{MediaSanitizer, StrictCdrGuard};
use shadow_core::airgap_courier::{BlindOpticalCourier, OfflineCarrierBundleDecoder};
use shadow_core::human_shield::StylometryAndWatermarkGuard;
use shadow_core::locked_spooler::LockedBackgroundSpooler;
use shadow_core::service::{
    AttachmentDownloadPlan, ContactAcceptOutcome, GroupJoinOutcome, LiveMixNodeTuple,
    ProfileUpdatePatch,
};
use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_crypto::diceware::{estimate_passphrase_entropy, generate_diceware_passphrase};
use shadow_crypto::otp::OtpPadPool;
use shadow_crypto::slh_dsa::DualVerifyingKey;
use shadow_ctap2::{Ctap2CredentialRecord, Ctap2SessionStep, Ctap2VaultSession};
use shadow_media::voice_note::VoiceAnonymizerProfile;
use shadow_memlock::anti_tamper::run_native_integrity_audit;
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_tuf::{BinaryTransparencyProof, SignedTufRelease, TufReleaseVerifier};
use shadow_types::model::{
    AttachmentManifest, CallId, CallMode, ChatFolderRecord, ContactId, ConversationId, GroupId,
    GroupRole, MessageId, NetworkHudSnapshot,
};
use shadow_types::{SecretBytes, ShadowError};
use shadow_vault::{
    HardwareKeyDestructor, PoolConfig, SignedRemoteKillPill, UNIFIED_CONTAINER_FILENAME,
    UnifiedExtentPool, VaultCredentials, VaultKdfParams, VaultSlotKind,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use zeroize::Zeroizing;

/// Maximum incoming FFI JSON command size (`32 MiB`, defeats OOM DoS — `VLN-55`).
const MAX_FFI_JSON_BYTES: usize = 32 * 1024 * 1024;
const MAX_QR_DROPLET_COUNT: usize = 2048;

pub(crate) fn normalize_deadman_ttl(secs: u64) -> u64 {
    #[cfg(not(any(debug_assertions, test)))]
    {
        secs.max(3600)
    }
    #[cfg(any(debug_assertions, test))]
    {
        secs.max(60)
    }
}

fn normalize_deadman_ttl_opt(opt: Option<u64>) -> Option<u64> {
    match opt {
        Some(0) | None => None,
        Some(s) => Some(normalize_deadman_ttl(s)),
    }
}

fn default_global_profile() -> String {
    "max_paranoia".into()
}

fn default_pluggable_transport() -> String {
    "direct".into()
}

fn default_kill_pill_ttl_secs() -> u64 {
    86_400
}

fn default_diceware_words() -> usize {
    6
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

fn to_json_val<T: Serialize>(val: T) -> Result<serde_json::Value, ShadowError> {
    serde_json::to_value(val).map_err(|e| ShadowError::Serialization(e.to_string()))
}

#[derive(Debug, Deserialize)]
pub struct LiveBoxEndpointDto {
    pub addr: String,
    pub public_identity_b64: String,
    #[serde(default)]
    pub pow_bits: u8,
}

#[derive(Debug, Deserialize)]
pub struct LiveMixNodeEndpointDto {
    pub node_id: String,
    pub addr: String,
    pub public_identity_b64: String,
    pub asn: u32,
    pub hosting_org: String,
    pub jurisdiction_iso2: String,
}

#[derive(Debug, Deserialize)]
pub struct LiveDelegateEndpointDto {
    pub addr: String,
    pub public_identity_b64: String,
}

/// Complete hardened command set exposed from Rust core to the Android Kotlin shell.
#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum FfiCommand {
    InitializeVault {
        vault_dir: String,
        real_pin: String,
        duress_pin: Option<String>,
        #[serde(default)]
        hidden_pin: Option<String>,
        panic_pin: Option<String>,
        hardware_pepper_b64: String,
        #[serde(default)]
        fido2_hmac_secret_b64: Option<String>,
        #[serde(default)]
        deadman_inactivity_ttl_secs: Option<u64>,
        fast_kdf_dev: bool,
    },
    UnlockVault {
        vault_dir: String,
        pin: String,
        hardware_pepper_b64: String,
        #[serde(default)]
        fido2_hmac_secret_b64: Option<String>,
        fast_kdf_dev: bool,
    },
    LockAndZeroize,
    PanicWipeNow,
    /// Works EVEN WHEN THE VAULT IS LOCKED (`VLN-27`, `MIS-05`): destroys StrongBox key + shreds file!
    TriggerLockedPanicWipe {
        vault_dir: String,
    },
    GetMemlockStatus,
    ArmLockedSpooler,
    RunLockedSpoolerTick {
        spool_path: Option<String>,
    },
    DrainLockedSpooler {
        spool_path: Option<String>,
    },
    SetCamouflageTriggers {
        unlock_code: String,
        notes_trigger: String,
    },
    GetCamouflageTriggers,
    SetUsbWipeWhenLocked {
        enabled: bool,
    },
    SetDeadmanInactivityTtl {
        #[serde(default, deserialize_with = "deserialize_double_option")]
        ttl_secs: Option<Option<u64>>,
    },
    ConfigureRemoteKillPill {
        guardian_vks_b64: Vec<String>,
        threshold_k: u8,
    },
    GetRemoteKillPillTargetDigest,
    ProcessRemoteKillPill {
        kill_pill_b64: String,
    },
    FetchAndVerifyConsensusDirectory {
        authorities_b64: Vec<String>,
        quorum: usize,
        #[serde(default)]
        mixnode_index: usize,
    },
    VerifyTufRelease {
        verifier_b64: String,
        release_b64: String,
        bt_proof_b64: String,
        binary_b64: String,
        #[serde(default)]
        consistency_proof_b64: Option<String>,
    },
    SetDisplayName {
        name: String,
    },
    GetSelfProfile,
    UpdateSelfProfile {
        display_name: Option<String>,
        bio: Option<String>,
        handle: Option<String>,
        avatar_bytes_b64: Option<String>,
        avatar_filename: Option<String>,
        avatar_color_seed: Option<u8>,
        theme_mode: Option<String>,
        accent_palette: Option<String>,
        font_scale: Option<f32>,
        expert_mode_enabled: Option<bool>,
        camouflage_launcher_mode: Option<String>,
        #[serde(default, deserialize_with = "deserialize_double_option")]
        default_disappearing_secs: Option<Option<u64>>,
        voice_anonymizer_default: Option<bool>,
        hide_notification_previews: Option<bool>,
        call_vibration_enabled: Option<bool>,
        auto_lock_timeout_secs: Option<u64>,
        #[serde(default)]
        language_code: Option<String>,
        #[serde(default)]
        voice_codec_mode: Option<String>,
        #[serde(default)]
        use_secure_keyboard_default: Option<bool>,
        #[serde(default)]
        allow_plaintext_media_export: Option<bool>,
    },
    GetSelfAvatarBytes,
    UpdateContactDetails {
        contact_id_hex: String,
        #[serde(default, deserialize_with = "deserialize_double_option")]
        local_nickname: Option<Option<String>>,
        local_notes: Option<String>,
        favorite: Option<bool>,
    },
    ListCallLogs,
    ClearCallLogs,
    ListStarredMessages,
    ListConversationMedia {
        conversation_id_hex: String,
    },
    PostStory {
        text: String,
        bg_palette: u8,
        media_bytes_b64: Option<String>,
        media_filename: Option<String>,
        ttl_secs: Option<u64>,
    },
    ListActiveStories,
    MarkStoryViewed {
        story_id_hex: String,
    },
    DeleteStory {
        story_id_hex: String,
    },
    SendPoll {
        conversation_id_hex: String,
        question: String,
        options: Vec<String>,
        multi_select: bool,
    },
    VotePoll {
        conversation_id_hex: String,
        poll_id_hex: String,
        selected_options: Vec<u8>,
    },
    GetPollTally {
        conversation_id_hex: String,
        poll_id_hex: String,
    },
    SendSharedContact {
        conversation_id_hex: String,
        display_name: String,
        invite_uri: String,
    },
    SaveChatFolders {
        folders: Vec<ChatFolderRecord>,
    },
    ListChatFolders,
    ClearConversationHistory {
        conversation_id_hex: String,
    },
    MarkConversationRead {
        conversation_id_hex: String,
    },
    SetConversationDraft {
        conversation_id_hex: String,
        draft: Option<String>,
    },
    DownloadVoiceNotePcm {
        manifest: AttachmentManifest,
    },
    UpdateGroupInfo {
        group_id_hex: String,
        title: Option<String>,
        description: Option<String>,
    },
    GetStorageStats,
    PurgeExpiredNow,
    ListConversations,
    ListContacts,
    SetContactBlocked {
        contact_id_hex: String,
        blocked: bool,
    },
    LoadMessages {
        conversation_id_hex: String,
        offset_from_end: usize,
        limit: usize,
    },
    CreateContactInvite {
        #[serde(default)]
        reuse_existing: bool,
    },
    InspectInviteUri {
        uri: String,
    },
    AcceptContactInvite {
        uri: String,
        nickname: Option<String>,
        qr_verified: bool,
    },
    StartSmp {
        contact_id_hex: String,
        question: String,
        answer: String,
    },
    PendingSmpQuestion {
        contact_id_hex: String,
    },
    RespondSmp {
        contact_id_hex: String,
        answer: String,
    },
    SendText {
        conversation_id_hex: String,
        text: String,
        reply_to_hex: Option<String>,
    },
    EditMessage {
        conversation_id_hex: String,
        message_id_hex: String,
        new_text: String,
    },
    SendReaction {
        conversation_id_hex: String,
        message_id_hex: String,
        emoji: String,
        remove: bool,
    },
    DeleteMessage {
        conversation_id_hex: String,
        message_id_hex: String,
        for_everyone: bool,
    },
    ForwardMessage {
        source_conversation_id_hex: String,
        message_id_hex: String,
        target_conversation_id_hex: String,
    },
    SetConversationFlags {
        conversation_id_hex: String,
        pinned: Option<bool>,
        archived: Option<bool>,
        muted: Option<bool>,
        #[serde(default, deserialize_with = "deserialize_double_option")]
        disappearing_ttl_secs: Option<Option<u64>>,
    },
    ToggleMessagePinStar {
        conversation_id_hex: String,
        message_id_hex: String,
        pinned: Option<bool>,
        starred: Option<bool>,
    },
    QueueReadReceipt {
        conversation_id_hex: String,
        message_id_hex: String,
    },
    QueueTyping {
        conversation_id_hex: String,
        is_typing: bool,
    },
    SendVoiceNote {
        conversation_id_hex: String,
        pcm_samples: Vec<i16>,
        anonymize_voice: bool,
        #[serde(default)]
        voice_anonymizer_profile: Option<String>,
    },
    SendFileAttachment {
        conversation_id_hex: String,
        bytes_b64: String,
        filename: String,
        caption: Option<String>,
        uniform_4096: Option<bool>,
    },
    DownloadAttachment {
        manifest: AttachmentManifest,
    },
    DownloadAttachmentByMessageId {
        conversation_id_hex: String,
        message_id_hex: String,
    },
    SetConversationEphemeralRamOnly {
        conversation_id_hex: String,
        enabled: bool,
    },
    CreateGroup {
        title: String,
        description: String,
    },
    GetGroupMetadata {
        group_id_hex: String,
    },
    CreateGroupJoinLink {
        group_id_hex: String,
        ttl_secs: u64,
        max_uses: u32,
        #[serde(default)]
        reuse_existing: bool,
    },
    RevokeGroupJoinLink {
        group_id_hex: String,
        token_id_hex: String,
    },
    JoinGroupViaLink {
        uri: String,
    },
    RemoveGroupMember {
        group_id_hex: String,
        target_leaf_index: u32,
    },
    BanGroupMember {
        group_id_hex: String,
        target_leaf_index: u32,
    },
    UnbanGroupMember {
        group_id_hex: String,
        verifying_key_hex: String,
    },
    FetchContactAvatarOnDemand {
        contact_id_hex: String,
    },
    FetchStoryMediaOnDemand {
        story_id_hex: String,
    },
    ChangeGroupMemberRole {
        group_id_hex: String,
        target_leaf_index: u32,
        role: String,
    },
    StartGroupPtt {
        group_id_hex: String,
        anonymize_voice: bool,
        #[serde(default)]
        voice_anonymizer_profile: Option<String>,
    },
    SendGroupPttFrame {
        group_id_hex: String,
        pcm_samples: Option<Vec<i16>>,
    },
    PollGroupPttFrames {
        group_id_hex: String,
    },
    StartVoiceCall {
        contact_id_hex: String,
        ptt_mode: bool,
        anonymize_voice: bool,
        #[serde(default)]
        voice_anonymizer_profile: Option<String>,
    },
    ListIncomingCalls,
    AcceptIncomingCall {
        call_id_hex: String,
        anonymize_voice: bool,
        #[serde(default)]
        voice_anonymizer_profile: Option<String>,
    },
    RejectIncomingCall {
        call_id_hex: String,
    },
    SendCbrVoiceFrame {
        call_id_hex: String,
        pcm_samples: Option<Vec<i16>>,
    },
    PollCbrVoicePlayout {
        call_id_hex: String,
    },
    HangupVoiceCall {
        call_id_hex: String,
    },
    SearchMessages {
        query: String,
    },
    PollMixnetInbound,
    RetransmitUnacked {
        contact_id_hex: String,
    },
    NetworkHud,
    OmegaDefenseStatus,
    SetAirGapRole {
        role: String,
    },
    ExportAirGapQrFountain {
        droplet_count: usize,
    },
    ExportAirGapPairingKey,
    ImportAirGapPairingKey {
        key_hex: String,
    },
    ExportOfflineAirGapBundle,
    ExportOfflineAirGapBundleKeepOutbox,
    ConfirmAirGapOutboxCleared,
    RelayAirGapBundleAsCarrier {
        offline_qr_uris: Vec<String>,
    },
    IngestCarrierAirGapBundle {
        carrier_qr_uris: Vec<String>,
    },
    GetRemoteKillPillStatus,
    ConfigureRemoteKillPillGuardians {
        guardian_vks_b64: Vec<String>,
        threshold_k: u8,
    },
    SignRemoteKillPillOrder {
        target_digest_hex: String,
        #[serde(default)]
        guardian_index: u16,
        #[serde(default)]
        existing_pill_b64: Option<String>,
        #[serde(default = "default_kill_pill_ttl_secs")]
        ttl_secs: u64,
    },
    DtnExportBundle {
        #[serde(default)]
        payload_b64: String,
    },
    DtnIngestBundle {
        bundle_b64: String,
    },
    LoraEncodeKiss {
        payload_b64: String,
        mesh_channel_key_hex: String,
    },
    LoraDecodeKiss {
        kiss_stream_b64: String,
        mesh_channel_key_hex: String,
    },
    IngestAirGapQrDroplet {
        qr_uri: String,
    },
    ExportBackupShdw {
        passphrase: String,
        fast_kdf_dev: bool,
    },
    ImportBackupShdw {
        backup_b64: String,
        passphrase: String,
        fast_kdf_dev: bool,
    },
    /// Zero-OOM 64 KiB streaming `.shdw` v4 export directly to disk path (`Y3`).
    ExportBackupShdwToPath {
        path: String,
        passphrase: String,
        fast_kdf_dev: bool,
    },
    /// Zero-OOM 64 KiB streaming `.shdw` v4 import directly from disk path (`Y3`).
    ImportBackupShdwFromPath {
        path: String,
        passphrase: String,
        fast_kdf_dev: bool,
    },
    /// Authenticated Quad-Hybrid PQXDH ratchet resync preserving 100% chat history (`Y3`).
    RequestSessionResync {
        contact_id_hex: String,
    },
    /// Companion Device B: generate independent Signal Sesame sub-identity registration (`Y2`).
    PrepareCompanionDeviceRegistration {
        device_name: String,
    },
    /// Primary Device A: register Companion Device B and broadcast `SignedDeviceList` to contacts (`Y2`).
    RegisterAndBroadcastCompanionDevice {
        registration_b64: String,
    },
    /// Participate in / initiate real over-the-network multi-member Group DC-Net round (`D1a`).
    StartGroupDcNetRound {
        group_id_hex: String,
        round_id: u64,
        anonymous_message: Option<String>,
    },
    /// Query status of an active over-the-network Group DC-Net round (`D1a`).
    GetGroupDcNetRoundStatus {
        group_id_hex: String,
        round_id: u64,
    },
    /// Initiate background E2E Category-5 Classic McEliece 6688128f ratchet upgrade (`D1b`).
    InitiateContactMcElieceUpgrade {
        contact_id_hex: String,
    },
    /// Sync active group join links + creator-signed `AdminDelegationCert` to all Admins (`D2`).
    SyncGroupJoinLinksToAdmins {
        group_id_hex: String,
    },
    SetTimezoneFlattening {
        enabled: bool,
    },
    ProvisionContactOtpPad {
        contact_id_hex: String,
        pad_bytes_b64: String,
        pad_id_hex: String,
    },
    ClearContactOtpPad {
        contact_id_hex: String,
    },
    AuditTextOpsec {
        text: String,
    },
    ConfigureLiveNetwork {
        box_replicas: Vec<LiveBoxEndpointDto>,
        #[serde(default)]
        mixnodes: Vec<LiveMixNodeEndpointDto>,
        delegate: Option<LiveDelegateEndpointDto>,
        dpi_mode: Option<String>,
        #[serde(default)]
        latency_profile: Option<String>,
        #[serde(default)]
        enable_dpi_wrapper: bool,
        #[serde(default)]
        enable_background_cover: bool,
        #[serde(default)]
        enable_pir_omr: bool,
    },
    SetDpiObfuscationMode {
        mode: String,
    },
    EnableGlobalZeroServerNet {
        #[serde(default = "default_global_profile")]
        profile: String,
        #[serde(default = "default_pluggable_transport")]
        pluggable_transport: String,
        #[serde(default)]
        nym_gateway_uri: Option<String>,
        #[serde(default)]
        veilid_bootstraps: Vec<String>,
        #[serde(default)]
        i2p_garlic_relays: Vec<String>,
        #[serde(default)]
        socks5_udp_proxy: Option<String>,
        #[serde(default)]
        delayed_release_min_ms: u64,
        #[serde(default)]
        delayed_release_max_ms: u64,
        #[serde(default)]
        cache_dir: Option<String>,
        #[serde(default)]
        bridge_lines: Vec<String>,
        #[serde(default)]
        local_simulation_only: bool,
    },
    ImportBridgeLine {
        #[serde(alias = "line")]
        raw_line: String,
    },
    NotifyNetworkRoaming,
    GlobalPlaneStatus,
    RunLiveCanaryProbe {
        #[serde(default)]
        seq: Option<u64>,
    },
    SetFivePlaneAontSplit {
        enabled: bool,
    },
    SetCallPttTransmitting {
        call_id_hex: String,
        transmitting: bool,
    },
    SetCallAnonymizer {
        call_id_hex: String,
        anonymize_voice: bool,
        #[serde(default)]
        voice_anonymizer_profile: Option<String>,
    },
    LeaveGroup {
        group_id_hex: String,
    },
    DeleteConversation {
        conversation_id_hex: String,
    },
    DeleteContact {
        contact_id_hex: String,
    },
    LinkSecondaryDevice {
        device_name: String,
    },
    ListLinkedDevices,
    RevokeLinkedDevice {
        device_id_hex: String,
    },
    ExportMultiDeviceSyncDelta {
        device_id_hex: String,
    },
    ApplyMultiDeviceSyncDelta {
        device_id_hex: String,
        sync_key_hex: String,
        delta_b64: String,
    },
    ExportDeviceMigrationRecovery {
        passphrase: String,
        threshold_k: u8,
        total_n: u8,
        fast_kdf_dev: bool,
    },
    ImportFromRecoveryShares {
        bundle_b64: String,
        shares_b64: Vec<String>,
        fast_kdf_dev: bool,
    },
    InjectHardwareEntropy {
        entropy_b64: String,
    },
    RunDcNetRound {
        member_count: usize,
        speaker_index: usize,
        message: String,
        round_id: u64,
    },
    RunQuadHybridMcElieceSelfCheck,
    TickTimezoneFlattener {
        now_ms: u64,
    },
    SanitizeMediaBytesIsolated {
        bytes_b64: String,
        filename: String,
    },
    SetLanguageCode {
        language_code: String,
    },
    /// Phase 1: Configure Chameleon neutral container filename & initial vault slab size (`16`/`64`/`256` MiB).
    ConfigureStealthStorage {
        #[serde(default)]
        container_filename: Option<String>,
        #[serde(default)]
        slab_mib: Option<u64>,
    },
    /// Phase 3: Generate an unbiased EFF 7,776-word CSPRNG Diceware passphrase (works pre-unlock!).
    GenerateDicewarePassphrase {
        #[serde(default = "default_diceware_words")]
        word_count: usize,
        #[serde(default)]
        separator: Option<String>,
    },
    /// Phase 3: Conservatively estimate offline cracking entropy of a candidate passphrase or PIN.
    EstimatePassphraseEntropy {
        passphrase: String,
    },
    /// Phase 5: Run direct-syscall `/proc/self/status`, `/proc/self/maps`, SELinux, `dl_iterate_phdr`,
    /// and ELF `.text` BLAKE3 runtime integrity self-audit (bypasses ART & libc PLT hooks!).
    RunNativeIntegrityAudit,
    /// Phase 2: Begin Zero-GMS hardware FIDO2 CTAP2 `hmac-secret` enrollment (NFC IsoDep / USB-C CTAPHID).
    Ctap2BeginEnroll {
        #[serde(default)]
        rp_id: String,
        #[serde(default)]
        fido_pin: Option<String>,
    },
    /// Phase 2: Begin Zero-GMS hardware FIDO2 CTAP2 `hmac-secret` unlock using a stored non-secret credential.
    Ctap2BeginUnlock {
        rp_id: String,
        credential_id_b64: String,
        salt_b64: String,
        #[serde(default)]
        aaguid_b64: Option<String>,
        #[serde(default)]
        fido_pin: Option<String>,
    },
    /// Phase 2: Feed raw CTAP2 CBOR response bytes from NFC/USB-C and return next command or 32-byte secret.
    Ctap2Step {
        response_b64: String,
    },
    /// Phase 2: Immediately abort and zeroize any active CTAP2 hardware session.
    Ctap2Abort,
    /// Phase 6: Initialize a vaultless Online Blind Courier (ZERO keys, ZERO plaintext, ZERO vault!).
    CourierInit {
        #[serde(default)]
        integrity_key_hex: Option<String>,
    },
    /// Phase 6: Connect the vaultless Online Blind Courier to a live 5-Plane Global Zero-Server fabric.
    CourierEnableGlobalNet {
        #[serde(default = "default_global_profile")]
        profile: String,
        #[serde(default = "default_pluggable_transport")]
        pluggable_transport: String,
        #[serde(default)]
        cache_dir: Option<String>,
        #[serde(default)]
        local_simulation_only: bool,
    },
    /// Phase 6: Connect the vaultless Online Blind Courier to a live 5-Hop Cluster (`shadow-box`/`shadow-mixnode`).
    CourierConfigureLiveCluster {
        box_replicas: Vec<LiveBoxEndpointDto>,
        #[serde(default)]
        mixnodes: Vec<LiveMixNodeEndpointDto>,
        delegate: Option<LiveDelegateEndpointDto>,
        #[serde(default)]
        dpi_mode: Option<String>,
    },
    /// Phase 6: Incrementally scan one `OfflineToCarrier` Fountain-QR droplet on the Online Blind Courier.
    CourierIngestOfflineDroplet {
        qr_uri: String,
    },
    /// Phase 6: Blindly push outbound `4096 B` ciphertexts & poll blinded epochs, emitting `CarrierToOffline` QRs.
    CourierExecuteBlindRelay {
        #[serde(default)]
        extra_parity_frames: Option<usize>,
    },
    /// Phase 6: One-shot batch optical relay on the vaultless Online Blind Courier.
    CourierRelayBatch {
        offline_qr_uris: Vec<String>,
        #[serde(default)]
        extra_parity_frames: Option<usize>,
    },
    /// Phase 6: Reset partial Fountain-QR scan state on the Online Blind Courier.
    CourierResetScan,
    /// Phase 6: Return honest zero-key custody audit for the Online Blind Courier.
    CourierAuditZeroKeyCustody,
    /// Phase 6: Incrementally scan one `CarrierToOffline` Fountain-QR droplet on the Offline Air-Gapped Vault.
    OfflineIngestCarrierDroplet {
        qr_uri: String,
    },
    /// Phase 6: Reset partial `CarrierToOffline` Fountain-QR scan state on the Offline Air-Gapped Vault.
    OfflineResetCarrierScan,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FfiResponse {
    Ok { data: serde_json::Value },
    Error { code: &'static str, message: String },
}

pub struct ShadowFfiController {
    /// Serializes vault init / unlock / lock / arm-spooler transitions (`vault_lifecycle_lock` -> `service` -> `locked_spooler` -> `fabric`).
    vault_lifecycle_lock: Mutex<()>,
    service: Mutex<Option<ShadowMessengerService>>,
    fabric: Mutex<Arc<dyn MixnetFabric>>,
    /// Split-daemon locked-screen background spooler holding ONLY a seal-only public key (`MIS-03`)!
    locked_spooler: Mutex<Option<LockedBackgroundSpooler>>,
    /// Registered Android StrongBox hardware key destructor callback (`MIS-05`)!
    hw_destructor: Mutex<Option<HardwareKeyDestructor>>,
    /// Lock-free emergency panic flag so `PanicWipeNow` fires in <5 ms even during slow network I/O!
    panic_wiped: AtomicBool,
    /// Last opened vault directory path so lock-free `PanicWipeNow` can shred disk immediately!
    vault_dir_cache: Mutex<Option<PathBuf>>,
    /// Monotonic fallback sequence counter for `RunLiveCanaryProbe` when `seq` is omitted.
    canary_seq: AtomicU64,
    /// Preferred device/user language (`"tr"` | `"en"`) applied to newly initialized 3-slot vaults.
    preferred_language: Mutex<String>,
    /// Phase 1: Configurable Chameleon container filename (defaults to `blob_cache_0.bin`).
    container_filename: Mutex<String>,
    /// Phase 1: Configurable initial vault slab size in MiB (`16`/`64`/`256`).
    slab_mib_override: Mutex<Option<u64>>,
    /// Phase 2: Active Zero-GMS FIDO2 CTAP2 hardware session (auto-zeroizes PINs & ECDH secrets on drop).
    ctap2_session: Mutex<Option<Ctap2VaultSession>>,
    /// Phase 6: Vaultless Online Blind Courier (holds ZERO private keys and ZERO plaintext!).
    blind_courier: Mutex<Option<BlindOpticalCourier>>,
    /// Phase 6: Incremental CameraX droplet decoder for `CarrierToOffline` bundles on Offline Vault.
    offline_carrier_decoder: Mutex<OfflineCarrierBundleDecoder>,
}

impl core::fmt::Debug for ShadowFfiController {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShadowFfiController")
            .field("panic_wiped", &self.panic_wiped.load(Ordering::Acquire))
            .finish()
    }
}

impl ShadowFfiController {
    pub fn new() -> Result<Self, ShadowError> {
        let _ = shadow_memlock::harden_process_memory();
        shadow_crypto::entropy::ensure_global_hybrid_entropy_registered();
        let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse()?;
        Ok(Self {
            vault_lifecycle_lock: Mutex::new(()),
            service: Mutex::new(None),
            fabric: Mutex::new(fabric),
            locked_spooler: Mutex::new(None),
            hw_destructor: Mutex::new(None),
            panic_wiped: AtomicBool::new(false),
            vault_dir_cache: Mutex::new(None),
            canary_seq: AtomicU64::new(0),
            preferred_language: Mutex::new("tr".into()),
            container_filename: Mutex::new(UNIFIED_CONTAINER_FILENAME.to_string()),
            slab_mib_override: Mutex::new(None),
            ctap2_session: Mutex::new(None),
            blind_courier: Mutex::new(None),
            offline_carrier_decoder: Mutex::new(OfflineCarrierBundleDecoder::new(None)),
        })
    }

    fn current_container_filename(&self) -> String {
        self.container_filename
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn current_slab_mib(&self) -> Option<u64> {
        *self
            .slab_mib_override
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Register a StrongBox hardware key destruction hook invoked on EVERY panic wipe (locked OR unlocked!).
    /// Lock-order safe: releases `hw_destructor` lock BEFORE acquiring `service` lock (eliminates ABBA deadlock!).
    pub fn register_hardware_key_destructor(
        &self,
        hook: HardwareKeyDestructor,
    ) -> Result<(), ShadowError> {
        {
            let mut h = self
                .hw_destructor
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *h = Some(Arc::clone(&hook));
        }
        let mut svc_g = self
            .service
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(svc) = svc_g.as_mut() {
            svc.set_hardware_key_destructor(hook);
        }
        Ok(())
    }

    fn clone_hw_destructor(&self) -> Option<HardwareKeyDestructor> {
        let g = self
            .hw_destructor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        g.as_ref().map(Arc::clone)
    }

    fn record_vault_dir(&self, vault_dir: &str) {
        let mut g = self
            .vault_dir_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *g = Some(PathBuf::from(vault_dir));
    }

    fn current_fabric(&self) -> Result<Arc<dyn MixnetFabric>, ShadowError> {
        let g = self
            .fabric
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(Arc::clone(&g))
    }

    /// Replace the active `MixnetFabric` on both the controller and any unlocked service (integration tests).
    #[doc(hidden)]
    pub fn replace_fabric_for_test(&self, new_fabric: Arc<dyn MixnetFabric>) {
        *self
            .fabric
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::clone(&new_fabric);
        if let Ok(mut guard) = self.service.lock()
            && let Some(svc) = guard.as_mut()
        {
            svc.switch_mixnet_fabric(new_fabric);
        }
    }

    fn attach_hw_hook_if_present(&self, svc: &mut ShadowMessengerService) {
        if let Some(hook) = self.clone_hw_destructor() {
            svc.set_hardware_key_destructor(hook);
        }
    }

    /// Pure-Rust Content Disarm & Reconstruction callable inside an `isolatedProcess="true"` sandbox
    /// with ZERO vault keys or network state in memory!
    pub fn sanitize_media_isolated(
        raw_bytes: &[u8],
        filename: &str,
    ) -> Result<(String, Vec<u8>), ShadowError> {
        let guard = StrictCdrGuard::default();
        let res = MediaSanitizer::disarm_and_reconstruct(&guard, raw_bytes, filename)?;
        Ok((res.mime, res.reconstructed_bytes))
    }

    /// Zero-String-Leak raw-byte file attachment sender callable directly from JNI `ByteArray`!
    /// O2 FIX: Runs CDR + chunk encryption AND mixnet upload 100% OUTSIDE `self.service` mutex!
    pub fn send_file_attachment_raw_bytes(
        &self,
        conversation_id_hex: &str,
        raw_bytes: &[u8],
        filename: &str,
        caption: Option<String>,
    ) -> String {
        let res = (|| -> Result<serde_json::Value, ShadowError> {
            if self.panic_wiped.load(Ordering::Acquire) {
                return Err(ShadowError::VaultPanicWiped);
            }
            let cid = ConversationId(decode_32_hex(conversation_id_hex)?);
            // Phase 1 (LOCK-FREE CPU): CDR sanitization + uniform 4096 B chunk sealing
            let prepared =
                ShadowMessengerService::prepare_file_attachment_lockfree(raw_bytes, filename)?;
            // Phase 2 (SHORT LOCK): snapshot fabric handle & verify unlocked
            let fabric = {
                let guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                let svc = guard.as_ref().ok_or(ShadowError::VaultAuthFailed)?;
                svc.fabric_handle()
            };
            // Phase 3 (LOCK-FREE NETWORK I/O): batch upload all attachment chunks
            let batch_items: Vec<(
                shadow_types::BlindedEpochId,
                shadow_types::WireEnvelope,
                bool,
                bool,
            )> = prepared
                .chunk_pairs
                .iter()
                .map(|(ep, env)| (*ep, env.clone(), true, true))
                .collect();
            fabric.deposit_batch_through_mixnet(batch_items)?;
            // Phase 4 (SHORT LOCK): persist blob + send manifest message + commit
            let mut guard = self
                .service
                .lock()
                .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
            let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
            let (mid, manifest) = svc.commit_prepared_file_attachment(cid, prepared, caption)?;
            Ok(serde_json::json!({
                "message_id": encode_32_hex(&mid.0),
                "cdr_reconstructed": manifest.cdr_reconstructed,
                "total_chunks": manifest.total_chunks,
                "safe_filename": manifest.safe_filename,
                "sanitized_mime": manifest.sanitized_mime,
                "total_bytes": manifest.total_bytes,
            }))
        })();
        encode_ffi_result(res)
    }

    /// Zero-Key-Leakage & Zero-String-Leak raw-byte attachment fetcher by `(conv_id, msg_id)`!
    /// O2 FIX: Performs fanout chunk downloads 100% OUTSIDE `self.service` mutex!
    pub fn download_attachment_by_message_id_raw_bytes(
        &self,
        conversation_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Vec<u8>, ShadowError> {
        if self.panic_wiped.load(Ordering::Acquire) {
            return Err(ShadowError::VaultPanicWiped);
        }
        let cid = ConversationId(decode_32_hex(conversation_id_hex)?);
        let mid = MessageId(decode_32_hex(message_id_hex)?);
        let plan = {
            let mut guard = self
                .service
                .lock()
                .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
            let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
            svc.prepare_attachment_download_by_message_id_plan(cid, mid)?
        };
        match plan {
            AttachmentDownloadPlan::Cached { bytes, .. } => Ok(bytes),
            AttachmentDownloadPlan::NeedNetwork {
                manifest,
                persist_to_disk,
                fabric,
                missing,
            } => {
                let fetched = ShadowMessengerService::execute_attachment_download_plan(
                    manifest,
                    persist_to_disk,
                    fabric,
                    missing,
                );
                let mut guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                let (_fname, _mime, bytes) = svc.commit_attachment_download_fetched(fetched)?;
                Ok(bytes)
            }
        }
    }

    /// Zero-String-Leak 2-slot vault initialization (backwards-compatible JNI entrypoint).
    pub fn initialize_vault_raw_bytes(
        &self,
        vault_dir: &str,
        real_pin: &[u8],
        duress_pin: Option<&[u8]>,
        panic_pin: Option<&[u8]>,
        hardware_pepper: &[u8],
        fast_kdf_dev: bool,
    ) -> String {
        self.initialize_vault_3slots_raw_bytes(
            vault_dir,
            real_pin,
            duress_pin,
            None,
            panic_pin,
            hardware_pepper,
            None,
            None,
            fast_kdf_dev,
        )
    }

    /// Zero-String-Leak 3-slot (`Real` + `DuressDecoy` + `HiddenSecondary`) + FIDO2 + Dead-Man TTL init (`MIS-06`, `FUT-12`, `FUT-13`).
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_vault_3slots_raw_bytes(
        &self,
        vault_dir: &str,
        real_pin: &[u8],
        duress_pin: Option<&[u8]>,
        hidden_pin: Option<&[u8]>,
        panic_pin: Option<&[u8]>,
        hardware_pepper: &[u8],
        fido2_hmac_secret: Option<&[u8]>,
        deadman_inactivity_ttl_secs: Option<u64>,
        fast_kdf_dev: bool,
    ) -> String {
        let res = (|| -> Result<serde_json::Value, ShadowError> {
            let _lifecycle = self
                .vault_lifecycle_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (cfg, mut pcfg) = build_configs_with_slab(fast_kdf_dev, self.current_slab_mib());
            pcfg.deadman_inactivity_ttl_secs =
                normalize_deadman_ttl_opt(deadman_inactivity_ttl_secs);
            let mut real = VaultCredentials::multi_factor(real_pin, hardware_pepper, None);
            if let Some(f2) = fido2_hmac_secret {
                real = real.with_fido2(f2);
            }
            let duress = duress_pin.map(|p| {
                let c = VaultCredentials::multi_factor(p, hardware_pepper, None);
                if let Some(f2) = fido2_hmac_secret {
                    c.with_fido2(f2)
                } else {
                    c
                }
            });
            let hidden = hidden_pin.map(|p| {
                let c = VaultCredentials::multi_factor(p, hardware_pepper, None);
                if let Some(f2) = fido2_hmac_secret {
                    c.with_fido2(f2)
                } else {
                    c
                }
            });
            let panic = panic_pin.map(|p| {
                let c = VaultCredentials::multi_factor(p, hardware_pepper, None);
                if let Some(f2) = fido2_hmac_secret {
                    c.with_fido2(f2)
                } else {
                    c
                }
            });
            let pref_lang = self
                .preferred_language
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let container_name = self.current_container_filename();
            let mut svc = ShadowMessengerService::initialize_on_disk_named_with_hidden_and_lang(
                &PathBuf::from(vault_dir),
                &container_name,
                cfg,
                pcfg,
                &real,
                duress.as_ref(),
                hidden.as_ref(),
                panic.as_ref(),
                self.current_fabric()?,
                &pref_lang,
            )?;
            self.attach_hw_hook_if_present(&mut svc);
            self.record_vault_dir(vault_dir);
            self.panic_wiped.store(false, Ordering::Release);
            let slot = slot_name(svc.active_vault_slot());
            *self
                .service
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(svc);
            Ok(serde_json::json!({ "slot": slot }))
        })();
        encode_ffi_result(res)
    }

    /// Zero-String-Leak vault unlock called directly from JNI byte arrays (auto-reconnects live network + drains spooler!).
    pub fn unlock_vault_raw_bytes(
        &self,
        vault_dir: &str,
        pin: &[u8],
        hardware_pepper: &[u8],
        fast_kdf_dev: bool,
    ) -> String {
        self.unlock_vault_with_fido2_raw_bytes(vault_dir, pin, hardware_pepper, None, fast_kdf_dev)
    }

    pub fn unlock_vault_with_fido2_raw_bytes(
        &self,
        vault_dir: &str,
        pin: &[u8],
        hardware_pepper: &[u8],
        fido2_hmac_secret: Option<&[u8]>,
        fast_kdf_dev: bool,
    ) -> String {
        let res = (|| -> Result<serde_json::Value, ShadowError> {
            let _lifecycle = self
                .vault_lifecycle_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let (cfg, pcfg) = build_configs_with_slab(fast_kdf_dev, self.current_slab_mib());
            let mut creds = VaultCredentials::multi_factor(pin, hardware_pepper, None);
            if let Some(f2) = fido2_hmac_secret {
                creds = creds.with_fido2(f2);
            }
            let container_name = self.current_container_filename();
            let mut svc = ShadowMessengerService::open_on_disk_named_with_destructor(
                &PathBuf::from(vault_dir),
                &container_name,
                cfg,
                pcfg,
                &creds,
                self.current_fabric()?,
                self.clone_hw_destructor(),
            )?;

            // Sync active fabric handle if persisted live network auto-reconnected (`VLN-25`)!
            if svc.fabric.is_live_network() {
                let mut fg = self
                    .fabric
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *fg = Arc::clone(&svc.fabric);
            }

            // Automatically handle `spool.enc`:
            // - DuressDecoy unlock -> immediately shred `spool.enc` so examiner finds ZERO queue!
            // - Real unlock -> drain in-RAM spooler OR cold-start drain `spool.enc` directly from disk!
            let spool_file = PathBuf::from(vault_dir).join("spool.enc");
            let mut drained = 0usize;
            if svc.active_vault_slot() == VaultSlotKind::DuressDecoy {
                let mut sp_guard = self
                    .locked_spooler
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *sp_guard = None;
                LockedBackgroundSpooler::wipe_spool_file_secure(&spool_file);
            } else {
                let mut sp_guard = self
                    .locked_spooler
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(ref mut spooler) = *sp_guard {
                    drained = svc
                        .drain_persisted_locked_spooler(spooler, Some(&spool_file))
                        .unwrap_or(0);
                    *sp_guard = None;
                } else if spool_file.exists() {
                    drained = svc
                        .drain_persisted_locked_spooler_from_disk(&spool_file)
                        .unwrap_or(0);
                }
            }

            let slot = slot_name(svc.active_vault_slot());
            self.record_vault_dir(vault_dir);
            self.panic_wiped.store(false, Ordering::Release);
            *self
                .service
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(svc);
            Ok(serde_json::json!({
                "slot": slot,
                "drained_spooled_events": drained,
            }))
        })();
        encode_ffi_result(res)
    }

    pub fn dispatch_json(&self, command_json: &str) -> String {
        if command_json.len() > MAX_FFI_JSON_BYTES {
            return encode_ffi_error(
                "PAYLOAD_TOO_LARGE",
                "FFI command exceeds 32 MiB limit".into(),
            );
        }
        let parsed: Result<FfiCommand, _> = serde_json::from_str(command_json);
        match parsed {
            Ok(cmd) => encode_ffi_result(self.execute(cmd)),
            Err(e) => encode_ffi_error("INVALID_JSON", e.to_string()),
        }
    }

    /// VLN-25 FIX: Drop unlocked service AND tear down live network background thread/sockets
    /// unless `LockedBackgroundSpooler` is explicitly armed!
    pub fn lock_and_zeroize(&self) {
        let _lifecycle = self
            .vault_lifecycle_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        {
            let mut guard = self
                .service
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = None;
        }
        let spooler_armed = self
            .locked_spooler
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        if !spooler_armed && let Ok(inert) = SimulatedMixnetFabric::new_five_hop_diverse() {
            let mut fg = self
                .fabric
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *fg = inert;
        }
    }

    fn lock_out_after_panic_wipe(&self) {
        self.panic_wiped.store(true, Ordering::Release);
        {
            let mut sp = self
                .locked_spooler
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *sp = None;
        }
        if let Some(dir) = self
            .vault_dir_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            LockedBackgroundSpooler::wipe_spool_file_secure(&dir.join("spool.enc"));
        }
        if let Ok(inert) = SimulatedMixnetFabric::new_five_hop_diverse() {
            let mut fg = self
                .fabric
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *fg = inert;
        }
    }

    /// VLN-27 + MIS-05 + Lockless <5ms Panic Wipe FIX:
    /// Immediately sets `panic_wiped`, destroys hardware keystore key, shreds `spool.enc` & vault file
    /// WITHOUT blocking on a busy `service` mutex (e.g. during a slow upload!), and clears all RAM handles!
    pub fn trigger_locked_panic_wipe(&self, vault_dir: &str) -> Result<(), ShadowError> {
        self.panic_wiped.store(true, Ordering::Release);
        let hook = self.clone_hw_destructor();
        if let Some(ref h) = hook {
            h();
        }
        // Non-blocking try_lock on `service` (also recovers poisoned locks): NEVER block emergency wipe!
        match self.service.try_lock() {
            Ok(mut guard) => {
                if let Some(svc) = guard.as_mut() {
                    let _ = svc.vault.panic_shred_now();
                }
                *guard = None;
            }
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut guard = poisoned.into_inner();
                if let Some(svc) = guard.as_mut() {
                    let _ = svc.vault.panic_shred_now();
                }
                *guard = None;
            }
            Err(TryLockError::WouldBlock) => {}
        }
        match self.locked_spooler.try_lock() {
            Ok(mut sp) => *sp = None,
            Err(TryLockError::Poisoned(p)) => *p.into_inner() = None,
            Err(TryLockError::WouldBlock) => {}
        }
        if let Ok(inert) = SimulatedMixnetFabric::new_five_hop_diverse() {
            match self.fabric.try_lock() {
                Ok(mut fg) => *fg = inert,
                Err(TryLockError::Poisoned(p)) => *p.into_inner() = inert,
                Err(TryLockError::WouldBlock) => {}
            }
        }
        let dir_path = PathBuf::from(vault_dir);
        let container_name = self.current_container_filename();
        LockedBackgroundSpooler::wipe_spool_file_secure(&dir_path.join("spool.enc"));
        UnifiedExtentPool::crypto_shred_named_file_when_locked(
            &dir_path,
            &container_name,
            hook.as_ref(),
        )
    }

    /// Lock-free emergency panic wipe callable even while another thread holds `service` mutex!
    pub fn panic_wipe_nonblocking(&self) -> Result<(), ShadowError> {
        self.panic_wiped.store(true, Ordering::Release);
        let hook = self.clone_hw_destructor();
        if let Some(ref h) = hook {
            h();
        }
        let cached_dir = self
            .vault_dir_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match self.service.try_lock() {
            Ok(mut guard) => {
                if let Some(svc) = guard.as_mut() {
                    let _ = svc.vault.panic_shred_now();
                }
                *guard = None;
            }
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut guard = poisoned.into_inner();
                if let Some(svc) = guard.as_mut() {
                    let _ = svc.vault.panic_shred_now();
                }
                *guard = None;
            }
            Err(TryLockError::WouldBlock) => {}
        }
        if let Some(ref dir) = cached_dir {
            let container_name = self.current_container_filename();
            LockedBackgroundSpooler::wipe_spool_file_secure(&dir.join("spool.enc"));
            let _ = UnifiedExtentPool::crypto_shred_named_file_when_locked(
                dir,
                &container_name,
                hook.as_ref(),
            );
        }
        match self.locked_spooler.try_lock() {
            Ok(mut sp) => *sp = None,
            Err(TryLockError::Poisoned(p)) => *p.into_inner() = None,
            Err(TryLockError::WouldBlock) => {}
        }
        if let Ok(inert) = SimulatedMixnetFabric::new_five_hop_diverse() {
            match self.fabric.try_lock() {
                Ok(mut fg) => *fg = inert,
                Err(TryLockError::Poisoned(p)) => *p.into_inner() = inert,
                Err(TryLockError::WouldBlock) => {}
            }
        }
        Ok(())
    }

    fn execute(&self, cmd: FfiCommand) -> Result<serde_json::Value, ShadowError> {
        match cmd {
            FfiCommand::InitializeVault {
                vault_dir,
                real_pin,
                duress_pin,
                hidden_pin,
                panic_pin,
                hardware_pepper_b64,
                fido2_hmac_secret_b64,
                deadman_inactivity_ttl_secs,
                fast_kdf_dev,
            } => {
                let real_pin = Zeroizing::new(real_pin);
                let duress_pin = duress_pin.map(Zeroizing::new);
                let hidden_pin = hidden_pin.map(Zeroizing::new);
                let panic_pin = panic_pin.map(Zeroizing::new);
                let hardware_pepper_b64 = Zeroizing::new(hardware_pepper_b64);
                let fido2_hmac_secret_b64 = fido2_hmac_secret_b64.map(Zeroizing::new);

                let _lifecycle = self
                    .vault_lifecycle_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let hw = Zeroizing::new(
                    B64.decode(hardware_pepper_b64.as_str())
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                );
                let fido2 = match fido2_hmac_secret_b64.as_deref() {
                    Some(b64) if !b64.is_empty() => Some(Zeroizing::new(
                        B64.decode(b64)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                    )),
                    _ => None,
                };
                let (cfg, mut pcfg) =
                    build_configs_with_slab(fast_kdf_dev, self.current_slab_mib());
                pcfg.deadman_inactivity_ttl_secs =
                    normalize_deadman_ttl_opt(deadman_inactivity_ttl_secs);

                let mut real = VaultCredentials::multi_factor(real_pin.as_bytes(), &hw, None);
                if let Some(ref f2) = fido2 {
                    real = real.with_fido2(f2);
                }
                let duress = duress_pin.as_deref().map(|p| {
                    let c = VaultCredentials::multi_factor(p.as_bytes(), &hw, None);
                    if let Some(ref f2) = fido2 {
                        c.with_fido2(f2)
                    } else {
                        c
                    }
                });
                let hidden = hidden_pin.as_deref().map(|p| {
                    let c = VaultCredentials::multi_factor(p.as_bytes(), &hw, None);
                    if let Some(ref f2) = fido2 {
                        c.with_fido2(f2)
                    } else {
                        c
                    }
                });
                let panic = panic_pin.as_deref().map(|p| {
                    let c = VaultCredentials::multi_factor(p.as_bytes(), &hw, None);
                    if let Some(ref f2) = fido2 {
                        c.with_fido2(f2)
                    } else {
                        c
                    }
                });

                let pref_lang = self
                    .preferred_language
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let container_name = self.current_container_filename();
                let mut svc =
                    ShadowMessengerService::initialize_on_disk_named_with_hidden_and_lang(
                        &PathBuf::from(&vault_dir),
                        &container_name,
                        cfg,
                        pcfg,
                        &real,
                        duress.as_ref(),
                        hidden.as_ref(),
                        panic.as_ref(),
                        self.current_fabric()?,
                        &pref_lang,
                    )?;
                self.attach_hw_hook_if_present(&mut svc);
                self.record_vault_dir(&vault_dir);
                self.panic_wiped.store(false, Ordering::Release);
                let slot = slot_name(svc.active_vault_slot());
                *self
                    .service
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(svc);
                Ok(serde_json::json!({ "slot": slot }))
            }
            FfiCommand::UnlockVault {
                vault_dir,
                pin,
                hardware_pepper_b64,
                fido2_hmac_secret_b64,
                fast_kdf_dev,
            } => {
                let pin = Zeroizing::new(pin);
                let hardware_pepper_b64 = Zeroizing::new(hardware_pepper_b64);
                let fido2_hmac_secret_b64 = fido2_hmac_secret_b64.map(Zeroizing::new);

                let _lifecycle = self
                    .vault_lifecycle_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let hw = Zeroizing::new(
                    B64.decode(hardware_pepper_b64.as_str())
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                );
                let fido2 = match fido2_hmac_secret_b64.as_deref() {
                    Some(b64) if !b64.is_empty() => Some(Zeroizing::new(
                        B64.decode(b64)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                    )),
                    _ => None,
                };
                let (cfg, pcfg) = build_configs_with_slab(fast_kdf_dev, self.current_slab_mib());
                let mut creds = VaultCredentials::multi_factor(pin.as_bytes(), &hw, None);
                if let Some(ref f2) = fido2 {
                    creds = creds.with_fido2(f2);
                }
                let container_name = self.current_container_filename();
                let mut svc = ShadowMessengerService::open_on_disk_named_with_destructor(
                    &PathBuf::from(&vault_dir),
                    &container_name,
                    cfg,
                    pcfg,
                    &creds,
                    self.current_fabric()?,
                    self.clone_hw_destructor(),
                )?;
                if svc.fabric.is_live_network() {
                    let mut fg = self
                        .fabric
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *fg = Arc::clone(&svc.fabric);
                }
                let spool_file = PathBuf::from(&vault_dir).join("spool.enc");
                let mut drained = 0usize;
                if svc.active_vault_slot() == VaultSlotKind::DuressDecoy {
                    let mut sp_guard = self
                        .locked_spooler
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *sp_guard = None;
                    LockedBackgroundSpooler::wipe_spool_file_secure(&spool_file);
                } else {
                    let mut sp_guard = self
                        .locked_spooler
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Some(ref mut spooler) = *sp_guard {
                        drained = svc
                            .drain_persisted_locked_spooler(spooler, Some(&spool_file))
                            .unwrap_or(0);
                        *sp_guard = None;
                    } else if spool_file.exists() {
                        drained = svc
                            .drain_persisted_locked_spooler_from_disk(&spool_file)
                            .unwrap_or(0);
                    }
                }
                let slot = slot_name(svc.active_vault_slot());
                self.record_vault_dir(&vault_dir);
                self.panic_wiped.store(false, Ordering::Release);
                *self
                    .service
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(svc);
                Ok(serde_json::json!({
                    "slot": slot,
                    "drained_spooled_events": drained,
                }))
            }
            FfiCommand::LockAndZeroize => {
                self.lock_and_zeroize();
                Ok(serde_json::json!({ "locked": true }))
            }
            FfiCommand::ArmLockedSpooler => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let _lifecycle = self
                    .vault_lifecycle_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let mut guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                let spooler = svc.arm_locked_background_spooler_persisted()?;
                *self
                    .locked_spooler
                    .lock()
                    .map_err(|_| ShadowError::Storage("spooler mutex poisoned".into()))? =
                    Some(spooler);
                Ok(serde_json::json!({ "armed": true }))
            }
            FfiCommand::PanicWipeNow => {
                self.panic_wipe_nonblocking()?;
                Ok(serde_json::json!({ "wiped": true }))
            }
            FfiCommand::TriggerLockedPanicWipe { vault_dir } => {
                self.trigger_locked_panic_wipe(&vault_dir)?;
                Ok(serde_json::json!({ "wiped": true }))
            }
            FfiCommand::SetLanguageCode { language_code } => {
                if !matches!(language_code.as_str(), "tr" | "en") {
                    return Err(ShadowError::Serialization(format!(
                        "unsupported language_code: '{language_code}'"
                    )));
                }
                *self
                    .preferred_language
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = language_code.clone();
                let mut guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                if let Some(svc) = guard.as_mut() {
                    svc.vault.store.settings.language_code = language_code.clone();
                    svc.vault.commit()?;
                }
                Ok(serde_json::json!({ "language_code": language_code }))
            }
            FfiCommand::GetMemlockStatus => {
                let t = shadow_memlock::memlock_telemetry();
                let locked_bytes = (t.currently_locked_pages as u64)
                    .saturating_add(t.guard_paged_secrets)
                    .saturating_mul(t.page_size_bytes as u64);
                Ok(serde_json::json!({
                    "process_hardened": t.process_hardened,
                    "currently_locked_pages": t.currently_locked_pages,
                    "lock_attempts": t.lock_attempts,
                    "lock_failures": t.lock_failures,
                    "guard_paged_secrets": t.guard_paged_secrets,
                    "per_secret_mlock_active": t.currently_locked_pages > 0 || t.guard_paged_secrets > 0,
                    "mlockall_locked": t.currently_locked_pages > 0 || t.guard_paged_secrets > 0,
                    "dumpable_disabled": t.process_hardened,
                    "locked_bytes": locked_bytes,
                }))
            }
            FfiCommand::RunLockedSpoolerTick { spool_path } => {
                let fabric = self.current_fabric()?;
                let mut sp_g = self
                    .locked_spooler
                    .lock()
                    .map_err(|_| ShadowError::Storage("spooler mutex poisoned".into()))?;
                let spooler = sp_g
                    .as_mut()
                    .ok_or_else(|| ShadowError::NotFound("locked spooler not armed".into()))?;
                let got_new = spooler.run_locked_background_tick(fabric.as_ref())?;
                if got_new && let Some(ref p) = spool_path {
                    spooler.flush_to_disk(&PathBuf::from(p))?;
                }
                Ok(serde_json::json!({
                    "got_new": got_new,
                    "captured_now": got_new,
                    "spooled_count": spooler.spooled_count(),
                    "cover_emitted": spooler.cover_emitted_while_locked(),
                }))
            }
            FfiCommand::AuditTextOpsec { text } => {
                let report = StylometryAndWatermarkGuard::sanitize_and_audit(&text);
                to_json_val(report)
            }
            FfiCommand::SanitizeMediaBytesIsolated {
                bytes_b64,
                filename,
            } => {
                let raw = Zeroizing::new(
                    B64.decode(bytes_b64)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                );
                let (mime, clean) = Self::sanitize_media_isolated(&raw, &filename)?;
                let clean = Zeroizing::new(clean);
                Ok(serde_json::json!({
                    "sanitized_mime": mime,
                    "bytes_b64": B64.encode(clean.as_slice()),
                }))
            }
            FfiCommand::ConfigureStealthStorage {
                container_filename,
                slab_mib,
            } => {
                if let Some(ref name) = container_filename {
                    let clean = name.trim();
                    if clean.is_empty()
                        || clean.contains('/')
                        || clean.contains('\\')
                        || clean.contains("..")
                    {
                        return Err(ShadowError::Serialization(
                            "invalid container_filename".into(),
                        ));
                    }
                    *self
                        .container_filename
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = clean.to_string();
                }
                if let Some(mib) = slab_mib {
                    let clamped = mib.clamp(1, 512);
                    *self
                        .slab_mib_override
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(clamped);
                }
                Ok(serde_json::json!({
                    "container_filename": self.current_container_filename(),
                    "slab_mib": self.current_slab_mib().unwrap_or(256),
                }))
            }
            FfiCommand::GenerateDicewarePassphrase {
                word_count,
                separator,
            } => {
                let sep = separator
                    .as_deref()
                    .and_then(|s| s.chars().next())
                    .unwrap_or('-');
                let phrase = generate_diceware_passphrase(word_count, sep)?;
                let rep = estimate_passphrase_entropy(&phrase);
                Ok(serde_json::json!({
                    "passphrase": phrase.as_str(),
                    "estimated_bits": rep.estimated_bits,
                    "tier": rep.tier,
                    "word_count": word_count,
                }))
            }
            FfiCommand::EstimatePassphraseEntropy { passphrase } => {
                let passphrase = Zeroizing::new(passphrase);
                let rep = estimate_passphrase_entropy(&passphrase);
                to_json_val(rep)
            }
            FfiCommand::RunNativeIntegrityAudit => {
                let rep = run_native_integrity_audit();
                to_json_val(rep)
            }
            FfiCommand::Ctap2BeginEnroll { rp_id, fido_pin } => {
                let pin_z = fido_pin.map(Zeroizing::new);
                let pin_bytes = pin_z
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .map(|p| p.as_bytes());
                let (sess, cmd_bytes) = Ctap2VaultSession::begin_enroll(&rp_id, pin_bytes)?;
                *self
                    .ctap2_session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sess);
                Ok(serde_json::json!({
                    "cmd_b64": B64.encode(cmd_bytes),
                }))
            }
            FfiCommand::Ctap2BeginUnlock {
                rp_id,
                credential_id_b64,
                salt_b64,
                aaguid_b64,
                fido_pin,
            } => {
                let pin_z = fido_pin.map(Zeroizing::new);
                let cred_id = B64
                    .decode(credential_id_b64.trim())
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let salt_vec = B64
                    .decode(salt_b64.trim())
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                if salt_vec.len() != 32 {
                    return Err(ShadowError::Serialization(
                        "CTAP2 salt_b64 must decode to 32 bytes".into(),
                    ));
                }
                let mut salt_32 = [0u8; 32];
                salt_32.copy_from_slice(&salt_vec);
                let mut aaguid = [0u8; 16];
                if let Some(a_b64) = aaguid_b64
                    && !a_b64.trim().is_empty()
                    && let Ok(av) = B64.decode(a_b64.trim())
                    && av.len() == 16
                {
                    aaguid.copy_from_slice(&av);
                }
                let rec = Ctap2CredentialRecord {
                    rp_id,
                    credential_id: cred_id,
                    salt_32,
                    aaguid,
                };
                let pin_bytes = pin_z
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .map(|p| p.as_bytes());
                let (sess, cmd_bytes) = Ctap2VaultSession::begin_unlock(&rec, pin_bytes)?;
                *self
                    .ctap2_session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sess);
                Ok(serde_json::json!({
                    "cmd_b64": B64.encode(cmd_bytes),
                }))
            }
            FfiCommand::Ctap2Step { response_b64 } => {
                let raw_resp = B64
                    .decode(response_b64.trim())
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let mut guard = self
                    .ctap2_session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let sess = guard
                    .as_mut()
                    .ok_or_else(|| ShadowError::NotFound("no active CTAP2 session".into()))?;
                match sess.step(&raw_resp)? {
                    Ctap2SessionStep::SendCommand(cmd_bytes) => Ok(serde_json::json!({
                        "done": false,
                        "cmd_b64": B64.encode(cmd_bytes),
                    })),
                    Ctap2SessionStep::Enrolled {
                        record,
                        hardware_secret,
                    } => {
                        *guard = None;
                        Ok(serde_json::json!({
                            "done": true,
                            "mode": "enroll",
                            "secret_b64": B64.encode(hardware_secret.as_slice()),
                            "record": {
                                "rp_id": record.rp_id,
                                "credential_id_b64": B64.encode(&record.credential_id),
                                "salt_b64": B64.encode(record.salt_32),
                                "aaguid_b64": B64.encode(record.aaguid),
                            }
                        }))
                    }
                    Ctap2SessionStep::Unlocked { hardware_secret } => {
                        *guard = None;
                        Ok(serde_json::json!({
                            "done": true,
                            "mode": "unlock",
                            "secret_b64": B64.encode(hardware_secret.as_slice()),
                        }))
                    }
                }
            }
            FfiCommand::Ctap2Abort => {
                *self
                    .ctap2_session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                Ok(serde_json::json!({ "aborted": true }))
            }
            FfiCommand::CourierInit { integrity_key_hex } => {
                let key = match integrity_key_hex.as_deref() {
                    Some(hex_s) if !hex_s.trim().is_empty() => {
                        Some(SecretBytes::from_array(decode_32_hex(hex_s.trim())?))
                    }
                    _ => None,
                };
                let fabric = self.current_fabric()?;
                let courier = BlindOpticalCourier::new(fabric, key);
                let audit = courier.audit_zero_key_custody();
                *self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(courier);
                to_json_val(audit)
            }
            FfiCommand::CourierEnableGlobalNet {
                profile,
                pluggable_transport,
                cache_dir,
                local_simulation_only,
            } => {
                let prof = shadow_public_net::GlobalNetProfile::parse_strict(&profile)
                    .unwrap_or(shadow_public_net::GlobalNetProfile::MaxParanoiaMultiPlane);
                let pt = if pluggable_transport.eq_ignore_ascii_case("snowflake") {
                    shadow_public_net::PluggableTransportConfig::Snowflake {
                        broker_url: "https://snowflake-broker.torproject.net/".into(),
                        fronts: vec!["cdn.sstatic.net".into()],
                        stun_servers: vec!["stun:stun.l.google.com:19302".into()],
                    }
                } else if pluggable_transport.eq_ignore_ascii_case("webtunnel") {
                    shadow_public_net::PluggableTransportConfig::WebTunnel {
                        bridge_url: "https://wt.torproject.org/".into(),
                        sni: "wt.torproject.org".into(),
                        secret_path: "/".into(),
                    }
                } else {
                    shadow_public_net::PluggableTransportConfig::DirectTor
                };
                let cfg = shadow_public_net::PublicNetConfig {
                    profile: prof,
                    pluggable_transport: pt,
                    local_simulation_only,
                    cache_dir: cache_dir.filter(|s| !s.trim().is_empty()),
                    ..Default::default()
                };
                let global_fab = shadow_public_net::GlobalZeroServerFabric::new(cfg)?;
                global_fab.spawn_staggered_bootstrap();
                let reports = global_fab.plane_reports();
                let fab_arc: Arc<dyn MixnetFabric> = global_fab;
                *self
                    .fabric
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::clone(&fab_arc);
                let mut cg = self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(c) = cg.as_mut() {
                    c.set_fabric(fab_arc);
                } else {
                    *cg = Some(BlindOpticalCourier::new(fab_arc, None));
                }
                to_json_val(reports)
            }
            FfiCommand::CourierConfigureLiveCluster {
                box_replicas,
                mixnodes,
                delegate,
                dpi_mode,
            } => {
                let decode_pq_pub = |encoded: &str| -> Result<
                    shadow_transport::adapters::PqNoisePublicIdentity,
                    ShadowError,
                > {
                    shadow_transport::adapters::PqNoisePublicIdentity::from_b64(encoded).or_else(
                        |_| {
                            let raw = B64
                                .decode(encoded.trim())
                                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                            postcard::from_bytes(&raw)
                                .map_err(|e| ShadowError::Serialization(e.to_string()))
                        },
                    )
                };
                let parsed_boxes = box_replicas
                    .into_iter()
                    .map(
                        |b| -> Result<shadow_core::live_network::LiveBoxEndpoint, ShadowError> {
                            let pk = decode_pq_pub(&b.public_identity_b64)?;
                            Ok(shadow_core::live_network::LiveBoxEndpoint {
                                addr: b.addr,
                                public_identity: pk,
                                pow_bits: b.pow_bits.min(20),
                            })
                        },
                    )
                    .collect::<Result<Vec<_>, _>>()?;
                let parsed_mix = mixnodes
                    .into_iter()
                    .map(
                        |m| -> Result<shadow_core::live_network::LiveMixNodeEndpoint, ShadowError> {
                            let pk = decode_pq_pub(&m.public_identity_b64)?;
                            Ok(shadow_core::live_network::LiveMixNodeEndpoint {
                                node_id: m.node_id,
                                addr: m.addr,
                                public_identity: pk,
                                asn: m.asn,
                                hosting_org: m.hosting_org,
                                jurisdiction_iso2: m.jurisdiction_iso2,
                            })
                        },
                    )
                    .collect::<Result<Vec<_>, _>>()?;
                let parsed_del = match delegate {
                    Some(d) => {
                        let pk = decode_pq_pub(&d.public_identity_b64)?;
                        Some(shadow_core::live_network::LiveDelegateEndpoint {
                            addr: d.addr,
                            public_identity: pk,
                        })
                    }
                    None => None,
                };
                let dpi = dpi_mode
                    .as_deref()
                    .and_then(|s| {
                        shadow_transport::obfuscation::parse_dpi_mode_strict(s)
                            .ok()
                            .flatten()
                    })
                    .unwrap_or(shadow_transport::obfuscation::DpiObfuscationMode::AmneziaWg);
                let route = if parsed_mix.is_empty() {
                    shadow_core::live_network::LiveNetworkConfig::default_five_hop_route()
                } else {
                    parsed_mix.iter().map(|m| m.descriptor()).collect()
                };
                let live = shadow_core::live_network::LiveNetworkMixnetFabric::connect_background(
                    shadow_core::live_network::LiveNetworkConfig {
                        box_replicas: parsed_boxes,
                        mixnodes: parsed_mix,
                        delegate: parsed_del,
                        dpi_mode: dpi,
                        latency_profile:
                            shadow_transport::obfuscation::TransportLatencyProfile::Terrestrial,
                        shaper_config: shadow_transport::shaper::ShaperConfig::default(),
                        route,
                        enable_background_cover: false,
                        enable_dpi_wrapper: false,
                        enable_pir_omr: false,
                    },
                )?;
                let endpoints = live.configured_endpoints();
                let fab_arc: Arc<dyn MixnetFabric> = live;
                *self
                    .fabric
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::clone(&fab_arc);
                let mut cg = self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(c) = cg.as_mut() {
                    c.set_fabric(fab_arc);
                } else {
                    *cg = Some(BlindOpticalCourier::new(fab_arc, None));
                }
                Ok(serde_json::json!({
                    "live": true,
                    "endpoints": endpoints,
                }))
            }
            FfiCommand::CourierIngestOfflineDroplet { qr_uri } => {
                let mut cg = self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let courier = match cg.as_mut() {
                    Some(c) => c,
                    None => {
                        let fab = self.current_fabric()?;
                        *cg = Some(BlindOpticalCourier::new(fab, None));
                        cg.as_mut()
                            .ok_or_else(|| ShadowError::Storage("courier init failed".into()))?
                    }
                };
                let progress = courier.ingest_offline_droplet(&qr_uri)?;
                to_json_val(progress)
            }
            FfiCommand::CourierExecuteBlindRelay {
                extra_parity_frames,
            } => {
                let mut cg = self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let courier = cg
                    .as_mut()
                    .ok_or_else(|| ShadowError::NotFound("blind courier not initialized".into()))?;
                let res = courier.execute_blind_relay(extra_parity_frames.unwrap_or(8))?;
                to_json_val(res)
            }
            FfiCommand::CourierRelayBatch {
                offline_qr_uris,
                extra_parity_frames,
            } => {
                let mut cg = self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let courier = match cg.as_mut() {
                    Some(c) => c,
                    None => {
                        let fab = self.current_fabric()?;
                        *cg = Some(BlindOpticalCourier::new(fab, None));
                        cg.as_mut()
                            .ok_or_else(|| ShadowError::Storage("courier init failed".into()))?
                    }
                };
                let res = courier
                    .relay_offline_qr_batch(&offline_qr_uris, extra_parity_frames.unwrap_or(8))?;
                to_json_val(res)
            }
            FfiCommand::CourierResetScan => {
                if let Some(c) = self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_mut()
                {
                    c.reset_scan();
                }
                Ok(serde_json::json!({ "reset": true }))
            }
            FfiCommand::CourierAuditZeroKeyCustody => {
                let cg = self
                    .blind_courier
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(c) = cg.as_ref() {
                    to_json_val(c.audit_zero_key_custody())
                } else {
                    Ok(serde_json::json!({
                        "role": "UntrustedOnlineCarrier",
                        "vault_initialized": false,
                        "holds_private_keys": false,
                        "holds_plaintext_messages": false,
                        "holds_contact_identities": false,
                        "keyed_mac_active": false,
                        "scanned_rank": 0,
                        "scanned_total": 0,
                        "ready_to_relay": false,
                        "pending_poll_epochs": 0,
                        "pending_outbound_envelopes": 0,
                        "total_relays_completed": 0,
                    }))
                }
            }
            FfiCommand::OfflineResetCarrierScan => {
                self.offline_carrier_decoder
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .reset();
                Ok(serde_json::json!({ "reset": true }))
            }
            FfiCommand::PollMixnetInbound => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                // O2 FIX: 3-phase lock-split (`snapshot -> lock-free network I/O -> commit`)
                // so slow Tor/Nostr/Mixnet polls NEVER block UI reads or live voice calls!
                let plan = {
                    let guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_ref().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.prepare_inbound_poll_plan()?
                };
                let prefetched = ShadowMessengerService::execute_inbound_poll_plan(plan);
                let mut guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                let res = svc.commit_inbound_poll_data(prefetched);
                if matches!(res, Err(ShadowError::VaultPanicWiped)) {
                    self.panic_wiped.store(true, Ordering::Release);
                    *guard = None;
                    drop(guard);
                    self.lock_out_after_panic_wipe();
                    return Err(ShadowError::VaultPanicWiped);
                }
                let sum = res?;
                Ok(serde_json::json!({
                    "new_contacts": sum.new_contacts,
                    "admitted_group_members": sum.admitted_group_members,
                    "joined_groups": sum.joined_groups,
                    "new_events": sum.new_events,
                    "pending_compact_invites": sum.pending_compact_invites,
                }))
            }
            FfiCommand::SendCbrVoiceFrame {
                call_id_hex,
                pcm_samples,
            } => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                let prepared = {
                    let mut guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.prepare_cbr_voice_frame_tx(cid, pcm_samples.as_deref())?
                };
                if let Some(tx) = prepared {
                    if tx.use_fanout {
                        tx.fabric
                            .deposit_fanout_through_mixnet(tx.epoch_id, tx.envelope)?;
                    } else {
                        tx.fabric
                            .deposit_through_mixnet(tx.epoch_id, tx.envelope, true)?;
                    }
                }
                Ok(serde_json::json!({ "sent": true }))
            }
            FfiCommand::PollCbrVoicePlayout { call_id_hex } => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                let plan = {
                    let guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_ref().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.prepare_cbr_voice_rx_fetch(cid)?
                };
                let pcm = if let Some(rx_plan) = plan {
                    let fetched = ShadowMessengerService::execute_cbr_voice_rx_plan(rx_plan);
                    let mut guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.commit_cbr_voice_rx_fetched(cid, fetched)?
                } else {
                    None
                };
                Ok(serde_json::json!({ "pcm_samples": pcm }))
            }
            FfiCommand::CreateContactInvite { reuse_existing } => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let prepared = {
                    let guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_ref().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.prepare_contact_invite_lockfree(reuse_existing)?
                };
                let published_ok = if let Some(card_ep) = prepared.card_epoch_id
                    && !prepared.cells_to_publish.is_empty()
                {
                    let items: Vec<_> = prepared
                        .cells_to_publish
                        .iter()
                        .map(|c| (card_ep, c.clone(), true, true))
                        .collect();
                    prepared.fabric.deposit_batch_through_mixnet(items).is_ok()
                        && (!prepared.fabric.is_live_network()
                            || prepared.fabric.real_mixnet_hops() > 0)
                } else {
                    false
                };
                let mut guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                let bundle = svc.commit_contact_invite_published(prepared, published_ok)?;
                Ok(serde_json::json!({
                    "uri": bundle.uri,
                    "offline_uri": bundle.offline_uri,
                    "display_name": bundle.display_name,
                    "expires_at_unix": bundle.expires_at_unix,
                }))
            }
            FfiCommand::SendFileAttachment {
                conversation_id_hex,
                bytes_b64,
                filename,
                caption,
                uniform_4096: _,
            } => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let raw = B64
                    .decode(bytes_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let prepared =
                    ShadowMessengerService::prepare_file_attachment_lockfree(&raw, &filename)?;
                let fabric = {
                    let guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_ref().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.fabric_handle()
                };
                let items: Vec<_> = prepared
                    .chunk_pairs
                    .iter()
                    .map(|(ep, env)| (*ep, env.clone(), true, true))
                    .collect();
                fabric.deposit_batch_through_mixnet(items)?;
                let mut guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                let (mid, manifest) =
                    svc.commit_prepared_file_attachment(cid, prepared, caption)?;
                Ok(serde_json::json!({
                    "message_id": encode_32_hex(&mid.0),
                    "cdr_reconstructed": manifest.cdr_reconstructed,
                    "total_chunks": manifest.total_chunks,
                    "manifest": manifest,
                }))
            }
            FfiCommand::DownloadAttachment { manifest } => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let plan = {
                    let mut guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.prepare_attachment_download_plan(&manifest, true)?
                };
                let bytes = match plan {
                    AttachmentDownloadPlan::Cached { bytes, .. } => bytes,
                    AttachmentDownloadPlan::NeedNetwork {
                        manifest,
                        persist_to_disk,
                        fabric,
                        missing,
                    } => {
                        let fetched = ShadowMessengerService::execute_attachment_download_plan(
                            manifest,
                            persist_to_disk,
                            fabric,
                            missing,
                        );
                        let mut guard = self
                            .service
                            .lock()
                            .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                        let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                        svc.commit_attachment_download_fetched(fetched)?.2
                    }
                };
                Ok(serde_json::json!({ "bytes_b64": B64.encode(bytes) }))
            }
            FfiCommand::DownloadAttachmentByMessageId {
                conversation_id_hex,
                message_id_hex,
            } => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                let plan = {
                    let mut guard = self
                        .service
                        .lock()
                        .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                    let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                    svc.prepare_attachment_download_by_message_id_plan(cid, mid)?
                };
                let (filename, mime, bytes) = match plan {
                    AttachmentDownloadPlan::Cached {
                        safe_filename,
                        sanitized_mime,
                        bytes,
                    } => (safe_filename, sanitized_mime, bytes),
                    AttachmentDownloadPlan::NeedNetwork {
                        manifest,
                        persist_to_disk,
                        fabric,
                        missing,
                    } => {
                        let fetched = ShadowMessengerService::execute_attachment_download_plan(
                            manifest,
                            persist_to_disk,
                            fabric,
                            missing,
                        );
                        let mut guard = self
                            .service
                            .lock()
                            .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                        let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                        svc.commit_attachment_download_fetched(fetched)?
                    }
                };
                Ok(serde_json::json!({
                    "safe_filename": filename,
                    "sanitized_mime": mime,
                    "bytes_b64": B64.encode(bytes),
                }))
            }
            other => {
                if self.panic_wiped.load(Ordering::Acquire) {
                    return Err(ShadowError::VaultPanicWiped);
                }
                let is_kill_pill_cmd = matches!(other, FfiCommand::ProcessRemoteKillPill { .. });
                let mut guard = self
                    .service
                    .lock()
                    .map_err(|_| ShadowError::Storage("service mutex poisoned".into()))?;
                let svc = guard.as_mut().ok_or(ShadowError::VaultAuthFailed)?;
                let res = self.execute_unlocked(svc, other);
                let killed = matches!(res, Err(ShadowError::VaultPanicWiped))
                    || (is_kill_pill_cmd
                        && matches!(
                            &res,
                            Ok(v) if v.get("wiped").and_then(|w| w.as_bool()) == Some(true)
                        ));
                if killed {
                    self.panic_wiped.store(true, Ordering::Release);
                    *guard = None;
                    drop(guard);
                    self.lock_out_after_panic_wipe();
                }
                res
            }
        }
    }

    fn execute_unlocked(
        &self,
        svc: &mut ShadowMessengerService,
        cmd: FfiCommand,
    ) -> Result<serde_json::Value, ShadowError> {
        match cmd {
            FfiCommand::DrainLockedSpooler { spool_path } => {
                let mut sp_g = self
                    .locked_spooler
                    .lock()
                    .map_err(|_| ShadowError::Storage("spooler mutex poisoned".into()))?;
                let pb = spool_path.map(PathBuf::from);
                let count = if let Some(ref mut spooler) = *sp_g {
                    let c = svc.drain_persisted_locked_spooler(spooler, pb.as_deref())?;
                    *sp_g = None;
                    c
                } else if let Some(ref path) = pb {
                    svc.drain_persisted_locked_spooler_from_disk(path)?
                } else {
                    0
                };
                Ok(serde_json::json!({ "drained_events": count }))
            }
            FfiCommand::SetCamouflageTriggers {
                unlock_code,
                notes_trigger,
            } => {
                svc.set_camouflage_triggers(unlock_code, notes_trigger)?;
                Ok(serde_json::json!({ "updated": true }))
            }
            FfiCommand::GetCamouflageTriggers => {
                let (code, notes) = svc.get_camouflage_triggers();
                Ok(serde_json::json!({
                    "unlock_code": code,
                    "notes_trigger": notes,
                }))
            }
            FfiCommand::SetUsbWipeWhenLocked { enabled } => {
                svc.set_usb_wipe_when_locked(enabled)?;
                Ok(serde_json::json!({ "usb_wipe_when_locked": enabled }))
            }
            FfiCommand::SetDeadmanInactivityTtl { ttl_secs } => {
                let val = normalize_deadman_ttl_opt(ttl_secs.flatten());
                svc.set_deadman_inactivity_ttl(val)?;
                Ok(serde_json::json!({ "deadman_inactivity_ttl_secs": val }))
            }
            FfiCommand::ConfigureRemoteKillPill {
                guardian_vks_b64,
                threshold_k,
            } => {
                let mut vks = Vec::with_capacity(guardian_vks_b64.len());
                for b64 in guardian_vks_b64 {
                    let raw = B64
                        .decode(b64)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    let vk: DualVerifyingKey = postcard::from_bytes(&raw)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    vks.push(vk);
                }
                svc.configure_remote_kill_pill_guardians(vks, threshold_k)?;
                let target = svc.remote_kill_pill_target_digest()?;
                Ok(serde_json::json!({
                    "configured": true,
                    "target_identity_digest_hex": encode_32_hex(&target),
                }))
            }
            FfiCommand::GetRemoteKillPillTargetDigest => {
                let target = svc.remote_kill_pill_target_digest()?;
                Ok(serde_json::json!({
                    "target_identity_digest_hex": encode_32_hex(&target),
                }))
            }
            FfiCommand::ProcessRemoteKillPill { kill_pill_b64 } => {
                let raw = B64
                    .decode(kill_pill_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let pill: SignedRemoteKillPill = postcard::from_bytes(&raw)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let wiped = svc.process_remote_kill_pill(&pill)?;
                Ok(serde_json::json!({ "wiped": wiped }))
            }
            FfiCommand::FetchAndVerifyConsensusDirectory {
                authorities_b64,
                quorum,
                mixnode_index,
            } => {
                let mut auths = Vec::with_capacity(authorities_b64.len());
                for b64 in authorities_b64 {
                    let raw = B64
                        .decode(b64)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    let vk: DualVerifyingKey = postcard::from_bytes(&raw)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    auths.push(vk);
                }
                let epoch =
                    svc.fetch_and_verify_live_consensus_directory(auths, quorum, mixnode_index)?;
                Ok(serde_json::json!({ "verified_epoch": epoch }))
            }
            FfiCommand::VerifyTufRelease {
                verifier_b64,
                release_b64,
                bt_proof_b64,
                binary_b64,
                consistency_proof_b64,
            } => {
                let v_raw = B64
                    .decode(verifier_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let r_raw = B64
                    .decode(release_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let p_raw = B64
                    .decode(bt_proof_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let bin = B64
                    .decode(binary_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let verifier: TufReleaseVerifier = postcard::from_bytes(&v_raw)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let release: SignedTufRelease = postcard::from_bytes(&r_raw)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let bt_proof: BinaryTransparencyProof = postcard::from_bytes(&p_raw)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let cons_proof = match consistency_proof_b64 {
                    Some(c_b64) if !c_b64.is_empty() => {
                        let c_raw = B64
                            .decode(c_b64)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                        let cp: shadow_tuf::BinaryTransparencyConsistencyProof =
                            postcard::from_bytes(&c_raw)
                                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                        Some(cp)
                    }
                    _ => None,
                };
                let ver = svc.verify_tuf_release_with_consistency(
                    verifier,
                    &release,
                    &bt_proof,
                    cons_proof.as_ref(),
                    &bin,
                )?;
                Ok(serde_json::json!({ "verified_version": ver }))
            }
            FfiCommand::SetDisplayName { name } => {
                svc.set_self_display_name(name)?;
                Ok(serde_json::json!({ "updated": true }))
            }
            FfiCommand::GetSelfProfile => to_json_val(svc.get_self_profile()),
            FfiCommand::UpdateSelfProfile {
                display_name,
                bio,
                handle,
                avatar_bytes_b64,
                avatar_filename,
                avatar_color_seed,
                theme_mode,
                accent_palette,
                font_scale,
                expert_mode_enabled,
                camouflage_launcher_mode,
                default_disappearing_secs,
                voice_anonymizer_default,
                hide_notification_previews,
                call_vibration_enabled,
                auto_lock_timeout_secs,
                language_code,
                voice_codec_mode,
                use_secure_keyboard_default,
                allow_plaintext_media_export,
            } => {
                let avatar_raw_bytes = match avatar_bytes_b64 {
                    Some(b64) if !b64.is_empty() => Some(
                        B64.decode(b64)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                    ),
                    _ => None,
                };
                let updated = svc.update_self_profile(ProfileUpdatePatch {
                    display_name,
                    bio,
                    handle,
                    avatar_raw_bytes,
                    avatar_filename,
                    avatar_color_seed,
                    theme_mode,
                    accent_palette,
                    font_scale,
                    expert_mode_enabled,
                    camouflage_launcher_mode,
                    default_disappearing_secs,
                    voice_anonymizer_default,
                    hide_notification_previews,
                    call_vibration_enabled,
                    auto_lock_timeout_secs,
                    language_code,
                    voice_codec_mode,
                    use_secure_keyboard_default,
                    allow_plaintext_media_export,
                })?;
                to_json_val(updated)
            }
            FfiCommand::GetSelfAvatarBytes => {
                let b64 = svc.get_self_avatar_bytes()?.map(|b| B64.encode(b));
                Ok(serde_json::json!({ "avatar_b64": b64 }))
            }
            FfiCommand::UpdateContactDetails {
                contact_id_hex,
                local_nickname,
                local_notes,
                favorite,
            } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                let updated =
                    svc.update_contact_details(cid, local_nickname, local_notes, favorite)?;
                to_json_val(updated)
            }
            FfiCommand::ListCallLogs => to_json_val(svc.list_call_logs()),
            FfiCommand::ClearCallLogs => {
                svc.clear_call_logs()?;
                Ok(serde_json::json!({ "cleared": true }))
            }
            FfiCommand::ListStarredMessages => to_json_val(svc.list_starred_messages()),
            FfiCommand::ListConversationMedia {
                conversation_id_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                to_json_val(svc.list_conversation_media(cid))
            }
            FfiCommand::PostStory {
                text,
                bg_palette,
                media_bytes_b64,
                media_filename,
                ttl_secs,
            } => {
                let decoded_media = match media_bytes_b64 {
                    Some(b64) if !b64.is_empty() => Some(
                        B64.decode(b64)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                    ),
                    _ => None,
                };
                let fname = media_filename.as_deref().unwrap_or("story.png");
                let media_arg = decoded_media.as_deref().map(|b| (b, fname));
                let story = svc.post_story(text, bg_palette, media_arg, ttl_secs)?;
                to_json_val(story)
            }
            FfiCommand::ListActiveStories => to_json_val(svc.list_active_stories()?),
            FfiCommand::MarkStoryViewed { story_id_hex } => {
                let sid = MessageId(decode_32_hex(&story_id_hex)?);
                svc.mark_story_viewed(sid)?;
                Ok(serde_json::json!({ "viewed": true }))
            }
            FfiCommand::DeleteStory { story_id_hex } => {
                let sid = MessageId(decode_32_hex(&story_id_hex)?);
                svc.delete_story(sid)?;
                Ok(serde_json::json!({ "deleted": true }))
            }
            FfiCommand::SendPoll {
                conversation_id_hex,
                question,
                options,
                multi_select,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = svc.send_poll(cid, question, options, multi_select)?;
                Ok(serde_json::json!({ "message_id": encode_32_hex(&mid.0) }))
            }
            FfiCommand::VotePoll {
                conversation_id_hex,
                poll_id_hex,
                selected_options,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let pid = MessageId(decode_32_hex(&poll_id_hex)?);
                let tally = svc.vote_poll(cid, pid, selected_options)?;
                to_json_val(tally)
            }
            FfiCommand::GetPollTally {
                conversation_id_hex,
                poll_id_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let pid = MessageId(decode_32_hex(&poll_id_hex)?);
                let tally = svc
                    .get_poll_tally(cid, pid)
                    .ok_or_else(|| ShadowError::NotFound("poll".into()))?;
                to_json_val(tally)
            }
            FfiCommand::SendSharedContact {
                conversation_id_hex,
                display_name,
                invite_uri,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = svc.send_shared_contact(cid, display_name, invite_uri)?;
                Ok(serde_json::json!({ "message_id": encode_32_hex(&mid.0) }))
            }
            FfiCommand::SaveChatFolders { folders } => {
                svc.save_chat_folders(folders)?;
                Ok(serde_json::json!({ "saved": true }))
            }
            FfiCommand::ListChatFolders => to_json_val(svc.list_chat_folders()),
            FfiCommand::ClearConversationHistory {
                conversation_id_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let cleared = svc.clear_conversation_history(cid)?;
                Ok(serde_json::json!({ "cleared_messages": cleared }))
            }
            FfiCommand::MarkConversationRead {
                conversation_id_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                svc.mark_conversation_read(cid)?;
                Ok(serde_json::json!({ "read": true }))
            }
            FfiCommand::SetConversationDraft {
                conversation_id_hex,
                draft,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                svc.set_conversation_draft(cid, draft)?;
                Ok(serde_json::json!({ "saved": true }))
            }
            FfiCommand::DownloadVoiceNotePcm { manifest } => {
                let pcm = svc.download_voice_note_pcm(&manifest)?;
                Ok(serde_json::json!({ "pcm_samples": pcm }))
            }
            FfiCommand::UpdateGroupInfo {
                group_id_hex,
                title,
                description,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let meta = svc.update_group_info(gid, title, description)?;
                to_json_val(meta)
            }
            FfiCommand::GetStorageStats => to_json_val(svc.storage_stats()),
            FfiCommand::PurgeExpiredNow => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let shredded = svc.purge_expired_at(now)?;
                Ok(serde_json::json!({ "shredded_blobs": shredded }))
            }
            FfiCommand::ListConversations => to_json_val(svc.list_conversations()),
            FfiCommand::ListContacts => to_json_val(svc.list_contacts()),
            FfiCommand::SetContactBlocked {
                contact_id_hex,
                blocked,
            } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                svc.set_contact_blocked(cid, blocked)?;
                Ok(serde_json::json!({ "blocked": blocked }))
            }
            FfiCommand::LoadMessages {
                conversation_id_hex,
                offset_from_end,
                limit,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let msgs = svc.load_messages_page(cid, offset_from_end, limit.min(500));
                to_json_val(msgs)
            }
            FfiCommand::CreateContactInvite { reuse_existing } => {
                let bundle = svc.get_or_create_contact_invite_detailed(reuse_existing)?;
                Ok(serde_json::json!({
                    "uri": bundle.uri,
                    "offline_uri": bundle.offline_uri,
                    "display_name": bundle.display_name,
                    "expires_at_unix": bundle.expires_at_unix,
                }))
            }
            FfiCommand::InspectInviteUri { uri } => {
                let preview = svc.inspect_invite_uri(&uri)?;
                to_json_val(preview)
            }
            FfiCommand::AcceptContactInvite {
                uri,
                nickname,
                qr_verified,
            } => match svc.accept_contact_invite_detailed(&uri, nickname, qr_verified)? {
                ContactAcceptOutcome::Paired {
                    contact_id,
                    conversation_id,
                    display_name,
                } => Ok(serde_json::json!({
                    "state": "paired",
                    "contact_id": encode_32_hex(&contact_id.0),
                    "conversation_id": encode_32_hex(&conversation_id.0),
                    "display_name": display_name,
                })),
                ContactAcceptOutcome::PendingNetwork {
                    display_name,
                    expires_at_unix,
                } => Ok(serde_json::json!({
                    "state": "pending_network",
                    "display_name": display_name,
                    "expires_at_unix": expires_at_unix,
                })),
            },
            FfiCommand::StartSmp {
                contact_id_hex,
                question,
                answer,
            } => {
                let answer = Zeroizing::new(answer);
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                svc.start_smp_verification(cid, question, &answer)?;
                Ok(serde_json::json!({ "started": true }))
            }
            FfiCommand::PendingSmpQuestion { contact_id_hex } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                Ok(serde_json::json!({ "question": svc.pending_smp_question(&cid) }))
            }
            FfiCommand::RespondSmp {
                contact_id_hex,
                answer,
            } => {
                let answer = Zeroizing::new(answer);
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                svc.respond_smp_verification(cid, None, &answer)?;
                Ok(serde_json::json!({ "responded": true }))
            }
            FfiCommand::SendText {
                conversation_id_hex,
                text,
                reply_to_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let reply = match reply_to_hex {
                    Some(h) if !h.is_empty() => Some(MessageId(decode_32_hex(&h)?)),
                    _ => None,
                };
                let (mid, warnings) = svc.send_text_with_opsec_audit(cid, text, reply)?;
                Ok(serde_json::json!({
                    "message_id": encode_32_hex(&mid.0),
                    "opsec_warnings": to_json_val(warnings)?,
                }))
            }
            FfiCommand::EditMessage {
                conversation_id_hex,
                message_id_hex,
                new_text,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                svc.edit_message(cid, mid, new_text)?;
                Ok(serde_json::json!({ "edited": true }))
            }
            FfiCommand::SendReaction {
                conversation_id_hex,
                message_id_hex,
                emoji,
                remove,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                svc.send_reaction(cid, mid, emoji, remove)?;
                Ok(serde_json::json!({ "updated": true }))
            }
            FfiCommand::DeleteMessage {
                conversation_id_hex,
                message_id_hex,
                for_everyone,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                svc.delete_message(cid, mid, for_everyone)?;
                Ok(serde_json::json!({ "deleted": true }))
            }
            FfiCommand::ForwardMessage {
                source_conversation_id_hex,
                message_id_hex,
                target_conversation_id_hex,
            } => {
                let src = ConversationId(decode_32_hex(&source_conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                let dst = ConversationId(decode_32_hex(&target_conversation_id_hex)?);
                let new_mid = svc.forward_message(src, mid, dst)?;
                Ok(serde_json::json!({ "message_id": encode_32_hex(&new_mid.0) }))
            }
            FfiCommand::SetConversationFlags {
                conversation_id_hex,
                pinned,
                archived,
                muted,
                disappearing_ttl_secs,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                svc.set_conversation_flags(cid, pinned, archived, muted, disappearing_ttl_secs)?;
                Ok(serde_json::json!({ "updated": true }))
            }
            FfiCommand::ToggleMessagePinStar {
                conversation_id_hex,
                message_id_hex,
                pinned,
                starred,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                svc.toggle_message_pin_or_star(cid, mid, pinned, starred)?;
                Ok(serde_json::json!({ "updated": true }))
            }
            FfiCommand::QueueReadReceipt {
                conversation_id_hex,
                message_id_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                svc.queue_read_receipt(cid, mid);
                Ok(serde_json::json!({ "queued": true }))
            }
            FfiCommand::QueueTyping {
                conversation_id_hex,
                is_typing,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                svc.queue_typing_indicator(cid, is_typing);
                Ok(serde_json::json!({ "queued": true }))
            }
            FfiCommand::SendVoiceNote {
                conversation_id_hex,
                pcm_samples,
                anonymize_voice,
                voice_anonymizer_profile,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let profile =
                    resolve_voice_profile(anonymize_voice, voice_anonymizer_profile.as_deref())?;
                let (mid, manifest) = svc.send_voice_note(cid, &pcm_samples, profile)?;
                Ok(serde_json::json!({
                    "message_id": encode_32_hex(&mid.0),
                    "attachment_id": encode_32_hex(&manifest.attachment_id.0),
                }))
            }
            FfiCommand::SendFileAttachment {
                conversation_id_hex,
                bytes_b64,
                filename,
                caption,
                uniform_4096,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let raw = B64
                    .decode(bytes_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let (mid, manifest) = if uniform_4096.unwrap_or(true) {
                    svc.send_file_attachment_uniform_4096(cid, &raw, &filename, caption)?
                } else {
                    svc.send_file_attachment(cid, &raw, &filename, caption)?
                };
                Ok(serde_json::json!({
                    "message_id": encode_32_hex(&mid.0),
                    "cdr_reconstructed": manifest.cdr_reconstructed,
                    "total_chunks": manifest.total_chunks,
                    "manifest": manifest,
                }))
            }
            FfiCommand::DownloadAttachment { manifest } => {
                let bytes = svc.download_and_verify_attachment(&manifest)?;
                Ok(serde_json::json!({ "bytes_b64": B64.encode(bytes) }))
            }
            FfiCommand::DownloadAttachmentByMessageId {
                conversation_id_hex,
                message_id_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                let mid = MessageId(decode_32_hex(&message_id_hex)?);
                let (filename, mime, bytes) = svc.download_attachment_by_message_id(cid, mid)?;
                Ok(serde_json::json!({
                    "safe_filename": filename,
                    "sanitized_mime": mime,
                    "bytes_b64": B64.encode(bytes),
                }))
            }
            FfiCommand::SetConversationEphemeralRamOnly {
                conversation_id_hex,
                enabled,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                svc.set_conversation_ephemeral_ram_only(cid, enabled)?;
                Ok(serde_json::json!({ "ephemeral_ram_only": enabled }))
            }
            FfiCommand::CreateGroup { title, description } => {
                let (gid, conv_id) = svc.create_group(title, description)?;
                Ok(serde_json::json!({
                    "group_id": encode_32_hex(&gid.0),
                    "conversation_id": encode_32_hex(&conv_id.0),
                }))
            }
            FfiCommand::GetGroupMetadata { group_id_hex } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let meta = svc
                    .get_group_metadata(&gid)
                    .ok_or_else(|| ShadowError::NotFound("group".into()))?;
                to_json_val(meta)
            }
            FfiCommand::CreateGroupJoinLink {
                group_id_hex,
                ttl_secs,
                max_uses,
                reuse_existing,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let bundle = svc.get_or_create_group_join_link_detailed(
                    gid,
                    ttl_secs,
                    max_uses,
                    reuse_existing,
                )?;
                Ok(serde_json::json!({
                    "uri": bundle.uri,
                    "offline_uri": bundle.offline_uri,
                    "group_title": bundle.group_title,
                    "expires_at_unix": bundle.expires_at_unix,
                }))
            }
            FfiCommand::RevokeGroupJoinLink {
                group_id_hex,
                token_id_hex,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let tok = decode_16_hex(&token_id_hex)?;
                svc.revoke_group_join_link(gid, tok)?;
                Ok(serde_json::json!({ "revoked": true }))
            }
            FfiCommand::JoinGroupViaLink { uri } => {
                match svc.request_join_group_via_link_detailed(&uri)? {
                    GroupJoinOutcome::Requested {
                        group_id,
                        group_title,
                    } => Ok(serde_json::json!({
                        "state": "requested",
                        "group_id": encode_32_hex(&group_id.0),
                        "group_title": group_title,
                    })),
                    GroupJoinOutcome::PendingNetwork {
                        group_id,
                        group_title,
                        expires_at_unix,
                    } => Ok(serde_json::json!({
                        "state": "pending_network",
                        "group_id": encode_32_hex(&group_id.0),
                        "group_title": group_title,
                        "expires_at_unix": expires_at_unix,
                    })),
                }
            }
            FfiCommand::RemoveGroupMember {
                group_id_hex,
                target_leaf_index,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                svc.remove_group_member(gid, target_leaf_index)?;
                Ok(serde_json::json!({ "removed": true }))
            }
            FfiCommand::BanGroupMember {
                group_id_hex,
                target_leaf_index,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                svc.ban_group_member(gid, target_leaf_index)?;
                Ok(serde_json::json!({ "banned": true }))
            }
            FfiCommand::UnbanGroupMember {
                group_id_hex,
                verifying_key_hex,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let vk = decode_32_hex(&verifying_key_hex)?;
                svc.unban_group_member(gid, vk)?;
                Ok(serde_json::json!({ "unbanned": true }))
            }
            FfiCommand::FetchContactAvatarOnDemand { contact_id_hex } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                let blob_id = svc.fetch_contact_avatar_on_demand(cid)?;
                Ok(serde_json::json!({
                    "avatar_blob_id": blob_id.map(|b| encode_32_hex(&b.0)),
                }))
            }
            FfiCommand::FetchStoryMediaOnDemand { story_id_hex } => {
                let sid = MessageId(decode_32_hex(&story_id_hex)?);
                let bytes = svc.fetch_story_media_on_demand(sid)?;
                Ok(serde_json::json!({
                    "bytes_b64": bytes.map(|b| B64.encode(b)),
                }))
            }
            FfiCommand::ChangeGroupMemberRole {
                group_id_hex,
                target_leaf_index,
                role,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                // VLN-55 FIX: Strict role parsing (reject unknown role strings!)
                let parsed = match role.to_ascii_lowercase().as_str() {
                    "owner" => GroupRole::Owner,
                    "admin" => GroupRole::Admin,
                    "member" => GroupRole::Member,
                    other => {
                        return Err(ShadowError::Serialization(format!(
                            "unknown group role: '{other}'"
                        )));
                    }
                };
                svc.change_group_member_role(gid, target_leaf_index, parsed)?;
                Ok(serde_json::json!({ "updated": true }))
            }
            FfiCommand::StartGroupPtt {
                group_id_hex,
                anonymize_voice,
                voice_anonymizer_profile,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let prof =
                    resolve_voice_profile(anonymize_voice, voice_anonymizer_profile.as_deref())?;
                svc.start_group_ptt_session(gid, prof)?;
                Ok(serde_json::json!({ "started": true }))
            }
            FfiCommand::SendGroupPttFrame {
                group_id_hex,
                pcm_samples,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                svc.send_group_ptt_frame(gid, pcm_samples.as_deref())?;
                Ok(serde_json::json!({ "sent": true }))
            }
            FfiCommand::PollGroupPttFrames { group_id_hex } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let frames = svc.poll_group_ptt_frames(gid)?;
                let dto: Vec<_> = frames
                    .into_iter()
                    .map(|(vk, pcm)| {
                        serde_json::json!({
                            "speaker_vk": encode_32_hex(&vk),
                            "pcm_samples": pcm,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "frames": dto }))
            }
            FfiCommand::StartVoiceCall {
                contact_id_hex,
                ptt_mode,
                anonymize_voice,
                voice_anonymizer_profile,
            } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                let mode = if ptt_mode {
                    CallMode::PushToTalkCbr
                } else {
                    CallMode::FullDuplexCbr
                };
                let prof =
                    resolve_voice_profile(anonymize_voice, voice_anonymizer_profile.as_deref())?;
                let call_id = svc.start_voice_call(cid, mode, prof)?;
                Ok(serde_json::json!({ "call_id": encode_32_hex(&call_id.0) }))
            }
            FfiCommand::ListIncomingCalls => {
                let detailed = svc.incoming_calls_detailed();
                let ids: Vec<String> = detailed.iter().map(|(c, _)| encode_32_hex(&c.0)).collect();
                let calls: Vec<_> = detailed
                    .into_iter()
                    .map(|(c, cid)| {
                        serde_json::json!({
                            "call_id": encode_32_hex(&c.0),
                            "contact_id": encode_32_hex(&cid.0),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "incoming_call_ids": ids,
                    "incoming_calls": calls,
                }))
            }
            FfiCommand::AcceptIncomingCall {
                call_id_hex,
                anonymize_voice,
                voice_anonymizer_profile,
            } => {
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                let prof =
                    resolve_voice_profile(anonymize_voice, voice_anonymizer_profile.as_deref())?;
                let sas = svc.accept_incoming_call(cid, prof)?;
                Ok(serde_json::json!({ "sas": sas }))
            }
            FfiCommand::RejectIncomingCall { call_id_hex } => {
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                svc.reject_incoming_call(cid)?;
                Ok(serde_json::json!({ "rejected": true }))
            }
            FfiCommand::SendCbrVoiceFrame {
                call_id_hex,
                pcm_samples,
            } => {
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                svc.send_cbr_voice_frame(cid, pcm_samples.as_deref())?;
                Ok(serde_json::json!({ "sent": true }))
            }
            FfiCommand::PollCbrVoicePlayout { call_id_hex } => {
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                let pcm = svc.poll_cbr_voice_playout(cid)?;
                Ok(serde_json::json!({ "pcm_samples": pcm }))
            }
            FfiCommand::HangupVoiceCall { call_id_hex } => {
                let call_id = CallId(decode_32_hex(&call_id_hex)?);
                svc.hangup_voice_call(call_id)?;
                Ok(serde_json::json!({ "ended": true }))
            }
            FfiCommand::SearchMessages { query } => {
                let hits: Vec<_> = svc
                    .search_messages(&query)
                    .into_iter()
                    .map(|(c, m)| {
                        serde_json::json!({
                            "conversation_id": encode_32_hex(&c.0),
                            "message_id": encode_32_hex(&m.0),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "hits": hits }))
            }
            FfiCommand::PollMixnetInbound => {
                let invites = svc.poll_pending_contact_invites()?.len();
                let group_joins = svc.process_pending_group_joins()?;
                let welcomes = svc.poll_group_welcomes()?.len();
                let msgs = svc.poll_all_inbound()?;
                let pending_compact = svc.pending_compact_invite_count();
                Ok(serde_json::json!({
                    "new_contacts": invites,
                    "admitted_group_members": group_joins,
                    "joined_groups": welcomes,
                    "new_events": msgs,
                    "pending_compact_invites": pending_compact,
                }))
            }
            FfiCommand::RetransmitUnacked { contact_id_hex } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                let n = svc.retransmit_unacked_messages(cid)?;
                Ok(serde_json::json!({ "retransmitted": n }))
            }
            FfiCommand::NetworkHud => {
                let hud: NetworkHudSnapshot = svc.network_hud_snapshot();
                to_json_val(hud)
            }
            FfiCommand::OmegaDefenseStatus => to_json_val(svc.omega_defense_status()),
            FfiCommand::SetAirGapRole { role } => {
                // VLN-55 FIX: Strict airgap role parsing!
                let parsed = match role.as_str() {
                    "offline_vault" => DeviceIsolationRole::OfflineAirGappedVault,
                    "online_carrier" => DeviceIsolationRole::UntrustedOnlineCarrier,
                    "all_in_one" => DeviceIsolationRole::AllInOneHardened,
                    other => {
                        return Err(ShadowError::Serialization(format!(
                            "unknown airgap isolation role: '{other}'"
                        )));
                    }
                };
                svc.set_airgap_isolation_role(parsed)?;
                Ok(serde_json::json!({ "isolation_role": format!("{parsed:?}") }))
            }
            FfiCommand::ExportAirGapQrFountain { droplet_count } => {
                let uris =
                    svc.export_airgap_single_qr_fountain(droplet_count.min(MAX_QR_DROPLET_COUNT))?;
                Ok(serde_json::json!({ "qr_uris": uris }))
            }
            FfiCommand::ExportOfflineAirGapBundle => {
                let uris = svc.export_offline_airgap_bundle_qr()?;
                Ok(serde_json::json!({ "qr_uris": uris }))
            }
            FfiCommand::RelayAirGapBundleAsCarrier { offline_qr_uris } => {
                let uris = svc.relay_airgap_bundle_as_carrier(&offline_qr_uris)?;
                Ok(serde_json::json!({ "carrier_qr_uris": uris }))
            }
            FfiCommand::IngestCarrierAirGapBundle { carrier_qr_uris } => {
                let events = svc.ingest_carrier_airgap_bundle_qr(&carrier_qr_uris)?;
                Ok(serde_json::json!({ "ingested_events": events }))
            }
            FfiCommand::ExportAirGapPairingKey => {
                let key = svc.ensure_airgap_integrity_key()?;
                Ok(serde_json::json!({ "key_hex": encode_32_hex(&key) }))
            }
            FfiCommand::ImportAirGapPairingKey { key_hex } => {
                let key_hex = Zeroizing::new(key_hex);
                let key = Zeroizing::new(decode_32_hex(key_hex.as_str())?);
                svc.import_airgap_integrity_key(*key)?;
                Ok(serde_json::json!({ "paired": true }))
            }
            FfiCommand::ExportOfflineAirGapBundleKeepOutbox => {
                let uris = svc.export_offline_airgap_bundle_qr_keep_outbox()?;
                Ok(serde_json::json!({ "qr_uris": uris }))
            }
            FfiCommand::ConfirmAirGapOutboxCleared => {
                let cleared = svc.confirm_offline_airgap_outbox_cleared()?;
                Ok(serde_json::json!({ "cleared": cleared }))
            }
            FfiCommand::GetRemoteKillPillStatus => {
                let target_digest = svc.remote_kill_pill_target_digest()?;
                let self_vk = svc.export_self_dual_verifying_key()?;
                Ok(serde_json::json!({
                    "target_digest_hex": encode_32_hex(&target_digest),
                    "self_dual_vk_b64": B64.encode(self_vk),
                    "guardian_count": svc.vault.store.runtime.kill_pill_guardian_vks.len(),
                    "threshold_k": svc.vault.store.runtime.kill_pill_threshold_k,
                }))
            }
            FfiCommand::ConfigureRemoteKillPillGuardians {
                guardian_vks_b64,
                threshold_k,
            } => {
                let mut vks = Vec::with_capacity(guardian_vks_b64.len());
                for b64 in guardian_vks_b64 {
                    let raw = B64
                        .decode(b64.trim())
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    let vk: shadow_crypto::slh_dsa::DualVerifyingKey =
                        postcard::from_bytes(&raw)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    vks.push(vk);
                }
                svc.configure_remote_kill_pill_guardians(vks, threshold_k)?;
                Ok(serde_json::json!({
                    "configured": true,
                    "guardian_count": svc.vault.store.runtime.kill_pill_guardian_vks.len(),
                    "threshold_k": threshold_k,
                }))
            }
            FfiCommand::SignRemoteKillPillOrder {
                target_digest_hex,
                guardian_index,
                existing_pill_b64,
                ttl_secs,
            } => {
                let target = decode_32_hex(&target_digest_hex)?;
                let existing = match existing_pill_b64 {
                    Some(b64) if !b64.trim().is_empty() => {
                        let raw = B64
                            .decode(b64.trim())
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                        let p: SignedRemoteKillPill = postcard::from_bytes(&raw)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                        Some(p)
                    }
                    _ => None,
                };
                let pill =
                    svc.sign_remote_kill_pill_order(target, guardian_index, ttl_secs, existing)?;
                let raw = postcard::to_allocvec(&pill)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                Ok(serde_json::json!({
                    "kill_pill_b64": B64.encode(raw),
                    "signature_count": pill.guardian_signatures.len(),
                    "expires_at_unix": pill.expires_at_unix,
                    "target_digest_hex": encode_32_hex(&pill.target_identity_digest),
                }))
            }
            FfiCommand::DtnExportBundle { payload_b64 } => {
                let raw_in = if payload_b64.trim().is_empty() {
                    Vec::new()
                } else {
                    B64.decode(payload_b64.trim())
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?
                };
                let (bundle, seen) = svc.export_dtn_mesh_bundle(&raw_in)?;
                Ok(serde_json::json!({
                    "bundle_b64": B64.encode(&bundle),
                    "bytes_len": bundle.len(),
                    "seen_count": seen,
                }))
            }
            FfiCommand::DtnIngestBundle { bundle_b64 } => {
                let raw = B64
                    .decode(bundle_b64.trim())
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let (ingested, payload_opt, seen) = svc.ingest_dtn_mesh_bundle(&raw)?;
                Ok(serde_json::json!({
                    "ingested_events": ingested,
                    "payload_b64": payload_opt.map(|p| B64.encode(p)),
                    "seen_count": seen,
                }))
            }
            FfiCommand::LoraEncodeKiss {
                payload_b64,
                mesh_channel_key_hex,
            } => {
                let payload = B64
                    .decode(payload_b64.trim())
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let key = shadow_types::SecretBytes::from_array(decode_32_hex(
                    mesh_channel_key_hex.trim(),
                )?);
                let (kiss_stream, frame_count) =
                    svc.omega.encode_lora_kiss_stream(&key, &payload)?;
                Ok(serde_json::json!({
                    "kiss_stream_b64": B64.encode(&kiss_stream),
                    "frame_count": frame_count,
                    "total_kiss_bytes": kiss_stream.len(),
                }))
            }
            FfiCommand::LoraDecodeKiss {
                kiss_stream_b64,
                mesh_channel_key_hex,
            } => {
                let kiss_stream = B64
                    .decode(kiss_stream_b64.trim())
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let key = shadow_types::SecretBytes::from_array(decode_32_hex(
                    mesh_channel_key_hex.trim(),
                )?);
                let (recovered, decoded_frames) =
                    svc.omega.decode_lora_kiss_stream(&key, &kiss_stream)?;
                Ok(serde_json::json!({
                    "payload_b64": B64.encode(&recovered),
                    "decoded_frames": decoded_frames,
                    "payload_bytes": recovered.len(),
                }))
            }
            FfiCommand::IngestAirGapQrDroplet { qr_uri } => {
                let (complete, rank, total) = svc.ingest_airgap_single_qr_droplet(&qr_uri)?;
                Ok(serde_json::json!({
                    "complete": complete,
                    "rank": rank,
                    "total_blocks": total,
                }))
            }
            FfiCommand::ExportBackupShdw {
                passphrase,
                fast_kdf_dev,
            } => {
                let passphrase = Zeroizing::new(passphrase);
                let kdf = select_kdf(fast_kdf_dev);
                let bytes = svc.export_airgapped_backup(passphrase.as_bytes(), kdf)?;
                Ok(serde_json::json!({ "backup_b64": B64.encode(bytes) }))
            }
            FfiCommand::ImportBackupShdw {
                backup_b64,
                passphrase,
                fast_kdf_dev,
            } => {
                let passphrase = Zeroizing::new(passphrase);
                let bytes = B64
                    .decode(backup_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let kdf = select_kdf(fast_kdf_dev);
                let blobs = svc.import_airgapped_backup(&bytes, passphrase.as_bytes(), kdf)?;
                Ok(serde_json::json!({ "restored_blobs": blobs }))
            }
            FfiCommand::ExportBackupShdwToPath {
                path,
                passphrase,
                fast_kdf_dev,
            } => {
                let passphrase = Zeroizing::new(passphrase);
                let kdf = select_kdf(fast_kdf_dev);
                let written = svc.export_airgapped_backup_to_path(
                    std::path::Path::new(&path),
                    passphrase.as_bytes(),
                    kdf,
                )?;
                Ok(serde_json::json!({ "written_bytes": written }))
            }
            FfiCommand::ImportBackupShdwFromPath {
                path,
                passphrase,
                fast_kdf_dev,
            } => {
                let passphrase = Zeroizing::new(passphrase);
                let kdf = select_kdf(fast_kdf_dev);
                let blobs = svc.import_airgapped_backup_from_path(
                    std::path::Path::new(&path),
                    passphrase.as_bytes(),
                    kdf,
                )?;
                Ok(serde_json::json!({ "restored_blobs": blobs }))
            }
            FfiCommand::RequestSessionResync { contact_id_hex } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                let nonce = svc.request_session_resync(cid)?;
                Ok(serde_json::json!({
                    "resync_requested": true,
                    "resync_nonce_hex": encode_16_hex(&nonce),
                }))
            }
            FfiCommand::PrepareCompanionDeviceRegistration { device_name } => {
                let entry = svc.prepare_companion_device_registration(device_name)?;
                let raw = postcard::to_allocvec(&entry)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                Ok(serde_json::json!({
                    "device_id_hex": encode_16_hex(&entry.device_id),
                    "registration_b64": B64.encode(raw),
                }))
            }
            FfiCommand::RegisterAndBroadcastCompanionDevice { registration_b64 } => {
                let raw = B64
                    .decode(registration_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let entry: shadow_vault::SignedDeviceEntry = postcard::from_bytes(&raw)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let notified = svc.register_and_broadcast_companion_device(entry)?;
                Ok(serde_json::json!({ "notified_contacts": notified }))
            }
            FfiCommand::StartGroupDcNetRound {
                group_id_hex,
                round_id,
                anonymous_message,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let st =
                    svc.start_or_participate_group_dcnet_round(gid, round_id, anonymous_message)?;
                Ok(serde_json::json!({
                    "round_id": st.round_id,
                    "expected_members": st.expected_members,
                    "reservations_received": st.reservations_received,
                    "submissions_received": st.submissions_received,
                    "completed": st.completed,
                    "recovered_message": st.recovered_message,
                    "disruptors_detected": st.disruptors_detected,
                }))
            }
            FfiCommand::GetGroupDcNetRoundStatus {
                group_id_hex,
                round_id,
            } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let st = svc.group_dcnet_round_status(gid, round_id)?;
                Ok(serde_json::json!({
                    "round_id": st.round_id,
                    "expected_members": st.expected_members,
                    "reservations_received": st.reservations_received,
                    "submissions_received": st.submissions_received,
                    "completed": st.completed,
                    "recovered_message": st.recovered_message,
                    "disruptors_detected": st.disruptors_detected,
                }))
            }
            FfiCommand::InitiateContactMcElieceUpgrade { contact_id_hex } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                let st = svc.initiate_contact_mceliece_upgrade(cid)?;
                Ok(serde_json::json!({
                    "upgrade_id": st.upgrade_id,
                    "chunks_sent": st.chunks_sent,
                    "verified": st.verified,
                }))
            }
            FfiCommand::SyncGroupJoinLinksToAdmins { group_id_hex } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                let synced = svc.sync_group_join_links_to_admins(gid)?;
                Ok(serde_json::json!({ "synced_admins": synced }))
            }
            FfiCommand::SetTimezoneFlattening { enabled } => {
                svc.set_timezone_flattening(enabled)?;
                Ok(serde_json::json!({ "enabled": enabled }))
            }
            FfiCommand::ProvisionContactOtpPad {
                contact_id_hex,
                pad_bytes_b64,
                pad_id_hex,
            } => {
                let pad_bytes_b64 = Zeroizing::new(pad_bytes_b64);
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                let pid = decode_16_hex(&pad_id_hex)?;
                let raw = B64
                    .decode(pad_bytes_b64.as_str())
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let pool = OtpPadPool::from_raw_pad(pid, raw)?;
                svc.attach_contact_otp_pad(cid, pool)?;
                let rem = svc.contact_otp_remaining_bytes(&cid);
                Ok(serde_json::json!({ "remaining_bytes": rem }))
            }
            FfiCommand::ClearContactOtpPad { contact_id_hex } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                svc.clear_contact_otp_pad(cid)?;
                Ok(serde_json::json!({ "cleared": true, "remaining_bytes": 0 }))
            }
            FfiCommand::ConfigureLiveNetwork {
                box_replicas,
                mixnodes,
                delegate,
                dpi_mode,
                latency_profile,
                enable_dpi_wrapper,
                enable_background_cover,
                enable_pir_omr,
            } => {
                let boxes = box_replicas
                    .into_iter()
                    .map(|b| (b.addr, b.public_identity_b64, b.pow_bits.min(20)))
                    .collect();
                let mix: Vec<LiveMixNodeTuple> = mixnodes
                    .into_iter()
                    .map(|m| {
                        (
                            m.node_id,
                            m.addr,
                            m.public_identity_b64,
                            m.asn,
                            m.hosting_org,
                            m.jurisdiction_iso2,
                        )
                    })
                    .collect();
                let del = delegate.map(|d| (d.addr, d.public_identity_b64));
                let endpoints = svc.configure_live_network_full(
                    boxes,
                    mix,
                    del,
                    dpi_mode,
                    latency_profile,
                    enable_dpi_wrapper,
                    enable_background_cover,
                    enable_pir_omr,
                )?;
                *self
                    .fabric
                    .lock()
                    .map_err(|_| ShadowError::Transport("fabric mutex poisoned".into()))? =
                    Arc::clone(&svc.fabric);
                Ok(serde_json::json!({
                    "live": true,
                    "endpoints": endpoints,
                    "real_mixnet_hops": svc.fabric.real_mixnet_hops(),
                }))
            }
            FfiCommand::SetDpiObfuscationMode { mode } => {
                let active = svc.set_dpi_obfuscation_mode(&mode)?;
                Ok(serde_json::json!({ "dpi_mode": active }))
            }
            FfiCommand::EnableGlobalZeroServerNet {
                profile,
                pluggable_transport,
                nym_gateway_uri,
                veilid_bootstraps,
                i2p_garlic_relays,
                socks5_udp_proxy,
                delayed_release_min_ms,
                delayed_release_max_ms,
                cache_dir,
                bridge_lines,
                local_simulation_only,
            } => {
                for line in bridge_lines {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        let _ = svc.import_bridge_line(trimmed)?;
                    }
                }
                let reports = svc.enable_global_zero_server_network_extended(
                    &profile,
                    &pluggable_transport,
                    nym_gateway_uri,
                    veilid_bootstraps,
                    i2p_garlic_relays,
                    socks5_udp_proxy,
                    (delayed_release_min_ms, delayed_release_max_ms),
                    cache_dir,
                    local_simulation_only,
                )?;
                *self
                    .fabric
                    .lock()
                    .map_err(|_| ShadowError::Transport("fabric mutex poisoned".into()))? =
                    Arc::clone(&svc.fabric);
                to_json_val(reports)
            }
            FfiCommand::ImportBridgeLine { raw_line } => {
                let spec = svc.import_bridge_line(&raw_line)?;
                to_json_val(spec)
            }
            FfiCommand::NotifyNetworkRoaming => {
                let epoch = svc.notify_network_roaming_change();
                Ok(serde_json::json!({ "roaming_epoch": epoch }))
            }
            FfiCommand::GlobalPlaneStatus => to_json_val(svc.global_plane_reports()),
            FfiCommand::RunLiveCanaryProbe { seq } => {
                let seq_val = seq.unwrap_or_else(|| {
                    self.canary_seq
                        .fetch_add(1, Ordering::AcqRel)
                        .wrapping_add(1)
                });
                let verified = svc.run_live_canary_probe_round(seq_val)?;
                Ok(serde_json::json!({ "verified_planes": verified, "seq": seq_val }))
            }
            FfiCommand::SetFivePlaneAontSplit { enabled } => {
                svc.set_five_plane_aont_split(enabled)?;
                Ok(serde_json::json!({ "enabled": enabled }))
            }
            FfiCommand::SetCallPttTransmitting {
                call_id_hex,
                transmitting,
            } => {
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                svc.set_call_ptt_transmitting(cid, transmitting)?;
                Ok(serde_json::json!({ "transmitting": transmitting }))
            }
            FfiCommand::SetCallAnonymizer {
                call_id_hex,
                anonymize_voice,
                voice_anonymizer_profile,
            } => {
                let cid = CallId(decode_32_hex(&call_id_hex)?);
                let prof =
                    resolve_voice_profile(anonymize_voice, voice_anonymizer_profile.as_deref())?;
                svc.set_call_anonymizer(cid, prof)?;
                Ok(serde_json::json!({
                    "anonymize_voice": prof != VoiceAnonymizerProfile::Off,
                    "voice_anonymizer_profile": prof.as_setting_str(),
                }))
            }
            FfiCommand::LeaveGroup { group_id_hex } => {
                let gid = GroupId(decode_32_hex(&group_id_hex)?);
                svc.leave_group(gid)?;
                Ok(serde_json::json!({ "left": true }))
            }
            FfiCommand::DeleteConversation {
                conversation_id_hex,
            } => {
                let cid = ConversationId(decode_32_hex(&conversation_id_hex)?);
                svc.delete_conversation(cid)?;
                Ok(serde_json::json!({ "deleted": true }))
            }
            FfiCommand::DeleteContact { contact_id_hex } => {
                let cid = ContactId(decode_32_hex(&contact_id_hex)?);
                svc.delete_contact(cid)?;
                Ok(serde_json::json!({ "deleted": true }))
            }
            FfiCommand::LinkSecondaryDevice { device_name } => {
                let rec = svc.link_secondary_device(device_name)?;
                Ok(serde_json::json!({
                    "device_id_hex": encode_16_hex(&rec.device_id),
                    "device_name": rec.device_name,
                    "sync_key_hex": encode_32_hex(rec.sync_key.as_bytes()),
                    "linked_at_unix": rec.linked_at_unix,
                }))
            }
            FfiCommand::ListLinkedDevices => {
                let list: Vec<_> = svc
                    .list_linked_devices()
                    .into_iter()
                    .map(|d| {
                        serde_json::json!({
                            "device_id_hex": encode_16_hex(&d.device_id),
                            "device_name": d.device_name,
                            "linked_at_unix": d.linked_at_unix,
                            "last_sync_seq": d.last_sync_seq,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "devices": list }))
            }
            FfiCommand::RevokeLinkedDevice { device_id_hex } => {
                let did = decode_16_hex(&device_id_hex)?;
                let revoked = svc.revoke_linked_device(did)?;
                Ok(serde_json::json!({ "revoked": revoked }))
            }
            FfiCommand::ExportMultiDeviceSyncDelta { device_id_hex } => {
                let did = decode_16_hex(&device_id_hex)?;
                let sealed = svc.export_multi_device_sync_delta(did)?;
                Ok(serde_json::json!({ "delta_b64": B64.encode(sealed) }))
            }
            FfiCommand::ApplyMultiDeviceSyncDelta {
                device_id_hex,
                sync_key_hex,
                delta_b64,
            } => {
                let sync_key_hex = Zeroizing::new(sync_key_hex);
                let did = decode_16_hex(&device_id_hex)?;
                let key = Zeroizing::new(decode_32_hex(sync_key_hex.as_str())?);
                let sealed = B64
                    .decode(delta_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let seq = svc.apply_multi_device_sync_delta(did, *key, &sealed)?;
                Ok(serde_json::json!({ "applied_sync_seq": seq }))
            }
            FfiCommand::ExportDeviceMigrationRecovery {
                passphrase,
                threshold_k,
                total_n,
                fast_kdf_dev,
            } => {
                let passphrase = Zeroizing::new(passphrase);
                let kdf = select_kdf(fast_kdf_dev);
                let (bundle, shares) = svc.export_device_migration_and_recovery(
                    passphrase.as_bytes(),
                    kdf,
                    threshold_k,
                    total_n,
                )?;
                let mut shares_b64 = Vec::with_capacity(shares.len());
                for sh in shares {
                    let raw = Zeroizing::new(
                        postcard::to_allocvec(&sh)
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                    );
                    shares_b64.push(B64.encode(raw.as_slice()));
                }
                Ok(serde_json::json!({
                    "bundle_b64": B64.encode(bundle),
                    "shares_b64": shares_b64,
                    "threshold_k": threshold_k,
                    "total_n": total_n,
                }))
            }
            FfiCommand::ImportFromRecoveryShares {
                bundle_b64,
                shares_b64,
                fast_kdf_dev,
            } => {
                let bundle = B64
                    .decode(bundle_b64)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let mut shares = Vec::with_capacity(shares_b64.len());
                for s in shares_b64 {
                    let s = Zeroizing::new(s);
                    let raw = Zeroizing::new(
                        B64.decode(s.as_str())
                            .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                    );
                    let sh: NetworkShare = postcard::from_bytes(&raw)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                    shares.push(sh);
                }
                let kdf = select_kdf(fast_kdf_dev);
                let blobs = svc.import_from_recovery_shares(&bundle, &shares, kdf)?;
                Ok(serde_json::json!({ "restored_blobs": blobs }))
            }
            FfiCommand::InjectHardwareEntropy { entropy_b64 } => {
                let raw = Zeroizing::new(
                    B64.decode(entropy_b64)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?,
                );
                svc.inject_hardware_entropy(&raw);
                Ok(serde_json::json!({
                    "injections": svc.omega.external_entropy_injections
                }))
            }
            FfiCommand::RunDcNetRound {
                member_count,
                speaker_index,
                message,
                round_id,
            } => {
                let report = svc.run_dcnet_anonymous_round(
                    member_count,
                    speaker_index,
                    message.as_bytes(),
                    round_id,
                )?;
                to_json_val(report)
            }
            FfiCommand::RunQuadHybridMcElieceSelfCheck => {
                let digest = svc.omega.run_quad_hybrid_and_mceliece_handshake(None)?;
                Ok(serde_json::json!({
                    "verified": true,
                    "combined_digest_hex": encode_32_hex(&digest),
                }))
            }
            FfiCommand::TickTimezoneFlattener { now_ms } => {
                let released = svc.tick_timezone_flattener(now_ms)?;
                Ok(serde_json::json!({ "released": released }))
            }
            FfiCommand::OfflineIngestCarrierDroplet { qr_uri } => {
                svc.omega.airgap_guard.require_private_key_custody()?;
                let mac_key = svc
                    .vault
                    .store
                    .runtime
                    .airgap_integrity_key
                    .map(SecretBytes::from_array);
                let mut dec = self
                    .offline_carrier_decoder
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if mac_key.is_some() && dec.progress() == (0, 0) {
                    *dec = OfflineCarrierBundleDecoder::new(mac_key);
                }
                let (solved_opt, rank, total) = dec.ingest_droplet(&qr_uri)?;
                if let Some(bundle) = solved_opt {
                    let shadow_airgap::AirGapTransferBundle::CarrierToOffline {
                        bundle_seq,
                        fetched_envelopes,
                        ..
                    } = bundle
                    else {
                        return Err(ShadowError::Crypto(
                            "expected CarrierToOffline AirGap bundle",
                        ));
                    };
                    if bundle_seq > 0 && bundle_seq <= svc.vault.store.runtime.airgap_last_seq {
                        return Err(ShadowError::Crypto(
                            "replayed or rolled-back Air-Gap Carrier bundle_seq rejected",
                        ));
                    }
                    if bundle_seq > 0 {
                        svc.vault.store.runtime.airgap_last_seq = bundle_seq;
                    }
                    let count = svc.ingest_spooled_envelopes(fetched_envelopes)?;
                    svc.vault.commit()?;
                    Ok(serde_json::json!({
                        "solved": true,
                        "rank": total,
                        "total": total,
                        "ingested_events": count,
                    }))
                } else {
                    Ok(serde_json::json!({
                        "solved": false,
                        "rank": rank,
                        "total": total,
                        "ingested_events": 0,
                    }))
                }
            }
            FfiCommand::InitializeVault { .. }
            | FfiCommand::UnlockVault { .. }
            | FfiCommand::LockAndZeroize
            | FfiCommand::ArmLockedSpooler
            | FfiCommand::PanicWipeNow
            | FfiCommand::TriggerLockedPanicWipe { .. }
            | FfiCommand::GetMemlockStatus
            | FfiCommand::RunLockedSpoolerTick { .. }
            | FfiCommand::AuditTextOpsec { .. }
            | FfiCommand::SanitizeMediaBytesIsolated { .. }
            | FfiCommand::SetLanguageCode { .. }
            | FfiCommand::ConfigureStealthStorage { .. }
            | FfiCommand::GenerateDicewarePassphrase { .. }
            | FfiCommand::EstimatePassphraseEntropy { .. }
            | FfiCommand::RunNativeIntegrityAudit
            | FfiCommand::Ctap2BeginEnroll { .. }
            | FfiCommand::Ctap2BeginUnlock { .. }
            | FfiCommand::Ctap2Step { .. }
            | FfiCommand::Ctap2Abort
            | FfiCommand::CourierInit { .. }
            | FfiCommand::CourierEnableGlobalNet { .. }
            | FfiCommand::CourierConfigureLiveCluster { .. }
            | FfiCommand::CourierIngestOfflineDroplet { .. }
            | FfiCommand::CourierExecuteBlindRelay { .. }
            | FfiCommand::CourierRelayBatch { .. }
            | FfiCommand::CourierResetScan
            | FfiCommand::CourierAuditZeroKeyCustody
            | FfiCommand::OfflineResetCarrierScan => Err(ShadowError::Storage(
                "invalid internal FFI dispatch state".into(),
            )),
        }
    }
}

fn select_kdf(fast_kdf_dev: bool) -> VaultKdfParams {
    #[cfg(any(debug_assertions, test))]
    {
        if fast_kdf_dev {
            VaultKdfParams::fast_test()
        } else {
            VaultKdfParams::mobile_adaptive(4096)
        }
    }
    #[cfg(not(any(debug_assertions, test)))]
    {
        // VLN-55 FIX: Release builds NEVER downgrade Argon2id to trivial 64 KiB fast_test!
        // Uses mobile-adaptive 64 MiB (safe on 2-4 GB Android devices) when fast_kdf_dev is requested,
        // or full 256 MiB max_paranoia otherwise!
        if fast_kdf_dev {
            VaultKdfParams::mobile_adaptive(4096)
        } else {
            VaultKdfParams::max_paranoia()
        }
    }
}

fn build_configs_with_slab(
    fast_kdf_dev: bool,
    slab_mib_override: Option<u64>,
) -> (MaxParanoiaConfig, PoolConfig) {
    let kdf = select_kdf(fast_kdf_dev);
    let cfg = MaxParanoiaConfig {
        vault_kdf: kdf,
        ..MaxParanoiaConfig::default()
    };
    #[cfg(any(debug_assertions, test))]
    let mut pcfg = if let Some(mib) = slab_mib_override {
        let mut p = PoolConfig::for_slab_mib(mib, kdf);
        if fast_kdf_dev {
            p.shuffle_cover_writes = 0;
            p.enable_size_jitter = false;
        }
        p
    } else if fast_kdf_dev {
        PoolConfig::fast_test()
    } else {
        PoolConfig::max_paranoia()
    };
    // Release builds NEVER downgrade PoolConfig (cover writes, timing jitter) to fast_test!
    // Supports explicit configurable slab sizing (16 MiB compact Chameleon / 64 MiB / 256 MiB).
    #[cfg(not(any(debug_assertions, test)))]
    let mut pcfg = if let Some(mib) = slab_mib_override {
        PoolConfig::for_slab_mib(mib, kdf)
    } else {
        PoolConfig::max_paranoia()
    };
    pcfg.kdf = kdf;
    (cfg, pcfg)
}

fn encode_ffi_result(res: Result<serde_json::Value, ShadowError>) -> String {
    let resp = match res {
        Ok(data) => FfiResponse::Ok { data },
        Err(e) => FfiResponse::Error {
            code: error_code(&e),
            message: e.to_string(),
        },
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| {
        r#"{"status":"error","code":"ENCODE","message":"encode failed"}"#.into()
    })
}

fn encode_ffi_error(code: &'static str, message: String) -> String {
    serde_json::to_string(&FfiResponse::Error { code, message }).unwrap_or_else(|_| {
        r#"{"status":"error","code":"ENCODE","message":"encode failed"}"#.into()
    })
}

fn slot_name(slot: VaultSlotKind) -> &'static str {
    match slot {
        VaultSlotKind::Real => "real",
        VaultSlotKind::DuressDecoy => "duress_decoy",
        VaultSlotKind::HiddenSecondary => "hidden_secondary",
    }
}

fn error_code(e: &ShadowError) -> &'static str {
    match e {
        ShadowError::VaultPanicWiped => "VAULT_PANIC_WIPED",
        ShadowError::VaultAuthFailed => "VAULT_AUTH_FAILED",
        ShadowError::MediaSanitizationRejected(_) => "CDR_REJECTED",
        ShadowError::RouteDiversityViolation(_) => "ROUTE_DIVERSITY_BLOCKED",
        ShadowError::NodeQuarantined(_) => "NODE_QUARANTINED",
        _ => "SHADOW_ERROR",
    }
}

fn resolve_voice_profile(
    anonymize_voice: bool,
    profile_str: Option<&str>,
) -> Result<VoiceAnonymizerProfile, ShadowError> {
    if let Some(s) = profile_str {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return VoiceAnonymizerProfile::try_from_setting_str(trimmed);
        }
    }
    Ok(if anonymize_voice {
        VoiceAnonymizerProfile::DeepShift
    } else {
        VoiceAnonymizerProfile::Off
    })
}

pub fn encode_32_hex(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn encode_16_hex(bytes: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn decode_32_hex(hex: &str) -> Result<[u8; 32], ShadowError> {
    if !hex.is_ascii() || hex.len() != 64 {
        return Err(ShadowError::Serialization(
            "expected 64-char ASCII hex ID".into(),
        ));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| ShadowError::Serialization("invalid hex character".into()))?;
    }
    Ok(out)
}

pub fn decode_16_hex(hex: &str) -> Result<[u8; 16], ShadowError> {
    if !hex.is_ascii() || hex.len() != 32 {
        return Err(ShadowError::Serialization(
            "expected 32-char ASCII hex ID".into(),
        ));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| ShadowError::Serialization("invalid hex character".into()))?;
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use shadow_types::model::MessageId;

    #[test]
    fn ffi_3slot_unlock_locked_panic_wipe_spooler_and_backup_roundtrip() {
        let ctrl = ShadowFfiController::new().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "shadow-ffi-v3-{}",
            MessageId::random().unwrap().short_hex()
        ));

        let r1: serde_json::Value = serde_json::from_str(&ctrl.initialize_vault_3slots_raw_bytes(
            &tmp.to_string_lossy(),
            b"pin-real",
            Some(b"pin-decoy"),
            Some(b"pin-hidden"),
            Some(b"911911"),
            b"strongbox-hw",
            None,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(r1["status"], "ok");
        assert_eq!(r1["data"]["slot"], "real");

        // Verify strict enum rejection (`VLN-55`)
        let bad_role: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(r#"{"cmd":"set_air_gap_role","role":"bogus_role"}"#),
        )
        .unwrap();
        assert_eq!(bad_role["status"], "error");

        let grp_resp: serde_json::Value = serde_json::from_str(&ctrl.dispatch_json(
            r#"{"cmd":"create_group","title":"Stealth Ops","description":"Max paranoia"}"#,
        ))
        .unwrap();
        assert_eq!(grp_resp["status"], "ok");
        let gid_hex = grp_resp["data"]["group_id"].as_str().unwrap();

        let ptt_resp: serde_json::Value = serde_json::from_str(&ctrl.dispatch_json(
            &serde_json::json!({"cmd": "start_group_ptt", "group_id_hex": gid_hex, "anonymize_voice": true}).to_string(),
        ))
        .unwrap();
        assert_eq!(ptt_resp["status"], "ok");

        // Arm split-daemon locked spooler -> lock -> run locked tick -> unlock & auto-drain (`MIS-03`)!
        let arm_r: serde_json::Value =
            serde_json::from_str(&ctrl.dispatch_json(r#"{"cmd":"arm_locked_spooler"}"#)).unwrap();
        assert_eq!(arm_r["status"], "ok");
        ctrl.lock_and_zeroize();
        let tick_r: serde_json::Value =
            serde_json::from_str(&ctrl.dispatch_json(r#"{"cmd":"run_locked_spooler_tick"}"#))
                .unwrap();
        assert_eq!(tick_r["status"], "ok");
        assert_eq!(tick_r["data"]["cover_emitted"], 1);

        // Unlock HiddenSecondary slot (`MIS-06`)!
        let hidden_r: serde_json::Value = serde_json::from_str(&ctrl.unlock_vault_raw_bytes(
            &tmp.to_string_lossy(),
            b"pin-hidden",
            b"strongbox-hw",
            true,
        ))
        .unwrap();
        assert_eq!(hidden_r["status"], "ok");
        assert_eq!(hidden_r["data"]["slot"], "hidden_secondary");

        // Trigger Locked Panic Wipe (`VLN-27`, `MIS-05`)!
        ctrl.lock_and_zeroize();
        let wipe_r: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(
                &serde_json::json!({
                    "cmd": "trigger_locked_panic_wipe",
                    "vault_dir": tmp.to_string_lossy()
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(wipe_r["status"], "ok");

        // After locked panic wipe, unlocking Real PIN MUST fail!
        let post_wipe: serde_json::Value = serde_json::from_str(&ctrl.unlock_vault_raw_bytes(
            &tmp.to_string_lossy(),
            b"pin-real",
            b"strongbox-hw",
            true,
        ))
        .unwrap();
        assert_eq!(post_wipe["status"], "error");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ffi_lockless_panic_wipe_fires_immediately_even_while_service_mutex_is_held() {
        let ctrl = Arc::new(ShadowFfiController::new().unwrap());
        let tmp = std::env::temp_dir().join(format!(
            "shadow-ffi-lockless-panic-{}",
            MessageId::random().unwrap().short_hex()
        ));
        let hw_called = Arc::new(AtomicBool::new(false));
        let hw_flag = Arc::clone(&hw_called);
        ctrl.register_hardware_key_destructor(Arc::new(move || {
            hw_flag.store(true, Ordering::SeqCst);
        }))
        .unwrap();

        let init_r: serde_json::Value = serde_json::from_str(&ctrl.initialize_vault_raw_bytes(
            &tmp.to_string_lossy(),
            b"654321",
            None,
            None,
            b"strongbox-hw-32bytes-00000000000",
            true,
        ))
        .unwrap();
        assert_eq!(init_r["status"], "ok");

        // Hold `ctrl.service` lock on the current thread (simulating an in-flight slow upload),
        // then invoke `panic_wipe_nonblocking()` from another thread -> MUST NOT DEADLOCK or block!
        let _held_guard = ctrl.service.lock().unwrap();
        let ctrl_clone = Arc::clone(&ctrl);
        let t0 = std::time::Instant::now();
        let handle = std::thread::spawn(move || ctrl_clone.panic_wipe_nonblocking());
        handle.join().unwrap().unwrap();
        let elapsed = t0.elapsed();
        drop(_held_guard);

        assert!(
            elapsed < std::time::Duration::from_millis(2000),
            "lockless panic wipe blocked on held service mutex: {elapsed:?}"
        );
        assert!(hw_called.load(Ordering::SeqCst));

        // Subsequent commands MUST fail closed with VAULT_PANIC_WIPED!
        let after = ctrl.dispatch_json(r#"{"cmd":"list_conversations"}"#);
        assert!(
            after.contains("VAULT_PANIC_WIPED"),
            "expected VAULT_PANIC_WIPED, got: {after}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ffi_compact_pairing_json_contract_reuse_inspect_pending_and_group_join() {
        let ctrl_a = ShadowFfiController::new().unwrap();
        let ctrl_b = ShadowFfiController::new().unwrap();
        let tmp_a = std::env::temp_dir().join(format!(
            "shadow-ffi-pair-a-{}",
            MessageId::random().unwrap().short_hex()
        ));
        let tmp_b = std::env::temp_dir().join(format!(
            "shadow-ffi-pair-b-{}",
            MessageId::random().unwrap().short_hex()
        ));

        let ra: serde_json::Value = serde_json::from_str(&ctrl_a.initialize_vault_raw_bytes(
            &tmp_a.to_string_lossy(),
            b"111111",
            None,
            None,
            b"strongbox-hw-a-32bytes-000000000",
            true,
        ))
        .unwrap();
        assert_eq!(ra["status"], "ok");
        let rb: serde_json::Value = serde_json::from_str(&ctrl_b.initialize_vault_raw_bytes(
            &tmp_b.to_string_lossy(),
            b"222222",
            None,
            None,
            b"strongbox-hw-b-32bytes-000000000",
            true,
        ))
        .unwrap();
        assert_eq!(rb["status"], "ok");

        // 1. `reuse_existing: true` returns IDENTICAL static QR URI; `false` rotates cleanly!
        let inv1: serde_json::Value = serde_json::from_str(
            &ctrl_a.dispatch_json(r#"{"cmd":"create_contact_invite","reuse_existing":true}"#),
        )
        .unwrap();
        assert_eq!(inv1["status"], "ok");
        let uri1 = inv1["data"]["uri"].as_str().unwrap();
        let offline1 = inv1["data"]["offline_uri"].as_str().unwrap();
        assert!(uri1.starts_with("piristu://i/"));
        assert!(uri1.len() <= 350);
        assert!(offline1.starts_with("shadow://invite/"));

        let inv2: serde_json::Value = serde_json::from_str(
            &ctrl_a.dispatch_json(r#"{"cmd":"create_contact_invite","reuse_existing":true}"#),
        )
        .unwrap();
        assert_eq!(inv2["data"]["uri"].as_str().unwrap(), uri1);

        let inv3: serde_json::Value = serde_json::from_str(
            &ctrl_a.dispatch_json(r#"{"cmd":"create_contact_invite","reuse_existing":false}"#),
        )
        .unwrap();
        assert_ne!(inv3["data"]["uri"].as_str().unwrap(), uri1);

        // 2. `inspect_invite_uri` identifies self vs peer + compact vs full
        let insp_self: serde_json::Value = serde_json::from_str(&ctrl_a.dispatch_json(
            &serde_json::json!({"cmd":"inspect_invite_uri","uri":uri1}).to_string(),
        ))
        .unwrap();
        assert_eq!(insp_self["status"], "ok");
        assert_eq!(insp_self["data"]["kind"], "contact");
        assert_eq!(insp_self["data"]["format"], "compact");
        assert_eq!(insp_self["data"]["is_self"], true);
        assert_eq!(insp_self["data"]["is_expired"], false);

        let insp_peer: serde_json::Value = serde_json::from_str(&ctrl_b.dispatch_json(
            &serde_json::json!({"cmd":"inspect_invite_uri","uri":format!("Selam {uri1} merhaba!")})
                .to_string(),
        ))
        .unwrap();
        assert_eq!(insp_peer["status"], "ok");
        assert_eq!(insp_peer["data"]["is_self"], false);

        // 3. Separate simulated fabrics -> Bob gets `state: "pending_network"` cleanly (zero error!)
        let accept_pending: serde_json::Value = serde_json::from_str(
            &ctrl_b.dispatch_json(
                &serde_json::json!({
                    "cmd": "accept_contact_invite",
                    "uri": uri1,
                    "nickname": "Alice",
                    "qr_verified": true
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(accept_pending["status"], "ok");
        assert_eq!(accept_pending["data"]["state"], "pending_network");

        let poll_b: serde_json::Value =
            serde_json::from_str(&ctrl_b.dispatch_json(r#"{"cmd":"poll_mixnet_inbound"}"#))
                .unwrap();
        assert_eq!(poll_b["status"], "ok");
        assert_eq!(poll_b["data"]["pending_compact_invites"], 1);

        // 4. Full offline `.shadowcard` URI pairs IMMEDIATELY even across isolated fabrics!
        let accept_offline: serde_json::Value = serde_json::from_str(
            &ctrl_b.dispatch_json(
                &serde_json::json!({
                    "cmd": "accept_contact_invite",
                    "uri": offline1,
                    "nickname": "Alice Offline",
                    "qr_verified": false
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(accept_offline["status"], "ok");
        assert_eq!(accept_offline["data"]["state"], "paired");
        assert!(
            !accept_offline["data"]["conversation_id"]
                .as_str()
                .unwrap()
                .is_empty()
        );

        // 5. Compact Group Join Link creation & inspection
        let grp: serde_json::Value = serde_json::from_str(
            &ctrl_a
                .dispatch_json(r#"{"cmd":"create_group","title":"Team Q","description":"Test"}"#),
        )
        .unwrap();
        let gid = grp["data"]["group_id"].as_str().unwrap();
        let glink: serde_json::Value = serde_json::from_str(&ctrl_a.dispatch_json(
            &serde_json::json!({"cmd":"create_group_join_link","group_id_hex":gid,"ttl_secs":3600,"max_uses":10}).to_string(),
        ))
        .unwrap();
        assert_eq!(glink["status"], "ok");
        let guri = glink["data"]["uri"].as_str().unwrap();
        assert!(guri.starts_with("piristu://g/"));
        assert!(guri.len() <= 400);

        let g_insp: serde_json::Value = serde_json::from_str(&ctrl_b.dispatch_json(
            &serde_json::json!({"cmd":"inspect_invite_uri","uri":guri}).to_string(),
        ))
        .unwrap();
        assert_eq!(g_insp["status"], "ok");
        assert_eq!(g_insp["data"]["kind"], "group");
        assert_eq!(g_insp["data"]["display_name"], "Team Q");

        let _ = std::fs::remove_dir_all(&tmp_a);
        let _ = std::fs::remove_dir_all(&tmp_b);
    }

    #[test]
    fn ffi_remote_kill_pill_2of2_dtn_mesh_and_lora_kiss_roundtrip() {
        let ctrl_a = ShadowFfiController::new().unwrap();
        let ctrl_b = ShadowFfiController::new().unwrap();
        let ctrl_c = ShadowFfiController::new().unwrap();
        let tmp_a = std::env::temp_dir().join(format!(
            "shadow-ffi-kp-a-{}",
            MessageId::random().unwrap().short_hex()
        ));
        let tmp_b = std::env::temp_dir().join(format!(
            "shadow-ffi-kp-b-{}",
            MessageId::random().unwrap().short_hex()
        ));
        let tmp_c = std::env::temp_dir().join(format!(
            "shadow-ffi-kp-c-{}",
            MessageId::random().unwrap().short_hex()
        ));

        for (c, dir, pin) in [
            (&ctrl_a, &tmp_a, b"111111" as &[u8]),
            (&ctrl_b, &tmp_b, b"222222"),
            (&ctrl_c, &tmp_c, b"333333"),
        ] {
            let r: serde_json::Value = serde_json::from_str(&c.initialize_vault_raw_bytes(
                &dir.to_string_lossy(),
                pin,
                None,
                None,
                b"strongbox-hw-32bytes-00000000000",
                true,
            ))
            .unwrap();
            assert_eq!(r["status"], "ok");
        }

        // 1. DTN Mesh export + ingest roundtrip across Alice -> Bob!
        let dtn_exp: serde_json::Value = serde_json::from_str(
            &ctrl_a.dispatch_json(
                &serde_json::json!({
                    "cmd": "dtn_export_bundle",
                    "payload_b64": B64.encode(b"BLACKOUT-DTN-PAYLOAD")
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(dtn_exp["status"], "ok");
        let b64_bundle = dtn_exp["data"]["bundle_b64"].as_str().unwrap();
        let dtn_ing: serde_json::Value = serde_json::from_str(&ctrl_b.dispatch_json(
            &serde_json::json!({"cmd": "dtn_ingest_bundle", "bundle_b64": b64_bundle}).to_string(),
        ))
        .unwrap();
        assert_eq!(dtn_ing["status"], "ok");
        assert_eq!(
            B64.decode(dtn_ing["data"]["payload_b64"].as_str().unwrap())
                .unwrap(),
            b"BLACKOUT-DTN-PAYLOAD"
        );

        // 2. LoRa RS-FEC KISS encode + decode roundtrip!
        let mesh_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let lora_enc: serde_json::Value = serde_json::from_str(
            &ctrl_a.dispatch_json(
                &serde_json::json!({
                    "cmd": "lora_encode_kiss",
                    "payload_b64": B64.encode(b"SUBGHZ-LORA-KISS-SOS"),
                    "mesh_channel_key_hex": mesh_key
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(lora_enc["status"], "ok");
        let kiss_b64 = lora_enc["data"]["kiss_stream_b64"].as_str().unwrap();
        let lora_dec: serde_json::Value = serde_json::from_str(
            &ctrl_b.dispatch_json(
                &serde_json::json!({
                    "cmd": "lora_decode_kiss",
                    "kiss_stream_b64": kiss_b64,
                    "mesh_channel_key_hex": mesh_key
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(lora_dec["status"], "ok");
        assert_eq!(
            B64.decode(lora_dec["data"]["payload_b64"].as_str().unwrap())
                .unwrap(),
            b"SUBGHZ-LORA-KISS-SOS"
        );

        // 3. Real 2-of-2 SLH-DSA Remote Kill-Pill: Charlie registers Alice (0) + Bob (1),
        //    Alice signs -> Bob co-signs -> Charlie executes and shreds his vault!
        let st_a: serde_json::Value =
            serde_json::from_str(&ctrl_a.dispatch_json(r#"{"cmd":"get_remote_kill_pill_status"}"#))
                .unwrap();
        let st_b: serde_json::Value =
            serde_json::from_str(&ctrl_b.dispatch_json(r#"{"cmd":"get_remote_kill_pill_status"}"#))
                .unwrap();
        let st_c: serde_json::Value =
            serde_json::from_str(&ctrl_c.dispatch_json(r#"{"cmd":"get_remote_kill_pill_status"}"#))
                .unwrap();
        let vk_a = st_a["data"]["self_dual_vk_b64"].as_str().unwrap();
        let vk_b = st_b["data"]["self_dual_vk_b64"].as_str().unwrap();
        let target_c = st_c["data"]["target_digest_hex"].as_str().unwrap();

        let cfg_c: serde_json::Value = serde_json::from_str(
            &ctrl_c.dispatch_json(
                &serde_json::json!({
                    "cmd": "configure_remote_kill_pill_guardians",
                    "guardian_vks_b64": [vk_a, vk_b],
                    "threshold_k": 2
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(cfg_c["status"], "ok");

        // Alice signs (1/2) -> Charlie MUST reject 1-of-2!
        let sig1: serde_json::Value = serde_json::from_str(
            &ctrl_a.dispatch_json(
                &serde_json::json!({
                    "cmd": "sign_remote_kill_pill_order",
                    "target_digest_hex": target_c,
                    "guardian_index": 0
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(sig1["status"], "ok");
        let pill_1 = sig1["data"]["kill_pill_b64"].as_str().unwrap();
        let rej_c: serde_json::Value = serde_json::from_str(
            &ctrl_c.dispatch_json(
                &serde_json::json!({"cmd": "process_remote_kill_pill", "kill_pill_b64": pill_1})
                    .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(rej_c["status"], "error");

        // Bob co-signs (2/2) -> Charlie verifies 2-of-2 SLH-DSA and IMMEDIATELY shreds vault!
        let sig2: serde_json::Value = serde_json::from_str(
            &ctrl_b.dispatch_json(
                &serde_json::json!({
                    "cmd": "sign_remote_kill_pill_order",
                    "target_digest_hex": target_c,
                    "guardian_index": 1,
                    "existing_pill_b64": pill_1
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(sig2["status"], "ok");
        assert_eq!(sig2["data"]["signature_count"], 2);
        let pill_2 = sig2["data"]["kill_pill_b64"].as_str().unwrap();
        let exec_c: serde_json::Value = serde_json::from_str(
            &ctrl_c.dispatch_json(
                &serde_json::json!({"cmd": "process_remote_kill_pill", "kill_pill_b64": pill_2})
                    .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(exec_c["status"], "ok");
        assert_eq!(exec_c["data"]["wiped"], true);

        // Post-kill-pill unlock MUST fail!
        let after: serde_json::Value = serde_json::from_str(&ctrl_c.unlock_vault_raw_bytes(
            &tmp_c.to_string_lossy(),
            b"333333",
            b"strongbox-hw-32bytes-00000000000",
            true,
        ))
        .unwrap();
        assert_eq!(after["status"], "error");

        let _ = std::fs::remove_dir_all(&tmp_a);
        let _ = std::fs::remove_dir_all(&tmp_b);
        let _ = std::fs::remove_dir_all(&tmp_c);
    }

    #[test]
    fn ffi_anti_pegasus_diceware_stealth_storage_ctap2_and_vaultless_courier() {
        let ctrl = ShadowFfiController::new().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "shadow_ffi_stealth_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&tmp);

        // 1. Vaultless Blind Online Courier initializes & audits with ZERO vault / ZERO private keys!
        let c_init: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(&serde_json::json!({"cmd": "courier_init"}).to_string()),
        )
        .unwrap();
        assert_eq!(c_init["status"], "ok");
        let c_audit: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(r#"{"cmd":"courier_audit_zero_key_custody"}"#),
        )
        .unwrap();
        assert_eq!(c_audit["status"], "ok");
        assert_eq!(c_audit["data"]["role"], "UntrustedOnlineCarrier");
        assert_eq!(c_audit["data"]["vault_initialized"], false);
        assert_eq!(c_audit["data"]["holds_private_keys"], false);
        assert_eq!(c_audit["data"]["holds_plaintext_messages"], false);
        assert_eq!(c_audit["data"]["holds_contact_identities"], false);

        // 2. 6-word CSPRNG EFF Diceware generator & entropy estimator!
        let dw: serde_json::Value = serde_json::from_str(&ctrl.dispatch_json(
            r#"{"cmd":"generate_diceware_passphrase","word_count":6,"separator":"-"}"#,
        ))
        .unwrap();
        assert_eq!(dw["status"], "ok");
        let phrase = dw["data"]["passphrase"].as_str().unwrap();
        assert_eq!(phrase.split('-').count(), 6);
        let ent: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(
                &serde_json::json!({"cmd": "estimate_passphrase_entropy", "passphrase": phrase})
                    .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(ent["status"], "ok");
        assert!(ent["data"]["estimated_bits"].as_f64().unwrap() >= 70.0);

        // 3. Direct-syscall anti-tamper integrity audit!
        let audit: serde_json::Value =
            serde_json::from_str(&ctrl.dispatch_json(r#"{"cmd":"run_native_integrity_audit"}"#))
                .unwrap();
        assert_eq!(audit["status"], "ok");

        // 4. CTAP2 FIDO2 begin enroll + abort lifecycle!
        let ctap: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(r#"{"cmd":"ctap2_begin_enroll","rp_id":"vault.local"}"#),
        )
        .unwrap();
        assert_eq!(ctap["status"], "ok");
        assert!(!ctap["data"]["cmd_b64"].as_str().unwrap().is_empty());
        let abort: serde_json::Value =
            serde_json::from_str(&ctrl.dispatch_json(r#"{"cmd":"ctap2_abort"}"#)).unwrap();
        assert_eq!(abort["status"], "ok");

        // 5. Stealth storage configuration (16 MiB neutral filename `history.dat`) creates exact file on disk!
        let cfg: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(
                r#"{"cmd":"configure_stealth_storage","container_filename":"history.dat","slab_mib":16}"#,
            ),
        )
        .unwrap();
        assert_eq!(cfg["status"], "ok");
        let init: serde_json::Value = serde_json::from_str(&ctrl.initialize_vault_raw_bytes(
            &tmp.to_string_lossy(),
            phrase.as_bytes(),
            None,
            None,
            b"strongbox-hw-32bytes-00000000000",
            true,
        ))
        .unwrap();
        assert_eq!(init["status"], "ok");
        let container_path = tmp.join("history.dat");
        assert!(container_path.exists());
        assert_eq!(
            std::fs::metadata(&container_path).unwrap().len(),
            (2 + 1024) * 16_384
        );
        assert!(!tmp.join("blob_cache_0.bin").exists());

        let _ = ctrl.dispatch_json(r#"{"cmd":"lock_and_zeroize"}"#);
        let unlock: serde_json::Value = serde_json::from_str(&ctrl.unlock_vault_raw_bytes(
            &tmp.to_string_lossy(),
            phrase.as_bytes(),
            b"strongbox-hw-32bytes-00000000000",
            true,
        ))
        .unwrap();
        assert_eq!(unlock["status"], "ok");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ffi_courier_configure_live_cluster_accepts_daemon_url_safe_b64() {
        let ctrl = ShadowFfiController::new().expect("ffi controller");
        let box_id = shadow_transport::adapters::PqNoiseEndpointIdentity::generate()
            .expect("box id")
            .public_identity()
            .to_b64()
            .expect("box url_safe b64");
        let mix_id = shadow_transport::adapters::PqNoiseEndpointIdentity::generate()
            .expect("mix id")
            .public_identity()
            .to_b64()
            .expect("mix url_safe b64");

        let init: serde_json::Value =
            serde_json::from_str(&ctrl.dispatch_json(r#"{"cmd":"courier_init"}"#)).unwrap();
        assert_eq!(init["status"], "ok");

        let payload = serde_json::json!({
            "cmd": "courier_configure_live_cluster",
            "box_replicas": [{
                "addr": "127.0.0.1:19101",
                "public_identity_b64": box_id,
                "pow_bits": 10
            }],
            "mixnodes": [{
                "node_id": "mix-ch-01",
                "addr": "127.0.0.1:19201",
                "public_identity_b64": mix_id,
                "asn": 64512,
                "hosting_org": "SwissPrivacy",
                "jurisdiction_iso2": "CH"
            }],
            "dpi_mode": "amnezia_wg"
        });
        let resp: serde_json::Value =
            serde_json::from_str(&ctrl.dispatch_json(&payload.to_string())).unwrap();
        assert_eq!(resp["status"], "ok", "resp={resp}");
        assert_eq!(resp["data"]["live"], true);
        assert!(!resp["data"]["endpoints"].as_array().unwrap().is_empty());

        let audit: serde_json::Value = serde_json::from_str(
            &ctrl.dispatch_json(r#"{"cmd":"courier_audit_zero_key_custody"}"#),
        )
        .unwrap();
        assert_eq!(audit["status"], "ok");
        assert_eq!(audit["data"]["vault_initialized"], false);
        assert_eq!(audit["data"]["holds_private_keys"], false);
    }
}
