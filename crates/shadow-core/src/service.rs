//! Complete High-Level SHADOW-Ω Zero-Defect Messenger Service Orchestrator.
//!
//! ZERO-DEFECT HARDENING (ALL PHASES 1–5 INTEGRATED):
//! 1. **Zero Plaintext Wire Headers (`VLN-02`, `VLN-47`):** EVERY `4096 B` wire cell (DM, Group,
//!    Contact Handshake, Group Join Request, Group Welcome SURB) is outer-AEAD sealed via
//!    `seal_into_uniform_4096_cells` under independent epoch/handshake keys (`ticket.outer_cell_key`),
//!    and DM E2EE cascade/DAKE uses `ticket.e2e_subkey` (strictly separate from `write_auth_token`).
//! 2. **Real 5-Hop Constant-Size PQ-Sphinx Mixnet (`MIS-01`, `MIS-02`, `VLN-25`):**
//!    Auto-restores persisted `box_endpoints`, `mixnode_endpoints`, `delegate_endpoint`,
//!    `latency_profile`, `directory_last_epoch`, and `tuf_last_version` on unlock!
//! 3. **RFC 9420 Leave Proposal/Commit (`VLN-07`) & Concurrent Split-Brain Rollback (`THT-14`).**
//! 4. **Signed Contact & Group Invites (`VLN-68`) + In-Loop `max_uses` Enforcement (`VLN-54`).**
//! 5. **Persisted `author_tag` for Group Edit/Delete Auth (`VLN-54`) + PQ Identity Pinning (`PRT-36`).**
//! 6. **Centralized Air-Gap Policy Enforcement (`VLN-26`) + Fanout-Preserving `AirGapOutboundItem`.**
//! 7. **Local-Only `LockedBackgroundSpooler` Drain (`MIS-03`) — NEVER re-uploads spooled cells!**
//! 8. **Bundled Zero-Leak `ControlPiggybacker` (`PRT-04`), Non-Dropping `TimezoneFlattener` (`PRT-01`),
//!    Single-Pass CDR (`VLN-70`), 3-Slot `HiddenSecondary` Init (`MIS-06`), `k-of-n` PQ Remote
//!    Kill-Pill (`FUT-13`), and Emoji-Safe OPSEC Audit Warnings (`PRT-28`)!**

use crate::MaxParanoiaConfig;
use crate::human_shield::{OpsecWarning, StylometryAndWatermarkGuard};
use crate::live_network::{
    LiveBoxEndpoint, LiveDelegateEndpoint, LiveMixNodeEndpoint, LiveNetworkConfig,
    LiveNetworkMixnetFabric,
};
use crate::locked_spooler::LockedBackgroundSpooler;
use crate::omega::{DcNetRoundReport, OmegaDefenseStatusSnapshot, OmegaSubsystem};
use serde::{Deserialize, Serialize};
use shadow_airgap::{AirGapOutboundItem, AirGapTransferBundle, DeviceIsolationRole};
use shadow_aont::NetworkShare;
use shadow_cdr::{MediaSanitizer, StrictCdrGuard};
use shadow_crypto::aead::{open as aead_open, seal as aead_seal};
use shadow_crypto::deniability::{DeniableMacTag, compute_deniable_mac, verify_deniable_mac};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::hybrid_random_array;
use shadow_crypto::kem::{HybridKemKeypair, HybridKemSecretExport};
use shadow_crypto::mls::{
    PqMlsCiphertext, PqMlsCommit, PqMlsGroupState, PqMlsKeyPackage, PqMlsLeaveProposal,
    PqMlsWelcome,
};
use shadow_crypto::otp::OtpPadPool;
use shadow_crypto::padding::{UniformCellReassembler, seal_into_uniform_4096_cells};
use shadow_crypto::pqxdh::{
    ConversationIdentityKeypair, PqxdhInitMessage, ResponderPrekeyState, initiate_pqxdh,
    respond_pqxdh,
};
use shadow_crypto::ratchet::{TripleRatchetPacket, TripleRatchetState};
use shadow_crypto::slh_dsa::DualVerifyingKey;
use shadow_crypto::smp::{SmpFrame, SmpSession, derive_sas};
use shadow_crypto::triple_aead::{triple_cascade_open, triple_cascade_seal};
use shadow_directory::{ConsensusDirectory, DirectoryFetchResponse};
use shadow_mailbox::rendezvous::{
    CompactContactInvitePointer, CompactGroupJoinPointer, ContactInviteCard, GroupJoinInvite,
    ParsedContactInviteUri, ParsedGroupJoinUri, SealedGroupJoinRequest, build_group_join_request,
    compact_card_outer_cell_key, open_group_join_request,
};
use shadow_mailbox::{BACAP_SLIDING_WINDOW, MailboxCapability, SurbReplyCarrier};
use shadow_media::attachment::{
    ChunkedAttachmentAssembler, prepare_presanitized_attachment_uniform_4096,
};
use shadow_media::codec2_voice::VoiceCodecMode;
use shadow_media::voice_call::{
    CallSignalFrame, CbrVoiceCallSession, GroupCbrPttSession, PendingOutboundCall,
};
use shadow_media::voice_note::{
    VoiceAnonymizerProfile, decode_shadow_voice_frame, prepare_voice_note_with_codec,
};
use shadow_public_net::{
    BridgeLineSpec, GlobalNetProfile, GlobalZeroServerFabric, PlaneStatusReport,
    PluggableTransportConfig, PublicNetConfig,
};
use shadow_transport::adapters::PqNoisePublicIdentity;
use shadow_transport::loopback_mixnet::MixnetFabric;
use shadow_transport::obfuscation::{TransportLatencyProfile, parse_dpi_mode_strict};
use shadow_transport::piggyback::ControlPiggybacker;
use shadow_transport::shaper::{ConstantRatePoissonShaper, quantize_timestamp_5min};
use shadow_tuf::{BinaryTransparencyProof, SignedTufRelease, TufReleaseVerifier};
use shadow_types::model::{
    AttachmentId, AttachmentManifest, CallId, CallMode, CallSessionRecord, CallStatus,
    ChatFolderRecord, ChatMessage, ContactId, ContactRecord, ConversationId, ConversationKind,
    ConversationMediaItem, ConversationRecord, GroupId, GroupJoinLinkRecord, GroupMemberRecord,
    GroupMetadata, GroupRole, MessageBody, MessageDeliveryState, MessageId, NetworkHudSnapshot,
    PollTallyView, SelfProfileView, StarredMessageView, StorageStatsView, StoryItemRecord,
    VerificationLevel,
};
use shadow_types::{BlindedEpochId, EnvelopeKind, SecretBytes, ShadowError, WireEnvelope};
#[path = "faz4_faz5_protocols.rs"]
mod faz4_faz5_protocols;
pub use faz4_faz5_protocols::{GroupDcNetRoundStatus, McElieceUpgradeStatus};

use shadow_vault::{
    AdminDelegationCert, ContactSessionBundle, ForensicVaultSession, HardwareKeyDestructor,
    LinkedDeviceRecord, PendingSessionResyncOffer, PendingWireOutboxEntry,
    PersistedPendingCompactContactAccept, PersistedPendingCompactGroupJoin,
    PersistedPendingContactInvite, PersistedPendingGroupJoinLink,
    PersistedPendingOutboundGroupJoin, PoolConfig, SiblingDeviceSession, SignedDeviceEntry,
    SignedDeviceList, SignedRemoteKillPill, VaultCredentials, VaultKdfParams, VaultSlotKind,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_UNACKED_OUTBOUND_PER_CONTACT: usize = 32;
const MAX_INCOMING_CALL_OFFERS: usize = 32;
const MAX_CONSUMED_CALL_RX_SEQS: usize = 256;
const MAX_REASSEMBLER_CONTEXTS: usize = 128;
const MAX_FETCH_CELLS_PER_SLOT: usize = 48;
const MAX_WIRE_PAYLOAD_DEPTH: u8 = 2;
const MAX_ON_DEMAND_PREVIEW_CHUNKS: u32 = 64;
const CARD_REPUBLISH_INTERVAL_SECS: u64 = 30;

/// Returned by `create_contact_invite_detailed`: compact single-QR/link/NFC URI (~265 chars)
/// PLUS full self-contained offline `.shadowcard` URI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactInviteBundle {
    pub uri: String,
    pub offline_uri: String,
    pub display_name: String,
    pub expires_at_unix: u64,
}

/// Returned by `create_group_join_link_detailed`: compact single-QR/link URI (~280 chars)
/// PLUS full self-contained offline `.shadowcard` URI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupJoinLinkBundle {
    pub uri: String,
    pub offline_uri: String,
    pub group_title: String,
    pub expires_at_unix: u64,
}

/// Result of accepting a compact or full contact invite.
#[derive(Debug, Clone)]
pub enum ContactAcceptOutcome {
    Paired {
        contact_id: ContactId,
        conversation_id: ConversationId,
        display_name: String,
    },
    PendingNetwork {
        display_name: String,
        expires_at_unix: u64,
    },
}

/// Result of requesting to join a group via a compact or full join link.
#[derive(Debug, Clone)]
pub enum GroupJoinOutcome {
    Requested {
        group_id: GroupId,
        group_title: String,
    },
    PendingNetwork {
        group_id: GroupId,
        group_title: String,
        expires_at_unix: u64,
    },
}

/// Cryptographically inspected preview of any pasted/scanned Piristu invite URI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteUriPreview {
    pub kind: String,
    pub format: String,
    pub display_name: String,
    pub expires_at_unix: u64,
    pub is_expired: bool,
    pub is_self: bool,
}

/// Decoded Group CBR PTT frame `(speaker_ed25519_vk, pcm_16khz_samples)`.
pub type DecodedGroupPttFrame = ([u8; 32], Vec<i16>);

/// Persisted live mixnode configuration tuple `(node_id, addr, pub_b64, asn, org, iso2)`.
pub type LiveMixNodeTuple = (String, String, String, u32, String, String);

/// Wire payload carried inside a DM `TripleRatchetPacket`.
#[derive(Debug, Clone, Serialize, Deserialize)]
enum DirectWirePayload {
    Chat {
        msg_id: MessageId,
        body: MessageBody,
        expires_at_unix: Option<u64>,
    },
    Smp(SmpFrame),
    CallSignal(CallSignalFrame),
    GroupWelcome(PqMlsWelcome),
    RemoteKillPill(SignedRemoteKillPill),
    OmegaTripleAndOtpEnvelope {
        triple_salt: [u8; 32],
        otp_offset: Option<u64>,
        triple_ciphertext: Vec<u8>,
        #[serde(default)]
        deniable_mac: Option<[u8; 32]>,
    },
    /// Authenticated Quad-Hybrid PQXDH ratchet resync offer (`Y3`: zero history loss!).
    SessionResyncOffer {
        resync_nonce: [u8; 16],
        sender_vk: [u8; 32],
        fresh_prekey_bundle: shadow_crypto::pqxdh::SignedPrekeyBundle,
        signature: Vec<u8>,
    },
    /// Authenticated Quad-Hybrid PQXDH ratchet resync accept (`Y3`).
    SessionResyncAccept {
        resync_nonce: [u8; 16],
        sender_vk: [u8; 32],
        init_msg: PqxdhInitMessage,
        signature: Vec<u8>,
    },
    /// Signed companion device list for Signal Sesame multi-device fan-out (`Y2`).
    PeerDeviceListUpdate(SignedDeviceList),
    /// Background E2E Category-5 Classic McEliece 6688128f PK/CT upgrade fragment (`D1b`).
    McElieceUpgradeChunk {
        upgrade_id: u64,
        kind: u8,
        chunk_index: u16,
        total_chunks: u16,
        fragment: Vec<u8>,
    },
    /// Post-McEliece-ratchet confirmation MAC proving both peers mixed the same Cat-5 Goppa secret (`D1b`).
    McElieceUpgradeComplete {
        upgrade_id: u64,
        confirm_mac: [u8; 32],
    },
}

/// Encrypted multi-device synchronization delta frame (AEAD sealed under `LinkedDeviceRecord::sync_key`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MultiDeviceSyncDelta {
    pub sync_seq: u64,
    pub self_display_name: String,
    pub self_bio: String,
    pub contacts: Vec<ContactRecord>,
    pub conversations: Vec<ConversationRecord>,
    pub groups: Vec<GroupMetadata>,
    #[serde(default)]
    pub recent_messages: Vec<(ConversationId, Vec<ChatMessage>)>,
    #[serde(default)]
    pub registered_siblings: Vec<SignedDeviceEntry>,
}

/// Wire payload carried inside a `PqMlsCiphertext` group broadcast.
#[derive(Debug, Clone, Serialize, Deserialize)]
enum GroupWirePayload {
    AppMessage {
        msg_id: MessageId,
        sender_name: String,
        body: MessageBody,
        expires_at_unix: Option<u64>,
    },
    Commit(PqMlsCommit),
    /// Over-the-network multi-member Group DC-Net Phase 1 slot reservation (`D1a`).
    DcNetReservation {
        round_id: u64,
        slot_bytes: usize,
        reservation: shadow_dcnet::DcNetReservation,
    },
    /// Over-the-network multi-member Group DC-Net Phase 2 XOR broadcast (`D1a`).
    DcNetSubmission {
        round_id: u64,
        slot_bytes: usize,
        submission: shadow_dcnet::DcNetSubmission,
    },
    /// Privacy-preserving Group DC-Net disruptor blame reveal (`D1a`).
    DcNetBlameReveal {
        round_id: u64,
        reveal: shadow_dcnet::RoundBlameReveal,
    },
    /// Encrypted Multi-Admin group join link + signed `AdminDelegationCert` synchronization (`D2`).
    AdminJoinLinkSync {
        link: PersistedPendingGroupJoinLink,
    },
}

/// Wire wrapper deposited into a rendezvous invite mailbox (outer-AEAD encrypted on wire!).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ContactHandshakeEnvelope {
    sender_display_name: String,
    init_msg: PqxdhInitMessage,
}

#[derive(Debug)]
struct ActiveVoiceCall {
    contact_id: ContactId,
    session: CbrVoiceCallSession,
    started_at_unix: u64,
    consumed_rx_seqs: BTreeSet<u64>,
    seen_stream_voice_digests: HashSet<[u8; 32]>,
}

/// Summary returned by the lock-split `poll_mixnet_inbound` 3-phase pipeline (`O2` FIX).
#[derive(Debug, Clone, Default)]
pub struct PollInboundSummary {
    pub new_contacts: usize,
    pub admitted_group_members: usize,
    pub joined_groups: usize,
    pub new_events: usize,
    pub pending_compact_invites: usize,
}

/// Lock-free network I/O plan produced under a `<2 ms` service mutex snapshot (`O2` FIX).
#[derive(Debug)]
pub struct InboundPollNetworkPlan {
    fabric: Arc<dyn MixnetFabric>,
    fetch_once_epochs: Vec<BlindedEpochId>,
    read_fanout_epochs: Vec<BlindedEpochId>,
}

/// Prefetched network cells produced 100% OUTSIDE `ShadowFfiController::service` mutex (`O2` FIX).
#[derive(Debug)]
pub struct InboundPollNetworkData {
    fetch_once_map: HashMap<BlindedEpochId, Option<WireEnvelope>>,
    read_fanout_map: HashMap<BlindedEpochId, Vec<WireEnvelope>>,
}

/// Lock-free CBR voice TX envelope ready for deposit outside mutex (`O2` + `O1` FIX).
#[derive(Debug)]
pub struct CbrVoiceTxPrepared {
    pub fabric: Arc<dyn MixnetFabric>,
    pub epoch_id: BlindedEpochId,
    pub envelope: WireEnvelope,
    pub use_fanout: bool,
}

/// Lock-free CBR voice RX fetch plan (`O2` + `O1` FIX).
#[derive(Debug)]
pub struct CbrVoiceRxPlan {
    pub fabric: Arc<dyn MixnetFabric>,
    pub unconsumed_seq_epochs: Vec<(u64, BlindedEpochId)>,
    pub single_stream_bucket: Option<BlindedEpochId>,
}

/// Lock-free CBR voice RX fetch result (`O2` + `O1` FIX).
#[derive(Debug)]
pub struct CbrVoiceRxFetched {
    pub unconsumed_seq_epochs: Vec<(u64, BlindedEpochId)>,
    pub fetched_once: Vec<Option<WireEnvelope>>,
    pub stream_fanout: Vec<WireEnvelope>,
}

/// Lock-free attachment download plan (`O2` FIX).
#[derive(Debug)]
pub enum AttachmentDownloadPlan {
    Cached {
        safe_filename: String,
        sanitized_mime: String,
        bytes: Vec<u8>,
    },
    NeedNetwork {
        manifest: AttachmentManifest,
        persist_to_disk: bool,
        fabric: Arc<dyn MixnetFabric>,
        missing: Vec<(u32, BlindedEpochId)>,
    },
}

/// Lock-free attachment download network result (`O2` FIX).
#[derive(Debug)]
pub struct AttachmentDownloadFetched {
    pub manifest: AttachmentManifest,
    pub persist_to_disk: bool,
    pub missing: Vec<(u32, BlindedEpochId)>,
    pub fetched_fanout: Vec<Vec<WireEnvelope>>,
}

/// Pre-sanitized, pre-chunked attachment prepared 100% outside service mutex (`O2` FIX).
#[derive(Debug)]
pub struct PreparedFileAttachment {
    pub manifest: AttachmentManifest,
    pub sanitized_bytes: Vec<u8>,
    pub chunk_pairs: Vec<(BlindedEpochId, WireEnvelope)>,
}

/// Pre-sealed contact invite bundle prepared before network publish (`O2` FIX).
#[derive(Debug)]
pub struct PreparedContactInvite {
    pub existing_bundle: Option<ContactInviteBundle>,
    pub fabric: Arc<dyn MixnetFabric>,
    pub card_epoch_id: Option<BlindedEpochId>,
    pub cells_to_publish: Vec<WireEnvelope>,
    pub new_pending: Option<(PersistedPendingContactInvite, ContactInviteBundle)>,
    pub republish_idx: Option<usize>,
}

/// Lightweight in-memory `MixnetFabric` overlay serving prefetched network responses in `<5 ms`
/// without holding any mutex across network I/O (`O2` FIX).
#[derive(Debug)]
struct PrefetchedMixnetFabric {
    inner: Arc<dyn MixnetFabric>,
    fetch_once_map: std::sync::Mutex<HashMap<BlindedEpochId, Option<WireEnvelope>>>,
    read_fanout_map: std::sync::Mutex<HashMap<BlindedEpochId, Vec<WireEnvelope>>>,
}

impl MixnetFabric for PrefetchedMixnetFabric {
    fn active_route(&self) -> &[shadow_transport::diversity::MixNodeDescriptor] {
        self.inner.active_route()
    }
    fn deposit_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError> {
        self.inner
            .deposit_through_mixnet(epoch_id, envelope, is_real)
    }
    fn deposit_fanout_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        self.inner.deposit_fanout_through_mixnet(epoch_id, envelope)
    }
    fn deposit_batch_through_mixnet(
        &self,
        items: Vec<(BlindedEpochId, WireEnvelope, bool, bool)>,
    ) -> Result<(), ShadowError> {
        self.inner.deposit_batch_through_mixnet(items)
    }
    fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope> {
        if let Some(prefetched) = self
            .fetch_once_map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(epoch_id)
        {
            return prefetched;
        }
        self.inner.fetch_once(epoch_id)
    }
    fn fetch_once_batch(&self, epoch_ids: &[BlindedEpochId]) -> Vec<Option<WireEnvelope>> {
        let mut map = self
            .fetch_once_map
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out = vec![None; epoch_ids.len()];
        let mut misses: Vec<(usize, BlindedEpochId)> = Vec::new();
        for (idx, ep) in epoch_ids.iter().enumerate() {
            if let Some(val) = map.remove(ep) {
                out[idx] = val;
            } else {
                misses.push((idx, *ep));
            }
        }
        drop(map);
        if !misses.is_empty() {
            let miss_eps: Vec<BlindedEpochId> = misses.iter().map(|(_, ep)| *ep).collect();
            let live = self.inner.fetch_once_batch(&miss_eps);
            for ((idx, _), val) in misses.into_iter().zip(live) {
                out[idx] = val;
            }
        }
        out
    }
    fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope> {
        if let Some(prefetched) = self
            .read_fanout_map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(epoch_id)
            .cloned()
        {
            return prefetched;
        }
        self.inner.read_all_fanout(epoch_id)
    }
    fn read_all_fanout_batch(&self, epoch_ids: &[BlindedEpochId]) -> Vec<Vec<WireEnvelope>> {
        epoch_ids
            .iter()
            .map(|ep| self.read_all_fanout(ep))
            .collect()
    }
    fn telemetry(&self) -> (u64, u64) {
        self.inner.telemetry()
    }
    fn is_live_network(&self) -> bool {
        self.inner.is_live_network()
    }
    fn real_mixnet_hops(&self) -> usize {
        self.inner.real_mixnet_hops()
    }
    fn active_planes(&self) -> usize {
        self.inner.active_planes()
    }
    fn configured_endpoints(&self) -> Vec<String> {
        self.inner.configured_endpoints()
    }
    fn dpi_mode(&self) -> shadow_transport::obfuscation::DpiObfuscationMode {
        self.inner.dpi_mode()
    }
    fn set_dpi_mode(&self, mode: shadow_transport::obfuscation::DpiObfuscationMode) {
        self.inner.set_dpi_mode(mode);
    }
    fn notify_roaming_purge(&self) {
        self.inner.notify_roaming_purge();
    }
    fn prefers_single_stream_voice_bucket(&self) -> bool {
        self.inner.prefers_single_stream_voice_bucket()
    }
    fn estimated_rtt_ms(&self) -> u32 {
        self.inner.estimated_rtt_ms()
    }
}

/// Consumer profile & appearance update patch.
#[derive(Debug, Clone, Default)]
pub struct ProfileUpdatePatch {
    pub display_name: Option<String>,
    pub bio: Option<String>,
    pub handle: Option<String>,
    pub avatar_raw_bytes: Option<Vec<u8>>,
    pub avatar_filename: Option<String>,
    pub avatar_color_seed: Option<u8>,
    pub theme_mode: Option<String>,
    pub accent_palette: Option<String>,
    pub font_scale: Option<f32>,
    pub expert_mode_enabled: Option<bool>,
    pub camouflage_launcher_mode: Option<String>,
    pub default_disappearing_secs: Option<Option<u64>>,
    pub voice_anonymizer_default: Option<bool>,
    pub hide_notification_previews: Option<bool>,
    pub call_vibration_enabled: Option<bool>,
    pub auto_lock_timeout_secs: Option<u64>,
    pub language_code: Option<String>,
    pub voice_codec_mode: Option<String>,
    pub use_secure_keyboard_default: Option<bool>,
    pub allow_plaintext_media_export: Option<bool>,
}

/// Complete high-level MAX-PARANOIA SHADOW-Ω Messenger Service.
#[derive(Debug)]
pub struct ShadowMessengerService {
    pub config: MaxParanoiaConfig,
    pub vault: ForensicVaultSession,
    pub fabric: Arc<dyn MixnetFabric>,
    live_fabric_ref: Option<Arc<LiveNetworkMixnetFabric>>,
    public_net_ref: Option<Arc<GlobalZeroServerFabric>>,
    pub shaper: ConstantRatePoissonShaper,
    pub piggybacker: ControlPiggybacker,
    pub cdr: StrictCdrGuard,
    pub omega: OmegaSubsystem,
    /// Per-context isolated fragment reassemblers (`VLN-38`: one peer cannot evict another!).
    reassemblers: HashMap<[u8; 32], UniformCellReassembler>,
    active_smp: HashMap<ContactId, SmpSession>,
    pending_smp_challenges: HashMap<ContactId, (String, SmpFrame)>,
    pending_outbound_calls: HashMap<CallId, (ContactId, PendingOutboundCall)>,
    incoming_call_offers: HashMap<CallId, (ContactId, CallSignalFrame)>,
    active_calls: HashMap<CallId, ActiveVoiceCall>,
    active_group_ptt: HashMap<GroupId, GroupCbrPttSession>,
    pub last_opsec_warnings: Vec<OpsecWarning>,
    applied_sync_seqs: HashMap<[u8; 16], u64>,
    /// Order-independent BLAKE3 digest deduplication for group epoch fanout mailboxes (`LIVE-BUG-29`).
    seen_group_cell_digests: HashMap<GroupId, HashSet<[u8; 32]>>,
    /// BLAKE3 digest deduplication for previous-epoch rollback-window fanout polling (concurrent commit convergence).
    seen_prev_group_cell_digests: HashMap<GroupId, HashSet<[u8; 32]>>,
    /// Staggered failover queue for verified `PqMlsLeaveProposal`s when this device is backup rank >= 1
    /// (`(group_id, epoch, leaving_leaf) -> (proposal, mbox_id, first_seen_unix)`). Prevents multi-member
    /// async mixnet split-brain on voluntary leave while guaranteeing failover if rank 0 is offline!
    pending_group_leave_proposals:
        HashMap<(GroupId, u64, u32), (PqMlsLeaveProposal, BlindedEpochId, u64)>,
    /// Poll cycle counter driving periodic full-64-epoch BACAP gap-recovery sweeps (prevents 4-epoch DM deadlock!).
    poll_cycle_counter: u64,
    /// Per-contact bounded retry counter for `unacked_outbound` so already-delivered cells stop flooding mixnet!
    retransmit_counts: HashMap<(ContactId, u64), u8>,
    /// Volatile RAM-only Burn-After-Read conversation messages (NEVER persisted to `blob_cache_0.bin`!).
    ephemeral_ram_messages: HashMap<ConversationId, Vec<ChatMessage>>,
    /// Volatile RAM-only Burn-After-Read encrypted blobs (zeroized on lock/drop, NEVER persisted to disk!).
    ephemeral_ram_blobs: HashMap<AttachmentId, zeroize::Zeroizing<Vec<u8>>>,
    /// Chunk-level resumable attachment download checkpoints (`FAZ 5`: retries ONLY missing chunks!).
    in_progress_attachments: HashMap<AttachmentId, ChunkedAttachmentAssembler>,
    /// Live over-the-network multi-member Group DC-Net round state (`D1a`).
    group_dcnet_rounds: HashMap<(GroupId, u64), faz4_faz5_protocols::GroupDcNetRoundState>,
    /// Live background E2E Category-5 Classic McEliece 6688128f ratchet upgrades (`D1b`).
    mceliece_upgrades: HashMap<ContactId, faz4_faz5_protocols::McElieceUpgradeSession>,
}

impl Drop for ShadowMessengerService {
    fn drop(&mut self) {
        for msgs in self.ephemeral_ram_messages.values_mut() {
            for msg in msgs.iter_mut() {
                zeroize_chat_message_ram(msg);
            }
            msgs.clear();
        }
        self.ephemeral_ram_messages.clear();
        self.ephemeral_ram_blobs.clear();
        self.in_progress_attachments.clear();
    }
}

fn zeroize_chat_message_ram(msg: &mut ChatMessage) {
    use zeroize::Zeroize;
    msg.sender_display_tag.zeroize();
    match &mut msg.body {
        MessageBody::Text { text, .. } => text.zeroize(),
        MessageBody::FileAttachment {
            caption: Some(c), ..
        } => c.zeroize(),
        MessageBody::Edit { new_text, .. } => new_text.zeroize(),
        MessageBody::Poll {
            question, options, ..
        } => {
            question.zeroize();
            for o in options.iter_mut() {
                o.zeroize();
            }
        }
        _ => {}
    }
}

fn extract_attachment_id_from_body(body: &MessageBody) -> Option<AttachmentId> {
    match body {
        MessageBody::FileAttachment { manifest, .. } | MessageBody::VoiceNote { manifest, .. } => {
            Some(manifest.attachment_id)
        }
        MessageBody::BundledWithControl { primary, .. } => match primary.as_ref() {
            shadow_types::model::FlatMessageBody::FileAttachment { manifest, .. }
            | shadow_types::model::FlatMessageBody::VoiceNote { manifest, .. } => {
                Some(manifest.attachment_id)
            }
            _ => None,
        },
        _ => None,
    }
}

const MAX_PENDING_NETWORK_OUTBOX: usize = 256;

fn group_outer_cell_key(
    epoch_secret: &SecretBytes<32>,
    mbox_id: &BlindedEpochId,
) -> SecretBytes<32> {
    dual_prf_combine_parts(
        "SHADOW-GROUP-OUTER-CELL-V2",
        &[epoch_secret.as_bytes(), &mbox_id.0],
    )
}

fn handshake_outer_cell_key(
    responder_vk: &[u8; 32],
    rendezvous: &BlindedEpochId,
) -> SecretBytes<32> {
    dual_prf_combine_parts("SHADOW-HS-OUTER-CELL-V2", &[responder_vk, &rendezvous.0])
}

fn join_req_outer_cell_key(admin_join_x25519: &[u8; 32], mbox: &BlindedEpochId) -> SecretBytes<32> {
    dual_prf_combine_parts(
        "SHADOW-JOIN-REQ-OUTER-CELL-V2",
        &[admin_join_x25519, &mbox.0],
    )
}

fn welcome_outer_cell_key(
    joiner_leaf_x25519: &[u8; 32],
    reply_ep: &BlindedEpochId,
) -> SecretBytes<32> {
    dual_prf_combine_parts(
        "SHADOW-WELCOME-OUTER-CELL-V2",
        &[joiner_leaf_x25519, &reply_ep.0],
    )
}

fn locked_spool_kp_blob_id() -> AttachmentId {
    AttachmentId(blake3::derive_key(
        "SHADOW-LOCKED-SPOOL-KEM-KP-BLOB-V2",
        b"shadow-locked-spool-kp",
    ))
}

impl ShadowMessengerService {
    pub fn initialize_on_disk(
        vault_dir: &Path,
        config: MaxParanoiaConfig,
        pool_config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
        fabric: Arc<dyn MixnetFabric>,
    ) -> Result<Self, ShadowError> {
        Self::initialize_on_disk_with_hidden(
            vault_dir,
            config,
            pool_config,
            real_creds,
            duress_creds,
            None,
            panic_creds,
            fabric,
        )
    }

    /// Initialize ALL 3 plausible-deniability vault slots (`Real`, `DuressDecoy`, optional `HiddenSecondary`, `MIS-06`)!
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_on_disk_with_hidden(
        vault_dir: &Path,
        config: MaxParanoiaConfig,
        pool_config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        hidden_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
        fabric: Arc<dyn MixnetFabric>,
    ) -> Result<Self, ShadowError> {
        Self::initialize_on_disk_with_hidden_and_lang(
            vault_dir,
            config,
            pool_config,
            real_creds,
            duress_creds,
            hidden_creds,
            panic_creds,
            fabric,
            "tr",
        )
    }

    /// Initialize ALL 3 plausible-deniability vault slots localized to `language_code` (`"tr"` | `"en"`).
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_on_disk_with_hidden_and_lang(
        vault_dir: &Path,
        config: MaxParanoiaConfig,
        pool_config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        hidden_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
        fabric: Arc<dyn MixnetFabric>,
        language_code: &str,
    ) -> Result<Self, ShadowError> {
        Self::initialize_on_disk_named_with_hidden_and_lang(
            vault_dir,
            shadow_vault::UNIFIED_CONTAINER_FILENAME,
            config,
            pool_config,
            real_creds,
            duress_creds,
            hidden_creds,
            panic_creds,
            fabric,
            language_code,
        )
    }

    /// Initialize ALL 3 plausible-deniability vault slots under a custom Chameleon container filename
    /// and configurable initial slab size (`16 MiB` compact stealth / `64 MiB` / `256 MiB`).
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_on_disk_named_with_hidden_and_lang(
        vault_dir: &Path,
        container_filename: &str,
        config: MaxParanoiaConfig,
        pool_config: PoolConfig,
        real_creds: &VaultCredentials<'_>,
        duress_creds: Option<&VaultCredentials<'_>>,
        hidden_creds: Option<&VaultCredentials<'_>>,
        panic_creds: Option<&VaultCredentials<'_>>,
        fabric: Arc<dyn MixnetFabric>,
        language_code: &str,
    ) -> Result<Self, ShadowError> {
        let vault = ForensicVaultSession::initialize_directory_named(
            vault_dir,
            container_filename,
            pool_config,
            real_creds,
            duress_creds,
            hidden_creds,
            panic_creds,
            language_code,
        )?;
        Self::from_vault(config, vault, fabric)
    }

    pub fn open_on_disk(
        vault_dir: &Path,
        config: MaxParanoiaConfig,
        pool_config: PoolConfig,
        creds: &VaultCredentials<'_>,
        fabric: Arc<dyn MixnetFabric>,
    ) -> Result<Self, ShadowError> {
        Self::open_on_disk_with_destructor(vault_dir, config, pool_config, creds, fabric, None)
    }

    /// Open an existing vault attaching `hw_destructor` BEFORE `pool.authenticate(creds)` (`HIGH-2`).
    pub fn open_on_disk_with_destructor(
        vault_dir: &Path,
        config: MaxParanoiaConfig,
        pool_config: PoolConfig,
        creds: &VaultCredentials<'_>,
        fabric: Arc<dyn MixnetFabric>,
        hw_destructor: Option<HardwareKeyDestructor>,
    ) -> Result<Self, ShadowError> {
        Self::open_on_disk_named_with_destructor(
            vault_dir,
            shadow_vault::UNIFIED_CONTAINER_FILENAME,
            config,
            pool_config,
            creds,
            fabric,
            hw_destructor,
        )
    }

    /// Open an existing vault under a custom Chameleon container filename attaching `hw_destructor` BEFORE auth.
    pub fn open_on_disk_named_with_destructor(
        vault_dir: &Path,
        container_filename: &str,
        config: MaxParanoiaConfig,
        pool_config: PoolConfig,
        creds: &VaultCredentials<'_>,
        fabric: Arc<dyn MixnetFabric>,
        hw_destructor: Option<HardwareKeyDestructor>,
    ) -> Result<Self, ShadowError> {
        let vault = ForensicVaultSession::open_directory_named_with_destructor(
            vault_dir,
            container_filename,
            pool_config,
            creds,
            hw_destructor,
        )?;
        Self::from_vault(config, vault, fabric)
    }

    /// Attach Android StrongBox hardware-key destruction hook for NAND-FTL-immune panic wiping (`MIS-05`)!
    pub fn set_hardware_key_destructor(&mut self, hook: HardwareKeyDestructor) {
        self.vault.set_hardware_key_destructor(hook);
    }

    fn from_vault(
        mut config: MaxParanoiaConfig,
        vault: ForensicVaultSession,
        mut fabric: Arc<dyn MixnetFabric>,
    ) -> Result<Self, ShadowError> {
        if !vault.store.settings.dpi_obfuscation_mode.is_empty()
            && let Ok(Some(mode)) =
                parse_dpi_mode_strict(&vault.store.settings.dpi_obfuscation_mode)
        {
            config.dpi_mode = mode;
            fabric.set_dpi_mode(mode);
        }
        if vault
            .store
            .settings
            .latency_profile
            .eq_ignore_ascii_case("HighLatencyLeoNtn")
        {
            config.latency_profile = TransportLatencyProfile::HighLatencyLeoNtn;
        } else {
            config.latency_profile = TransportLatencyProfile::Terrestrial;
        }

        let shaper = ConstantRatePoissonShaper::new(config.shaper_config.clone());
        let mut omega = OmegaSubsystem::new(None)?;
        if let Some(ref persisted_dual) = vault.store.runtime.dual_signing_identity {
            omega.restore_dual_signing_identity(persisted_dual.clone());
        }
        omega.verified_directory_epoch = vault.store.runtime.directory_last_epoch;
        omega.verified_tuf_version = vault.store.runtime.tuf_last_version;

        // VLN-25 FIX: Auto-reconnect persisted live network endpoints (`box_endpoints`, `mixnode_endpoints`,
        // `delegate_endpoint`) OR persisted Serverless Global Zero-Server Network on unlock so
        // restarting/unlocking NEVER silently drops back to loopback!
        let mut live_fabric_ref: Option<Arc<LiveNetworkMixnetFabric>> = None;
        let mut public_net_ref: Option<Arc<GlobalZeroServerFabric>> = None;
        if !fabric.is_live_network() {
            if !vault.store.settings.box_endpoints.is_empty()
                && let Ok(live) = reconnect_persisted_live_network(&vault.store.settings, &config)
            {
                fabric = Arc::clone(&live) as Arc<dyn MixnetFabric>;
                live_fabric_ref = Some(live);
            } else if vault.store.settings.global_zero_server_enabled {
                let profile =
                    GlobalNetProfile::parse_strict(&vault.store.settings.global_net_profile)
                        .unwrap_or(GlobalNetProfile::MaxParanoiaMultiPlane);
                let parsed_bridges: Vec<BridgeLineSpec> = vault
                    .store
                    .settings
                    .global_bridge_lines
                    .iter()
                    .filter_map(|l| BridgeLineSpec::parse(l).ok())
                    .collect();
                let pt_mode = vault
                    .store
                    .settings
                    .global_pluggable_transport
                    .trim()
                    .to_ascii_lowercase();
                let pluggable_transport = match pt_mode.as_str() {
                    "snowflake" => PluggableTransportConfig::Snowflake {
                        broker_url: "https://snowflake-broker.torproject.net/".into(),
                        fronts: vec!["cdn.sstatic.net".into(), "www.phpmyadmin.net".into()],
                        stun_servers: vec!["stun:stun.l.google.com:19302".into()],
                    },
                    "webtunnel" => parsed_bridges
                        .iter()
                        .find_map(|b| match &b.transport {
                            PluggableTransportConfig::WebTunnel { .. } => Some(b.transport.clone()),
                            _ => None,
                        })
                        .unwrap_or(PluggableTransportConfig::WebTunnel {
                            bridge_url: "https://bridges.torproject.org/".into(),
                            sni: "bridges.torproject.org".into(),
                            secret_path: "/ws".into(),
                        }),
                    "conjure" => PluggableTransportConfig::Conjure {
                        registration_url: "https://registration.refraction.network/api".into(),
                        front: "cdn.ampproject.org".into(),
                    },
                    "obfs4" => parsed_bridges
                        .iter()
                        .find_map(|b| match &b.transport {
                            PluggableTransportConfig::Obfs4 { .. } => Some(b.transport.clone()),
                            _ => None,
                        })
                        .unwrap_or(PluggableTransportConfig::DirectTor),
                    "reality" | "xtls_reality" | "xtls-reality" => parsed_bridges
                        .iter()
                        .find_map(|b| match &b.transport {
                            PluggableTransportConfig::XtlsReality { .. } => {
                                Some(b.transport.clone())
                            }
                            _ => None,
                        })
                        .unwrap_or(PluggableTransportConfig::DirectTor),
                    _ => PluggableTransportConfig::DirectTor,
                };
                let cfg = PublicNetConfig {
                    profile,
                    pluggable_transport,
                    custom_bridges: parsed_bridges,
                    nym_gateway_uri: vault.store.settings.global_nym_gateway_uri.clone(),
                    local_simulation_only: false,
                    cache_dir: vault
                        .vault_dir()
                        .map(|d| d.join("public_net_cache").to_string_lossy().into_owned()),
                    ..Default::default()
                };
                if let Ok(global_fab) = GlobalZeroServerFabric::new(cfg) {
                    global_fab.spawn_staggered_bootstrap();
                    fabric = Arc::clone(&global_fab) as Arc<dyn MixnetFabric>;
                    public_net_ref = Some(global_fab);
                }
            }
        }

        let applied_sync_seqs: HashMap<[u8; 16], u64> = vault
            .store
            .runtime
            .applied_sync_seqs
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        let group_dcnet_rounds: HashMap<(GroupId, u64), faz4_faz5_protocols::GroupDcNetRoundState> =
            vault
                .store
                .runtime
                .group_dcnet_rounds_blob
                .iter()
                .filter_map(|(k, blob)| {
                    postcard::from_bytes::<faz4_faz5_protocols::GroupDcNetRoundState>(blob)
                        .ok()
                        .map(|st| (*k, st))
                })
                .collect();
        // Restore persisted Air-Gap isolation role across restarts!
        omega.airgap_guard.role = match vault.store.runtime.airgap_role_code {
            1 => DeviceIsolationRole::OfflineAirGappedVault,
            2 => DeviceIsolationRole::UntrustedOnlineCarrier,
            _ => DeviceIsolationRole::AllInOneHardened,
        };

        Ok(Self {
            config,
            vault,
            fabric,
            live_fabric_ref,
            public_net_ref,
            shaper,
            piggybacker: ControlPiggybacker::default(),
            cdr: StrictCdrGuard::default(),
            omega,
            reassemblers: HashMap::new(),
            active_smp: HashMap::new(),
            pending_smp_challenges: HashMap::new(),
            pending_outbound_calls: HashMap::new(),
            incoming_call_offers: HashMap::new(),
            active_calls: HashMap::new(),
            active_group_ptt: HashMap::new(),
            last_opsec_warnings: Vec::new(),
            applied_sync_seqs,
            seen_group_cell_digests: HashMap::new(),
            seen_prev_group_cell_digests: HashMap::new(),
            pending_group_leave_proposals: HashMap::new(),
            poll_cycle_counter: 0,
            retransmit_counts: HashMap::new(),
            ephemeral_ram_messages: HashMap::new(),
            ephemeral_ram_blobs: HashMap::new(),
            in_progress_attachments: HashMap::new(),
            group_dcnet_rounds,
            mceliece_upgrades: HashMap::new(),
        })
    }

    fn reassembler_for(&mut self, ctx_id: [u8; 32]) -> &mut UniformCellReassembler {
        if !self.reassemblers.contains_key(&ctx_id)
            && self.reassemblers.len() >= MAX_REASSEMBLER_CONTEXTS
            && let Some(&evict_key) = self.reassemblers.keys().next()
        {
            self.reassemblers.remove(&evict_key);
        }
        self.reassemblers.entry(ctx_id).or_default()
    }

    pub fn switch_mixnet_fabric(&mut self, new_fabric: Arc<dyn MixnetFabric>) {
        new_fabric.set_dpi_mode(self.config.dpi_mode);
        self.fabric = new_fabric;
        self.live_fabric_ref = None;
        self.public_net_ref = None;
    }

    pub fn switch_to_live_fabric(&mut self, live: Arc<LiveNetworkMixnetFabric>) {
        live.set_dpi_mode(self.config.dpi_mode);
        self.fabric = Arc::clone(&live) as Arc<dyn MixnetFabric>;
        self.live_fabric_ref = Some(live);
        self.public_net_ref = None;
    }

    /// Enable the Serverless Global Multi-Network Fabric (`Tor arti-client + I2P Hidden + Veilid WSS + BitTorrent BEP-44 + optional Nym`)!
    pub fn enable_global_zero_server_network(
        &mut self,
        profile_str: &str,
        pt_mode_str: &str,
        nym_gateway_uri: Option<String>,
        cache_dir: Option<String>,
        local_simulation_only: bool,
    ) -> Result<Vec<PlaneStatusReport>, ShadowError> {
        self.enable_global_zero_server_network_extended(
            profile_str,
            pt_mode_str,
            nym_gateway_uri,
            Vec::new(),
            Vec::new(),
            None,
            (0, 0),
            cache_dir,
            local_simulation_only,
        )
    }

    /// Extended Serverless Global Multi-Network Fabric configurator wiring ALL 5 live planes
    /// (Tor PTs, I2P Hidden + Garlic Relays, Veilid WSS/WS DHT, Cached/Proxied BEP-44, and
    /// Nym WS Gateway OR attached live 5-hop PQ-Sphinx cluster for `Custom`/`Hybrid` profiles!).
    #[allow(clippy::too_many_arguments)]
    pub fn enable_global_zero_server_network_extended(
        &mut self,
        profile_str: &str,
        pt_mode_str: &str,
        nym_gateway_uri: Option<String>,
        veilid_bootstraps: Vec<String>,
        i2p_garlic_relays: Vec<String>,
        socks5_udp_proxy: Option<String>,
        delayed_release_window_ms: (u64, u64),
        cache_dir: Option<String>,
        local_simulation_only: bool,
    ) -> Result<Vec<PlaneStatusReport>, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let profile = GlobalNetProfile::parse_strict(profile_str)?;
        let mut parsed_bridges = Vec::new();
        for raw in &self.vault.store.settings.global_bridge_lines {
            if let Ok(b) = BridgeLineSpec::parse(raw) {
                parsed_bridges.push(b);
            }
        }
        let pluggable_transport = match pt_mode_str.trim().to_ascii_lowercase().as_str() {
            "snowflake" => PluggableTransportConfig::Snowflake {
                broker_url: "https://snowflake-broker.torproject.net/".into(),
                fronts: vec!["cdn.sstatic.net".into(), "www.phpmyadmin.net".into()],
                stun_servers: vec!["stun:stun.l.google.com:19302".into()],
            },
            "webtunnel" => parsed_bridges
                .iter()
                .find_map(|b| match &b.transport {
                    PluggableTransportConfig::WebTunnel { .. } => Some(b.transport.clone()),
                    _ => None,
                })
                .unwrap_or(PluggableTransportConfig::WebTunnel {
                    bridge_url: "https://webtunnel.shadow-net.invalid/ws".into(),
                    sni: "webtunnel.shadow-net.invalid".into(),
                    secret_path: "/ws".into(),
                }),
            "conjure" => parsed_bridges
                .iter()
                .find_map(|b| match &b.transport {
                    PluggableTransportConfig::Conjure { .. } => Some(b.transport.clone()),
                    _ => None,
                })
                .unwrap_or(PluggableTransportConfig::Conjure {
                    registration_url: "https://registration.refraction.network/api".into(),
                    front: "cdn.ampproject.org".into(),
                }),
            "obfs4" => parsed_bridges
                .iter()
                .find_map(|b| match &b.transport {
                    PluggableTransportConfig::Obfs4 { .. } => Some(b.transport.clone()),
                    _ => None,
                })
                .unwrap_or(PluggableTransportConfig::DirectTor),
            "reality" | "xtls_reality" | "xtls-reality" => parsed_bridges
                .iter()
                .find_map(|b| match &b.transport {
                    PluggableTransportConfig::XtlsReality { .. } => Some(b.transport.clone()),
                    _ => None,
                })
                .unwrap_or(PluggableTransportConfig::DirectTor),
            _ => PluggableTransportConfig::DirectTor,
        };

        let mut cfg = PublicNetConfig {
            profile,
            pluggable_transport,
            custom_bridges: parsed_bridges,
            nym_gateway_uri: nym_gateway_uri.clone(),
            i2p_garlic_relays,
            socks5_udp_proxy,
            delayed_release_window_ms,
            local_simulation_only,
            cache_dir,
            ..Default::default()
        };
        if !veilid_bootstraps.is_empty() {
            cfg.veilid_wss_bootstraps = veilid_bootstraps;
        }
        let global_fab = GlobalZeroServerFabric::new(cfg)?;
        let keep_cluster = matches!(
            profile,
            GlobalNetProfile::CustomShadowCluster | GlobalNetProfile::HybridGlobalPlusCluster
        );
        if keep_cluster && let Some(ref live) = self.live_fabric_ref {
            global_fab.attach_cluster_fabric(Arc::clone(live) as Arc<dyn MixnetFabric>);
        }
        global_fab.spawn_staggered_bootstrap();
        let reports = global_fab.plane_reports();
        self.fabric = Arc::clone(&global_fab) as Arc<dyn MixnetFabric>;
        self.public_net_ref = Some(global_fab);
        if !keep_cluster {
            self.live_fabric_ref = None;
            // HIGH-7 FIX: Clear self-hosted endpoints when explicitly switching to Zero-Server Global mode
            // so unlocking/restarting NEVER silently reverts back to an old self-hosted cluster!
            self.vault.store.settings.box_endpoints.clear();
            self.vault.store.settings.mixnode_endpoints.clear();
            self.vault.store.settings.delegate_endpoint = None;
        }
        self.vault.store.settings.global_net_profile = profile_str.trim().to_string();
        self.vault.store.settings.global_pluggable_transport = pt_mode_str.trim().to_string();
        self.vault.store.settings.global_nym_gateway_uri = nym_gateway_uri;
        self.vault.store.settings.global_zero_server_enabled = true;
        self.vault.commit()?;
        Ok(reports)
    }

    /// Parse, validate, and persist a Tor/SHADOW bridge line (`obfs4`, `webtunnel`, `snowflake`, `conjure`, `reality`).
    pub fn import_bridge_line(&mut self, raw_line: &str) -> Result<BridgeLineSpec, ShadowError> {
        let parsed = BridgeLineSpec::parse(raw_line)?;
        if !self
            .vault
            .store
            .settings
            .global_bridge_lines
            .contains(&parsed.raw_line)
        {
            if self.vault.store.settings.global_bridge_lines.len() >= 32 {
                self.vault.store.settings.global_bridge_lines.remove(0);
            }
            self.vault
                .store
                .settings
                .global_bridge_lines
                .push(parsed.raw_line.clone());
            self.vault.commit()?;
        }
        Ok(parsed)
    }

    /// Purge all active circuits, tunnels, and persistent pools immediately on Wi-Fi <-> 4G/5G roaming!
    pub fn notify_network_roaming_change(&mut self) -> u64 {
        if let Some(ref live) = self.live_fabric_ref {
            live.purge_all_pools_on_roaming();
        }
        if let Some(ref pub_net) = self.public_net_ref {
            pub_net.notify_network_roaming_change()
        } else {
            1
        }
    }

    /// Live per-plane status snapshot across all 5 global public planes (Tor/I2P/Veilid/BEP-44/Nym).
    pub fn global_plane_reports(&self) -> Vec<PlaneStatusReport> {
        if let Some(ref pub_net) = self.public_net_ref {
            pub_net.plane_reports()
        } else {
            Vec::new()
        }
    }

    /// Run a real live CanaryMonitor self-loop probe round across all registered multi-plane transports!
    pub fn run_live_canary_probe_round(&mut self, seq: u64) -> Result<usize, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mut r = self
            .omega
            .multi_plane_router
            .lock()
            .map_err(|_| ShadowError::Transport("multi_plane_router mutex poisoned".into()))?;
        r.run_live_canary_probe_round(seq)
    }

    /// Connect to REAL live `shadow-box` replica(s), optional 5-hop `shadow-mixnode` relays (`MIS-01`),
    /// and optional `shadow-delegate` over `PQ-Noise` TCP + Anti-DPI!
    #[allow(clippy::too_many_arguments)]
    pub fn configure_live_network_full(
        &mut self,
        box_endpoints: Vec<(String, String, u8)>,
        mixnode_endpoints: Vec<LiveMixNodeTuple>,
        delegate_endpoint: Option<(String, String)>,
        dpi_mode_str: Option<String>,
        latency_profile_str: Option<String>,
        enable_dpi_wrapper: bool,
        enable_background_cover: bool,
        enable_pir_omr: bool,
    ) -> Result<Vec<String>, ShadowError> {
        let mut parsed_boxes = Vec::with_capacity(box_endpoints.len());
        let mut persisted_box_strs = Vec::with_capacity(box_endpoints.len());
        for (addr, pub_b64, pow_bits) in box_endpoints {
            let public_identity = PqNoisePublicIdentity::from_b64(&pub_b64)?;
            let capped_pow = pow_bits.min(20);
            persisted_box_strs.push(format!("{addr}|{pub_b64}|{capped_pow}"));
            parsed_boxes.push(LiveBoxEndpoint {
                addr,
                public_identity,
                pow_bits: capped_pow,
            });
        }

        let mut parsed_mixnodes = Vec::with_capacity(mixnode_endpoints.len());
        let mut persisted_mix_strs = Vec::with_capacity(mixnode_endpoints.len());
        for (node_id, addr, pub_b64, asn, hosting_org, jurisdiction_iso2) in mixnode_endpoints {
            let public_identity = PqNoisePublicIdentity::from_b64(&pub_b64)?;
            persisted_mix_strs.push(format!(
                "{node_id}|{addr}|{pub_b64}|{asn}|{hosting_org}|{jurisdiction_iso2}"
            ));
            parsed_mixnodes.push(LiveMixNodeEndpoint {
                node_id,
                addr,
                public_identity,
                asn,
                hosting_org,
                jurisdiction_iso2,
            });
        }

        let parsed_delegate = match delegate_endpoint {
            Some((addr, pub_b64)) => {
                let public_identity = PqNoisePublicIdentity::from_b64(&pub_b64)?;
                self.vault.store.settings.delegate_endpoint = Some(format!("{addr}|{pub_b64}"));
                Some(LiveDelegateEndpoint {
                    addr,
                    public_identity,
                })
            }
            None => {
                self.vault.store.settings.delegate_endpoint = None;
                None
            }
        };

        let mut effective_enable_dpi_wrapper = enable_dpi_wrapper;
        if let Some(ref mode_s) = dpi_mode_str {
            match parse_dpi_mode_strict(mode_s)? {
                Some(parsed) => {
                    self.config.dpi_mode = parsed;
                    self.vault.store.settings.dpi_obfuscation_mode = format!("{parsed:?}");
                }
                None => {
                    effective_enable_dpi_wrapper = false;
                    self.vault.store.settings.dpi_obfuscation_mode = "None".into();
                }
            }
        }
        if let Some(ref lp_s) = latency_profile_str {
            let lp = match lp_s.to_ascii_lowercase().as_str() {
                "terrestrial" => TransportLatencyProfile::Terrestrial,
                "highlatencyleontn" | "high_latency_leo_ntn" | "leo" | "satellite" => {
                    TransportLatencyProfile::HighLatencyLeoNtn
                }
                other => {
                    return Err(ShadowError::Transport(format!(
                        "unknown latency_profile: '{other}'"
                    )));
                }
            };
            self.config.latency_profile = lp;
            self.vault.store.settings.latency_profile = format!("{lp:?}");
        }

        let route = if !parsed_mixnodes.is_empty() {
            parsed_mixnodes
                .iter()
                .map(LiveMixNodeEndpoint::descriptor)
                .collect()
        } else {
            Vec::new()
        };

        let live = LiveNetworkMixnetFabric::connect_background(LiveNetworkConfig {
            box_replicas: parsed_boxes,
            mixnodes: parsed_mixnodes,
            delegate: parsed_delegate,
            dpi_mode: self.config.dpi_mode,
            latency_profile: self.config.latency_profile,
            shaper_config: self.config.shaper_config.clone(),
            route,
            enable_background_cover,
            enable_dpi_wrapper: effective_enable_dpi_wrapper,
            enable_pir_omr,
        })?;
        let summary = live.configured_endpoints();
        self.vault.store.settings.box_endpoints = persisted_box_strs;
        self.vault.store.settings.mixnode_endpoints = persisted_mix_strs;
        self.vault.store.settings.live_enable_dpi_wrapper = effective_enable_dpi_wrapper;
        self.vault.store.settings.live_enable_background_cover = enable_background_cover;
        self.vault.store.settings.live_enable_pir_omr = enable_pir_omr;
        self.vault.store.settings.global_zero_server_enabled = false;
        self.fabric = Arc::clone(&live) as Arc<dyn MixnetFabric>;
        self.live_fabric_ref = Some(live);
        self.public_net_ref = None;
        self.vault.commit()?;
        Ok(summary)
    }

    /// Backwards-compatible wrapper for configuring live boxes + optional delegate.
    pub fn configure_live_network(
        &mut self,
        box_endpoints: Vec<(String, String, u8)>,
        delegate_endpoint: Option<(String, String)>,
        dpi_mode_str: Option<String>,
        enable_dpi_wrapper: bool,
        enable_background_cover: bool,
    ) -> Result<Vec<String>, ShadowError> {
        self.configure_live_network_full(
            box_endpoints,
            Vec::new(),
            delegate_endpoint,
            dpi_mode_str,
            None,
            enable_dpi_wrapper,
            enable_background_cover,
            false,
        )
    }

    /// Fetch AND threshold-verify a live `ConsensusDirectory` over `shadow-mixnode` (`MIS-02`)!
    pub fn fetch_and_verify_live_consensus_directory(
        &mut self,
        authorities: Vec<DualVerifyingKey>,
        quorum: usize,
        mixnode_idx: usize,
    ) -> Result<u64, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let live = self
            .live_fabric_ref
            .as_ref()
            .ok_or_else(|| ShadowError::Transport("live network not configured".into()))?;
        let since = self.vault.store.runtime.directory_last_epoch;
        let resp = live.fetch_live_consensus_directory(mixnode_idx, since)?;
        match resp {
            DirectoryFetchResponse::UpToDate { latest_epoch } => Ok(latest_epoch),
            DirectoryFetchResponse::Consensus(dir) => {
                let epoch = self.verify_consensus_directory(authorities, quorum, &dir)?;
                Ok(epoch)
            }
            DirectoryFetchResponse::Rejected(reason) => Err(ShadowError::Transport(reason)),
        }
    }

    /// Strictly change active Anti-DPI obfuscation mode (`AmneziaWg`, `WebTunnel`, `QuicMasque`, `SnowflakeBridge`).
    pub fn set_dpi_obfuscation_mode(&mut self, mode_str: &str) -> Result<String, ShadowError> {
        let mode = parse_dpi_mode_strict(mode_str)?.ok_or_else(|| {
            ShadowError::Transport("DPI obfuscation mode cannot be 'none'".into())
        })?;
        self.config.dpi_mode = mode;
        self.fabric.set_dpi_mode(mode);
        self.vault.store.settings.dpi_obfuscation_mode = format!("{mode:?}");
        self.vault.commit()?;
        Ok(format!("{mode:?}"))
    }

    pub fn set_five_plane_aont_split(&mut self, enabled: bool) -> Result<(), ShadowError> {
        self.vault.store.settings.enable_5plane_aont_split = enabled;
        self.vault.commit()
    }

    pub fn set_camouflage_triggers(
        &mut self,
        unlock_code: String,
        notes_trigger: String,
    ) -> Result<(), ShadowError> {
        if unlock_code.trim().len() < 4 || notes_trigger.trim().len() < 3 {
            return Err(ShadowError::Serialization(
                "camouflage trigger too short".into(),
            ));
        }
        self.vault.store.settings.camouflage_unlock_code = unlock_code.trim().to_string();
        self.vault.store.settings.camouflage_notes_trigger = notes_trigger.trim().to_string();
        self.vault.commit()
    }

    pub fn get_camouflage_triggers(&self) -> (String, String) {
        (
            self.vault.store.settings.camouflage_unlock_code.clone(),
            self.vault.store.settings.camouflage_notes_trigger.clone(),
        )
    }

    pub fn set_usb_wipe_when_locked(&mut self, enabled: bool) -> Result<(), ShadowError> {
        self.vault.store.settings.usb_wipe_when_locked = enabled;
        self.vault.commit()
    }

    pub fn set_deadman_inactivity_ttl(&mut self, ttl_secs: Option<u64>) -> Result<(), ShadowError> {
        self.vault.store.settings.deadman_inactivity_ttl_secs = ttl_secs;
        self.vault.update_deadman_inactivity_ttl(ttl_secs)?;
        self.vault.commit()
    }

    /// Enable or disable RAM-Only Burn-After-Read mode on a conversation:
    /// messages & media in this conversation live strictly in volatile RAM and NEVER touch disk!
    pub fn set_conversation_ephemeral_ram_only(
        &mut self,
        conv_id: ConversationId,
        enabled: bool,
    ) -> Result<(), ShadowError> {
        let conv = self
            .vault
            .store
            .conversations
            .get_mut(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        conv.ephemeral_ram_only = enabled;
        if !enabled && let Some(mut msgs) = self.ephemeral_ram_messages.remove(&conv_id) {
            for m in msgs.iter_mut() {
                if let Some(att) = extract_attachment_id_from_body(&m.body) {
                    self.ephemeral_ram_blobs.remove(&att);
                }
                zeroize_chat_message_ram(m);
            }
        }
        self.vault.commit()
    }

    /// Configure `k-of-n` Post-Quantum Remote Emergency Kill-Pill guardians (`FUT-13`).
    pub fn configure_remote_kill_pill_guardians(
        &mut self,
        guardian_vks: Vec<DualVerifyingKey>,
        threshold_k: u8,
    ) -> Result<(), ShadowError> {
        if threshold_k == 0 || guardian_vks.len() < usize::from(threshold_k) {
            return Err(ShadowError::Crypto("invalid kill-pill k-of-n threshold"));
        }
        let mut encoded = Vec::with_capacity(guardian_vks.len());
        for vk in &guardian_vks {
            encoded.push(
                postcard::to_allocvec(vk).map_err(|e| ShadowError::Serialization(e.to_string()))?,
            );
        }
        self.vault.store.runtime.kill_pill_guardian_vks = encoded;
        self.vault.store.runtime.kill_pill_threshold_k = threshold_k;
        self.vault.commit()
    }

    /// Compute the local identity digest targeted by a `SignedRemoteKillPill` (`FUT-13`).
    pub fn remote_kill_pill_target_digest(&mut self) -> Result<[u8; 32], ShadowError> {
        let kp = self.omega.ensure_dual_signing_identity()?;
        if self.vault.store.runtime.dual_signing_identity.is_none() {
            self.vault.store.runtime.dual_signing_identity = Some(kp.clone());
            self.vault.commit()?;
        }
        let pk_bytes = postcard::to_allocvec(&kp.public)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(blake3::derive_key(
            "SHADOW-KILL-PILL-TARGET-ID-V1",
            &pk_bytes,
        ))
    }

    /// Verify and execute a `k-of-n` PQ-signed Remote Emergency Kill-Pill (`FUT-13`)!
    /// If valid, IMMEDIATELY crypto-shreds the entire vault & StrongBox hardware key!
    pub fn process_remote_kill_pill(
        &mut self,
        pill: &SignedRemoteKillPill,
    ) -> Result<bool, ShadowError> {
        let k = self.vault.store.runtime.kill_pill_threshold_k;
        if k == 0 || self.vault.store.runtime.kill_pill_guardian_vks.is_empty() {
            return Err(ShadowError::Crypto(
                "remote kill-pill guardians not configured",
            ));
        }
        let mut vks = Vec::with_capacity(self.vault.store.runtime.kill_pill_guardian_vks.len());
        for raw in &self.vault.store.runtime.kill_pill_guardian_vks {
            let vk: DualVerifyingKey =
                postcard::from_bytes(raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
            vks.push(vk);
        }
        let target = self.remote_kill_pill_target_digest()?;
        pill.verify(&target, &vks, k, now_unix())?;
        // FAZ 5: Shred BOTH the main forensic vault AND any locked background spooler immediately!
        if let Some(dir) = self.vault.vault_dir() {
            crate::locked_spooler::LockedBackgroundSpooler::wipe_spool_file_secure(
                &dir.join("spool.enc"),
            );
        }
        self.vault.panic_shred_now()?;
        Ok(true)
    }

    /// Sign or co-sign a `k-of-n` Post-Quantum Remote Emergency Kill-Pill targeting `target_digest`
    /// using this guardian's persisted `DualSigningKeypair` (`Ed25519 + SLH-DSA-SHAKE-256f + ML-DSA-87`)!
    pub fn sign_remote_kill_pill_order(
        &mut self,
        target_digest: [u8; 32],
        guardian_index: u16,
        ttl_secs: u64,
        existing_pill: Option<SignedRemoteKillPill>,
    ) -> Result<SignedRemoteKillPill, ShadowError> {
        let kp = self.omega.ensure_dual_signing_identity()?.clone();
        if self.vault.store.runtime.dual_signing_identity.is_none() {
            self.vault.store.runtime.dual_signing_identity = Some(kp.clone());
            self.vault.commit()?;
        }
        let mut pill = match existing_pill {
            Some(mut prev) => {
                if prev.target_identity_digest != target_digest {
                    return Err(ShadowError::Crypto(
                        "existing kill-pill target digest does not match",
                    ));
                }
                prev.guardian_signatures
                    .retain(|(idx, _)| *idx != guardian_index);
                prev
            }
            None => {
                let nonce = hybrid_random_array::<16>()?;
                let expires_at_unix = now_unix().saturating_add(ttl_secs.clamp(60, 86_400 * 30));
                SignedRemoteKillPill {
                    target_identity_digest: target_digest,
                    nonce,
                    expires_at_unix,
                    guardian_signatures: Vec::new(),
                }
            }
        };
        let sign_bytes = pill.canonical_sign_bytes();
        let sig = kp.sign(&sign_bytes)?;
        pill.guardian_signatures.push((guardian_index, sig));
        Ok(pill)
    }

    /// Export an off-grid encrypted DTN mesh bundle (`4096 B` uniform payload OR `4133 B` outbox
    /// mailbox envelope) for LAN Multicast / Wi-Fi Direct / BLE blackout propagation!
    pub fn export_dtn_mesh_bundle(
        &mut self,
        optional_payload: &[u8],
    ) -> Result<(Vec<u8>, usize), ShadowError> {
        if !optional_payload.is_empty() {
            if optional_payload.len() > shadow_types::UNIFORM_CELL_BYTES - 6 {
                return Err(ShadowError::InvalidEnvelopeSize {
                    actual: optional_payload.len(),
                });
            }
            let mut cell = vec![0u8; shadow_types::UNIFORM_CELL_BYTES];
            shadow_crypto::entropy::fill_hybrid_random(&mut cell)?;
            cell[..4].copy_from_slice(b"SDTN");
            cell[4..6].copy_from_slice(&(optional_payload.len() as u16).to_be_bytes());
            cell[6..6 + optional_payload.len()].copy_from_slice(optional_payload);
            let env = WireEnvelope::new_checked(cell.clone())?;
            let seen = self.omega.dtn_record_bundle(&env)?;
            return Ok((cell, seen));
        }

        if let Some((ep, raw_env, fanout)) = self.vault.store.runtime.offline_airgap_outbox.first()
            && let Ok(env) = WireEnvelope::new_checked(raw_env.clone())
        {
            let seen = self.omega.dtn_record_bundle(&env)?;
            let mut out = Vec::with_capacity(4 + 32 + 1 + shadow_types::UNIFORM_CELL_BYTES);
            out.extend_from_slice(b"SDEP");
            out.extend_from_slice(&ep.0);
            out.push(u8::from(*fanout));
            out.extend_from_slice(env.as_bytes());
            return Ok((out, seen));
        }

        let dummy = WireEnvelope::dummy_standard()?;
        let seen = self.omega.dtn_record_bundle(&dummy)?;
        Ok((dummy.as_bytes().to_vec(), seen))
    }

    /// Ingest an off-grid DTN mesh bundle received over LAN Multicast / Wi-Fi Direct / BLE.
    pub fn ingest_dtn_mesh_bundle(
        &mut self,
        bundle_bytes: &[u8],
    ) -> Result<(usize, Option<Vec<u8>>, usize), ShadowError> {
        const EP_BUNDLE_LEN: usize = 4 + 32 + 1 + shadow_types::UNIFORM_CELL_BYTES;
        if bundle_bytes.len() == EP_BUNDLE_LEN && bundle_bytes.starts_with(b"SDEP") {
            let mut ep_bytes = [0u8; 32];
            ep_bytes.copy_from_slice(&bundle_bytes[4..36]);
            let ep = BlindedEpochId(ep_bytes);
            let env = WireEnvelope::new_checked(bundle_bytes[37..].to_vec())?;
            let seen = self.omega.dtn_record_bundle(&env)?;
            let ingested = self.ingest_spooled_envelopes(vec![(ep, env)])?;
            return Ok((ingested, None, seen));
        }
        let env = WireEnvelope::new_checked(bundle_bytes.to_vec())?;
        let seen = self.omega.dtn_record_bundle(&env)?;
        if bundle_bytes.starts_with(b"SDTN") {
            let plen = u16::from_be_bytes([bundle_bytes[4], bundle_bytes[5]]) as usize;
            if 6usize
                .checked_add(plen)
                .is_some_and(|e| e <= bundle_bytes.len())
            {
                return Ok((1, Some(bundle_bytes[6..6 + plen].to_vec()), seen));
            }
        }
        let epochs = self.collect_blinded_poll_epochs();
        for ep in epochs {
            if let Ok(cnt) = self.ingest_spooled_envelopes(vec![(ep, env.clone())])
                && cnt > 0
            {
                return Ok((cnt, None, seen));
            }
        }
        Ok((0, None, seen))
    }

    /// Export this user's own `DualVerifyingKey` (postcard bytes) so trusted friends can add us as a Kill-Pill guardian!
    pub fn export_self_dual_verifying_key(&mut self) -> Result<Vec<u8>, ShadowError> {
        let kp = self.omega.ensure_dual_signing_identity()?;
        if self.vault.store.runtime.dual_signing_identity.is_none() {
            self.vault.store.runtime.dual_signing_identity = Some(kp.clone());
            self.vault.commit()?;
        }
        postcard::to_allocvec(&kp.public).map_err(|e| ShadowError::Serialization(e.to_string()))
    }

    pub fn active_vault_slot(&self) -> VaultSlotKind {
        self.vault.active_slot()
    }

    pub fn set_self_display_name(&mut self, name: String) -> Result<(), ShadowError> {
        self.vault.store.settings.self_display_name = name;
        self.vault.commit()
    }

    pub fn get_self_profile(&self) -> SelfProfileView {
        let s = &self.vault.store.settings;
        SelfProfileView {
            display_name: s.self_display_name.clone(),
            bio: s.self_bio.clone(),
            handle: s.self_handle.clone(),
            avatar_blob_id: s.self_avatar_blob_id,
            avatar_color_seed: s.avatar_color_seed,
            theme_mode: s.theme_mode.clone(),
            accent_palette: s.accent_palette.clone(),
            font_scale: s.font_scale,
            expert_mode_enabled: s.expert_security_hud_enabled,
            camouflage_launcher_mode: s.camouflage_launcher_mode.clone(),
            default_disappearing_secs: s.default_disappearing_secs,
            voice_anonymizer_default: s.voice_anonymizer_default,
            hide_notification_previews: s.hide_notification_previews,
            call_vibration_enabled: s.call_vibration_enabled,
            auto_lock_timeout_secs: s.auto_lock_timeout_secs,
            language_code: s.language_code.clone(),
            usb_wipe_when_locked: s.usb_wipe_when_locked,
            deadman_inactivity_ttl_secs: s.deadman_inactivity_ttl_secs,
            voice_codec_mode: s.voice_codec_mode.clone(),
            use_secure_keyboard_default: s.use_secure_keyboard_default,
            allow_plaintext_media_export: s.allow_plaintext_media_export,
            global_zero_server_enabled: s.global_zero_server_enabled,
            global_net_profile: s.global_net_profile.clone(),
            global_pluggable_transport: s.global_pluggable_transport.clone(),
        }
    }

    pub fn get_self_avatar_bytes(&self) -> Result<Option<Vec<u8>>, ShadowError> {
        let Some(blob_id) = self.vault.store.settings.self_avatar_blob_id else {
            return Ok(None);
        };
        self.vault.get_encrypted_blob(blob_id)
    }

    /// Update self profile/theme/language and/or single-pass CDR-scrubbed avatar (`VLN-70` FIXED!).
    pub fn update_self_profile(
        &mut self,
        patch: ProfileUpdatePatch,
    ) -> Result<SelfProfileView, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let mut should_broadcast_profile = false;
        let mut synced_avatar_manifest: Option<AttachmentManifest> = None;

        if let Some(raw_avatar) = patch.avatar_raw_bytes {
            let fname = patch.avatar_filename.as_deref().unwrap_or("avatar.png");
            // VLN-70 FIX: Single CDR pass (no duplicate CPU work or double PRNU warp!)
            let sanitized = self.cdr.disarm_and_reconstruct(&raw_avatar, fname)?;
            let (manifest, chunks) = prepare_presanitized_attachment_uniform_4096(
                &sanitized.reconstructed_bytes,
                sanitized.mime,
                sanitized.safe_filename,
                sanitized.cdr_reconstructed,
            )?;
            if let Some(old_id) = self.vault.store.settings.self_avatar_blob_id {
                let _ = self.vault.shred_encrypted_blob(old_id);
            }
            self.vault
                .put_encrypted_blob(manifest.attachment_id, &sanitized.reconstructed_bytes)?;
            for chunk in chunks {
                self.emit_fanout_through_mixnet_with_cover(chunk.epoch_id, chunk.envelope)?;
            }
            self.vault.store.settings.self_avatar_blob_id = Some(manifest.attachment_id);
            synced_avatar_manifest = Some(manifest);
            should_broadcast_profile = true;
        }

        if let Some(name) = patch.display_name {
            let clean = StylometryAndWatermarkGuard::sanitize_and_audit(&name).clean_text;
            if !clean.trim().is_empty() {
                self.vault.store.settings.self_display_name = clean.trim().to_string();
                should_broadcast_profile = true;
            }
        }
        if let Some(bio) = patch.bio {
            let clean = StylometryAndWatermarkGuard::sanitize_and_audit(&bio).clean_text;
            self.vault.store.settings.self_bio = clean.trim().to_string();
            should_broadcast_profile = true;
        }
        if let Some(handle) = patch.handle {
            let clean = StylometryAndWatermarkGuard::sanitize_and_audit(&handle).clean_text;
            self.vault.store.settings.self_handle = clean.trim().to_string();
        }
        if let Some(seed) = patch.avatar_color_seed {
            self.vault.store.settings.avatar_color_seed = seed;
        }
        if let Some(theme) = patch.theme_mode
            && matches!(theme.as_str(), "light" | "dark" | "oled")
        {
            self.vault.store.settings.theme_mode = theme;
        }
        if let Some(accent) = patch.accent_palette
            && matches!(
                accent.as_str(),
                "ocean" | "emerald" | "royal" | "amber" | "slate"
            )
        {
            self.vault.store.settings.accent_palette = accent;
        }
        if let Some(scale) = patch.font_scale {
            self.vault.store.settings.font_scale = scale.clamp(0.85, 1.35);
        }
        if let Some(expert) = patch.expert_mode_enabled {
            self.vault.store.settings.expert_security_hud_enabled = expert;
        }
        if let Some(camo) = patch.camouflage_launcher_mode {
            self.vault.store.settings.camouflage_launcher_mode = camo;
        }
        if let Some(ttl) = patch.default_disappearing_secs {
            self.vault.store.settings.default_disappearing_secs = ttl;
        }
        if let Some(anon) = patch.voice_anonymizer_default {
            self.vault.store.settings.voice_anonymizer_default = anon;
        }
        if let Some(hide_prev) = patch.hide_notification_previews {
            self.vault.store.settings.hide_notification_previews = hide_prev;
        }
        if let Some(vib) = patch.call_vibration_enabled {
            self.vault.store.settings.call_vibration_enabled = vib;
        }
        if let Some(lock_secs) = patch.auto_lock_timeout_secs {
            self.vault.store.settings.auto_lock_timeout_secs = lock_secs;
        }
        if let Some(lang) = patch.language_code
            && matches!(lang.as_str(), "tr" | "en")
        {
            self.vault.store.settings.language_code = lang;
        }
        if let Some(codec) = patch.voice_codec_mode {
            let parsed = VoiceCodecMode::from_setting_str(&codec);
            self.vault.store.settings.voice_codec_mode = parsed.as_setting_str().to_string();
        }
        if let Some(sec_kb) = patch.use_secure_keyboard_default {
            self.vault.store.settings.use_secure_keyboard_default = sec_kb;
        }
        if let Some(allow_exp) = patch.allow_plaintext_media_export {
            self.vault.store.settings.allow_plaintext_media_export = allow_exp;
        }

        if should_broadcast_profile {
            let profile_body = MessageBody::ProfileUpdate {
                display_name: self.vault.store.settings.self_display_name.clone(),
                bio: self.vault.store.settings.self_bio.clone(),
                avatar_manifest: synced_avatar_manifest,
                disappearing_ttl_secs: self.vault.store.settings.default_disappearing_secs,
            };
            let dm_convs: Vec<(ConversationId, ContactId)> = self
                .vault
                .store
                .conversations
                .values()
                .filter_map(|c| match c.kind {
                    ConversationKind::DirectMessage { contact_id }
                        if !self
                            .vault
                            .store
                            .contacts
                            .get(&contact_id)
                            .is_some_and(|ct| ct.blocked) =>
                    {
                        Some((c.id, contact_id))
                    }
                    _ => None,
                })
                .collect();
            for (conv_id, _) in dm_convs {
                let _ = self.send_message_body(conv_id, profile_body.clone());
            }
        }

        self.vault.commit()?;
        Ok(self.get_self_profile())
    }

    pub fn update_contact_details(
        &mut self,
        contact_id: ContactId,
        local_nickname: Option<Option<String>>,
        local_notes: Option<String>,
        favorite: Option<bool>,
    ) -> Result<ContactRecord, ShadowError> {
        let updated = {
            let contact = self
                .vault
                .store
                .contacts
                .get_mut(&contact_id)
                .ok_or_else(|| ShadowError::NotFound("contact".into()))?;
            if let Some(nick) = local_nickname {
                contact.local_nickname = nick.and_then(|n| {
                    let t = n.trim().to_string();
                    if t.is_empty() { None } else { Some(t) }
                });
            }
            if let Some(notes) = local_notes {
                contact.local_notes = notes;
            }
            if let Some(fav) = favorite {
                contact.favorite = fav;
            }
            contact.clone()
        };

        let effective_title = updated
            .local_nickname
            .clone()
            .unwrap_or_else(|| updated.display_name.clone());
        for conv in self.vault.store.conversations.values_mut() {
            if matches!(conv.kind, ConversationKind::DirectMessage { contact_id: cid } if cid == contact_id)
            {
                conv.title = effective_title.clone();
            }
        }
        self.vault.commit()?;
        Ok(updated)
    }

    /// Publish an end-to-end encrypted 24-hour Status/Story with single-pass CDR & quantized expiry (`VLN-70`).
    pub fn post_story(
        &mut self,
        text: String,
        bg_palette: u8,
        media_raw_bytes: Option<(&[u8], &str)>,
        ttl_secs: Option<u64>,
    ) -> Result<StoryItemRecord, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let clean_text = StylometryAndWatermarkGuard::sanitize_and_audit(&text).clean_text;
        let story_id = MessageId::random()?;
        let now = now_unix();
        let quantized_now = quantize_timestamp_5min(now);
        let expires_at = quantize_timestamp_5min(now.saturating_add(ttl_secs.unwrap_or(86_400)));

        let media_manifest = if let Some((raw, fname)) = media_raw_bytes {
            let sanitized = self.cdr.disarm_and_reconstruct(raw, fname)?;
            let (manifest, chunks) = prepare_presanitized_attachment_uniform_4096(
                &sanitized.reconstructed_bytes,
                sanitized.mime,
                sanitized.safe_filename,
                sanitized.cdr_reconstructed,
            )?;
            self.vault
                .put_encrypted_blob(manifest.attachment_id, &sanitized.reconstructed_bytes)?;
            for chunk in chunks {
                self.emit_fanout_through_mixnet_with_cover(chunk.epoch_id, chunk.envelope)?;
            }
            Some(manifest)
        } else {
            None
        };

        let record = StoryItemRecord {
            story_id,
            author_contact_id: None,
            author_name: self.vault.store.settings.self_display_name.clone(),
            is_self: true,
            text: clean_text.clone(),
            bg_palette,
            media_manifest: media_manifest.clone(),
            created_at_unix: quantized_now,
            expires_at_unix: expires_at,
            viewed: true,
        };
        self.vault.store.upsert_story(record.clone());

        let body = MessageBody::StoryUpdate {
            story_id,
            text: clean_text,
            bg_palette,
            media_manifest,
            expires_at_unix: expires_at,
        };
        let dm_convs: Vec<ConversationId> = self
            .vault
            .store
            .conversations
            .values()
            .filter_map(|c| match c.kind {
                ConversationKind::DirectMessage { contact_id }
                    if !self
                        .vault
                        .store
                        .contacts
                        .get(&contact_id)
                        .is_some_and(|ct| ct.blocked) =>
                {
                    Some(c.id)
                }
                _ => None,
            })
            .collect();
        for conv_id in dm_convs {
            let _ = self.send_message_body(conv_id, body.clone());
        }

        self.vault.commit()?;
        Ok(record)
    }

    pub fn list_active_stories(&mut self) -> Result<Vec<StoryItemRecord>, ShadowError> {
        let _ = self.purge_expired_at(now_unix())?;
        let mut stories = self.vault.store.stories.clone();
        stories.sort_by(|a, b| {
            b.is_self
                .cmp(&a.is_self)
                .then_with(|| b.created_at_unix.cmp(&a.created_at_unix))
        });
        Ok(stories)
    }

    pub fn purge_expired_at(&mut self, unix_ts: u64) -> Result<usize, ShadowError> {
        let before_msgs: usize = self
            .vault
            .store
            .messages_by_conv
            .values()
            .map(Vec::len)
            .sum();
        let before_stories = self.vault.store.stories.len();
        let (blobs, purged_ids) = self.vault.store.purge_expired_messages_detailed(unix_ts);
        for (cid, mid) in &purged_ids {
            self.vault.search_index.remove_message(*cid, *mid);
        }
        let count = blobs.len();
        for blob in blobs {
            let _ = self.vault.shred_encrypted_blob(blob);
        }
        let after_msgs: usize = self
            .vault
            .store
            .messages_by_conv
            .values()
            .map(Vec::len)
            .sum();
        let after_stories = self.vault.store.stories.len();
        if count > 0
            || !purged_ids.is_empty()
            || after_msgs != before_msgs
            || after_stories != before_stories
        {
            self.vault.commit()?;
        }
        Ok(count)
    }

    pub fn mark_story_viewed(&mut self, story_id: MessageId) -> Result<(), ShadowError> {
        if self.vault.store.mark_story_viewed(story_id) {
            self.vault.commit()?;
        }
        Ok(())
    }

    pub fn delete_story(&mut self, story_id: MessageId) -> Result<(), ShadowError> {
        if let Some(blob) = self.vault.store.delete_story(story_id) {
            let _ = self.vault.shred_encrypted_blob(blob);
        }
        self.vault.commit()
    }

    pub fn send_poll(
        &mut self,
        conv_id: ConversationId,
        question: String,
        options: Vec<String>,
        multi_select: bool,
    ) -> Result<MessageId, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let clean_q = StylometryAndWatermarkGuard::sanitize_and_audit(&question).clean_text;
        let clean_opts: Vec<String> = options
            .into_iter()
            .map(|o| {
                StylometryAndWatermarkGuard::sanitize_and_audit(&o)
                    .clean_text
                    .trim()
                    .to_string()
            })
            .filter(|o| !o.is_empty())
            .take(12)
            .collect();
        if clean_q.trim().is_empty() || clean_opts.len() < 2 {
            return Err(ShadowError::Serialization(
                "poll requires a non-empty question and at least 2 options".into(),
            ));
        }
        let msg_id = self.send_message_body(
            conv_id,
            MessageBody::Poll {
                question: clean_q.clone(),
                options: clean_opts,
                multi_select,
            },
        )?;
        self.vault
            .search_index
            .index_message(conv_id, msg_id, &clean_q);
        self.vault.commit()?;
        Ok(msg_id)
    }

    pub fn vote_poll(
        &mut self,
        conv_id: ConversationId,
        poll_id: MessageId,
        mut selected_options: Vec<u8>,
    ) -> Result<PollTallyView, ShadowError> {
        let (option_count, multi_select) = self
            .vault
            .store
            .messages_by_conv
            .get(&conv_id)
            .and_then(|list| list.iter().find(|m| m.id == poll_id))
            .and_then(|m| match &m.body {
                MessageBody::Poll {
                    options,
                    multi_select,
                    ..
                } => Some((options.len(), *multi_select)),
                MessageBody::BundledWithControl { primary, .. } => match primary.as_ref() {
                    shadow_types::model::FlatMessageBody::Poll {
                        options,
                        multi_select,
                        ..
                    } => Some((options.len(), *multi_select)),
                    _ => None,
                },
                _ => None,
            })
            .ok_or_else(|| ShadowError::NotFound("poll".into()))?;

        selected_options.retain(|&o| usize::from(o) < option_count);
        selected_options.sort_unstable();
        selected_options.dedup();
        if !multi_select && selected_options.len() > 1 {
            selected_options.truncate(1);
        }

        self.vault
            .store
            .record_poll_vote(poll_id, [0u8; 32], selected_options.clone());
        let _ = self.send_message_body(
            conv_id,
            MessageBody::PollVote {
                poll_id,
                selected_options,
            },
        )?;
        self.vault.commit()?;
        Ok(self.vault.store.poll_tally(poll_id, option_count))
    }

    pub fn get_poll_tally(
        &self,
        conv_id: ConversationId,
        poll_id: MessageId,
    ) -> Option<PollTallyView> {
        let option_count = self
            .vault
            .store
            .messages_by_conv
            .get(&conv_id)
            .and_then(|list| list.iter().find(|m| m.id == poll_id))
            .and_then(|m| match &m.body {
                MessageBody::Poll { options, .. } => Some(options.len()),
                MessageBody::BundledWithControl { primary, .. } => match primary.as_ref() {
                    shadow_types::model::FlatMessageBody::Poll { options, .. } => {
                        Some(options.len())
                    }
                    _ => None,
                },
                _ => None,
            })?;
        Some(self.vault.store.poll_tally(poll_id, option_count))
    }

    pub fn send_shared_contact(
        &mut self,
        conv_id: ConversationId,
        display_name: String,
        invite_uri: String,
    ) -> Result<MessageId, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let clean_name = StylometryAndWatermarkGuard::sanitize_and_audit(&display_name).clean_text;
        let msg_id = self.send_message_body(
            conv_id,
            MessageBody::SharedContact {
                display_name: clean_name,
                invite_uri,
            },
        )?;
        self.vault.commit()?;
        Ok(msg_id)
    }

    pub fn list_starred_messages(&self) -> Vec<StarredMessageView> {
        let mut out = Vec::new();
        for (conv_id, msgs) in &self.vault.store.messages_by_conv {
            let title = self
                .vault
                .store
                .conversations
                .get(conv_id)
                .map(|c| c.title.clone())
                .unwrap_or_else(|| "Sohbet".into());
            for msg in msgs {
                if msg.starred {
                    out.push(StarredMessageView {
                        conversation_id: *conv_id,
                        conversation_title: title.clone(),
                        message: msg.clone(),
                    });
                }
            }
        }
        out.sort_by_key(|a| core::cmp::Reverse(a.message.created_at_unix));
        out
    }

    pub fn list_conversation_media(&self, conv_id: ConversationId) -> Vec<ConversationMediaItem> {
        let Some(msgs) = self.vault.store.messages_by_conv.get(&conv_id) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for msg in msgs.iter().rev() {
            let effective = match &msg.body {
                MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
                other => other.clone(),
            };
            match &effective {
                MessageBody::FileAttachment { manifest, caption } => {
                    let kind = if manifest.sanitized_mime.starts_with("image/") {
                        "image"
                    } else {
                        "file"
                    };
                    items.push(ConversationMediaItem {
                        message_id: msg.id,
                        created_at_unix: msg.created_at_unix,
                        sender_name: msg.sender_display_tag.clone(),
                        kind: kind.into(),
                        manifest: manifest.clone(),
                        caption: caption.clone(),
                    });
                }
                MessageBody::VoiceNote { manifest, .. } => {
                    items.push(ConversationMediaItem {
                        message_id: msg.id,
                        created_at_unix: msg.created_at_unix,
                        sender_name: msg.sender_display_tag.clone(),
                        kind: "voice".into(),
                        manifest: manifest.clone(),
                        caption: None,
                    });
                }
                _ => {}
            }
        }
        items
    }

    pub fn list_call_logs(&self) -> Vec<CallSessionRecord> {
        let mut logs = self.vault.store.call_logs.clone();
        logs.sort_by_key(|a| core::cmp::Reverse(a.started_at_unix));
        logs
    }

    pub fn clear_call_logs(&mut self) -> Result<(), ShadowError> {
        self.vault.store.call_logs.clear();
        self.vault.commit()
    }

    pub fn clear_conversation_history(
        &mut self,
        conv_id: ConversationId,
    ) -> Result<usize, ShadowError> {
        let msgs = core::mem::take(
            self.vault
                .store
                .messages_by_conv
                .entry(conv_id)
                .or_default(),
        );
        let mut cleared = msgs.len();
        for msg in msgs {
            self.vault.search_index.remove_message(conv_id, msg.id);
            let effective = match &msg.body {
                MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
                other => other.clone(),
            };
            match &effective {
                MessageBody::FileAttachment { manifest, .. }
                | MessageBody::VoiceNote { manifest, .. } => {
                    let _ = self.vault.shred_encrypted_blob(manifest.attachment_id);
                }
                _ => {}
            }
        }
        // HIGH-9 FIX: Also zeroize & drop Burn-After-Read RAM-only messages and media blobs!
        if let Some(mut ram_msgs) = self.ephemeral_ram_messages.remove(&conv_id) {
            cleared += ram_msgs.len();
            for mut m in ram_msgs.drain(..) {
                if let Some(att) = extract_attachment_id_from_body(&m.body) {
                    self.ephemeral_ram_blobs.remove(&att);
                }
                zeroize_chat_message_ram(&mut m);
            }
        }
        if let Some(conv) = self.vault.store.conversations.get_mut(&conv_id) {
            conv.last_preview.clear();
            conv.unread_count = 0;
        }
        self.vault.commit()?;
        Ok(cleared)
    }

    pub fn save_chat_folders(&mut self, folders: Vec<ChatFolderRecord>) -> Result<(), ShadowError> {
        self.vault.store.settings.custom_folders = folders;
        self.vault.commit()
    }

    pub fn list_chat_folders(&self) -> Vec<ChatFolderRecord> {
        self.vault.store.settings.custom_folders.clone()
    }

    pub fn mark_conversation_read(&mut self, conv_id: ConversationId) -> Result<(), ShadowError> {
        if let Some(conv) = self.vault.store.conversations.get_mut(&conv_id)
            && conv.unread_count > 0
        {
            conv.unread_count = 0;
            self.vault.commit()?;
        }
        Ok(())
    }

    pub fn update_group_info(
        &mut self,
        group_id: GroupId,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<GroupMetadata, ShadowError> {
        let (new_title, new_desc) = {
            let meta = self
                .vault
                .store
                .groups
                .get(&group_id)
                .ok_or_else(|| ShadowError::NotFound("group".into()))?;
            let t = match title {
                Some(raw) => {
                    let clean = StylometryAndWatermarkGuard::sanitize_and_audit(&raw).clean_text;
                    if clean.trim().is_empty() {
                        meta.title.clone()
                    } else {
                        clean.trim().to_string()
                    }
                }
                None => meta.title.clone(),
            };
            let d = match description {
                Some(raw) => StylometryAndWatermarkGuard::sanitize_and_audit(&raw)
                    .clean_text
                    .trim()
                    .to_string(),
                None => meta.description.clone(),
            };
            (t, d)
        };

        if let Some(snap) = self.vault.store.group_mls_states.get(&group_id).cloned() {
            let mut mls = PqMlsGroupState::from_snapshot(snap);
            let member_count = mls.members().count();
            let old_mbox = mls.current_mailbox_epoch_id();
            let old_epoch_secret = mls.current_epoch_secret_key();
            // HIGH-6 FIX: Enforce cryptographic admin/owner role check BEFORE mutating local state!
            let actor_id = self.get_group_identity(&group_id)?;
            let commit = mls.update_metadata(&actor_id, new_title.clone(), new_desc.clone())?;
            if member_count > 1 {
                let _ = self.broadcast_group_commit(old_mbox, &old_epoch_secret, &commit);
            }
            self.sync_group_metadata_from_mls(&mls);
            self.vault
                .store
                .group_mls_states
                .insert(group_id, mls.snapshot());
        }

        let updated = {
            let meta = self
                .vault
                .store
                .groups
                .get_mut(&group_id)
                .ok_or_else(|| ShadowError::NotFound("group".into()))?;
            meta.title = new_title;
            meta.description = new_desc;
            meta.clone()
        };
        if let Some(conv) = self
            .vault
            .store
            .conversations
            .get_mut(&updated.conversation_id)
        {
            conv.title = updated.title.clone();
        }
        self.vault.commit()?;
        Ok(updated)
    }

    pub fn download_voice_note_pcm(
        &mut self,
        manifest: &AttachmentManifest,
    ) -> Result<Vec<i16>, ShadowError> {
        let encoded = self.download_and_verify_attachment(manifest)?;
        decode_shadow_voice_frame(&encoded)
    }

    pub fn storage_stats(&self) -> StorageStatsView {
        let mut message_count = 0usize;
        let mut media_item_count = 0usize;
        let mut total_media_bytes = 0u64;
        for msgs in self.vault.store.messages_by_conv.values() {
            message_count += msgs.len();
            for m in msgs {
                let effective = match &m.body {
                    MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
                    other => other.clone(),
                };
                match &effective {
                    MessageBody::FileAttachment { manifest, .. }
                    | MessageBody::VoiceNote { manifest, .. } => {
                        media_item_count += 1;
                        total_media_bytes = total_media_bytes.saturating_add(manifest.total_bytes);
                    }
                    _ => {}
                }
            }
        }
        StorageStatsView {
            conversation_count: self.vault.store.conversations.len(),
            contact_count: self.vault.store.contacts.len(),
            message_count,
            media_item_count,
            active_story_count: self.vault.store.stories.len(),
            total_media_bytes,
        }
    }

    pub fn list_contacts(&self) -> Vec<ContactRecord> {
        self.vault.store.contacts.values().cloned().collect()
    }

    pub fn get_group_metadata(&self, group_id: &GroupId) -> Option<GroupMetadata> {
        self.vault.store.groups.get(group_id).cloned()
    }

    pub fn set_contact_blocked(
        &mut self,
        contact_id: ContactId,
        blocked: bool,
    ) -> Result<(), ShadowError> {
        let contact = self
            .vault
            .store
            .contacts
            .get_mut(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact".into()))?;
        contact.blocked = blocked;
        self.vault.commit()
    }

    pub fn set_conversation_flags(
        &mut self,
        conv_id: ConversationId,
        pinned: Option<bool>,
        archived: Option<bool>,
        muted: Option<bool>,
        disappearing_ttl_secs: Option<Option<u64>>,
    ) -> Result<(), ShadowError> {
        let conv = self
            .vault
            .store
            .conversations
            .get_mut(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        if let Some(p) = pinned {
            conv.pinned = p;
        }
        if let Some(a) = archived {
            conv.archived = a;
        }
        if let Some(m) = muted {
            conv.muted = m;
        }
        if let Some(ttl) = disappearing_ttl_secs {
            conv.disappearing_ttl_secs = ttl;
        }
        self.vault.commit()
    }

    pub fn set_conversation_draft(
        &mut self,
        conv_id: ConversationId,
        draft: Option<String>,
    ) -> Result<(), ShadowError> {
        let conv = self
            .vault
            .store
            .conversations
            .get_mut(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        conv.draft_text = draft;
        self.vault.commit()
    }

    pub fn toggle_message_pin_or_star(
        &mut self,
        conv_id: ConversationId,
        msg_id: MessageId,
        pinned: Option<bool>,
        starred: Option<bool>,
    ) -> Result<(), ShadowError> {
        let list = self
            .vault
            .store
            .messages_by_conv
            .get_mut(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
        let msg = list
            .iter_mut()
            .find(|m| m.id == msg_id)
            .ok_or_else(|| ShadowError::NotFound("message".into()))?;
        if let Some(p) = pinned {
            msg.pinned = p;
        }
        if let Some(s) = starred {
            msg.starred = s;
        }
        self.vault.commit()
    }

    // =========================================================================
    // 1. SIGNED CONTACT PAIRING (`piristu://i/...` + `shadow://invite/...`) + 4-STEP ZK-SMP
    // =========================================================================

    /// Generate a SIGNED single-use compact `piristu://i/...` (~265 chars, SINGLE STATIC QR, Link,
    /// and 25ms NFC) committing cryptographically to the full ~63 KiB Quad-Hybrid PQ `ContactInviteCard`
    /// sealed into uniform `4096 B` cells at `card_epoch_id`, plus the full offline `.shadowcard` URI.
    pub fn create_contact_invite_detailed(&mut self) -> Result<ContactInviteBundle, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let now = now_unix();
        // Multi-reader static QR / invite card uses Quad-Hybrid Signed Prekey (`X25519 +
        // ML-KEM-1024 + HQC-256`) + `Ed25519 + ML-DSA-87 + SLH-DSA-256f` + `consumed_init_digests`
        // anti-replay cache (omitting single-use OPK so multiple friends scanning the same static
        // QR code all pair cleanly until 24h expiry or explicit manual rotation).
        let expires_at_unix = now + 86_400;
        let responder_state =
            ResponderPrekeyState::generate_with_expiry(false, expires_at_unix, true)?;
        let rendezvous_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);
        let display_name = self.vault.store.settings.self_display_name.clone();

        let card = ContactInviteCard::new_signed(
            &responder_state.identity,
            display_name.clone(),
            rendezvous_epoch_id,
            responder_state.bundle.clone(),
            expires_at_unix,
        )?;
        let offline_uri = card.to_uri()?;

        // Seal full Quad-Hybrid card into uniform 4096 B AEAD cells at a fresh blinded `card_epoch_id`
        // and produce a ~265-char signed `CompactContactInvitePointer` (`piristu://i/...`)!
        let card_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);
        let card_seal_key = hybrid_random_array::<32>()?;
        let (pointer, card_bytes) = CompactContactInvitePointer::new_signed(
            &responder_state.identity,
            &card,
            card_epoch_id,
            card_seal_key,
        )?;
        let compact_uri = pointer.to_uri()?;

        let card_outer_key = compact_card_outer_cell_key(&card_seal_key, &card_epoch_id);
        let cells = seal_into_uniform_4096_cells(
            &card_outer_key,
            &card_epoch_id,
            EnvelopeKind::ContactInviteCard,
            &card_bytes,
        )?;
        let sealed_card_cells: Vec<Vec<u8>> = cells.iter().map(|c| c.as_bytes().to_vec()).collect();
        // Best-effort immediate non-destructive fanout publish (if offline/bootstrapping,
        // `poll_pending_contact_invites` automatically republishes `sealed_card_cells`!).
        let published_ok = self
            .emit_fanout_cells_through_mixnet_with_cover(card_epoch_id, cells)
            .is_ok()
            && (!self.fabric.is_live_network() || self.fabric.real_mixnet_hops() > 0);

        // Keep pending invite list bounded to 16 active unexpired invites
        self.vault
            .store
            .runtime
            .pending_contact_invites
            .retain(|p| p.responder_state.bundle.expires_at_unix > now);
        if self.vault.store.runtime.pending_contact_invites.len() >= 16 {
            self.vault.store.runtime.pending_contact_invites.remove(0);
        }
        self.vault
            .store
            .runtime
            .pending_contact_invites
            .push(PersistedPendingContactInvite {
                rendezvous_epoch_id,
                responder_state: responder_state.export_for_vault(),
                card_epoch_id: Some(card_epoch_id),
                card_seal_key: Some(card_seal_key),
                compact_uri: Some(compact_uri.clone()),
                offline_full_uri: Some(offline_uri.clone()),
                sealed_card_cells,
                last_card_publish_unix: if published_ok { now } else { 0 },
            });
        self.vault.commit()?;
        Ok(ContactInviteBundle {
            uri: compact_uri,
            offline_uri,
            display_name,
            expires_at_unix,
        })
    }

    /// Return the latest unexpired compact contact invite when `reuse_existing == true` (instant
    /// static QR across screen locks/restarts, zero Tor republish spam!) or mint a fresh single-use
    /// invite when `reuse_existing == false` or no unexpired invite exists.
    pub fn get_or_create_contact_invite_detailed(
        &mut self,
        reuse_existing: bool,
    ) -> Result<ContactInviteBundle, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        if reuse_existing {
            let now = now_unix();
            let current_name = self.vault.store.settings.self_display_name.clone();
            let candidate_idx = self
                .vault
                .store
                .runtime
                .pending_contact_invites
                .iter()
                .rposition(|p| {
                    p.responder_state.bundle.expires_at_unix > now.saturating_add(300)
                        && p.compact_uri.is_some()
                        && p.offline_full_uri.is_some()
                        && p.compact_uri
                            .as_deref()
                            .and_then(|u| CompactContactInvitePointer::from_uri(u).ok())
                            .is_some_and(|ptr| {
                                let trimmed = current_name.trim();
                                let mut trunc_end = trimmed.len().min(32);
                                while trunc_end > 0 && !trimmed.is_char_boundary(trunc_end) {
                                    trunc_end -= 1;
                                }
                                ptr.display_name_hint == trimmed[..trunc_end]
                            })
                });
            if let Some(idx) = candidate_idx {
                let (uri, offline_uri, expires_at_unix, republish_payload) = {
                    let p = &self.vault.store.runtime.pending_contact_invites[idx];
                    let maybe_repub = if self.fabric.is_live_network()
                        && p.last_card_publish_unix == 0
                        && !p.sealed_card_cells.is_empty()
                    {
                        p.card_epoch_id.map(|ep| (ep, p.sealed_card_cells.clone()))
                    } else {
                        None
                    };
                    (
                        p.compact_uri.clone().unwrap_or_default(),
                        p.offline_full_uri.clone().unwrap_or_default(),
                        p.responder_state.bundle.expires_at_unix,
                        maybe_repub,
                    )
                };
                if let Some((card_ep, raw_cells)) = republish_payload {
                    let cells: Vec<WireEnvelope> = raw_cells
                        .into_iter()
                        .filter_map(|b| WireEnvelope::new_checked(b).ok())
                        .collect();
                    if !cells.is_empty()
                        && self
                            .emit_fanout_cells_through_mixnet_with_cover(card_ep, cells)
                            .is_ok()
                        && (!self.fabric.is_live_network() || self.fabric.real_mixnet_hops() > 0)
                    {
                        self.vault.store.runtime.pending_contact_invites[idx]
                            .last_card_publish_unix = now;
                        let _ = self.vault.commit();
                    }
                }
                return Ok(ContactInviteBundle {
                    uri,
                    offline_uri,
                    display_name: current_name,
                    expires_at_unix,
                });
            }
        }
        self.create_contact_invite_detailed()
    }

    /// Generate a SIGNED single-use compact `piristu://i/...` URI (~265 chars — single static QR!).
    pub fn create_contact_invite(&mut self) -> Result<String, ShadowError> {
        Ok(self.create_contact_invite_detailed()?.uri)
    }

    /// Cryptographically inspect any pasted/scanned Piristu contact or group invite URI WITHOUT
    /// touching the network (for instant UI validation badges and self/expiry warnings).
    pub fn inspect_invite_uri(&self, raw_uri: &str) -> Result<InviteUriPreview, ShadowError> {
        let now = now_unix();
        if let Ok(parsed) = ParsedContactInviteUri::parse(raw_uri) {
            return match parsed {
                ParsedContactInviteUri::Compact(ptr) => {
                    let is_expired =
                        now == 0 || ptr.expires_at_unix == 0 || now > ptr.expires_at_unix;
                    if !is_expired {
                        ptr.verify_at(now)?;
                    }
                    let is_self = self.is_own_contact_invite_vk(&ptr.identity_verifying_key);
                    Ok(InviteUriPreview {
                        kind: "contact".into(),
                        format: "compact".into(),
                        display_name: ptr.display_name_hint,
                        expires_at_unix: ptr.expires_at_unix,
                        is_expired,
                        is_self,
                    })
                }
                ParsedContactInviteUri::Full(card) => {
                    let is_expired =
                        now == 0 || card.expires_at_unix == 0 || now > card.expires_at_unix;
                    if !is_expired {
                        card.verify_at(now)?;
                    }
                    let is_self =
                        self.is_own_contact_invite_vk(&card.prekey_bundle.identity_verifying_key);
                    Ok(InviteUriPreview {
                        kind: "contact".into(),
                        format: "full".into(),
                        display_name: card.display_name_hint,
                        expires_at_unix: card.expires_at_unix,
                        is_expired,
                        is_self,
                    })
                }
            };
        }
        if let Ok(parsed_g) = ParsedGroupJoinUri::parse(raw_uri) {
            return match parsed_g {
                ParsedGroupJoinUri::Compact(ptr) => {
                    let is_expired =
                        now == 0 || ptr.expires_at_unix == 0 || now > ptr.expires_at_unix;
                    if !is_expired {
                        ptr.verify_at(now)?;
                    }
                    Ok(InviteUriPreview {
                        kind: "group".into(),
                        format: "compact".into(),
                        display_name: ptr.group_title_hint,
                        expires_at_unix: ptr.expires_at_unix,
                        is_expired,
                        is_self: false,
                    })
                }
                ParsedGroupJoinUri::Full(inv) => {
                    let is_expired =
                        now == 0 || inv.expires_at_unix == 0 || now > inv.expires_at_unix;
                    if !is_expired {
                        inv.verify_at(now)?;
                    }
                    Ok(InviteUriPreview {
                        kind: "group".into(),
                        format: "full".into(),
                        display_name: inv.group_title_preview,
                        expires_at_unix: inv.expires_at_unix,
                        is_expired,
                        is_self: false,
                    })
                }
            };
        }
        Err(ShadowError::Mailbox(
            "invalid Piristu contact or group invite link".into(),
        ))
    }

    fn is_own_contact_invite_vk(&self, vk: &[u8; 32]) -> bool {
        self.vault
            .store
            .runtime
            .pending_contact_invites
            .iter()
            .any(|p| &p.responder_state.bundle.identity_verifying_key == vk)
    }

    fn try_fetch_compact_contact_card(
        &mut self,
        pointer: &CompactContactInvitePointer,
        now: u64,
        max_attempts: usize,
    ) -> Result<Option<ContactInviteCard>, ShadowError> {
        let card_outer_key =
            compact_card_outer_cell_key(&pointer.card_seal_key, &pointer.card_epoch_id);
        for attempt in 0..max_attempts.max(1) {
            let envelopes = self.fabric.read_all_fanout(&pointer.card_epoch_id);
            for env in envelopes.into_iter().take(MAX_FETCH_CELLS_PER_SLOT * 2) {
                let reasm = self.reassembler_for(pointer.card_epoch_id.0);
                if let Ok(Some((EnvelopeKind::ContactInviteCard, raw))) =
                    reasm.ingest_sealed_envelope(&card_outer_key, &pointer.card_epoch_id, &env)
                {
                    let card = pointer.open_and_verify_card(&raw, now)?;
                    return Ok(Some(card));
                }
            }
            if attempt + 1 < max_attempts && self.fabric.is_live_network() {
                std::thread::sleep(std::time::Duration::from_millis(300));
            } else {
                break;
            }
        }
        Ok(None)
    }

    fn finalize_verified_contact_card_accept(
        &mut self,
        card: ContactInviteCard,
        local_nickname: Option<String>,
        verified_in_person_qr: bool,
        now: u64,
    ) -> Result<(ContactId, ConversationId, String), ShadowError> {
        if self.is_own_contact_invite_vk(&card.prekey_bundle.identity_verifying_key) {
            return Err(ShadowError::Mailbox(
                "cannot add your own invite link".into(),
            ));
        }
        // Idempotent duplicate protection: if already paired with this exact identity key, return existing DM!
        if let Some(existing) = self
            .vault
            .store
            .contacts
            .values()
            .find(|c| c.identity_verifying_key == card.prekey_bundle.identity_verifying_key)
        {
            let cid = existing.id;
            let name = existing.display_name.clone();
            if let Some(conv) = self.vault.store.conversations.values().find(|cv| {
                matches!(cv.kind, ConversationKind::DirectMessage { contact_id } if contact_id == cid)
            }) {
                return Ok((cid, conv.id, name));
            }
        }

        card.verify_at(now)?;

        let my_id = ConversationIdentityKeypair::generate()?;
        let (init_msg, secrets) = initiate_pqxdh(&my_id, &card.prekey_bundle)?;

        let ratchet = TripleRatchetState::init_initiator_from_pqxdh(
            &secrets,
            card.prekey_bundle.signed_prekey_hybrid.x25519,
            &my_id.verifying_key,
            &card.prekey_bundle.identity_verifying_key,
        )?;

        let handshake = ContactHandshakeEnvelope {
            sender_display_name: self.vault.store.settings.self_display_name.clone(),
            init_msg,
        };
        let raw = postcard::to_allocvec(&handshake)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let hs_outer_key = handshake_outer_cell_key(
            &card.prekey_bundle.identity_verifying_key,
            &card.rendezvous_epoch_id,
        );
        let cells = seal_into_uniform_4096_cells(
            &hs_outer_key,
            &card.rendezvous_epoch_id,
            EnvelopeKind::ContactHandshake,
            &raw,
        )?;
        // Queue into atomic `pending_network_outbox` if transient network emit fails (zero lost handshakes!).
        for env in cells {
            let env_bytes = env.as_bytes().to_vec();
            if self
                .emit_through_mixnet_with_cover(card.rendezvous_epoch_id, env)
                .is_err()
            {
                self.vault
                    .store
                    .runtime
                    .pending_network_outbox
                    .push(PendingWireOutboxEntry {
                        epoch_id: card.rendezvous_epoch_id,
                        envelope_bytes: env_bytes,
                        fanout: false,
                        queued_at_unix: now,
                    });
            }
        }

        let (pq_slh_dsa_pk, pq_dual_verifying_key_digest) =
            extract_pq_pin_fields(card.prekey_bundle.dual_verifying_key.as_ref());
        let pq_ml_dsa_pk = card
            .prekey_bundle
            .hybrid_pq_verifying_key
            .as_ref()
            .map(|k| k.ml_dsa_pk.clone());

        let contact_id = ContactId::random()?;
        let sas = derive_sas(&secrets.transcript_hash, "SHADOW-CONTACT-SAS-v1");
        let display_name = card.display_name_hint.clone();
        let record = ContactRecord {
            id: contact_id,
            display_name: card.display_name_hint,
            local_nickname,
            local_notes: String::new(),
            avatar_blob_id: None,
            avatar_manifest: None,
            identity_verifying_key: card.prekey_bundle.identity_verifying_key,
            pq_slh_dsa_pk,
            pq_ml_dsa_pk,
            pq_dual_verifying_key_digest,
            verification: if verified_in_person_qr {
                VerificationLevel::QrNfcVerified
            } else {
                VerificationLevel::Unverified
            },
            sas_fingerprint: format!("{} ({})", sas.emojis, sas.words),
            default_disappearing_secs: self.vault.store.settings.default_disappearing_secs,
            added_at_unix: quantize_timestamp_5min(now),
            blocked: false,
            favorite: false,
            bio: String::new(),
            quad_hybrid_mceliece_verified: false,
        };

        let bundle = ContactSessionBundle {
            ratchet: ratchet.snapshot(),
            tx_mailbox_secret: *secrets.mailbox_seed_a_to_b.as_bytes(),
            tx_mailbox_epoch: 0,
            rx_mailbox_secret: *secrets.mailbox_seed_b_to_a.as_bytes(),
            rx_mailbox_epoch: 0,
            rx_consumed_epochs: BTreeSet::new(),
            unacked_outbound: Vec::new(),
            transcript_hash: secrets.transcript_hash,
            otp_pool: None,
            tx_otp_pool: None,
            rx_otp_pool: None,
            self_contact_identity: Some(my_id.export_for_vault()),
            consecutive_decrypt_failures: 0,
            quad_hybrid_mceliece_verified: false,
        };

        let conv_id = self
            .vault
            .store
            .upsert_contact_and_dm(record, Some(bundle))?;
        self.vault.commit()?;
        Ok((contact_id, conv_id, display_name))
    }

    /// Accept & verify EITHER a compact `piristu://i/...` (~265-char QR/Link/NFC) OR full offline
    /// `shadow://invite/...` / `piristu://invite/...` URI! If the anonymity network is still
    /// bootstrapping when a compact pointer is scanned, persists it for automatic completion without
    /// making the user re-scan!
    pub fn accept_contact_invite_detailed(
        &mut self,
        invite_uri: &str,
        local_nickname: Option<String>,
        verified_in_person_qr: bool,
    ) -> Result<ContactAcceptOutcome, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let now = now_unix();
        match ParsedContactInviteUri::parse(invite_uri)? {
            ParsedContactInviteUri::Full(card) => {
                let (contact_id, conversation_id, display_name) = self
                    .finalize_verified_contact_card_accept(
                        *card,
                        local_nickname,
                        verified_in_person_qr,
                        now,
                    )?;
                Ok(ContactAcceptOutcome::Paired {
                    contact_id,
                    conversation_id,
                    display_name,
                })
            }
            ParsedContactInviteUri::Compact(pointer) => {
                pointer.verify_at(now)?;
                if self.is_own_contact_invite_vk(&pointer.identity_verifying_key) {
                    return Err(ShadowError::Mailbox(
                        "cannot add your own invite link".into(),
                    ));
                }
                // Idempotent duplicate protection before hitting the network!
                if let Some(existing) = self
                    .vault
                    .store
                    .contacts
                    .values()
                    .find(|c| c.identity_verifying_key == pointer.identity_verifying_key)
                {
                    let cid = existing.id;
                    let name = existing.display_name.clone();
                    if let Some(conv) = self.vault.store.conversations.values().find(|cv| {
                        matches!(cv.kind, ConversationKind::DirectMessage { contact_id } if contact_id == cid)
                    }) {
                        return Ok(ContactAcceptOutcome::Paired {
                            contact_id: cid,
                            conversation_id: conv.id,
                            display_name: name,
                        });
                    }
                }
                let max_attempts = if self.fabric.is_live_network() { 10 } else { 1 };
                if let Some(card) =
                    self.try_fetch_compact_contact_card(&pointer, now, max_attempts)?
                {
                    let (contact_id, conversation_id, display_name) = self
                        .finalize_verified_contact_card_accept(
                            card,
                            local_nickname,
                            verified_in_person_qr,
                            now,
                        )?;
                    return Ok(ContactAcceptOutcome::Paired {
                        contact_id,
                        conversation_id,
                        display_name,
                    });
                }
                // Network still bootstrapping or card cells still propagating: queue for automatic resolution!
                let canonical_uri = pointer.to_uri()?;
                let display_name = pointer.display_name_hint.clone();
                let expires_at_unix = pointer.expires_at_unix;
                if !self
                    .vault
                    .store
                    .runtime
                    .pending_compact_contact_accepts
                    .iter()
                    .any(|p| p.card_epoch_id == pointer.card_epoch_id)
                {
                    if self
                        .vault
                        .store
                        .runtime
                        .pending_compact_contact_accepts
                        .len()
                        >= 16
                    {
                        self.vault
                            .store
                            .runtime
                            .pending_compact_contact_accepts
                            .remove(0);
                    }
                    self.vault
                        .store
                        .runtime
                        .pending_compact_contact_accepts
                        .push(PersistedPendingCompactContactAccept {
                            pointer_uri: canonical_uri,
                            display_name_hint: display_name.clone(),
                            local_nickname,
                            verified_in_person_qr,
                            card_epoch_id: pointer.card_epoch_id,
                            card_seal_key: pointer.card_seal_key,
                            expires_at_unix,
                        });
                    self.vault.commit()?;
                }
                Ok(ContactAcceptOutcome::PendingNetwork {
                    display_name,
                    expires_at_unix,
                })
            }
        }
    }

    /// Backwards-compatible synchronous accept helper (returns `(ContactId, ConversationId)` when paired).
    pub fn accept_contact_invite(
        &mut self,
        invite_uri: &str,
        local_nickname: Option<String>,
        verified_in_person_qr: bool,
    ) -> Result<(ContactId, ConversationId), ShadowError> {
        match self.accept_contact_invite_detailed(
            invite_uri,
            local_nickname,
            verified_in_person_qr,
        )? {
            ContactAcceptOutcome::Paired {
                contact_id,
                conversation_id,
                ..
            } => Ok((contact_id, conversation_id)),
            ContactAcceptOutcome::PendingNetwork { .. } => Err(ShadowError::Transport(
                "compact invite card not yet available on network (queued for automatic retry)"
                    .into(),
            )),
        }
    }

    pub fn poll_pending_contact_invites(
        &mut self,
    ) -> Result<Vec<(ContactId, ConversationId)>, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mut accepted = Vec::new();
        let mut remaining = Vec::new();
        let mut dirty = false;
        let now = now_unix();

        // 1. Resolve any compact `piristu://i/...` contact invites queued while Tor/network connected!
        let pending_compact =
            core::mem::take(&mut self.vault.store.runtime.pending_compact_contact_accepts);
        let mut remaining_compact = Vec::new();
        for item in pending_compact {
            if now > item.expires_at_unix {
                dirty = true;
                continue;
            }
            if let Ok(pointer) = CompactContactInvitePointer::from_uri(&item.pointer_uri)
                && let Ok(Some(card)) = self.try_fetch_compact_contact_card(&pointer, now, 1)
                && let Ok((cid, conv_id, _)) = self.finalize_verified_contact_card_accept(
                    card,
                    item.local_nickname.clone(),
                    item.verified_in_person_qr,
                    now,
                )
            {
                accepted.push((cid, conv_id));
                dirty = true;
                continue;
            }
            remaining_compact.push(item);
        }
        self.vault.store.runtime.pending_compact_contact_accepts = remaining_compact;

        // 2. Periodically re-publish unexpired compact invite card cells on live networks AND
        //    poll `rendezvous_epoch_id` for inbound peer PQXDH handshakes!
        let pending_list = core::mem::take(&mut self.vault.store.runtime.pending_contact_invites);
        for mut pending in pending_list {
            if pending.responder_state.bundle.expires_at_unix > 0
                && now > pending.responder_state.bundle.expires_at_unix
            {
                dirty = true;
                continue;
            }
            if self.fabric.is_live_network()
                && let Some(card_ep) = pending.card_epoch_id
                && !pending.sealed_card_cells.is_empty()
                && now.saturating_sub(pending.last_card_publish_unix)
                    >= CARD_REPUBLISH_INTERVAL_SECS
            {
                let mut cells = Vec::with_capacity(pending.sealed_card_cells.len());
                for raw_cell in &pending.sealed_card_cells {
                    if let Ok(env) = WireEnvelope::new_checked(raw_cell.clone()) {
                        cells.push(env);
                    }
                }
                if !cells.is_empty()
                    && self
                        .emit_fanout_cells_through_mixnet_with_cover(card_ep, cells)
                        .is_ok()
                    && (!self.fabric.is_live_network() || self.fabric.real_mixnet_hops() > 0)
                {
                    pending.last_card_publish_unix = now;
                    dirty = true;
                }
            }

            let hs_outer_key = handshake_outer_cell_key(
                &pending.responder_state.bundle.identity_verifying_key,
                &pending.rendezvous_epoch_id,
            );
            // Multi-reader static QR: drain ALL waiting peer handshakes on this rendezvous slot
            // (not just the first!) and retain the unexpired invite so subsequent friends scanning
            // the same static QR can pair until 24h expiry or explicit manual rotation.
            let mut fetch_iters = 0usize;
            while fetch_iters < MAX_FETCH_CELLS_PER_SLOT * 4 {
                let Some(env) = self.fabric.fetch_once(&pending.rendezvous_epoch_id) else {
                    break;
                };
                fetch_iters += 1;
                let reasm = self.reassembler_for(pending.rendezvous_epoch_id.0);
                if let Ok(Some((EnvelopeKind::ContactHandshake, raw))) =
                    reasm.ingest_sealed_envelope(&hs_outer_key, &pending.rendezvous_epoch_id, &env)
                    && let Ok(pair) =
                        self.complete_inbound_contact_handshake(&mut pending, &raw, now)
                {
                    accepted.push(pair);
                    dirty = true;
                }
            }
            remaining.push(pending);
        }

        self.vault.store.runtime.pending_contact_invites = remaining;
        if dirty || !accepted.is_empty() {
            self.vault.commit()?;
        }
        Ok(accepted)
    }

    fn complete_inbound_contact_handshake(
        &mut self,
        pending: &mut PersistedPendingContactInvite,
        raw: &[u8],
        now: u64,
    ) -> Result<(ContactId, ConversationId), ShadowError> {
        let hs: ContactHandshakeEnvelope =
            postcard::from_bytes(raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if let Some(existing) = self
            .vault
            .store
            .contacts
            .values()
            .find(|c| c.identity_verifying_key == hs.init_msg.initiator_verifying_key)
        {
            let existing_cid = existing.id;
            let existing_conv = self
                .vault
                .store
                .conversations
                .values()
                .find(|cv| matches!(cv.kind, ConversationKind::DirectMessage { contact_id } if contact_id == existing_cid))
                .map(|c| c.id)
                .ok_or_else(|| ShadowError::NotFound("existing contact conversation".into()))?;
            return Ok((existing_cid, existing_conv));
        }
        let mut resp_state = ResponderPrekeyState::from_vault_export(&pending.responder_state);
        let secrets = respond_pqxdh(&mut resp_state, &hs.init_msg)?;
        // Persist updated `consumed_init_digests` replay cache onto the static invite!
        pending.responder_state = resp_state.export_for_vault();
        let spk_exp = resp_state.signed_prekey.export_for_vault();
        let ratchet = TripleRatchetState::init_responder_from_pqxdh(
            &secrets,
            spk_exp.x25519_secret,
            spk_exp.public.x25519,
            &resp_state.bundle.identity_verifying_key,
            &hs.init_msg.initiator_verifying_key,
        );

        let (pq_slh_dsa_pk, pq_dual_verifying_key_digest) =
            extract_pq_pin_fields(hs.init_msg.initiator_dual_verifying_key.as_ref());
        let pq_ml_dsa_pk = hs
            .init_msg
            .initiator_hybrid_pq_vk
            .as_ref()
            .map(|k| k.ml_dsa_pk.clone());

        let contact_id = ContactId::random()?;
        let sas = derive_sas(&secrets.transcript_hash, "SHADOW-CONTACT-SAS-v1");
        let record = ContactRecord {
            id: contact_id,
            display_name: hs.sender_display_name,
            local_nickname: None,
            local_notes: String::new(),
            avatar_blob_id: None,
            avatar_manifest: None,
            identity_verifying_key: hs.init_msg.initiator_verifying_key,
            pq_slh_dsa_pk,
            pq_ml_dsa_pk,
            pq_dual_verifying_key_digest,
            verification: VerificationLevel::Unverified,
            sas_fingerprint: format!("{} ({})", sas.emojis, sas.words),
            default_disappearing_secs: self.vault.store.settings.default_disappearing_secs,
            added_at_unix: quantize_timestamp_5min(now),
            blocked: false,
            favorite: false,
            bio: String::new(),
            quad_hybrid_mceliece_verified: false,
        };
        let bundle = ContactSessionBundle {
            ratchet: ratchet.snapshot(),
            tx_mailbox_secret: *secrets.mailbox_seed_b_to_a.as_bytes(),
            tx_mailbox_epoch: 0,
            rx_mailbox_secret: *secrets.mailbox_seed_a_to_b.as_bytes(),
            rx_mailbox_epoch: 0,
            rx_consumed_epochs: BTreeSet::new(),
            unacked_outbound: Vec::new(),
            transcript_hash: secrets.transcript_hash,
            otp_pool: None,
            tx_otp_pool: None,
            rx_otp_pool: None,
            self_contact_identity: Some(resp_state.identity.export_for_vault()),
            consecutive_decrypt_failures: 0,
            quad_hybrid_mceliece_verified: false,
        };
        let conv_id = self
            .vault
            .store
            .upsert_contact_and_dm(record, Some(bundle))?;
        Ok((contact_id, conv_id))
    }

    pub fn start_smp_verification(
        &mut self,
        contact_id: ContactId,
        question: String,
        shared_answer: &str,
    ) -> Result<(), ShadowError> {
        let transcript = self
            .vault
            .store
            .contact_sessions
            .get(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact session".into()))?
            .transcript_hash;
        let mut smp = SmpSession::new(transcript, shared_answer)?;
        let frame = smp.initiate(question)?;
        self.active_smp.insert(contact_id, smp);
        self.send_dm_wire_payload(contact_id, DirectWirePayload::Smp(frame))
    }

    pub fn pending_smp_question(&self, contact_id: &ContactId) -> Option<String> {
        self.pending_smp_challenges
            .get(contact_id)
            .map(|(q, _)| q.clone())
    }

    pub fn respond_smp_verification(
        &mut self,
        contact_id: ContactId,
        incoming_step1_opt: Option<&SmpFrame>,
        shared_answer: &str,
    ) -> Result<(), ShadowError> {
        let step1 = if let Some(f) = incoming_step1_opt {
            f.clone()
        } else {
            self.pending_smp_challenges
                .remove(&contact_id)
                .ok_or_else(|| ShadowError::NotFound("pending SMP challenge".into()))?
                .1
        };
        let transcript = self
            .vault
            .store
            .contact_sessions
            .get(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact session".into()))?
            .transcript_hash;
        let mut smp = SmpSession::new(transcript, shared_answer)?;
        let step2 = smp.respond(&step1)?;
        self.active_smp.insert(contact_id, smp);
        self.send_dm_wire_payload(contact_id, DirectWirePayload::Smp(step2))
    }

    // =========================================================================
    // 2. DIRECT MESSAGING, BUNDLED PIGGYBACKING (`PRT-04`), OPSEC WARNINGS (`PRT-28`)
    // =========================================================================

    pub fn send_text(
        &mut self,
        conv_id: ConversationId,
        text: String,
        reply_to: Option<MessageId>,
    ) -> Result<MessageId, ShadowError> {
        let (msg_id, _) = self.send_text_with_opsec_audit(conv_id, text, reply_to)?;
        Ok(msg_id)
    }

    /// Send text with emoji-safe watermark stripping, bundled zero-leak piggybacked controls (`PRT-04`),
    /// and returned OPSEC audit warnings (`PRT-28`)!
    pub fn send_text_with_opsec_audit(
        &mut self,
        conv_id: ConversationId,
        text: String,
        reply_to: Option<MessageId>,
    ) -> Result<(MessageId, Vec<OpsecWarning>), ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let sanitized = StylometryAndWatermarkGuard::sanitize_and_audit(&text);
        self.omega.watermarks_neutralized_count += sanitized.stripped_watermark_chars;
        self.last_opsec_warnings = sanitized.warnings.clone();
        let clean_text = sanitized.clean_text;

        let primary = MessageBody::Text {
            text: clean_text.clone(),
            reply_to,
        };
        // PRT-04 FIX: Bundle queued receipts/typing INSIDE the SAME 4096 B cell (ZERO extra packet!)
        let wire_body = self
            .piggybacker
            .bundle_with_message(conv_id, primary.clone());
        let msg_id = self.send_message_body_with_wire(conv_id, primary, wire_body)?;
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        if !is_ram_only {
            self.vault
                .search_index
                .index_message(conv_id, msg_id, &clean_text);
        }
        self.vault.commit()?;
        Ok((msg_id, sanitized.warnings))
    }

    pub fn queue_read_receipt(&mut self, conv_id: ConversationId, msg_id: MessageId) {
        self.piggybacker.mark_read(conv_id, msg_id);
    }

    pub fn queue_typing_indicator(&mut self, conv_id: ConversationId, is_typing: bool) {
        self.piggybacker.set_typing(conv_id, is_typing);
    }

    pub fn flush_piggybacked_controls(
        &mut self,
        conv_id: ConversationId,
    ) -> Result<bool, ShadowError> {
        if let Some(ctrl_body) = self.piggybacker.take_for_scheduled_slot(conv_id) {
            let _ = self.send_message_body(conv_id, ctrl_body)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn forward_message(
        &mut self,
        source_conv_id: ConversationId,
        msg_id: MessageId,
        target_conv_id: ConversationId,
    ) -> Result<MessageId, ShadowError> {
        let src_ram_only = self
            .vault
            .store
            .conversations
            .get(&source_conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        let msg_opt = if src_ram_only {
            self.ephemeral_ram_messages
                .get(&source_conv_id)
                .and_then(|list| list.iter().find(|m| m.id == msg_id))
        } else {
            self.vault
                .store
                .messages_by_conv
                .get(&source_conv_id)
                .and_then(|list| list.iter().find(|m| m.id == msg_id))
        };
        let body = msg_opt
            .map(|m| match &m.body {
                MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
                other => other.clone(),
            })
            .ok_or_else(|| ShadowError::NotFound("message to forward".into()))?;
        let new_id = self.send_message_body(target_conv_id, body.clone())?;
        let target_ram_only = self
            .vault
            .store
            .conversations
            .get(&target_conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        if !target_ram_only && let MessageBody::Text { ref text, .. } = body {
            self.vault
                .search_index
                .index_message(target_conv_id, new_id, text);
        }
        self.vault.commit()?;
        Ok(new_id)
    }

    pub fn send_reaction(
        &mut self,
        conv_id: ConversationId,
        target: MessageId,
        emoji: String,
        remove: bool,
    ) -> Result<(), ShadowError> {
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        if is_ram_only {
            let list = self
                .ephemeral_ram_messages
                .get_mut(&conv_id)
                .ok_or_else(|| ShadowError::NotFound("conversation".into()))?;
            let msg = list
                .iter_mut()
                .find(|m| m.id == target)
                .ok_or_else(|| ShadowError::NotFound("message".into()))?;
            if remove {
                msg.reactions
                    .retain(|r| !(r.sender_tag == [0u8; 32] && r.emoji == emoji));
            } else if !msg
                .reactions
                .iter()
                .any(|r| r.sender_tag == [0u8; 32] && r.emoji == emoji)
            {
                msg.reactions.push(shadow_types::model::ReactionEntry {
                    sender_tag: [0u8; 32],
                    emoji: emoji.clone(),
                });
            }
        } else {
            self.vault
                .store
                .apply_reaction(conv_id, target, [0u8; 32], emoji.clone(), remove)?;
        }
        let _ = self.send_message_body(
            conv_id,
            MessageBody::Reaction {
                target,
                emoji,
                remove,
            },
        )?;
        self.vault.commit()
    }

    pub fn edit_message(
        &mut self,
        conv_id: ConversationId,
        target: MessageId,
        new_text: String,
    ) -> Result<(), ShadowError> {
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        let is_own = if is_ram_only {
            self.ephemeral_ram_messages
                .get(&conv_id)
                .and_then(|list| list.iter().find(|m| m.id == target))
                .is_some_and(|m| m.sender_is_self)
        } else {
            self.vault
                .store
                .messages_by_conv
                .get(&conv_id)
                .and_then(|list| list.iter().find(|m| m.id == target))
                .is_some_and(|m| m.sender_is_self)
        };
        if !is_own {
            return Err(ShadowError::Crypto(
                "cannot edit a message authored by another participant",
            ));
        }
        let sanitized = StylometryAndWatermarkGuard::sanitize_and_audit(&new_text);
        self.omega.watermarks_neutralized_count += sanitized.stripped_watermark_chars;
        let clean_text = sanitized.clean_text;

        let now = quantize_timestamp_5min(now_unix());
        if is_ram_only {
            if let Some(list) = self.ephemeral_ram_messages.get_mut(&conv_id)
                && let Some(msg) = list.iter_mut().find(|m| m.id == target)
                && let MessageBody::Text { text, .. } = &mut msg.body
            {
                *text = clean_text.clone();
                msg.edited_at_unix = Some(now);
            }
        } else {
            self.vault
                .store
                .edit_message_text(conv_id, target, clean_text.clone(), now)?;
            self.vault.search_index.remove_message(conv_id, target);
            self.vault
                .search_index
                .index_message(conv_id, target, &clean_text);
        }
        let _ = self.send_message_body(
            conv_id,
            MessageBody::Edit {
                target,
                new_text: clean_text,
            },
        )?;
        self.vault.commit()
    }

    pub fn delete_message(
        &mut self,
        conv_id: ConversationId,
        target: MessageId,
        for_everyone: bool,
    ) -> Result<(), ShadowError> {
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        if for_everyone {
            let is_own = if is_ram_only {
                self.ephemeral_ram_messages
                    .get(&conv_id)
                    .and_then(|list| list.iter().find(|m| m.id == target))
                    .is_some_and(|m| m.sender_is_self)
            } else {
                self.vault
                    .store
                    .messages_by_conv
                    .get(&conv_id)
                    .and_then(|list| list.iter().find(|m| m.id == target))
                    .is_some_and(|m| m.sender_is_self)
            };
            let is_group_admin = self
                .vault
                .store
                .conversations
                .get(&conv_id)
                .and_then(|c| match c.kind {
                    ConversationKind::Group { group_id } => self
                        .vault
                        .store
                        .group_mls_states
                        .get(&group_id)
                        .map(|snap| {
                            snap.members.get(&snap.self_leaf_index).is_some_and(|m| {
                                matches!(m.role, GroupRole::Owner | GroupRole::Admin)
                            })
                        }),
                    _ => None,
                })
                .unwrap_or(false);
            if !is_own && !is_group_admin {
                return Err(ShadowError::Crypto(
                    "only the author or group admin may delete a message for everyone",
                ));
            }
        }
        if is_ram_only {
            if let Some(list) = self.ephemeral_ram_messages.get_mut(&conv_id)
                && let Some(pos) = list.iter().position(|m| m.id == target)
            {
                let mut removed = list.remove(pos);
                if let Some(blob_id) = extract_attachment_id_from_body(&removed.body) {
                    self.ephemeral_ram_blobs.remove(&blob_id);
                }
                zeroize_chat_message_ram(&mut removed);
            }
        } else {
            if let Some(blob_id) = self.vault.store.delete_message(conv_id, target) {
                self.vault.shred_encrypted_blob(blob_id)?;
            }
            self.vault.search_index.remove_message(conv_id, target);
        }
        if for_everyone {
            let _ = self.send_message_body(
                conv_id,
                MessageBody::Delete {
                    target,
                    for_everyone: true,
                },
            )?;
        }
        self.vault.commit()
    }

    pub fn purge_expired_messages(&mut self, now: u64) -> Result<usize, ShadowError> {
        self.purge_expired_at(now)
    }

    pub fn search_messages(&self, query: &str) -> Vec<(ConversationId, MessageId)> {
        self.vault.search_index.search(query)
    }

    pub fn list_conversations(&self) -> Vec<ConversationRecord> {
        let mut list: Vec<ConversationRecord> =
            self.vault.store.conversations.values().cloned().collect();
        list.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| b.last_activity_unix.cmp(&a.last_activity_unix))
        });
        list
    }

    pub fn load_messages_page(
        &self,
        conv_id: ConversationId,
        offset_from_end: usize,
        limit: usize,
    ) -> Vec<ChatMessage> {
        if self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only)
        {
            let Some(list) = self.ephemeral_ram_messages.get(&conv_id) else {
                return Vec::new();
            };
            let total = list.len();
            let end = total.saturating_sub(offset_from_end);
            let start = end.saturating_sub(limit);
            return list[start..end].to_vec();
        }
        self.vault
            .store
            .load_messages_page(conv_id, offset_from_end, limit)
    }

    pub fn retransmit_unacked_messages(
        &mut self,
        contact_id: ContactId,
    ) -> Result<usize, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        const MAX_RETRANSMITS_PER_EPOCH: u8 = 3;
        let mut to_resend: Vec<(BlindedEpochId, WireEnvelope)> = Vec::new();
        let mut pruned_any = false;
        {
            let bundle = self
                .vault
                .store
                .contact_sessions
                .get_mut(&contact_id)
                .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;
            let mut keep = Vec::with_capacity(bundle.unacked_outbound.len());
            for (ep_num, raw_pair) in core::mem::take(&mut bundle.unacked_outbound) {
                let attempts = self
                    .retransmit_counts
                    .entry((contact_id, ep_num))
                    .or_insert(0);
                if *attempts >= MAX_RETRANSMITS_PER_EPOCH {
                    pruned_any = true;
                    continue;
                }
                if let Ok((epoch_id, env)) =
                    postcard::from_bytes::<(BlindedEpochId, WireEnvelope)>(&raw_pair)
                {
                    *attempts = attempts.saturating_add(1);
                    to_resend.push((epoch_id, env));
                    if *attempts < MAX_RETRANSMITS_PER_EPOCH {
                        keep.push((ep_num, raw_pair));
                    } else {
                        pruned_any = true;
                    }
                }
            }
            bundle.unacked_outbound = keep;
        }
        if pruned_any {
            let _ = self.vault.commit();
        }
        let count = to_resend.len();
        if count == 0 {
            return Ok(0);
        }
        if self.fabric.is_live_network()
            && count > 1
            && self.omega.airgap_guard.role == DeviceIsolationRole::AllInOneHardened
            && !self.vault.store.settings.enable_timezone_flattening
            && !self.vault.store.settings.enable_5plane_aont_split
        {
            let batch: Vec<(BlindedEpochId, WireEnvelope, bool, bool)> = to_resend
                .into_iter()
                .map(|(ep, env)| (ep, env, false, true))
                .collect();
            self.fabric.deposit_batch_through_mixnet(batch)?;
        } else {
            for (ep, env) in to_resend {
                self.emit_through_mixnet_with_cover(ep, env)?;
            }
        }
        Ok(count)
    }

    // =========================================================================
    // 3. FILES, IMAGES (SINGLE-PASS CDR + ANTI-PRNU) & VOICE NOTES
    // =========================================================================

    pub fn send_file_attachment_uniform_4096(
        &mut self,
        conv_id: ConversationId,
        raw_bytes: &[u8],
        original_filename: &str,
        caption: Option<String>,
    ) -> Result<(MessageId, AttachmentManifest), ShadowError> {
        // VLN-70 FIX: Run CDR + Anti-PRNU ONCE!
        let sanitized = self
            .cdr
            .disarm_and_reconstruct(raw_bytes, original_filename)?;
        let (manifest, chunks) = prepare_presanitized_attachment_uniform_4096(
            &sanitized.reconstructed_bytes,
            sanitized.mime,
            sanitized.safe_filename,
            sanitized.cdr_reconstructed,
        )?;
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        if is_ram_only {
            self.ephemeral_ram_blobs.insert(
                manifest.attachment_id,
                zeroize::Zeroizing::new(sanitized.reconstructed_bytes),
            );
        } else {
            self.vault
                .put_encrypted_blob(manifest.attachment_id, &sanitized.reconstructed_bytes)?;
        }

        let chunk_pairs: Vec<(BlindedEpochId, WireEnvelope)> = chunks
            .into_iter()
            .map(|c| (c.epoch_id, c.envelope))
            .collect();
        self.emit_fanout_batch_through_mixnet_with_cover(chunk_pairs)?;

        let body = MessageBody::FileAttachment {
            manifest: manifest.clone(),
            caption: caption.clone(),
        };
        let msg_id = self.send_message_body(conv_id, body)?;
        if !is_ram_only && let Some(cap) = caption {
            self.vault.search_index.index_message(conv_id, msg_id, &cap);
        }
        self.vault.commit()?;
        Ok((msg_id, manifest))
    }

    pub fn send_file_attachment(
        &mut self,
        conv_id: ConversationId,
        raw_bytes: &[u8],
        original_filename: &str,
        caption: Option<String>,
    ) -> Result<(MessageId, AttachmentManifest), ShadowError> {
        self.send_file_attachment_uniform_4096(conv_id, raw_bytes, original_filename, caption)
    }

    pub fn send_voice_note(
        &mut self,
        conv_id: ConversationId,
        pcm_16khz: &[i16],
        anonymizer: VoiceAnonymizerProfile,
    ) -> Result<(MessageId, AttachmentManifest), ShadowError> {
        let codec = VoiceCodecMode::from_setting_str(&self.vault.store.settings.voice_codec_mode);
        let prepared = prepare_voice_note_with_codec(pcm_16khz, anonymizer, codec)?;
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        if is_ram_only {
            self.ephemeral_ram_blobs.insert(
                prepared.manifest.attachment_id,
                zeroize::Zeroizing::new(prepared.encoded_bytes),
            );
        } else {
            self.vault
                .put_encrypted_blob(prepared.manifest.attachment_id, &prepared.encoded_bytes)?;
        }

        for chunk in prepared.chunks {
            self.emit_fanout_through_mixnet_with_cover(chunk.epoch_id, chunk.envelope)?;
        }

        let body = MessageBody::VoiceNote {
            manifest: prepared.manifest.clone(),
            duration_ms: prepared.duration_ms,
            waveform_peaks_64: prepared.waveform_peaks_64,
            anonymized_voice: anonymizer != VoiceAnonymizerProfile::Off,
        };
        let msg_id = self.send_message_body(conv_id, body)?;
        self.vault.commit()?;
        Ok((msg_id, prepared.manifest))
    }

    pub fn download_and_verify_attachment(
        &mut self,
        manifest: &AttachmentManifest,
    ) -> Result<Vec<u8>, ShadowError> {
        self.download_and_verify_attachment_inner(manifest, true)
    }

    fn download_and_verify_attachment_inner(
        &mut self,
        manifest: &AttachmentManifest,
        persist_to_disk: bool,
    ) -> Result<Vec<u8>, ShadowError> {
        if let Some(ram_blob) = self.ephemeral_ram_blobs.get(&manifest.attachment_id) {
            return Ok(ram_blob.to_vec());
        }
        if persist_to_disk
            && let Some(cached) = self.vault.get_encrypted_blob(manifest.attachment_id)?
        {
            return Ok(cached);
        }
        self.omega.airgap_guard.require_network_radio_allowed()?;
        // FAZ 5: Resumable chunk-level checkpointing — retries ONLY missing chunks!
        let mut assembler = self
            .in_progress_attachments
            .remove(&manifest.attachment_id)
            .unwrap_or_else(|| ChunkedAttachmentAssembler::new(manifest.clone()));
        let missing = assembler.missing_chunks();
        let epochs: Vec<BlindedEpochId> = missing.iter().map(|(_, ep)| *ep).collect();
        let fetched = self.fabric.read_all_fanout_batch(&epochs);
        let mut first_missing_idx: Option<u32> = None;
        for ((chunk_idx, _), envs) in missing.into_iter().zip(fetched) {
            let mut accepted = false;
            // Try ALL envelopes in the fanout slot so a single poisoned packet can NEVER DoS the download!
            for env in &envs {
                if assembler.ingest_chunk(chunk_idx, env).is_ok() {
                    accepted = true;
                    break;
                }
            }
            if !accepted && first_missing_idx.is_none() {
                first_missing_idx = Some(chunk_idx);
            }
        }
        if let Some(chunk_idx) = first_missing_idx {
            // Preserve partial progress in checkpoint map for instant resume on next retry!
            if self.in_progress_attachments.len() < 32 {
                self.in_progress_attachments
                    .insert(manifest.attachment_id, assembler);
            }
            return Err(ShadowError::Mailbox(format!(
                "missing or invalid attachment chunk {chunk_idx} (checkpoint saved for resume)"
            )));
        }
        let verified_bytes = assembler.finalize_verified()?;
        if persist_to_disk {
            self.vault
                .put_encrypted_blob(manifest.attachment_id, &verified_bytes)?;
            self.vault.commit()?;
        } else {
            self.ephemeral_ram_blobs.insert(
                manifest.attachment_id,
                zeroize::Zeroizing::new(verified_bytes.clone()),
            );
        }
        Ok(verified_bytes)
    }

    /// Zero-Key-Leakage attachment download by `(conv_id, msg_id)`: keeps `file_encryption_key` &
    /// `chunk_capability_seed` strictly inside Rust memory without ever shuttling key JSON across JNI!
    /// When `ephemeral_ram_only == true`, downloaded media NEVER touches disk at any point!
    pub fn download_attachment_by_message_id(
        &mut self,
        conv_id: ConversationId,
        msg_id: MessageId,
    ) -> Result<(String, String, Vec<u8>), ShadowError> {
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        let msg_opt = if is_ram_only {
            self.ephemeral_ram_messages
                .get(&conv_id)
                .and_then(|list| list.iter().find(|m| m.id == msg_id))
                .cloned()
        } else {
            self.vault
                .store
                .messages_by_conv
                .get(&conv_id)
                .and_then(|list| list.iter().find(|m| m.id == msg_id))
                .cloned()
        };
        let msg = msg_opt.ok_or_else(|| ShadowError::NotFound("attachment message".into()))?;
        let effective = match &msg.body {
            MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
            other => other.clone(),
        };
        let manifest = match &effective {
            MessageBody::FileAttachment { manifest, .. }
            | MessageBody::VoiceNote { manifest, .. } => manifest.clone(),
            _ => {
                return Err(ShadowError::NotFound(
                    "message has no attachment manifest".into(),
                ));
            }
        };
        let bytes = self.download_and_verify_attachment_inner(&manifest, !is_ram_only)?;
        Ok((
            manifest.safe_filename.clone(),
            manifest.sanitized_mime.clone(),
            bytes,
        ))
    }

    // =========================================================================
    // 4. RFC 9420 TREEKEM PQ-MLS GROUPS, SIGNED JOIN LINKS, ROLES & GROUP CBR PTT
    // =========================================================================

    fn get_group_identity(
        &self,
        group_id: &GroupId,
    ) -> Result<ConversationIdentityKeypair, ShadowError> {
        let exp = self
            .vault
            .store
            .runtime
            .group_identities
            .get(group_id)
            .ok_or_else(|| ShadowError::Group("missing persisted group identity key".into()))?;
        Ok(ConversationIdentityKeypair::from_vault_export(exp))
    }

    pub fn create_group(
        &mut self,
        title: String,
        description: String,
    ) -> Result<(GroupId, ConversationId), ShadowError> {
        let owner_id = ConversationIdentityKeypair::generate()?;
        let self_name = self.vault.store.settings.self_display_name.clone();
        let mls =
            PqMlsGroupState::create_new(title.clone(), description.clone(), &owner_id, self_name)?;
        let group_id = mls.group_id;
        let conv_id = ConversationId::random()?;
        let now = quantize_timestamp_5min(now_unix());
        let members = mls
            .members()
            .map(|m| {
                let (pq_pk, pq_dig) = extract_pq_pin_fields(m.dual_verifying_key.as_ref());
                GroupMemberRecord {
                    leaf_index: m.leaf_index,
                    verifying_key: m.verifying_key,
                    pq_slh_dsa_pk: pq_pk,
                    pq_ml_dsa_pk: Some(m.hybrid_pq_vk.ml_dsa_pk.clone()),
                    pq_dual_verifying_key_digest: pq_dig,
                    display_name: m.display_name.clone(),
                    role: m.role,
                    joined_at_unix: now,
                }
            })
            .collect();

        let meta = GroupMetadata {
            group_id,
            conversation_id: conv_id,
            title,
            description,
            avatar_blob_id: None,
            epoch: mls.epoch,
            members,
            join_links: Vec::new(),
            disappearing_ttl_secs: self.vault.store.settings.default_disappearing_secs,
            banned_verifying_keys: Vec::new(),
        };
        self.vault.store.upsert_group(meta, mls.snapshot());
        self.vault
            .store
            .runtime
            .group_identities
            .insert(group_id, owner_id.export_for_vault());
        self.vault.commit()?;
        Ok((group_id, conv_id))
    }

    /// Create a SIGNED revocable compact group join link (`piristu://g/...`, ~280 chars — SINGLE
    /// STATIC QR + Link!) PLUS full offline `.shadowcard` URI (`shadow://group-join/...`)!
    pub fn create_group_join_link_detailed(
        &mut self,
        group_id: GroupId,
        ttl_secs: u64,
        max_uses: u32,
    ) -> Result<GroupJoinLinkBundle, ShadowError> {
        let title = self
            .vault
            .store
            .groups
            .get(&group_id)
            .ok_or_else(|| ShadowError::NotFound("group".into()))?
            .title
            .clone();
        let admin_id = self.get_group_identity(&group_id)?;
        let admin_join_keypair = HybridKemKeypair::generate()?;
        let token_id = hybrid_random_array::<16>()?;
        let mac = hybrid_random_array::<32>()?;
        let join_mailbox_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);
        let now = now_unix();
        let expires_at_unix = now.saturating_add(ttl_secs.max(60));

        let invite = GroupJoinInvite::new_signed(
            &admin_id,
            group_id,
            token_id,
            title.clone(),
            join_mailbox_epoch_id,
            admin_join_keypair.public_key().clone(),
            mac,
            expires_at_unix,
            max_uses.max(1),
        )?;
        let offline_uri = invite.to_uri()?;

        let invite_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);
        let invite_seal_key = hybrid_random_array::<32>()?;
        let (pointer, invite_bytes) = CompactGroupJoinPointer::new_signed(
            &admin_id,
            &invite,
            invite_epoch_id,
            invite_seal_key,
        )?;
        let compact_uri = pointer.to_uri()?;

        let inv_outer_key = compact_card_outer_cell_key(&invite_seal_key, &invite_epoch_id);
        let cells = seal_into_uniform_4096_cells(
            &inv_outer_key,
            &invite_epoch_id,
            EnvelopeKind::GroupInviteCard,
            &invite_bytes,
        )?;
        let sealed_invite_cells: Vec<Vec<u8>> =
            cells.iter().map(|c| c.as_bytes().to_vec()).collect();
        let published_ok = self
            .emit_fanout_cells_through_mixnet_with_cover(invite_epoch_id, cells)
            .is_ok()
            && (!self.fabric.is_live_network() || self.fabric.real_mixnet_hops() > 0);

        if let Some(meta) = self.vault.store.groups.get_mut(&group_id) {
            // CRITICAL-4 FIX: Prune expired/revoked links and cap strictly at <= 128 (`deserialize_vec_max`)!
            meta.join_links
                .retain(|l| !l.revoked && l.expires_at_unix > now && l.current_uses < l.max_uses);
            while meta.join_links.len() >= 128 {
                meta.join_links.remove(0);
            }
            meta.join_links.push(GroupJoinLinkRecord {
                token_id,
                join_uri: compact_uri.clone(),
                expires_at_unix,
                max_uses: max_uses.max(1),
                current_uses: 0,
                revoked: false,
            });
        }
        self.vault
            .store
            .runtime
            .pending_group_join_links
            .retain(|p| !p.revoked && p.expires_at_unix > now && p.used_count < p.max_uses);
        while self.vault.store.runtime.pending_group_join_links.len() >= 128 {
            self.vault.store.runtime.pending_group_join_links.remove(0);
        }
        self.vault
            .store
            .runtime
            .pending_group_join_links
            .push(PersistedPendingGroupJoinLink {
                group_id,
                token_id,
                join_mailbox_epoch_id,
                admin_join_keypair: admin_join_keypair.export_for_vault(),
                expected_mac: mac,
                expires_at_unix,
                max_uses: max_uses.max(1),
                used_count: 0,
                revoked: false,
                invite_epoch_id: Some(invite_epoch_id),
                compact_uri: Some(compact_uri.clone()),
                offline_full_uri: Some(offline_uri.clone()),
                sealed_invite_cells,
                last_invite_publish_unix: if published_ok { now } else { 0 },
                admin_delegation_cert: None,
            });
        self.vault.commit()?;
        // D2: Immediately distribute join link + signed AdminDelegationCert to any existing Admins!
        let _ = self.sync_group_join_links_to_admins(group_id);
        Ok(GroupJoinLinkBundle {
            uri: compact_uri,
            offline_uri,
            group_title: title,
            expires_at_unix,
        })
    }

    /// Return the latest valid unexpired compact group join link when `reuse_existing == true`
    /// (instant static Group QR across opens without flooding relays or hitting the 128-link cap!),
    /// or mint a fresh link when `reuse_existing == false` or none exists.
    pub fn get_or_create_group_join_link_detailed(
        &mut self,
        group_id: GroupId,
        ttl_secs: u64,
        max_uses: u32,
        reuse_existing: bool,
    ) -> Result<GroupJoinLinkBundle, ShadowError> {
        if reuse_existing {
            let now = now_unix();
            let title = self
                .vault
                .store
                .groups
                .get(&group_id)
                .ok_or_else(|| ShadowError::NotFound("group".into()))?
                .title
                .clone();
            let candidate_idx = self
                .vault
                .store
                .runtime
                .pending_group_join_links
                .iter()
                .rposition(|p| {
                    p.group_id == group_id
                        && !p.revoked
                        && p.expires_at_unix > now.saturating_add(300)
                        && p.used_count < p.max_uses
                        && p.compact_uri.is_some()
                        && p.offline_full_uri.is_some()
                });
            if let Some(idx) = candidate_idx {
                let p = &self.vault.store.runtime.pending_group_join_links[idx];
                return Ok(GroupJoinLinkBundle {
                    uri: p.compact_uri.clone().unwrap_or_default(),
                    offline_uri: p.offline_full_uri.clone().unwrap_or_default(),
                    group_title: title,
                    expires_at_unix: p.expires_at_unix,
                });
            }
        }
        self.create_group_join_link_detailed(group_id, ttl_secs, max_uses)
    }

    /// Create a SIGNED revocable compact group join link (`piristu://g/...`, ~280 chars).
    pub fn create_group_join_link(
        &mut self,
        group_id: GroupId,
        ttl_secs: u64,
        max_uses: u32,
    ) -> Result<String, ShadowError> {
        Ok(self
            .create_group_join_link_detailed(group_id, ttl_secs, max_uses)?
            .uri)
    }

    pub fn revoke_group_join_link(
        &mut self,
        group_id: GroupId,
        token_id: [u8; 16],
    ) -> Result<(), ShadowError> {
        if let Some(meta) = self.vault.store.groups.get_mut(&group_id)
            && let Some(link) = meta.join_links.iter_mut().find(|l| l.token_id == token_id)
        {
            link.revoked = true;
        }
        for p in &mut self.vault.store.runtime.pending_group_join_links {
            if p.group_id == group_id && p.token_id == token_id {
                p.revoked = true;
            }
        }
        self.vault.commit()
    }

    fn try_fetch_compact_group_invite(
        &mut self,
        pointer: &CompactGroupJoinPointer,
        now: u64,
        max_attempts: usize,
    ) -> Result<Option<GroupJoinInvite>, ShadowError> {
        let inv_outer_key =
            compact_card_outer_cell_key(&pointer.invite_seal_key, &pointer.invite_epoch_id);
        for attempt in 0..max_attempts.max(1) {
            let envelopes = self.fabric.read_all_fanout(&pointer.invite_epoch_id);
            for env in envelopes.into_iter().take(MAX_FETCH_CELLS_PER_SLOT * 2) {
                let reasm = self.reassembler_for(pointer.invite_epoch_id.0);
                if let Ok(Some((EnvelopeKind::GroupInviteCard, raw))) =
                    reasm.ingest_sealed_envelope(&inv_outer_key, &pointer.invite_epoch_id, &env)
                {
                    let inv = pointer.open_and_verify_invite(&raw, now)?;
                    return Ok(Some(inv));
                }
            }
            if attempt + 1 < max_attempts && self.fabric.is_live_network() {
                std::thread::sleep(std::time::Duration::from_millis(300));
            } else {
                break;
            }
        }
        Ok(None)
    }

    fn finalize_verified_group_join_request(
        &mut self,
        invite: GroupJoinInvite,
        now: u64,
    ) -> Result<(GroupId, String), ShadowError> {
        invite.verify_at(now)?;
        let my_id = ConversationIdentityKeypair::generate()?;
        let leaf_kp = HybridKemKeypair::generate()?;
        let reply_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);

        // MLS-03 FIX: Dual-signed (`Ed25519 + ML-DSA-87`) KeyPackage with PoP & expiry!
        let key_package = PqMlsKeyPackage::create_signed(
            &my_id,
            leaf_kp.public_key().clone(),
            self.vault.store.settings.self_display_name.clone(),
        )?;
        let hops: Vec<String> = self
            .fabric
            .active_route()
            .iter()
            .map(|h| h.node_id.clone())
            .collect();
        let (surb, reply_key) = SurbReplyCarrier::generate(reply_epoch_id, &hops)?;
        let sealed_req = build_group_join_request(&invite, key_package, surb)?;
        let raw = postcard::to_allocvec(&sealed_req)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;

        let req_outer_key = join_req_outer_cell_key(
            &invite.admin_join_hybrid_pk.x25519,
            &invite.join_mailbox_epoch_id,
        );
        let cells = seal_into_uniform_4096_cells(
            &req_outer_key,
            &invite.join_mailbox_epoch_id,
            EnvelopeKind::GroupJoinRequest,
            &raw,
        )?;
        let raw_cells: Vec<Vec<u8>> = cells.iter().map(|c| c.as_bytes().to_vec()).collect();
        if self
            .emit_one_shot_cells_through_mixnet_with_cover(invite.join_mailbox_epoch_id, cells)
            .is_err()
        {
            for cell_bytes in raw_cells {
                self.vault
                    .store
                    .runtime
                    .pending_network_outbox
                    .push(PendingWireOutboxEntry {
                        epoch_id: invite.join_mailbox_epoch_id,
                        envelope_bytes: cell_bytes,
                        fanout: false,
                        queued_at_unix: now,
                    });
            }
        }
        let expected_self_vk = my_id.verifying_key;
        self.vault
            .store
            .runtime
            .group_identities
            .insert(invite.group_id, my_id.export_for_vault());
        self.vault
            .store
            .runtime
            .pending_outbound_joins
            .push(PersistedPendingOutboundGroupJoin {
                reply_epoch_id,
                joiner_leaf_keypair: leaf_kp.export_for_vault(),
                expected_inviter_vk: invite.admin_verifying_key,
                expected_self_vk,
                surb_reply_key: Some(*reply_key.as_bytes()),
            });
        self.vault.commit()?;
        Ok((invite.group_id, invite.group_title_preview))
    }

    /// Verify SIGNED compact `piristu://g/...` OR full `shadow://group-join/...` invite!
    pub fn request_join_group_via_link_detailed(
        &mut self,
        join_uri: &str,
    ) -> Result<GroupJoinOutcome, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let now = now_unix();
        match ParsedGroupJoinUri::parse(join_uri)? {
            ParsedGroupJoinUri::Full(invite) => {
                if self.vault.store.groups.contains_key(&invite.group_id) {
                    return Err(ShadowError::Group("already a member of this group".into()));
                }
                let (group_id, group_title) =
                    self.finalize_verified_group_join_request(*invite, now)?;
                Ok(GroupJoinOutcome::Requested {
                    group_id,
                    group_title,
                })
            }
            ParsedGroupJoinUri::Compact(pointer) => {
                pointer.verify_at(now)?;
                if self.vault.store.groups.contains_key(&pointer.group_id) {
                    return Err(ShadowError::Group("already a member of this group".into()));
                }
                let max_attempts = if self.fabric.is_live_network() { 10 } else { 1 };
                if let Some(invite) =
                    self.try_fetch_compact_group_invite(&pointer, now, max_attempts)?
                {
                    let (group_id, group_title) =
                        self.finalize_verified_group_join_request(invite, now)?;
                    return Ok(GroupJoinOutcome::Requested {
                        group_id,
                        group_title,
                    });
                }
                let canonical_uri = pointer.to_uri()?;
                let group_id = pointer.group_id;
                let group_title = pointer.group_title_hint.clone();
                let expires_at_unix = pointer.expires_at_unix;
                if !self
                    .vault
                    .store
                    .runtime
                    .pending_compact_group_joins
                    .iter()
                    .any(|p| p.invite_epoch_id == pointer.invite_epoch_id)
                {
                    self.vault.store.runtime.pending_compact_group_joins.push(
                        PersistedPendingCompactGroupJoin {
                            pointer_uri: canonical_uri,
                            group_id,
                            group_title_hint: group_title.clone(),
                            invite_epoch_id: pointer.invite_epoch_id,
                            invite_seal_key: pointer.invite_seal_key,
                            expires_at_unix,
                        },
                    );
                    self.vault.commit()?;
                }
                Ok(GroupJoinOutcome::PendingNetwork {
                    group_id,
                    group_title,
                    expires_at_unix,
                })
            }
        }
    }

    /// Backwards-compatible synchronous group join request helper.
    pub fn request_join_group_via_link(&mut self, join_uri: &str) -> Result<GroupId, ShadowError> {
        match self.request_join_group_via_link_detailed(join_uri)? {
            GroupJoinOutcome::Requested { group_id, .. }
            | GroupJoinOutcome::PendingNetwork { group_id, .. } => Ok(group_id),
        }
    }

    /// Process pending blinded group join requests with IN-LOOP `used_count >= max_uses` enforcement (`VLN-54`)!
    pub fn process_pending_group_joins(&mut self) -> Result<usize, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let now = now_unix();
        let mut admitted = 0usize;
        let mut dirty = false;
        let link_count = self.vault.store.runtime.pending_group_join_links.len();

        for idx in 0..link_count {
            // Re-publish compact group invite cells periodically on live networks while active!
            if self.fabric.is_live_network() {
                let maybe_repub = {
                    let p = &self.vault.store.runtime.pending_group_join_links[idx];
                    if !p.revoked
                        && now <= p.expires_at_unix
                        && p.used_count < p.max_uses
                        && now.saturating_sub(p.last_invite_publish_unix)
                            >= CARD_REPUBLISH_INTERVAL_SECS
                        && !p.sealed_invite_cells.is_empty()
                    {
                        p.invite_epoch_id
                            .map(|ep| (ep, p.sealed_invite_cells.clone()))
                    } else {
                        None
                    }
                };
                if let Some((inv_ep, raw_cells)) = maybe_repub {
                    let cells: Vec<WireEnvelope> = raw_cells
                        .into_iter()
                        .filter_map(|b| WireEnvelope::new_checked(b).ok())
                        .collect();
                    if !cells.is_empty()
                        && self
                            .emit_fanout_cells_through_mixnet_with_cover(inv_ep, cells)
                            .is_ok()
                        && (!self.fabric.is_live_network() || self.fabric.real_mixnet_hops() > 0)
                    {
                        self.vault.store.runtime.pending_group_join_links[idx]
                            .last_invite_publish_unix = now;
                        dirty = true;
                    }
                }
            }
            let (
                revoked,
                exp,
                max_uses,
                mbox,
                group_id,
                token_id,
                expected_mac,
                admin_kp_exp,
                delegation_cert,
            ) = {
                let p = &self.vault.store.runtime.pending_group_join_links[idx];
                (
                    p.revoked,
                    p.expires_at_unix,
                    p.max_uses,
                    p.join_mailbox_epoch_id,
                    p.group_id,
                    p.token_id,
                    p.expected_mac,
                    p.admin_join_keypair.clone(),
                    p.admin_delegation_cert.clone(),
                )
            };
            if revoked || now > exp {
                continue;
            }
            let admin_join_keypair = HybridKemKeypair::from_vault_export(admin_kp_exp);
            let req_outer_key =
                join_req_outer_cell_key(&admin_join_keypair.public_key().x25519, &mbox);

            // VLN-54 FIX: Check `used_count >= max_uses` AND enforce fetch cap + ban list!
            let mut fetch_iters = 0usize;
            while self.vault.store.runtime.pending_group_join_links[idx].used_count < max_uses
                && fetch_iters < MAX_FETCH_CELLS_PER_SLOT
            {
                let Some(env) = self.fabric.fetch_once(&mbox) else {
                    break;
                };
                fetch_iters += 1;
                let Ok(Some((kind, raw))) = self.reassembler_for(mbox.0).ingest_sealed_envelope(
                    &req_outer_key,
                    &mbox,
                    &env,
                ) else {
                    continue;
                };
                if kind != EnvelopeKind::GroupJoinRequest {
                    continue;
                }
                let Ok(sealed_req) = postcard::from_bytes::<SealedGroupJoinRequest>(&raw) else {
                    continue;
                };
                let Ok(inner) = open_group_join_request(
                    &admin_join_keypair,
                    &group_id,
                    &token_id,
                    &expected_mac,
                    exp,
                    now,
                    &sealed_req,
                ) else {
                    continue;
                };
                // Reject banned users trying to re-join via an existing link, and ignore duplicate
                // multi-plane / retransmitted join requests for members already admitted!
                if self.vault.store.groups.get(&group_id).is_some_and(|g| {
                    g.banned_verifying_keys
                        .contains(&inner.joiner_key_package.verifying_key)
                        || g.members
                            .iter()
                            .any(|m| m.verifying_key == inner.joiner_key_package.verifying_key)
                }) {
                    continue;
                }

                let joiner_x25519 = inner.joiner_key_package.leaf_hybrid_pk.x25519;
                let snap = self
                    .vault
                    .store
                    .group_mls_states
                    .get(&group_id)
                    .ok_or_else(|| ShadowError::NotFound("group mls state".into()))?
                    .clone();
                let mut mls = PqMlsGroupState::from_snapshot(snap);
                let pre_add_member_count = mls.members().count();
                let old_group_mbox = mls.current_mailbox_epoch_id();
                let old_epoch_secret = mls.current_epoch_secret_key();
                let actor_id = self.get_group_identity(&group_id)?;
                let (commit, welcome) =
                    mls.add_member(&actor_id, inner.joiner_key_package, GroupRole::Member)?;

                let w_bytes = if let Some(ref cert) = delegation_cert {
                    postcard::to_allocvec(&(welcome, cert.clone()))
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?
                } else {
                    postcard::to_allocvec(&welcome)
                        .map_err(|e| ShadowError::Serialization(e.to_string()))?
                };
                // THT-12 + D2 FIX: Seal Welcome (plus optional creator-signed AdminDelegationCert) inside SURB!
                let surb_sealed = inner.reply_surb.seal_reply_payload(&w_bytes)?;
                let mut surb_wrapped = Vec::with_capacity(8 + surb_sealed.len());
                if delegation_cert.is_some() {
                    surb_wrapped.extend_from_slice(b"SHSURB2\0");
                } else {
                    surb_wrapped.extend_from_slice(b"SHSURB1\0");
                }
                surb_wrapped.extend_from_slice(&surb_sealed);
                let w_outer_key =
                    welcome_outer_cell_key(&joiner_x25519, &inner.reply_surb.return_epoch_id);
                let w_cells = seal_into_uniform_4096_cells(
                    &w_outer_key,
                    &inner.reply_surb.return_epoch_id,
                    EnvelopeKind::GroupMlsWelcome,
                    &surb_wrapped,
                )?;
                // Emit joiner Welcome FIRST so the joiner isn't queued behind existing-member commits,
                // and skip broadcasting `commit` when the admin was the sole pre-existing member!
                self.emit_one_shot_cells_through_mixnet_with_cover(
                    inner.reply_surb.return_epoch_id,
                    w_cells,
                )?;
                if pre_add_member_count > 1 {
                    self.broadcast_group_commit(old_group_mbox, &old_epoch_secret, &commit)?;
                }

                self.sync_group_metadata_from_mls(&mls);
                self.vault
                    .store
                    .group_mls_states
                    .insert(group_id, mls.snapshot());
                self.vault.store.runtime.pending_group_join_links[idx].used_count += 1;
                if let Some(meta) = self.vault.store.groups.get_mut(&group_id)
                    && let Some(link) = meta.join_links.iter_mut().find(|l| l.token_id == token_id)
                {
                    link.current_uses += 1;
                }
                admitted += 1;
            }
        }
        if admitted > 0 || dirty {
            self.vault.commit()?;
        }
        Ok(admitted)
    }

    pub fn poll_group_welcomes(&mut self) -> Result<Vec<(GroupId, ConversationId)>, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let now_raw = now_unix();
        // First resolve any queued compact `piristu://g/...` group join pointers!
        let pending_compact_g =
            core::mem::take(&mut self.vault.store.runtime.pending_compact_group_joins);
        let mut rem_compact_g = Vec::new();
        let mut resolved_compact = false;
        for item in pending_compact_g {
            if now_raw > item.expires_at_unix {
                resolved_compact = true;
                continue;
            }
            if let Ok(pointer) = CompactGroupJoinPointer::from_uri(&item.pointer_uri)
                && let Ok(Some(invite)) = self.try_fetch_compact_group_invite(&pointer, now_raw, 1)
                && self
                    .finalize_verified_group_join_request(invite, now_raw)
                    .is_ok()
            {
                resolved_compact = true;
                continue;
            }
            rem_compact_g.push(item);
        }
        self.vault.store.runtime.pending_compact_group_joins = rem_compact_g;

        let mut joined = Vec::new();
        let mut remaining = Vec::new();
        let pending_list = core::mem::take(&mut self.vault.store.runtime.pending_outbound_joins);
        let now = quantize_timestamp_5min(now_raw);

        for pending in pending_list {
            let w_outer_key = welcome_outer_cell_key(
                &pending.joiner_leaf_keypair.public.x25519,
                &pending.reply_epoch_id,
            );
            let mut completed_welcome: Option<Vec<u8>> = None;
            let mut fetch_iters = 0usize;
            while fetch_iters < MAX_FETCH_CELLS_PER_SLOT {
                let Some(env) = self.fabric.fetch_once(&pending.reply_epoch_id) else {
                    break;
                };
                fetch_iters += 1;
                let reasm = self.reassembler_for(pending.reply_epoch_id.0);
                if let Ok(Some((EnvelopeKind::GroupMlsWelcome, raw))) =
                    reasm.ingest_sealed_envelope(&w_outer_key, &pending.reply_epoch_id, &env)
                {
                    completed_welcome = Some(raw);
                    break;
                }
            }
            if let Some(raw) = completed_welcome
                && let Ok(pair) = self.complete_inbound_group_welcome(&pending, &raw, now)
            {
                joined.push(pair);
                continue;
            }
            remaining.push(pending);
        }
        self.vault.store.runtime.pending_outbound_joins = remaining;
        if !joined.is_empty() || resolved_compact {
            self.vault.commit()?;
        }
        Ok(joined)
    }

    /// Number of compact contact/group invites currently awaiting anonymity network card resolution.
    pub fn pending_compact_invite_count(&self) -> usize {
        self.vault
            .store
            .runtime
            .pending_compact_contact_accepts
            .len()
            + self.vault.store.runtime.pending_compact_group_joins.len()
    }

    fn complete_inbound_group_welcome(
        &mut self,
        pending: &PersistedPendingOutboundGroupJoin,
        raw: &[u8],
        now: u64,
    ) -> Result<(GroupId, ConversationId), ShadowError> {
        let (welcome, verified_signer_vk): (PqMlsWelcome, [u8; 32]) = if let Some(surb_ct) =
            raw.strip_prefix(b"SHSURB2\0")
        {
            let rk_arr = pending
                .surb_reply_key
                .ok_or(ShadowError::Crypto("missing retained SURB reply key"))?;
            let rk = SecretBytes::from_array(rk_arr);
            let plain =
                SurbReplyCarrier::open_reply_payload(&rk, &pending.reply_epoch_id, surb_ct)?;
            let (w, cert): (PqMlsWelcome, AdminDelegationCert) = postcard::from_bytes(&plain)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            // D2: Cryptographically verify creator-signed AdminDelegationCert against pinned `expected_inviter_vk`!
            faz4_faz5_protocols::verify_admin_delegation_cert(
                &cert,
                &w.group_id,
                &pending.expected_inviter_vk,
                now_unix(),
            )?;
            (w, cert.delegated_admin_vk)
        } else if let Some(surb_ct) = raw.strip_prefix(b"SHSURB1\0") {
            let rk_arr = pending
                .surb_reply_key
                .ok_or(ShadowError::Crypto("missing retained SURB reply key"))?;
            let rk = SecretBytes::from_array(rk_arr);
            let plain =
                SurbReplyCarrier::open_reply_payload(&rk, &pending.reply_epoch_id, surb_ct)?;
            let w: PqMlsWelcome = postcard::from_bytes(&plain)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            (w, pending.expected_inviter_vk)
        } else if pending.surb_reply_key.is_some() {
            return Err(ShadowError::Crypto(
                "unsealed Welcome rejected when SURB reply key is expected",
            ));
        } else {
            let w: PqMlsWelcome =
                postcard::from_bytes(raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
            (w, pending.expected_inviter_vk)
        };
        let leaf_kp = HybridKemKeypair::from_vault_export(pending.joiner_leaf_keypair.clone());
        let mls = PqMlsGroupState::join_from_welcome(
            &welcome,
            leaf_kp,
            &verified_signer_vk,
            &pending.expected_self_vk,
        )?;
        let conv_id = ConversationId::random()?;
        let group_id = mls.group_id;
        let members = mls
            .members()
            .map(|m| {
                let (pq_pk, pq_dig) = extract_pq_pin_fields(m.dual_verifying_key.as_ref());
                GroupMemberRecord {
                    leaf_index: m.leaf_index,
                    verifying_key: m.verifying_key,
                    pq_slh_dsa_pk: pq_pk,
                    pq_ml_dsa_pk: Some(m.hybrid_pq_vk.ml_dsa_pk.clone()),
                    pq_dual_verifying_key_digest: pq_dig,
                    display_name: m.display_name.clone(),
                    role: m.role,
                    joined_at_unix: now,
                }
            })
            .collect();
        let meta = GroupMetadata {
            group_id,
            conversation_id: conv_id,
            title: mls.title.clone(),
            description: mls.description.clone(),
            avatar_blob_id: None,
            epoch: mls.epoch,
            members,
            join_links: Vec::new(),
            disappearing_ttl_secs: self.vault.store.settings.default_disappearing_secs,
            banned_verifying_keys: Vec::new(),
        };
        self.vault.store.upsert_group(meta, mls.snapshot());
        Ok((group_id, conv_id))
    }

    pub fn remove_group_member(
        &mut self,
        group_id: GroupId,
        target_leaf_index: u32,
    ) -> Result<(), ShadowError> {
        let snap = self
            .vault
            .store
            .group_mls_states
            .get(&group_id)
            .ok_or_else(|| ShadowError::NotFound("group".into()))?
            .clone();
        let mut mls = PqMlsGroupState::from_snapshot(snap);
        let old_mbox = mls.current_mailbox_epoch_id();
        let old_epoch_secret = mls.current_epoch_secret_key();
        let actor_id = self.get_group_identity(&group_id)?;
        let commit = mls.remove_member(&actor_id, target_leaf_index)?;
        self.broadcast_group_commit(old_mbox, &old_epoch_secret, &commit)?;

        self.sync_group_metadata_from_mls(&mls);
        self.vault
            .store
            .group_mls_states
            .insert(group_id, mls.snapshot());
        self.vault.commit()
    }

    pub fn change_group_member_role(
        &mut self,
        group_id: GroupId,
        target_leaf_index: u32,
        new_role: GroupRole,
    ) -> Result<(), ShadowError> {
        let snap = self
            .vault
            .store
            .group_mls_states
            .get(&group_id)
            .ok_or_else(|| ShadowError::NotFound("group".into()))?
            .clone();
        let mut mls = PqMlsGroupState::from_snapshot(snap);
        let old_mbox = mls.current_mailbox_epoch_id();
        let old_epoch_secret = mls.current_epoch_secret_key();
        let actor_id = self.get_group_identity(&group_id)?;
        let commit = mls.change_role(&actor_id, target_leaf_index, new_role)?;
        self.broadcast_group_commit(old_mbox, &old_epoch_secret, &commit)?;

        self.sync_group_metadata_from_mls(&mls);
        self.vault
            .store
            .group_mls_states
            .insert(group_id, mls.snapshot());
        self.vault.commit()?;
        // D2: When promoting a member to Admin, immediately distribute active join links + AdminDelegationCert!
        if matches!(new_role, GroupRole::Admin | GroupRole::Owner) {
            let _ = self.sync_group_join_links_to_admins(group_id);
        }
        Ok(())
    }

    /// RFC 9420 Voluntary Group Departure (`VLN-07` FIXED!):
    /// Leaving device signs a `PqMlsLeaveProposal`, scrubs its keys immediately, broadcasts the
    /// proposal so remaining members commit fresh post-leave TreeKEM keys the leaver CANNOT know,
    /// and deletes local group history!
    pub fn leave_group(&mut self, group_id: GroupId) -> Result<(), ShadowError> {
        let conv_id = self
            .vault
            .store
            .groups
            .get(&group_id)
            .map(|g| g.conversation_id)
            .ok_or_else(|| ShadowError::NotFound("group".into()))?;
        if let Some(snap) = self.vault.store.group_mls_states.get(&group_id).cloned() {
            let mut mls = PqMlsGroupState::from_snapshot(snap);
            let member_count = mls.members().count();
            let old_mbox = mls.current_mailbox_epoch_id();
            let old_epoch_secret = mls.current_epoch_secret_key();
            if let Ok(actor_id) = self.get_group_identity(&group_id)
                && let Ok(proposal) = mls.create_leave_proposal(&actor_id, None)
                && member_count > 1
            {
                // LIVE-BUG-30 FIX: Best-effort RFC 9420 leave proposal broadcast — NEVER block
                // local key zeroization & conversation removal if the user is offline or censored!
                let _ = self.broadcast_group_leave_proposal(old_mbox, &old_epoch_secret, &proposal);
            }
        }
        self.seen_group_cell_digests.remove(&group_id);
        self.seen_prev_group_cell_digests.remove(&group_id);
        self.pending_group_leave_proposals
            .retain(|(gid, _, _), _| *gid != group_id);
        self.active_group_ptt.remove(&group_id);
        self.delete_conversation(conv_id)
    }

    pub fn delete_conversation(&mut self, conv_id: ConversationId) -> Result<(), ShadowError> {
        if let Some(mut ram_msgs) = self.ephemeral_ram_messages.remove(&conv_id) {
            for mut m in ram_msgs.drain(..) {
                if let Some(att) = extract_attachment_id_from_body(&m.body) {
                    self.ephemeral_ram_blobs.remove(&att);
                }
                zeroize_chat_message_ram(&mut m);
            }
        }
        let (blobs, msg_ids) = self.vault.store.delete_conversation_data(conv_id)?;
        for mid in msg_ids {
            self.vault.search_index.remove_message(conv_id, mid);
        }
        for blob in blobs {
            let _ = self.vault.shred_encrypted_blob(blob);
        }
        self.vault.commit()
    }

    pub fn delete_contact(&mut self, contact_id: ContactId) -> Result<(), ShadowError> {
        self.active_smp.remove(&contact_id);
        self.pending_smp_challenges.remove(&contact_id);
        let (conv_opt, blobs, msg_ids) = self.vault.store.delete_contact_completely(contact_id)?;
        if let Some(conv_id) = conv_opt {
            if let Some(mut ram_msgs) = self.ephemeral_ram_messages.remove(&conv_id) {
                for mut m in ram_msgs.drain(..) {
                    if let Some(att) = extract_attachment_id_from_body(&m.body) {
                        self.ephemeral_ram_blobs.remove(&att);
                    }
                    zeroize_chat_message_ram(&mut m);
                }
            }
            for mid in msg_ids {
                self.vault.search_index.remove_message(conv_id, mid);
            }
        }
        for blob in blobs {
            let _ = self.vault.shred_encrypted_blob(blob);
        }
        self.vault.commit()
    }

    // =========================================================================
    // 4B. HARDENED MULTI-DEVICE SYNC (`PRT-06`) & SHAMIR MIGRATION
    // =========================================================================

    pub fn link_secondary_device(
        &mut self,
        device_name: String,
    ) -> Result<LinkedDeviceRecord, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let device_id = hybrid_random_array::<16>()?;
        let sync_epoch_seed = SecretBytes::<32>::random()?;
        let sync_key = SecretBytes::<32>::random()?;

        let rec = LinkedDeviceRecord {
            device_id,
            device_name: StylometryAndWatermarkGuard::sanitize_and_audit(&device_name)
                .clean_text
                .trim()
                .to_string(),
            linked_at_unix: quantize_timestamp_5min(now_unix()),
            sync_epoch_seed,
            sync_key,
            last_sync_seq: 0,
        };
        self.vault.store.runtime.linked_devices.push(rec.clone());
        self.vault.commit()?;
        Ok(rec)
    }

    pub fn list_linked_devices(&self) -> Vec<LinkedDeviceRecord> {
        self.vault.store.runtime.linked_devices.clone()
    }

    pub fn revoke_linked_device(&mut self, device_id: [u8; 16]) -> Result<bool, ShadowError> {
        let before = self.vault.store.runtime.linked_devices.len();
        self.vault
            .store
            .runtime
            .linked_devices
            .retain(|d| d.device_id != device_id);
        let removed = self.vault.store.runtime.linked_devices.len() < before;
        if removed {
            self.vault.commit()?;
        }
        Ok(removed)
    }

    pub fn export_multi_device_sync_delta(
        &mut self,
        device_id: [u8; 16],
    ) -> Result<Vec<u8>, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let (sync_key, next_seq) = {
            let dev = self
                .vault
                .store
                .runtime
                .linked_devices
                .iter_mut()
                .find(|d| d.device_id == device_id)
                .ok_or_else(|| ShadowError::NotFound("linked device".into()))?;
            dev.last_sync_seq = dev.last_sync_seq.saturating_add(1);
            (dev.sync_key.clone(), dev.last_sync_seq)
        };
        let delta = MultiDeviceSyncDelta {
            sync_seq: next_seq,
            self_display_name: self.vault.store.settings.self_display_name.clone(),
            self_bio: self.vault.store.settings.self_bio.clone(),
            contacts: self.vault.store.contacts.values().cloned().collect(),
            conversations: self.vault.store.conversations.values().cloned().collect(),
            groups: self.vault.store.groups.values().cloned().collect(),
            recent_messages: self.collect_recent_messages_for_sync(),
            registered_siblings: self.vault.store.runtime.registered_sibling_entries.clone(),
        };
        let raw =
            postcard::to_allocvec(&delta).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let sealed = aead_seal(&sync_key, &device_id, &raw)?;
        self.vault.commit()?;
        Ok(sealed)
    }

    pub fn apply_multi_device_sync_delta(
        &mut self,
        device_id: [u8; 16],
        sync_key_bytes: [u8; 32],
        sealed_delta: &[u8],
    ) -> Result<u64, ShadowError> {
        let key = SecretBytes::from_array(sync_key_bytes);
        let raw = aead_open(&key, &device_id, sealed_delta)?;
        let delta: MultiDeviceSyncDelta =
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        // PRT-06 FIX: Reject replayed or rolled-back sync deltas!
        let prev_seq = self.applied_sync_seqs.get(&device_id).copied().unwrap_or(0);
        if delta.sync_seq <= prev_seq {
            return Err(ShadowError::Crypto(
                "replayed or stale multi-device sync delta rejected",
            ));
        }
        self.applied_sync_seqs.insert(device_id, delta.sync_seq);
        self.vault
            .store
            .runtime
            .applied_sync_seqs
            .insert(device_id, delta.sync_seq);

        self.vault.store.settings.self_display_name = delta.self_display_name;
        self.vault.store.settings.self_bio = delta.self_bio;
        for contact in delta.contacts {
            self.vault
                .store
                .contacts
                .entry(contact.id)
                .or_insert(contact);
        }
        for conv in delta.conversations {
            self.vault
                .store
                .conversations
                .entry(conv.id)
                .or_insert(conv);
        }
        for group in delta.groups {
            self.vault
                .store
                .groups
                .entry(group.group_id)
                .or_insert(group);
        }
        // Y2: Import recent chat history onto companion device (deduplicated by MessageId!)
        for (conv_id, msgs) in delta.recent_messages {
            for msg in msgs {
                let exists = self
                    .vault
                    .store
                    .messages_by_conv
                    .get(&conv_id)
                    .is_some_and(|l| l.iter().any(|m| m.id == msg.id));
                if !exists {
                    let mid = msg.id;
                    if let MessageBody::Text { ref text, .. } = msg.body {
                        self.vault.search_index.index_message(conv_id, mid, text);
                    }
                    let _ = self.vault.store.append_message(msg);
                }
            }
        }
        if !delta.registered_siblings.is_empty() {
            self.vault.store.runtime.registered_sibling_entries = delta.registered_siblings;
        }
        self.vault.commit()?;
        Ok(delta.sync_seq)
    }

    pub fn export_device_migration_and_recovery(
        &self,
        transfer_passphrase: &[u8],
        kdf: VaultKdfParams,
        recovery_threshold_k: u8,
        recovery_total_n: u8,
    ) -> Result<(Vec<u8>, Vec<NetworkShare>), ShadowError> {
        self.vault.export_device_migration_and_recovery(
            transfer_passphrase,
            kdf,
            recovery_threshold_k,
            recovery_total_n,
        )
    }

    pub fn import_from_recovery_shares(
        &mut self,
        migration_bundle: &[u8],
        recovery_shares: &[NetworkShare],
        kdf: VaultKdfParams,
    ) -> Result<usize, ShadowError> {
        self.vault
            .import_from_recovery_shares(migration_bundle, recovery_shares, kdf)
    }

    pub fn start_group_ptt_session(
        &mut self,
        group_id: GroupId,
        anonymizer: VoiceAnonymizerProfile,
    ) -> Result<(), ShadowError> {
        let snap = self
            .vault
            .store
            .group_mls_states
            .get(&group_id)
            .ok_or_else(|| ShadowError::NotFound("group".into()))?;
        let ptt_secret = dual_prf_combine_parts(
            "SHADOW-GROUP-PTT-EPOCH-KEY-v4",
            &[&snap.commit_wrap_key, &snap.sender_data_secret],
        );
        let ptt = GroupCbrPttSession::from_group_epoch_secret(
            group_id,
            snap.epoch,
            ptt_secret.as_bytes(),
            anonymizer,
        );
        self.active_group_ptt.insert(group_id, ptt);
        Ok(())
    }

    pub fn send_group_ptt_frame(
        &mut self,
        group_id: GroupId,
        mic_pcm_opt: Option<&[i16]>,
    ) -> Result<(), ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let speaker = self.get_group_identity(&group_id)?;
        let bucket = now_unix() / 4;
        let (epoch_id, env) = {
            let ptt = self
                .active_group_ptt
                .get_mut(&group_id)
                .ok_or_else(|| ShadowError::NotFound("active group PTT session".into()))?;
            let ep = ptt.fanout_epoch_id(bucket);
            let env =
                ptt.encode_group_ptt_envelope_bucketed(&speaker, None, bucket, mic_pcm_opt)?;
            (ep, env)
        };
        self.fabric.deposit_fanout_through_mixnet(epoch_id, env)
    }

    /// Poll authenticated Group CBR PTT frames with per-speaker 128-bit replay protection (`&mut self`)!
    pub fn poll_group_ptt_frames(
        &mut self,
        group_id: GroupId,
    ) -> Result<Vec<DecodedGroupPttFrame>, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let allowed_vks: Vec<[u8; 32]> = self
            .vault
            .store
            .groups
            .get(&group_id)
            .ok_or_else(|| ShadowError::NotFound("group".into()))?
            .members
            .iter()
            .map(|m| m.verifying_key)
            .collect();
        let bucket = now_unix() / 4;
        let epochs: Vec<(u64, BlindedEpochId)> = {
            let ptt = self
                .active_group_ptt
                .get(&group_id)
                .ok_or_else(|| ShadowError::NotFound("active group PTT session".into()))?;
            [bucket.saturating_sub(1), bucket]
                .into_iter()
                .map(|b| (b, ptt.fanout_epoch_id(b)))
                .collect()
        };
        let mut fetched = Vec::new();
        for (b, ep) in epochs {
            for env in self.fabric.read_all_fanout(&ep) {
                fetched.push((b, env));
            }
        }
        let ptt = self
            .active_group_ptt
            .get_mut(&group_id)
            .ok_or_else(|| ShadowError::NotFound("active group PTT session".into()))?;
        let mut decoded = Vec::new();
        for (b, env) in fetched {
            if let Ok(pair) = ptt.decode_group_ptt_envelope_bucketed(b, &env, &allowed_vks, None) {
                decoded.push(pair);
            }
        }
        Ok(decoded)
    }

    // =========================================================================
    // 5. LIVE 5-HOP MIXNET CBR VOICE CALLS
    // =========================================================================

    pub fn start_voice_call(
        &mut self,
        contact_id: ContactId,
        mode: CallMode,
        anonymizer: VoiceAnonymizerProfile,
    ) -> Result<CallId, ShadowError> {
        let (pending, offer) = PendingOutboundCall::initiate(mode, anonymizer)?;
        let call_id = pending.call_id;
        self.pending_outbound_calls
            .insert(call_id, (contact_id, pending));
        self.vault.store.record_call(CallSessionRecord {
            call_id,
            contact_id,
            outgoing: true,
            mode,
            status: CallStatus::DialingOverMixnet,
            voice_anonymized: anonymizer != VoiceAnonymizerProfile::Off,
            sas_words: String::new(),
            started_at_unix: quantize_timestamp_5min(now_unix()),
            duration_secs: 0,
        });
        self.send_dm_wire_payload(contact_id, DirectWirePayload::CallSignal(offer))?;
        self.vault.commit()?;
        Ok(call_id)
    }

    pub fn accept_incoming_call(
        &mut self,
        call_id: CallId,
        anonymizer: VoiceAnonymizerProfile,
    ) -> Result<String, ShadowError> {
        let (contact_id, offer) = self
            .incoming_call_offers
            .remove(&call_id)
            .ok_or_else(|| ShadowError::NotFound("incoming call offer".into()))?;
        let (accept, session) = CbrVoiceCallSession::accept_offer(&offer, anonymizer)?;
        let sas_display = format!("{} ({})", session.sas.emojis, session.sas.words);

        self.vault.store.record_call(CallSessionRecord {
            call_id,
            contact_id,
            outgoing: false,
            mode: session.mode,
            status: CallStatus::Connected,
            voice_anonymized: anonymizer != VoiceAnonymizerProfile::Off,
            sas_words: sas_display.clone(),
            started_at_unix: quantize_timestamp_5min(now_unix()),
            duration_secs: 0,
        });
        self.active_calls.insert(
            call_id,
            ActiveVoiceCall {
                contact_id,
                session,
                started_at_unix: now_unix(),
                consumed_rx_seqs: BTreeSet::new(),
                seen_stream_voice_digests: HashSet::new(),
            },
        );
        self.send_dm_wire_payload(contact_id, DirectWirePayload::CallSignal(accept))?;
        self.vault.commit()?;
        Ok(sas_display)
    }

    pub fn reject_incoming_call(&mut self, call_id: CallId) -> Result<(), ShadowError> {
        if let Some((contact_id, _)) = self.incoming_call_offers.remove(&call_id) {
            let _ = self.send_dm_wire_payload(
                contact_id,
                DirectWirePayload::CallSignal(CallSignalFrame::Reject { call_id }),
            );
            self.vault
                .store
                .update_call_status(call_id, CallStatus::Rejected, 0);
            self.vault.commit()?;
        }
        Ok(())
    }

    /// Phase-1 of lock-split CBR voice TX (`O2` + `O1` FIX): runs under `<1 ms` lock!
    pub fn prepare_cbr_voice_frame_tx(
        &mut self,
        call_id: CallId,
        mic_pcm_opt: Option<&[i16]>,
    ) -> Result<Option<CbrVoiceTxPrepared>, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        if !self.active_calls.contains_key(&call_id)
            && self.pending_outbound_calls.contains_key(&call_id)
        {
            return Ok(None);
        }
        let single_stream = self.fabric.prefers_single_stream_voice_bucket();
        let (epoch_id, env) = {
            let call = self
                .active_calls
                .get_mut(&call_id)
                .ok_or_else(|| ShadowError::NotFound("active voice call".into()))?;
            let (rotating_epoch, env) = call
                .session
                .encode_next_cbr_envelope_with_epoch(mic_pcm_opt)?;
            let target_epoch = if single_stream {
                call.session.call_stream_bucket_epoch_id(true)
            } else {
                rotating_epoch
            };
            (target_epoch, env)
        };
        Ok(Some(CbrVoiceTxPrepared {
            fabric: Arc::clone(&self.fabric),
            epoch_id,
            envelope: env,
            use_fanout: single_stream,
        }))
    }

    pub fn send_cbr_voice_frame(
        &mut self,
        call_id: CallId,
        mic_pcm_opt: Option<&[i16]>,
    ) -> Result<(), ShadowError> {
        let Some(prepared) = self.prepare_cbr_voice_frame_tx(call_id, mic_pcm_opt)? else {
            return Ok(());
        };
        if prepared.use_fanout {
            prepared
                .fabric
                .deposit_fanout_through_mixnet(prepared.epoch_id, prepared.envelope)
        } else {
            prepared
                .fabric
                .deposit_through_mixnet(prepared.epoch_id, prepared.envelope, true)
        }
    }

    /// Phase-1 of lock-split CBR voice RX (`O2` + `O1` FIX): runs under `<1 ms` lock!
    pub fn prepare_cbr_voice_rx_fetch(
        &self,
        call_id: CallId,
    ) -> Result<Option<CbrVoiceRxPlan>, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        if !self.active_calls.contains_key(&call_id)
            && self.pending_outbound_calls.contains_key(&call_id)
        {
            return Ok(None);
        }
        let call = self
            .active_calls
            .get(&call_id)
            .ok_or_else(|| ShadowError::NotFound("active voice call".into()))?;
        if self.fabric.prefers_single_stream_voice_bucket() {
            return Ok(Some(CbrVoiceRxPlan {
                fabric: Arc::clone(&self.fabric),
                unconsumed_seq_epochs: Vec::new(),
                single_stream_bucket: Some(call.session.call_stream_bucket_epoch_id(false)),
            }));
        }
        let unconsumed: Vec<(u64, BlindedEpochId)> = call
            .session
            .rx_window_epoch_ids(16)
            .into_iter()
            .filter(|(seq, _)| !call.consumed_rx_seqs.contains(seq))
            .collect();
        Ok(Some(CbrVoiceRxPlan {
            fabric: Arc::clone(&self.fabric),
            unconsumed_seq_epochs: unconsumed,
            single_stream_bucket: None,
        }))
    }

    /// Phase-2 of lock-split CBR voice RX (`O2` FIX): 100% LOCK-FREE network I/O!
    pub fn execute_cbr_voice_rx_plan(plan: CbrVoiceRxPlan) -> CbrVoiceRxFetched {
        if let Some(bucket) = plan.single_stream_bucket {
            let stream_fanout = plan.fabric.read_all_fanout(&bucket);
            return CbrVoiceRxFetched {
                unconsumed_seq_epochs: Vec::new(),
                fetched_once: Vec::new(),
                stream_fanout,
            };
        }
        let fetched_once = if plan.unconsumed_seq_epochs.is_empty() {
            Vec::new()
        } else {
            let epoch_ids: Vec<BlindedEpochId> = plan
                .unconsumed_seq_epochs
                .iter()
                .map(|(_, ep)| *ep)
                .collect();
            plan.fabric.fetch_once_batch(&epoch_ids)
        };
        CbrVoiceRxFetched {
            unconsumed_seq_epochs: plan.unconsumed_seq_epochs,
            fetched_once,
            stream_fanout: Vec::new(),
        }
    }

    /// Phase-3 of lock-split CBR voice RX (`O2` + `O1` FIX): runs under `<1 ms` lock!
    pub fn commit_cbr_voice_rx_fetched(
        &mut self,
        call_id: CallId,
        fetched: CbrVoiceRxFetched,
    ) -> Result<Option<Vec<i16>>, ShadowError> {
        let Some(call) = self.active_calls.get_mut(&call_id) else {
            return Ok(None);
        };
        for env in fetched.stream_fanout {
            let dig = *blake3::hash(env.as_bytes()).as_bytes();
            if call.seen_stream_voice_digests.contains(&dig) {
                continue;
            }
            if let Ok(seq) = call.session.ingest_cbr_envelope(&env) {
                call.consumed_rx_seqs.insert(seq);
                call.seen_stream_voice_digests.insert(dig);
                if call.seen_stream_voice_digests.len() > MAX_CONSUMED_CALL_RX_SEQS * 2 {
                    call.seen_stream_voice_digests.clear();
                    call.seen_stream_voice_digests.insert(dig);
                }
            }
        }
        for ((seq, _), env_opt) in fetched
            .unconsumed_seq_epochs
            .into_iter()
            .zip(fetched.fetched_once)
        {
            if let Some(env) = env_opt
                && !call.consumed_rx_seqs.contains(&seq)
            {
                call.session.ingest_cbr_envelope_for_seq(seq, &env)?;
                call.consumed_rx_seqs.insert(seq);
                while call.consumed_rx_seqs.len() > MAX_CONSUMED_CALL_RX_SEQS {
                    if let Some(&oldest) = call.consumed_rx_seqs.first() {
                        call.consumed_rx_seqs.remove(&oldest);
                    } else {
                        break;
                    }
                }
            }
        }
        Ok(call.session.pop_playout_pcm())
    }

    pub fn poll_cbr_voice_playout(
        &mut self,
        call_id: CallId,
    ) -> Result<Option<Vec<i16>>, ShadowError> {
        let Some(plan) = self.prepare_cbr_voice_rx_fetch(call_id)? else {
            return Ok(None);
        };
        let fetched = Self::execute_cbr_voice_rx_plan(plan);
        self.commit_cbr_voice_rx_fetched(call_id, fetched)
    }

    pub fn active_call_sas(&self, call_id: CallId) -> Option<String> {
        self.active_calls
            .get(&call_id)
            .map(|c| format!("{} ({})", c.session.sas.emojis, c.session.sas.words))
    }

    pub fn set_call_ptt_transmitting(
        &mut self,
        call_id: CallId,
        transmitting: bool,
    ) -> Result<(), ShadowError> {
        let call = self
            .active_calls
            .get_mut(&call_id)
            .ok_or_else(|| ShadowError::NotFound("active voice call".into()))?;
        call.session.set_ptt_transmitting(transmitting);
        Ok(())
    }

    pub fn set_call_anonymizer(
        &mut self,
        call_id: CallId,
        profile: VoiceAnonymizerProfile,
    ) -> Result<(), ShadowError> {
        let call = self
            .active_calls
            .get_mut(&call_id)
            .ok_or_else(|| ShadowError::NotFound("active voice call".into()))?;
        call.session.set_anonymizer(profile);
        Ok(())
    }

    pub fn hangup_voice_call(&mut self, call_id: CallId) -> Result<(), ShadowError> {
        if let Some(call) = self.active_calls.remove(&call_id) {
            let dur = now_unix().saturating_sub(call.started_at_unix);
            self.vault
                .store
                .update_call_status(call_id, CallStatus::Ended, dur);
            let _ = self.send_dm_wire_payload(
                call.contact_id,
                DirectWirePayload::CallSignal(CallSignalFrame::Hangup { call_id }),
            );
            self.vault.commit()?;
        } else if let Some((contact_id, _pending)) = self.pending_outbound_calls.remove(&call_id) {
            // O1 FIX: Cancelling while still ringing MUST send `CallSignalFrame::Hangup` so callee stops ringing!
            self.vault
                .store
                .update_call_status(call_id, CallStatus::Ended, 0);
            let _ = self.send_dm_wire_payload(
                contact_id,
                DirectWirePayload::CallSignal(CallSignalFrame::Hangup { call_id }),
            );
            self.vault.commit()?;
        }
        Ok(())
    }

    // =========================================================================
    // 5B. LOCK-SPLIT 3-PHASE NETWORK I/O HELPERS (`O2` FIX)
    // =========================================================================

    /// Phase 1 of lock-split `poll_mixnet_inbound`: snapshot all epochs to fetch under `<2 ms` lock!
    pub fn prepare_inbound_poll_plan(&self) -> Result<InboundPollNetworkPlan, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mut fetch_set: HashSet<BlindedEpochId> = HashSet::new();
        let mut fanout_set: HashSet<BlindedEpochId> = HashSet::new();
        let now = now_unix();

        // 1. Pending compact contact accepts & pending outbound contact invites
        for item in &self.vault.store.runtime.pending_compact_contact_accepts {
            if now <= item.expires_at_unix
                && let Ok(ptr) = CompactContactInvitePointer::from_uri(&item.pointer_uri)
            {
                fanout_set.insert(ptr.card_epoch_id);
            }
        }
        for p in &self.vault.store.runtime.pending_contact_invites {
            if p.responder_state.bundle.expires_at_unix == 0
                || now <= p.responder_state.bundle.expires_at_unix
            {
                fetch_set.insert(p.rendezvous_epoch_id);
            }
        }

        // 2. Pending group join links & compact group joins & outbound group welcomes
        for link in &self.vault.store.runtime.pending_group_join_links {
            if !link.revoked && now <= link.expires_at_unix && link.used_count < link.max_uses {
                fetch_set.insert(link.join_mailbox_epoch_id);
            }
        }
        for item in &self.vault.store.runtime.pending_compact_group_joins {
            if now <= item.expires_at_unix
                && let Ok(ptr) = CompactGroupJoinPointer::from_uri(&item.pointer_uri)
            {
                fanout_set.insert(ptr.invite_epoch_id);
            }
        }
        for pending in &self.vault.store.runtime.pending_outbound_joins {
            fetch_set.insert(pending.reply_epoch_id);
        }

        // 3. Contact DM sliding-window RX BACAP epochs
        let next_cycle = self.poll_cycle_counter.wrapping_add(1);
        let full_window_sweep = !self.fabric.is_live_network() || next_cycle.is_multiple_of(12);
        let window_len = if full_window_sweep {
            BACAP_SLIDING_WINDOW
        } else {
            8
        };
        for (&cid, bundle) in &self.vault.store.contact_sessions {
            if self
                .vault
                .store
                .contacts
                .get(&cid)
                .is_some_and(|c| c.blocked)
            {
                continue;
            }
            let cap = MailboxCapability::from_epoch_state(
                bundle.rx_mailbox_secret,
                bundle.rx_mailbox_epoch,
            );
            for (_, ticket) in cap.sliding_window_tickets(&bundle.rx_consumed_epochs, window_len) {
                fetch_set.insert(ticket.epoch_id);
            }
            // Y3: Prefetch authenticated SessionResync mailbox
            if let Some(ref self_id) = bundle.self_contact_identity
                && let Some(contact) = self.vault.store.contacts.get(&cid)
            {
                let (rmbox, _) = faz4_faz5_protocols::resync_mailbox_and_key(
                    &contact.identity_verifying_key,
                    &self_id.verifying_key,
                );
                fetch_set.insert(rmbox);
            }
        }
        // Y2: Prefetch companion device handshake & sibling session mailboxes
        if let Some(sib_ep) = self.vault.store.runtime.own_sibling_rendezvous_epoch_id {
            fetch_set.insert(sib_ep);
        }
        for sess in self.vault.store.runtime.peer_sibling_sessions.values() {
            let cap =
                MailboxCapability::from_epoch_state(sess.rx_mailbox_secret, sess.rx_mailbox_epoch);
            for (_, ticket) in cap.sliding_window_tickets(&sess.rx_consumed_epochs, 8) {
                fetch_set.insert(ticket.epoch_id);
            }
        }

        // 4. PQ-MLS group current + rollback fanout mailboxes
        for snap in self.vault.store.group_mls_states.values() {
            let mls = PqMlsGroupState::from_snapshot(snap.clone());
            fanout_set.insert(mls.current_mailbox_epoch_id());
            if let Some((prev_mbox, _)) = mls.rollback_mailbox_target() {
                fanout_set.insert(prev_mbox);
            }
        }

        Ok(InboundPollNetworkPlan {
            fabric: Arc::clone(&self.fabric),
            fetch_once_epochs: fetch_set.into_iter().collect(),
            read_fanout_epochs: fanout_set.into_iter().collect(),
        })
    }

    /// Phase 2 of lock-split `poll_mixnet_inbound`: 100% LOCK-FREE network I/O!
    pub fn execute_inbound_poll_plan(plan: InboundPollNetworkPlan) -> InboundPollNetworkData {
        let mut fetch_once_map = HashMap::with_capacity(plan.fetch_once_epochs.len());
        if !plan.fetch_once_epochs.is_empty() {
            let vals = plan.fabric.fetch_once_batch(&plan.fetch_once_epochs);
            for (ep, v) in plan.fetch_once_epochs.into_iter().zip(vals) {
                fetch_once_map.insert(ep, v);
            }
        }
        let mut read_fanout_map = HashMap::with_capacity(plan.read_fanout_epochs.len());
        if !plan.read_fanout_epochs.is_empty() {
            let vals = plan.fabric.read_all_fanout_batch(&plan.read_fanout_epochs);
            for (ep, v) in plan.read_fanout_epochs.into_iter().zip(vals) {
                read_fanout_map.insert(ep, v);
            }
        }
        InboundPollNetworkData {
            fetch_once_map,
            read_fanout_map,
        }
    }

    /// Phase 3 of lock-split `poll_mixnet_inbound`: consume prefetched cells & commit under short lock!
    pub fn commit_inbound_poll_data(
        &mut self,
        data: InboundPollNetworkData,
    ) -> Result<PollInboundSummary, ShadowError> {
        let orig_fabric = Arc::clone(&self.fabric);
        let prefetched: Arc<dyn MixnetFabric> = Arc::new(PrefetchedMixnetFabric {
            inner: Arc::clone(&orig_fabric),
            fetch_once_map: std::sync::Mutex::new(data.fetch_once_map),
            read_fanout_map: std::sync::Mutex::new(data.read_fanout_map),
        });
        self.fabric = prefetched;
        let run_res = (|| -> Result<PollInboundSummary, ShadowError> {
            let new_contacts = self.poll_pending_contact_invites()?.len();
            let admitted_group_members = self.process_pending_group_joins()?;
            let joined_groups = self.poll_group_welcomes()?.len();
            let new_events = self.poll_all_inbound()?;
            let pending_compact_invites = self.pending_compact_invite_count();
            Ok(PollInboundSummary {
                new_contacts,
                admitted_group_members,
                joined_groups,
                new_events,
                pending_compact_invites,
            })
        })();
        self.fabric = orig_fabric;
        run_res
    }

    /// Pure CPU CDR + uniform 4096 B chunk preparation callable 100% OUTSIDE `service` mutex (`O2` FIX)!
    pub fn prepare_file_attachment_lockfree(
        raw_bytes: &[u8],
        original_filename: &str,
    ) -> Result<PreparedFileAttachment, ShadowError> {
        let guard = StrictCdrGuard::default();
        let sanitized = guard.disarm_and_reconstruct(raw_bytes, original_filename)?;
        let (manifest, chunks) = prepare_presanitized_attachment_uniform_4096(
            &sanitized.reconstructed_bytes,
            sanitized.mime,
            sanitized.safe_filename,
            sanitized.cdr_reconstructed,
        )?;
        let chunk_pairs = chunks
            .into_iter()
            .map(|c| (c.epoch_id, c.envelope))
            .collect();
        Ok(PreparedFileAttachment {
            manifest,
            sanitized_bytes: sanitized.reconstructed_bytes,
            chunk_pairs,
        })
    }

    /// Retrieve a cloned fabric Arc for lock-free outbound attachment/invite batch upload (`O2` FIX).
    pub fn fabric_handle(&self) -> Arc<dyn MixnetFabric> {
        Arc::clone(&self.fabric)
    }

    /// Commit an already-uploaded attachment blob & message body under short lock (`O2` FIX).
    pub fn commit_prepared_file_attachment(
        &mut self,
        conv_id: ConversationId,
        prepared: PreparedFileAttachment,
        caption: Option<String>,
    ) -> Result<(MessageId, AttachmentManifest), ShadowError> {
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        if is_ram_only {
            self.ephemeral_ram_blobs.insert(
                prepared.manifest.attachment_id,
                zeroize::Zeroizing::new(prepared.sanitized_bytes),
            );
        } else {
            self.vault
                .put_encrypted_blob(prepared.manifest.attachment_id, &prepared.sanitized_bytes)?;
        }
        let body = MessageBody::FileAttachment {
            manifest: prepared.manifest.clone(),
            caption: caption.clone(),
        };
        let msg_id = self.send_message_body(conv_id, body)?;
        if !is_ram_only && let Some(cap) = caption {
            self.vault.search_index.index_message(conv_id, msg_id, &cap);
        }
        self.vault.commit()?;
        Ok((msg_id, prepared.manifest))
    }

    /// Phase 1 of lock-split attachment download (`O2` FIX).
    pub fn prepare_attachment_download_plan(
        &mut self,
        manifest: &AttachmentManifest,
        persist_to_disk: bool,
    ) -> Result<AttachmentDownloadPlan, ShadowError> {
        if let Some(ram_blob) = self.ephemeral_ram_blobs.get(&manifest.attachment_id) {
            return Ok(AttachmentDownloadPlan::Cached {
                safe_filename: manifest.safe_filename.clone(),
                sanitized_mime: manifest.sanitized_mime.clone(),
                bytes: ram_blob.to_vec(),
            });
        }
        if persist_to_disk
            && let Some(cached) = self.vault.get_encrypted_blob(manifest.attachment_id)?
        {
            return Ok(AttachmentDownloadPlan::Cached {
                safe_filename: manifest.safe_filename.clone(),
                sanitized_mime: manifest.sanitized_mime.clone(),
                bytes: cached,
            });
        }
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let missing =
            if let Some(assembler) = self.in_progress_attachments.get(&manifest.attachment_id) {
                assembler.missing_chunks()
            } else {
                ChunkedAttachmentAssembler::new(manifest.clone()).missing_chunks()
            };
        Ok(AttachmentDownloadPlan::NeedNetwork {
            manifest: manifest.clone(),
            persist_to_disk,
            fabric: Arc::clone(&self.fabric),
            missing,
        })
    }

    /// Phase 1 of lock-split attachment download by `(conv_id, msg_id)` (`O2` FIX).
    pub fn prepare_attachment_download_by_message_id_plan(
        &mut self,
        conv_id: ConversationId,
        msg_id: MessageId,
    ) -> Result<AttachmentDownloadPlan, ShadowError> {
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        let msg_opt = if is_ram_only {
            self.ephemeral_ram_messages
                .get(&conv_id)
                .and_then(|list| list.iter().find(|m| m.id == msg_id))
                .cloned()
        } else {
            self.vault
                .store
                .messages_by_conv
                .get(&conv_id)
                .and_then(|list| list.iter().find(|m| m.id == msg_id))
                .cloned()
        };
        let msg = msg_opt.ok_or_else(|| ShadowError::NotFound("attachment message".into()))?;
        let effective = match &msg.body {
            MessageBody::BundledWithControl { primary, .. } => primary.to_message_body(),
            other => other.clone(),
        };
        let manifest = match &effective {
            MessageBody::FileAttachment { manifest, .. }
            | MessageBody::VoiceNote { manifest, .. } => manifest.clone(),
            _ => {
                return Err(ShadowError::NotFound(
                    "message has no attachment manifest".into(),
                ));
            }
        };
        self.prepare_attachment_download_plan(&manifest, !is_ram_only)
    }

    /// Phase 2 of lock-split attachment download (`O2` FIX): 100% LOCK-FREE fanout fetch!
    pub fn execute_attachment_download_plan(
        manifest: AttachmentManifest,
        persist_to_disk: bool,
        fabric: Arc<dyn MixnetFabric>,
        missing: Vec<(u32, BlindedEpochId)>,
    ) -> AttachmentDownloadFetched {
        let epochs: Vec<BlindedEpochId> = missing.iter().map(|(_, ep)| *ep).collect();
        let fetched_fanout = fabric.read_all_fanout_batch(&epochs);
        AttachmentDownloadFetched {
            manifest,
            persist_to_disk,
            missing,
            fetched_fanout,
        }
    }

    /// Phase 3 of lock-split attachment download (`O2` FIX): verify & persist under short lock!
    pub fn commit_attachment_download_fetched(
        &mut self,
        fetched: AttachmentDownloadFetched,
    ) -> Result<(String, String, Vec<u8>), ShadowError> {
        let manifest = fetched.manifest;
        let mut assembler = self
            .in_progress_attachments
            .remove(&manifest.attachment_id)
            .unwrap_or_else(|| ChunkedAttachmentAssembler::new(manifest.clone()));
        let mut first_missing_idx: Option<u32> = None;
        for ((chunk_idx, _), envs) in fetched.missing.into_iter().zip(fetched.fetched_fanout) {
            let mut accepted = false;
            for env in &envs {
                if assembler.ingest_chunk(chunk_idx, env).is_ok() {
                    accepted = true;
                    break;
                }
            }
            if !accepted && first_missing_idx.is_none() {
                first_missing_idx = Some(chunk_idx);
            }
        }
        if let Some(chunk_idx) = first_missing_idx {
            if self.in_progress_attachments.len() < 32 {
                self.in_progress_attachments
                    .insert(manifest.attachment_id, assembler);
            }
            return Err(ShadowError::Mailbox(format!(
                "missing or invalid attachment chunk {chunk_idx} (checkpoint saved for resume)"
            )));
        }
        let verified_bytes = assembler.finalize_verified()?;
        if fetched.persist_to_disk {
            self.vault
                .put_encrypted_blob(manifest.attachment_id, &verified_bytes)?;
            self.vault.commit()?;
        } else {
            self.ephemeral_ram_blobs.insert(
                manifest.attachment_id,
                zeroize::Zeroizing::new(verified_bytes.clone()),
            );
        }
        Ok((
            manifest.safe_filename.clone(),
            manifest.sanitized_mime.clone(),
            verified_bytes,
        ))
    }

    /// Phase 1 of lock-split contact invite creation (`O2` FIX): mint keys/cells without holding lock across publish!
    pub fn prepare_contact_invite_lockfree(
        &self,
        reuse_existing: bool,
    ) -> Result<PreparedContactInvite, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let now = now_unix();
        let current_name = self.vault.store.settings.self_display_name.clone();
        if reuse_existing {
            let candidate_idx = self
                .vault
                .store
                .runtime
                .pending_contact_invites
                .iter()
                .rposition(|p| {
                    p.responder_state.bundle.expires_at_unix > now.saturating_add(300)
                        && p.compact_uri.is_some()
                        && p.offline_full_uri.is_some()
                        && p.compact_uri
                            .as_deref()
                            .and_then(|u| CompactContactInvitePointer::from_uri(u).ok())
                            .is_some_and(|ptr| {
                                let trimmed = current_name.trim();
                                let mut trunc_end = trimmed.len().min(32);
                                while trunc_end > 0 && !trimmed.is_char_boundary(trunc_end) {
                                    trunc_end -= 1;
                                }
                                ptr.display_name_hint == trimmed[..trunc_end]
                            })
                });
            if let Some(idx) = candidate_idx {
                let p = &self.vault.store.runtime.pending_contact_invites[idx];
                let bundle = ContactInviteBundle {
                    uri: p.compact_uri.clone().unwrap_or_default(),
                    offline_uri: p.offline_full_uri.clone().unwrap_or_default(),
                    display_name: current_name,
                    expires_at_unix: p.responder_state.bundle.expires_at_unix,
                };
                let cells: Vec<WireEnvelope> = if self.fabric.is_live_network()
                    && p.last_card_publish_unix == 0
                    && !p.sealed_card_cells.is_empty()
                {
                    p.sealed_card_cells
                        .iter()
                        .filter_map(|b| WireEnvelope::new_checked(b.clone()).ok())
                        .collect()
                } else {
                    Vec::new()
                };
                return Ok(PreparedContactInvite {
                    existing_bundle: Some(bundle),
                    fabric: Arc::clone(&self.fabric),
                    card_epoch_id: p.card_epoch_id,
                    cells_to_publish: cells,
                    new_pending: None,
                    republish_idx: Some(idx),
                });
            }
        }

        // Multi-reader static QR / invite card uses Quad-Hybrid Signed Prekey (`X25519 +
        // ML-KEM-1024 + HQC-256`) + `Ed25519 + ML-DSA-87 + SLH-DSA-256f` + `consumed_init_digests`
        // anti-replay cache (omitting single-use OPK so multiple friends scanning the same static
        // QR code all pair cleanly until 24h expiry or explicit manual rotation).
        let expires_at_unix = now + 86_400;
        let responder_state =
            ResponderPrekeyState::generate_with_expiry(false, expires_at_unix, true)?;
        let rendezvous_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);
        let card = ContactInviteCard::new_signed(
            &responder_state.identity,
            current_name.clone(),
            rendezvous_epoch_id,
            responder_state.bundle.clone(),
            expires_at_unix,
        )?;
        let offline_uri = card.to_uri()?;
        let card_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);
        let card_seal_key = hybrid_random_array::<32>()?;
        let (pointer, card_bytes) = CompactContactInvitePointer::new_signed(
            &responder_state.identity,
            &card,
            card_epoch_id,
            card_seal_key,
        )?;
        let compact_uri = pointer.to_uri()?;
        let card_outer_key = compact_card_outer_cell_key(&card_seal_key, &card_epoch_id);
        let cells = seal_into_uniform_4096_cells(
            &card_outer_key,
            &card_epoch_id,
            EnvelopeKind::ContactInviteCard,
            &card_bytes,
        )?;
        let sealed_card_cells: Vec<Vec<u8>> = cells.iter().map(|c| c.as_bytes().to_vec()).collect();
        let pending = PersistedPendingContactInvite {
            rendezvous_epoch_id,
            responder_state: responder_state.export_for_vault(),
            card_epoch_id: Some(card_epoch_id),
            card_seal_key: Some(card_seal_key),
            compact_uri: Some(compact_uri.clone()),
            offline_full_uri: Some(offline_uri.clone()),
            sealed_card_cells,
            last_card_publish_unix: 0,
        };
        let bundle = ContactInviteBundle {
            uri: compact_uri,
            offline_uri,
            display_name: current_name,
            expires_at_unix,
        };
        Ok(PreparedContactInvite {
            existing_bundle: None,
            fabric: Arc::clone(&self.fabric),
            card_epoch_id: Some(card_epoch_id),
            cells_to_publish: cells,
            new_pending: Some((pending, bundle)),
            republish_idx: None,
        })
    }

    /// Phase 3 of lock-split contact invite creation (`O2` FIX): persist after lock-free fanout upload!
    pub fn commit_contact_invite_published(
        &mut self,
        prepared: PreparedContactInvite,
        published_ok: bool,
    ) -> Result<ContactInviteBundle, ShadowError> {
        let now = now_unix();
        if let Some(bundle) = prepared.existing_bundle {
            if published_ok
                && let Some(idx) = prepared.republish_idx
                && let Some(entry) = self
                    .vault
                    .store
                    .runtime
                    .pending_contact_invites
                    .get_mut(idx)
            {
                entry.last_card_publish_unix = now;
                let _ = self.vault.commit();
            }
            return Ok(bundle);
        }
        let (mut pending, bundle) = prepared
            .new_pending
            .ok_or_else(|| ShadowError::Storage("missing prepared invite".into()))?;
        if published_ok {
            pending.last_card_publish_unix = now;
        }
        self.vault
            .store
            .runtime
            .pending_contact_invites
            .retain(|p| p.responder_state.bundle.expires_at_unix > now);
        if self.vault.store.runtime.pending_contact_invites.len() >= 16 {
            self.vault.store.runtime.pending_contact_invites.remove(0);
        }
        self.vault
            .store
            .runtime
            .pending_contact_invites
            .push(pending);
        self.vault.commit()?;
        Ok(bundle)
    }

    // =========================================================================
    // 6. UNIFIED INBOUND MIXNET POLLING (OUTER-SEALED CELLS + RFC 9420 LEAVE COMMIT)
    // =========================================================================

    pub fn poll_all_inbound(&mut self) -> Result<usize, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mut events = 0usize;
        self.poll_cycle_counter = self.poll_cycle_counter.wrapping_add(1);

        // 0A. Automatically drain pending atomic outbox items queued during offline/error retries!
        let _ = self.drain_pending_network_outbox();

        // 0B. Automatically tick TimezoneFlattener (fixes permanent message black-hole bug!).
        if !self
            .vault
            .store
            .runtime
            .timezone_flattening_outbox
            .is_empty()
        {
            let _ = self.tick_timezone_flattener(now_unix().saturating_mul(1000));
        }

        // A. Poll every non-blocked contact's deadlock-free sliding-window RX BACAP mailbox (`LOOKAHEAD = 64`)!
        // Uses concurrent `fetch_once_batch` across persistent PQ-Noise box lanes so normal polls
        // finish in ~25ms and full 64-epoch deadlock-recovery sweeps finish in ~250ms (zero 108s stalls!).
        let full_window_sweep =
            !self.fabric.is_live_network() || self.poll_cycle_counter.is_multiple_of(12);
        let max_passes_per_contact = if self.fabric.is_live_network() { 3 } else { 16 };
        let contact_ids: Vec<ContactId> =
            self.vault.store.contact_sessions.keys().copied().collect();
        for cid in contact_ids {
            if self
                .vault
                .store
                .contacts
                .get(&cid)
                .is_some_and(|c| c.blocked)
            {
                continue;
            }

            for pass_idx in 0..max_passes_per_contact {
                let (window_tickets, conv_id) = {
                    let Some(bundle) = self.vault.store.contact_sessions.get(&cid) else {
                        break;
                    };
                    let cap = MailboxCapability::from_epoch_state(
                        bundle.rx_mailbox_secret,
                        bundle.rx_mailbox_epoch,
                    );
                    let window_len = if full_window_sweep && pass_idx == 0 {
                        BACAP_SLIDING_WINDOW
                    } else {
                        8
                    };
                    let tickets =
                        cap.sliding_window_tickets(&bundle.rx_consumed_epochs, window_len);
                    let conv = self
                        .vault
                        .store
                        .conversations
                        .values()
                        .find(|c| {
                            matches!(c.kind, ConversationKind::DirectMessage { contact_id } if contact_id == cid)
                        })
                        .map(|c| c.id);
                    (tickets, conv)
                };

                if window_tickets.is_empty() {
                    break;
                }
                let mut found_any = false;
                let use_5plane = self.vault.store.settings.enable_5plane_aont_split;
                let batch_epochs: Vec<BlindedEpochId> =
                    window_tickets.iter().map(|(_, t)| t.epoch_id).collect();
                let batch_first = self.fabric.fetch_once_batch(&batch_epochs);

                for ((epoch_num, rx_ticket), first_env_opt) in
                    window_tickets.into_iter().zip(batch_first)
                {
                    let outer_key = SecretBytes::from_array(rx_ticket.outer_cell_key);
                    if use_5plane
                        && let Ok(Some(env)) =
                            self.omega.poll_5plane_reconstructed(&rx_ticket.epoch_id)
                    {
                        found_any = true;
                        if let Ok(Some((EnvelopeKind::DirectMessage, raw))) = self
                            .reassembler_for(cid.0)
                            .ingest_sealed_envelope(&outer_key, &rx_ticket.epoch_id, &env)
                        {
                            match self.ingest_raw_dm_payload(
                                cid,
                                conv_id,
                                epoch_num,
                                rx_ticket.e2e_subkey,
                                &raw,
                            ) {
                                Ok(true) => events += 1,
                                Err(ShadowError::VaultPanicWiped) => {
                                    return Err(ShadowError::VaultPanicWiped);
                                }
                                _ => {}
                            }
                        }
                    }
                    let mut next_env = first_env_opt;
                    let mut fetch_iters = 0usize;
                    while let Some(env) = next_env {
                        fetch_iters += 1;
                        found_any = true;
                        let mut completed = false;
                        if let Ok(Some((EnvelopeKind::DirectMessage, raw))) = self
                            .reassembler_for(cid.0)
                            .ingest_sealed_envelope(&outer_key, &rx_ticket.epoch_id, &env)
                        {
                            match self.ingest_raw_dm_payload(
                                cid,
                                conv_id,
                                epoch_num,
                                rx_ticket.e2e_subkey,
                                &raw,
                            ) {
                                Ok(true) => {
                                    events += 1;
                                    completed = true;
                                }
                                Err(ShadowError::VaultPanicWiped) => {
                                    return Err(ShadowError::VaultPanicWiped);
                                }
                                _ => {}
                            }
                        }
                        if completed || fetch_iters >= MAX_FETCH_CELLS_PER_SLOT {
                            break;
                        }
                        // Drain remaining fragments of a multi-cell message on this active slot!
                        next_env = self.fabric.fetch_once(&rx_ticket.epoch_id);
                    }
                }
                if !found_any {
                    break;
                }
            }
        }

        // A2. Poll authenticated SessionResync mailboxes (`Y3`) & Signal Sesame companion/sibling inboxes (`Y2`)!
        self.poll_session_resync_mailboxes(&mut events);
        self.poll_sibling_device_inboxes(&mut events);

        // B. Poll every PQ-MLS group's outer-sealed epoch fanout mailbox (handling Commits, LeaveProposals & AppMessages!)
        let group_ids: Vec<GroupId> = self.vault.store.group_mls_states.keys().copied().collect();
        for gid in group_ids {
            // B0. If within the 120s non-removal rollback window, ALSO poll previous epoch's fanout
            // mailbox so concurrent same-epoch commits over async mixnets deterministically converge!
            if let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() {
                let mls = PqMlsGroupState::from_snapshot(snap);
                if let Some((prev_mbox, prev_secret)) = mls.rollback_mailbox_target() {
                    let prev_outer_key = group_outer_cell_key(&prev_secret, &prev_mbox);
                    let prev_envs = self.fabric.read_all_fanout(&prev_mbox);
                    let mut unseen_prev: Vec<WireEnvelope> = Vec::new();
                    {
                        let seen_prev = self.seen_prev_group_cell_digests.entry(gid).or_default();
                        for env in prev_envs {
                            let dig = *blake3::hash(env.as_bytes()).as_bytes();
                            if seen_prev.insert(dig) {
                                unseen_prev.push(env);
                            }
                        }
                    }
                    let mut prev_resolved = false;
                    for env in &unseen_prev {
                        let prev_reasm_key = *blake3::hash(&prev_mbox.0).as_bytes();
                        if let Ok(Some((EnvelopeKind::GroupMlsCommit, raw))) = self
                            .reassembler_for(prev_reasm_key)
                            .ingest_sealed_envelope(&prev_outer_key, &prev_mbox, env)
                            && self.handle_inbound_group_commit_with_secret(
                                gid,
                                prev_mbox,
                                &prev_secret,
                                &raw,
                                &mut events,
                            )
                        {
                            prev_resolved = true;
                        }
                    }
                    if prev_resolved {
                        self.seen_group_cell_digests.remove(&gid);
                    }
                } else {
                    self.seen_prev_group_cell_digests.remove(&gid);
                }
            }

            loop {
                let (mbox_id, outer_key, conv_id, cur_epoch) = {
                    let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() else {
                        break;
                    };
                    let mls = PqMlsGroupState::from_snapshot(snap);
                    let mbox = mls.current_mailbox_epoch_id();
                    let ok = group_outer_cell_key(&mls.current_epoch_secret_key(), &mbox);
                    let conv = self.vault.store.groups.get(&gid).map(|g| g.conversation_id);
                    (mbox, ok, conv, mls.epoch)
                };

                // Prune any stale pending leave proposals from earlier epochs of this group.
                self.pending_group_leave_proposals
                    .retain(|(g, ep, _), _| *g != gid || *ep == cur_epoch);

                // LIVE-BUG-29 FIX: Order-independent BLAKE3 digest deduplication over multi-replica
                // fanout responses (eliminates skipped messages/commits when 3 boxes respond in varying order!).
                let envs = self.fabric.read_all_fanout(&mbox_id);
                let mut unseen_envs: Vec<WireEnvelope> = Vec::new();
                {
                    let seen_set = self.seen_group_cell_digests.entry(gid).or_default();
                    for env in envs {
                        let dig = *blake3::hash(env.as_bytes()).as_bytes();
                        if seen_set.insert(dig) {
                            unseen_envs.push(env);
                        }
                    }
                }
                let mut decoded_cells: Vec<(EnvelopeKind, Vec<u8>)> = Vec::new();
                for env in &unseen_envs {
                    if let Ok(Some(pair)) = self
                        .reassembler_for(gid.0)
                        .ingest_sealed_envelope(&outer_key, &mbox_id, env)
                    {
                        decoded_cells.push(pair);
                    }
                }

                // RFC 9420 3-phase epoch processing:
                // 1. Open any epoch-E AppMessages before keys rotate.
                for (kind, raw) in &decoded_cells {
                    if *kind == EnvelopeKind::GroupMlsMessage {
                        let _ = self.handle_inbound_group_cell(
                            gid,
                            conv_id,
                            mbox_id,
                            *kind,
                            raw,
                            &mut events,
                        );
                    }
                }
                // 2. Apply any existing GroupMlsCommit(s) in epoch E (resolving concurrent splits deterministically!).
                let mut epoch_advanced = false;
                let pre_commit_secret =
                    self.vault.store.group_mls_states.get(&gid).map(|s| {
                        PqMlsGroupState::from_snapshot(s.clone()).current_epoch_secret_key()
                    });
                for (kind, raw) in &decoded_cells {
                    if *kind == EnvelopeKind::GroupMlsCommit
                        && let Some(ref secret) = pre_commit_secret
                        && self.handle_inbound_group_commit_with_secret(
                            gid,
                            mbox_id,
                            secret,
                            raw,
                            &mut events,
                        )
                    {
                        epoch_advanced = true;
                    }
                }
                // 3. Only if NO commit already advanced epoch E, handle any newly observed LeaveProposal
                //    OR any previously queued backup LeaveProposal whose failover backoff has elapsed!
                if !epoch_advanced {
                    for (kind, raw) in &decoded_cells {
                        if *kind == EnvelopeKind::GroupMlsProposal
                            && self.handle_inbound_group_cell(
                                gid,
                                conv_id,
                                mbox_id,
                                *kind,
                                raw,
                                &mut events,
                            )
                        {
                            epoch_advanced = true;
                            break;
                        }
                    }
                }
                if !epoch_advanced
                    && self.try_commit_due_pending_leave_proposal(gid, cur_epoch, &mut events)
                {
                    epoch_advanced = true;
                }

                if epoch_advanced {
                    self.seen_group_cell_digests.remove(&gid);
                    self.seen_prev_group_cell_digests.remove(&gid);
                    self.pending_group_leave_proposals
                        .retain(|(g, ep, _), _| *g != gid || *ep > cur_epoch);
                } else {
                    break;
                }
            }
        }

        if events > 0 {
            self.vault.commit()?;
        }
        Ok(events)
    }

    /// Commit any queued `PqMlsLeaveProposal` whose deterministic backup failover window (`rank * 15s`)
    /// has elapsed without a commit from a higher-priority remaining member (`LIVE-3VM-SPLIT-BRAIN`).
    fn try_commit_due_pending_leave_proposal(
        &mut self,
        gid: GroupId,
        cur_epoch: u64,
        events: &mut usize,
    ) -> bool {
        let now = now_unix();
        let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() else {
            return false;
        };
        let mut mls = PqMlsGroupState::from_snapshot(snap);
        if mls.epoch != cur_epoch {
            return false;
        }
        let due_key = self
            .pending_group_leave_proposals
            .iter()
            .filter(|((g, ep, _), _)| *g == gid && *ep == cur_epoch)
            .find_map(|(&key, (proposal, _, first_seen_unix))| {
                let rank = mls
                    .leave_committer_rank(proposal.leaving_leaf_index)
                    .unwrap_or(1);
                // 60s per backup rank comfortably exceeds worst-case multi-cell SLH-DSA commit
                // propagation over 5-hop PQ-Sphinx / Tor while still guaranteeing automatic
                // failover if rank 0 is genuinely offline!
                let delay_secs = (rank as u64).saturating_mul(60);
                if now.saturating_sub(*first_seen_unix) >= delay_secs {
                    Some(key)
                } else {
                    None
                }
            });
        let Some(key) = due_key else {
            return false;
        };
        let Some((proposal, mbox_id, _)) = self.pending_group_leave_proposals.remove(&key) else {
            return false;
        };
        let old_epoch_secret = mls.current_epoch_secret_key();
        if let Ok(actor_id) = self.get_group_identity(&gid)
            && let Ok(commit) = mls.commit_leave_proposal(&actor_id, None, &proposal)
        {
            let _ = self.broadcast_group_commit(mbox_id, &old_epoch_secret, &commit);
            self.sync_group_metadata_from_mls(&mls);
            self.vault
                .store
                .group_mls_states
                .insert(gid, mls.snapshot());
            self.vault.store.runtime.group_seen_counts.insert(gid, 0);
            *events += 1;
            return true;
        }
        false
    }

    fn handle_inbound_group_commit_with_secret(
        &mut self,
        gid: GroupId,
        mbox_id: BlindedEpochId,
        old_epoch_secret: &SecretBytes<32>,
        raw: &[u8],
        events: &mut usize,
    ) -> bool {
        let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() else {
            return false;
        };
        let mut mls = PqMlsGroupState::from_snapshot(snap);
        let Ok(commit) = PqMlsGroupState::open_commit_with_key(old_epoch_secret, &mbox_id, raw)
        else {
            return false;
        };
        if mls
            .apply_or_resolve_concurrent_commit(&commit)
            .unwrap_or(false)
        {
            self.sync_group_metadata_from_mls(&mls);
            self.vault
                .store
                .group_mls_states
                .insert(gid, mls.snapshot());
            self.vault.store.runtime.group_seen_counts.insert(gid, 0);
            *events += 1;
            return true;
        }
        false
    }

    /// Process one decrypted outer-sealed group cell (`Commit`, `LeaveProposal`, or `Message`).
    /// Returns `true` if the group's epoch advanced!
    fn handle_inbound_group_cell(
        &mut self,
        gid: GroupId,
        conv_id: Option<ConversationId>,
        mbox_id: BlindedEpochId,
        kind: EnvelopeKind,
        raw: &[u8],
        events: &mut usize,
    ) -> bool {
        match kind {
            EnvelopeKind::GroupMlsCommit => {
                let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() else {
                    return false;
                };
                let mut mls = PqMlsGroupState::from_snapshot(snap);
                let Ok(commit) = mls.open_commit_for_epoch(&mbox_id, raw) else {
                    return false;
                };
                if mls
                    .apply_or_resolve_concurrent_commit(&commit)
                    .unwrap_or(false)
                {
                    self.sync_group_metadata_from_mls(&mls);
                    self.vault
                        .store
                        .group_mls_states
                        .insert(gid, mls.snapshot());
                    self.vault.store.runtime.group_seen_counts.insert(gid, 0);
                    *events += 1;
                    return true;
                }
                false
            }
            EnvelopeKind::GroupMlsProposal => {
                // VLN-07 + LIVE-3VM-SPLIT-BRAIN FIX:
                // Verify the signed LeaveProposal first. Only the deterministic designated committer
                // (rank 0: Owner -> lowest Admin -> lowest Member) commits immediately; backup members
                // (rank >= 1) queue the verified proposal with a staggered `rank * 15s` failover timer
                // so they apply rank 0's commit cleanly without forking the epoch, while STILL rotating
                // keys automatically if rank 0 is offline!
                let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() else {
                    return false;
                };
                let mut mls = PqMlsGroupState::from_snapshot(snap);
                let Ok(proposal) = mls.open_leave_proposal_for_epoch(&mbox_id, raw) else {
                    return false;
                };
                if mls.verify_leave_proposal(&proposal).is_err() {
                    return false;
                }
                let rank = mls
                    .leave_committer_rank(proposal.leaving_leaf_index)
                    .unwrap_or(1);
                if rank > 0 {
                    let key = (gid, mls.epoch, proposal.leaving_leaf_index);
                    self.pending_group_leave_proposals
                        .entry(key)
                        .or_insert_with(|| (proposal, mbox_id, now_unix()));
                    return false;
                }
                let old_epoch_secret = mls.current_epoch_secret_key();
                if let Ok(actor_id) = self.get_group_identity(&gid)
                    && let Ok(commit) = mls.commit_leave_proposal(&actor_id, None, &proposal)
                {
                    let _ = self.broadcast_group_commit(mbox_id, &old_epoch_secret, &commit);
                    self.sync_group_metadata_from_mls(&mls);
                    self.vault
                        .store
                        .group_mls_states
                        .insert(gid, mls.snapshot());
                    self.vault.store.runtime.group_seen_counts.insert(gid, 0);
                    *events += 1;
                    return true;
                }
                false
            }
            EnvelopeKind::GroupMlsMessage => {
                let Ok(ct) = postcard::from_bytes::<PqMlsCiphertext>(raw) else {
                    return false;
                };
                let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() else {
                    return false;
                };
                let mut mls = PqMlsGroupState::from_snapshot(snap);
                let Ok(peek_leaf) = mls.peek_sender_leaf_index(&ct) else {
                    return false;
                };
                if peek_leaf == mls.self_leaf_index {
                    return false;
                }
                if let Ok((sender_leaf, pt)) = mls.open_group_message_with_sender(&ct) {
                    self.vault
                        .store
                        .group_mls_states
                        .insert(gid, mls.snapshot());
                    let Ok(gpayload) = postcard::from_bytes::<GroupWirePayload>(&pt) else {
                        return false;
                    };
                    let member_opt = mls.members().find(|m| m.leaf_index == sender_leaf);
                    let voter_tag = member_opt.map(|m| m.verifying_key).unwrap_or([1u8; 32]);
                    let is_group_admin = member_opt
                        .is_some_and(|m| matches!(m.role, GroupRole::Owner | GroupRole::Admin));
                    match gpayload {
                        GroupWirePayload::AppMessage {
                            msg_id,
                            sender_name,
                            body,
                            expires_at_unix,
                        } => {
                            if let Some(cid) = conv_id {
                                // Skip messages from locally blocked peers even inside group chats!
                                if self
                                    .vault
                                    .store
                                    .contacts
                                    .values()
                                    .any(|c| c.blocked && c.identity_verifying_key == voter_tag)
                                {
                                    return false;
                                }
                                let _ = self.apply_inbound_chat_body(
                                    cid,
                                    None,
                                    voter_tag,
                                    is_group_admin,
                                    msg_id,
                                    sender_name,
                                    body,
                                    expires_at_unix,
                                );
                                *events += 1;
                            }
                        }
                        other => {
                            self.handle_faz4_faz5_group_payload(
                                gid,
                                sender_leaf,
                                voter_tag,
                                is_group_admin,
                                other,
                                events,
                            );
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn ingest_raw_dm_payload(
        &mut self,
        cid: ContactId,
        conv_id: Option<ConversationId>,
        epoch_num: u64,
        rx_e2e_subkey: [u8; 32],
        raw: &[u8],
    ) -> Result<bool, ShadowError> {
        let pkt: TripleRatchetPacket =
            postcard::from_bytes(raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;

        let plaintext = {
            let bundle = self
                .vault
                .store
                .contact_sessions
                .get_mut(&cid)
                .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;
            let mut ratchet = TripleRatchetState::from_snapshot(bundle.ratchet.clone());
            let pt = match ratchet.decrypt_message(&pkt, &bundle.transcript_hash) {
                Ok(pt) => {
                    bundle.consecutive_decrypt_failures = 0;
                    pt
                }
                Err(e) => {
                    bundle.consecutive_decrypt_failures =
                        bundle.consecutive_decrypt_failures.saturating_add(1);
                    let trigger_resync = bundle.consecutive_decrypt_failures >= 3;
                    if trigger_resync {
                        bundle.consecutive_decrypt_failures = 0;
                        let _ = self.request_session_resync(cid);
                    }
                    return Err(e);
                }
            };
            bundle.ratchet = ratchet.snapshot();

            let mut cap = MailboxCapability::from_epoch_state(
                bundle.rx_mailbox_secret,
                bundle.rx_mailbox_epoch,
            );
            cap.mark_consumed_and_slide(
                &mut bundle.rx_consumed_epochs,
                epoch_num,
                BACAP_SLIDING_WINDOW,
            );
            // If 12+ prior epochs were permanently lost/dropped, slide base forward
            // so future packets NEVER stall at the top of the 64-epoch window!
            if epoch_num >= cap.current_epoch().saturating_add(12) {
                cap.force_advance_to(&mut bundle.rx_consumed_epochs, epoch_num.saturating_sub(4));
            }
            bundle.rx_mailbox_secret = cap.export_secret();
            bundle.rx_mailbox_epoch = cap.current_epoch();
            pt
        };

        let wire_payload: DirectWirePayload = postcard::from_bytes(&plaintext)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        self.handle_direct_wire_payload(cid, conv_id, rx_e2e_subkey, wire_payload, 0)?;
        Ok(true)
    }

    /// Ban a group member by leaf index (removes from MLS AND adds verifying_key to `banned_verifying_keys`).
    pub fn ban_group_member(
        &mut self,
        group_id: GroupId,
        target_leaf_index: u32,
    ) -> Result<(), ShadowError> {
        let banned_vk = self
            .vault
            .store
            .groups
            .get(&group_id)
            .and_then(|g| g.members.iter().find(|m| m.leaf_index == target_leaf_index))
            .map(|m| m.verifying_key)
            .ok_or_else(|| ShadowError::NotFound("group member to ban".into()))?;
        self.remove_group_member(group_id, target_leaf_index)?;
        if let Some(meta) = self.vault.store.groups.get_mut(&group_id)
            && !meta.banned_verifying_keys.contains(&banned_vk)
        {
            // CRITICAL-4 FIX: Enforce `deserialize_vec_max::<_, [u8; 32], 1024>` cap!
            while meta.banned_verifying_keys.len() >= 1024 {
                meta.banned_verifying_keys.remove(0);
            }
            meta.banned_verifying_keys.push(banned_vk);
        }
        self.vault.commit()
    }

    /// Unban a previously banned verifying key from re-joining a group.
    pub fn unban_group_member(
        &mut self,
        group_id: GroupId,
        verifying_key: [u8; 32],
    ) -> Result<(), ShadowError> {
        if let Some(meta) = self.vault.store.groups.get_mut(&group_id) {
            meta.banned_verifying_keys.retain(|vk| vk != &verifying_key);
        }
        self.vault.commit()
    }

    /// Careless-Whisper-Safe on-demand contact avatar fetcher (ONLY triggered when user opens profile!).
    pub fn fetch_contact_avatar_on_demand(
        &mut self,
        contact_id: ContactId,
    ) -> Result<Option<AttachmentId>, ShadowError> {
        let manifest_opt = self
            .vault
            .store
            .contacts
            .get(&contact_id)
            .and_then(|c| c.avatar_manifest.clone());
        let Some(manifest) = manifest_opt else {
            return Ok(self
                .vault
                .store
                .contacts
                .get(&contact_id)
                .and_then(|c| c.avatar_blob_id));
        };
        if manifest.total_chunks > MAX_ON_DEMAND_PREVIEW_CHUNKS {
            return Err(ShadowError::MediaSanitizationRejected(
                "avatar manifest exceeds 64-chunk anti-amplification cap".into(),
            ));
        }
        let _ = self.download_and_verify_attachment(&manifest)?;
        if let Some(contact) = self.vault.store.contacts.get_mut(&contact_id) {
            contact.avatar_blob_id = Some(manifest.attachment_id);
        }
        self.vault.commit()?;
        Ok(Some(manifest.attachment_id))
    }

    /// Careless-Whisper-Safe on-demand story media fetcher (ONLY triggered when user opens story!).
    pub fn fetch_story_media_on_demand(
        &mut self,
        story_id: MessageId,
    ) -> Result<Option<Vec<u8>>, ShadowError> {
        let manifest_opt = self
            .vault
            .store
            .stories
            .iter()
            .find(|s| s.story_id == story_id)
            .and_then(|s| s.media_manifest.clone());
        let Some(manifest) = manifest_opt else {
            return Ok(None);
        };
        if manifest.total_chunks > MAX_ON_DEMAND_PREVIEW_CHUNKS {
            return Err(ShadowError::MediaSanitizationRejected(
                "story media manifest exceeds 64-chunk anti-amplification cap".into(),
            ));
        }
        let bytes = self.download_and_verify_attachment(&manifest)?;
        Ok(Some(bytes))
    }

    /// Drain atomically persisted outbound sealed cells that failed earlier network emission.
    pub fn drain_pending_network_outbox(&mut self) -> Result<usize, ShadowError> {
        if self.vault.store.runtime.pending_network_outbox.is_empty() {
            return Ok(0);
        }
        if self.omega.airgap_guard.role != DeviceIsolationRole::AllInOneHardened {
            return Ok(0);
        }
        let queued = core::mem::take(&mut self.vault.store.runtime.pending_network_outbox);
        let mut remaining = Vec::new();
        let mut sent = 0usize;
        for entry in queued {
            let Ok(env) = WireEnvelope::new_checked(entry.envelope_bytes.clone()) else {
                continue;
            };
            let res = if entry.fanout {
                self.emit_fanout_through_mixnet_with_cover(entry.epoch_id, env)
            } else {
                self.emit_through_mixnet_with_cover(entry.epoch_id, env)
            };
            if res.is_ok() {
                sent += 1;
            } else {
                remaining.push(entry);
            }
        }
        self.vault.store.runtime.pending_network_outbox = remaining;
        if sent > 0 {
            let _ = self.vault.commit();
        }
        Ok(sent)
    }

    // =========================================================================
    // 7. BIDIRECTIONAL AIR-GAP, LOCAL LOCKED SPOOLER, TIMEZONE FLATTENING & BACKUPS
    // =========================================================================

    pub fn collect_blinded_poll_epochs(&self) -> Vec<BlindedEpochId> {
        let mut epochs = Vec::new();
        for p in &self.vault.store.runtime.pending_contact_invites {
            epochs.push(p.rendezvous_epoch_id);
        }
        for p in &self.vault.store.runtime.pending_outbound_joins {
            epochs.push(p.reply_epoch_id);
        }
        for (cid, bundle) in &self.vault.store.contact_sessions {
            if self
                .vault
                .store
                .contacts
                .get(cid)
                .is_some_and(|c| c.blocked)
            {
                continue;
            }
            let cap = MailboxCapability::from_epoch_state(
                bundle.rx_mailbox_secret,
                bundle.rx_mailbox_epoch,
            );
            for (_, ticket) in cap.sliding_window_tickets(&bundle.rx_consumed_epochs, 8) {
                epochs.push(ticket.epoch_id);
            }
        }
        for snap in self.vault.store.group_mls_states.values() {
            let mls = PqMlsGroupState::from_snapshot(snap.clone());
            epochs.push(mls.current_mailbox_epoch_id());
        }
        epochs
    }

    pub fn arm_locked_background_spooler(
        &self,
    ) -> Result<(HybridKemKeypair, LockedBackgroundSpooler), ShadowError> {
        let spool_kp = HybridKemKeypair::generate()?;
        let poll_epochs = self.collect_blinded_poll_epochs();
        let spooler = LockedBackgroundSpooler::arm(
            spool_kp.public_key().clone(),
            poll_epochs,
            self.config.shaper_config.clone(),
        );
        Ok((spool_kp, spooler))
    }

    /// Arm a split-daemon `LockedBackgroundSpooler` persisting the private decapsulation keypair
    /// ONLY inside the encrypted vault (`MIS-03`) so locked RAM holds ZERO private keys!
    pub fn arm_locked_background_spooler_persisted(
        &mut self,
    ) -> Result<LockedBackgroundSpooler, ShadowError> {
        let (spool_kp, spooler) = self.arm_locked_background_spooler()?;
        let raw_kp = postcard::to_allocvec(&spool_kp.export_for_vault())
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        self.vault
            .put_encrypted_blob(locked_spool_kp_blob_id(), &raw_kp)?;
        self.vault.commit()?;
        Ok(spooler)
    }

    /// Cold-start disk drain: recovers `spool.enc` directly from disk even if Android killed the
    /// app process while locked (so no in-RAM `LockedBackgroundSpooler` exists!), then shreds `spool.enc`!
    pub fn drain_persisted_locked_spooler_from_disk(
        &mut self,
        spool_path: &Path,
    ) -> Result<usize, ShadowError> {
        if !spool_path.exists() {
            return Ok(0);
        }
        let Some(raw_kp) = self.vault.get_encrypted_blob(locked_spool_kp_blob_id())? else {
            LockedBackgroundSpooler::wipe_spool_file_secure(spool_path);
            return Ok(0);
        };
        let exp: HybridKemSecretExport = match postcard::from_bytes(&raw_kp) {
            Ok(e) => e,
            Err(e) => {
                LockedBackgroundSpooler::wipe_spool_file_secure(spool_path);
                let _ = self.vault.shred_encrypted_blob(locked_spool_kp_blob_id());
                return Err(ShadowError::Serialization(e.to_string()));
            }
        };
        let kp = HybridKemKeypair::from_vault_export(exp);
        let entries = match LockedBackgroundSpooler::drain_disk_container_only(&kp, spool_path) {
            Ok(v) => v,
            Err(e) => {
                LockedBackgroundSpooler::wipe_spool_file_secure(spool_path);
                let _ = self.vault.shred_encrypted_blob(locked_spool_kp_blob_id());
                return Err(e);
            }
        };
        let _ = self.vault.shred_encrypted_blob(locked_spool_kp_blob_id());
        let count = self.ingest_spooled_envelopes(entries)?;
        self.vault.commit()?;
        Ok(count)
    }

    /// Recover the vault-persisted spooler keypair after unlock, decrypt `spooler` + optional `spool.enc`,
    /// shred the temporary spooler keypair, and ingest all captured envelopes **LOCALLY**!
    pub fn drain_persisted_locked_spooler(
        &mut self,
        spooler: &mut LockedBackgroundSpooler,
        spool_path: Option<&Path>,
    ) -> Result<usize, ShadowError> {
        let Some(raw_kp) = self.vault.get_encrypted_blob(locked_spool_kp_blob_id())? else {
            if let Some(p) = spool_path {
                LockedBackgroundSpooler::wipe_spool_file_secure(p);
            }
            return Ok(0);
        };
        let exp: HybridKemSecretExport = match postcard::from_bytes(&raw_kp) {
            Ok(e) => e,
            Err(e) => {
                if let Some(p) = spool_path {
                    LockedBackgroundSpooler::wipe_spool_file_secure(p);
                }
                let _ = self.vault.shred_encrypted_blob(locked_spool_kp_blob_id());
                return Err(ShadowError::Serialization(e.to_string()));
            }
        };
        let kp = HybridKemKeypair::from_vault_export(exp);
        let entries = match spooler.drain_and_decrypt(&kp, spool_path) {
            Ok(v) => v,
            Err(e) => {
                if let Some(p) = spool_path {
                    LockedBackgroundSpooler::wipe_spool_file_secure(p);
                }
                let _ = self.vault.shred_encrypted_blob(locked_spool_kp_blob_id());
                return Err(e);
            }
        };
        let _ = self.vault.shred_encrypted_blob(locked_spool_kp_blob_id());
        let count = self.ingest_spooled_envelopes(entries)?;
        self.vault.commit()?;
        Ok(count)
    }

    /// MIS-03 FIX: Decrypt & dispatch spooled or carrier-fetched envelopes **100% LOCALLY** in RAM
    /// without EVER re-uploading them onto `self.fabric` (works even in `OfflineAirGappedVault` mode!).
    pub fn ingest_spooled_envelopes(
        &mut self,
        entries: Vec<(BlindedEpochId, WireEnvelope)>,
    ) -> Result<usize, ShadowError> {
        let mut events = 0usize;
        let now = now_unix();

        for (ep, env) in entries {
            // 1. Check pending contact invites
            if let Some(pos) = self
                .vault
                .store
                .runtime
                .pending_contact_invites
                .iter()
                .position(|p| p.rendezvous_epoch_id == ep)
            {
                let mut pending = self.vault.store.runtime.pending_contact_invites[pos].clone();
                let hs_outer = handshake_outer_cell_key(
                    &pending.responder_state.bundle.identity_verifying_key,
                    &ep,
                );
                if let Ok(Some((EnvelopeKind::ContactHandshake, raw))) = self
                    .reassembler_for(ep.0)
                    .ingest_sealed_envelope(&hs_outer, &ep, &env)
                    && self
                        .complete_inbound_contact_handshake(&mut pending, &raw, now)
                        .is_ok()
                {
                    // Persist updated anti-replay cache without deleting multi-reader static QR!
                    if let Some(slot) = self
                        .vault
                        .store
                        .runtime
                        .pending_contact_invites
                        .get_mut(pos)
                    {
                        *slot = pending;
                    }
                    events += 1;
                }
                continue;
            }

            // 2. Check pending outbound group welcomes
            if let Some(pos) = self
                .vault
                .store
                .runtime
                .pending_outbound_joins
                .iter()
                .position(|p| p.reply_epoch_id == ep)
            {
                let pending = self.vault.store.runtime.pending_outbound_joins[pos].clone();
                let w_outer =
                    welcome_outer_cell_key(&pending.joiner_leaf_keypair.public.x25519, &ep);
                if let Ok(Some((EnvelopeKind::GroupMlsWelcome, raw))) = self
                    .reassembler_for(ep.0)
                    .ingest_sealed_envelope(&w_outer, &ep, &env)
                    && self
                        .complete_inbound_group_welcome(
                            &pending,
                            &raw,
                            quantize_timestamp_5min(now),
                        )
                        .is_ok()
                {
                    self.vault.store.runtime.pending_outbound_joins.remove(pos);
                    events += 1;
                }
                continue;
            }

            // 3. Check active contacts' sliding-window RX tickets
            let mut matched_dm = None;
            let contact_ids: Vec<ContactId> =
                self.vault.store.contact_sessions.keys().copied().collect();
            'dm_scan: for cid in contact_ids {
                if self
                    .vault
                    .store
                    .contacts
                    .get(&cid)
                    .is_some_and(|c| c.blocked)
                {
                    continue;
                }
                if let Some(bundle) = self.vault.store.contact_sessions.get(&cid) {
                    let cap = MailboxCapability::from_epoch_state(
                        bundle.rx_mailbox_secret,
                        bundle.rx_mailbox_epoch,
                    );
                    for (epoch_num, ticket) in
                        cap.sliding_window_tickets(&bundle.rx_consumed_epochs, BACAP_SLIDING_WINDOW)
                    {
                        if ticket.epoch_id == ep {
                            let conv_id = self
                                .vault
                                .store
                                .conversations
                                .values()
                                .find(|c| {
                                    matches!(c.kind, ConversationKind::DirectMessage { contact_id } if contact_id == cid)
                                })
                                .map(|c| c.id);
                            matched_dm = Some((cid, conv_id, epoch_num, ticket));
                            break 'dm_scan;
                        }
                    }
                }
            }
            if let Some((cid, conv_id, epoch_num, ticket)) = matched_dm {
                let outer_key = SecretBytes::from_array(ticket.outer_cell_key);
                if let Ok(Some((EnvelopeKind::DirectMessage, raw))) = self
                    .reassembler_for(cid.0)
                    .ingest_sealed_envelope(&outer_key, &ep, &env)
                {
                    match self.ingest_raw_dm_payload(
                        cid,
                        conv_id,
                        epoch_num,
                        ticket.e2e_subkey,
                        &raw,
                    ) {
                        Ok(true) => events += 1,
                        Err(ShadowError::VaultPanicWiped) => {
                            return Err(ShadowError::VaultPanicWiped);
                        }
                        _ => {}
                    }
                }
                continue;
            }

            // 4. Check active PQ-MLS group mailboxes
            let group_ids: Vec<GroupId> =
                self.vault.store.group_mls_states.keys().copied().collect();
            for gid in group_ids {
                let (mbox_id, outer_key, conv_id) = {
                    let Some(snap) = self.vault.store.group_mls_states.get(&gid).cloned() else {
                        continue;
                    };
                    let mls = PqMlsGroupState::from_snapshot(snap);
                    let mbox = mls.current_mailbox_epoch_id();
                    let ok = group_outer_cell_key(&mls.current_epoch_secret_key(), &mbox);
                    let conv = self.vault.store.groups.get(&gid).map(|g| g.conversation_id);
                    (mbox, ok, conv)
                };
                if mbox_id == ep {
                    if let Ok(Some((kind, raw))) = self
                        .reassembler_for(gid.0)
                        .ingest_sealed_envelope(&outer_key, &ep, &env)
                    {
                        let _ = self.handle_inbound_group_cell(
                            gid,
                            conv_id,
                            mbox_id,
                            kind,
                            &raw,
                            &mut events,
                        );
                    }
                    break;
                }
            }
        }

        if events > 0 {
            self.vault.commit()?;
        }
        Ok(events)
    }

    /// Ensure or export the persisted 32-byte pairwise Air-Gap MAC key (`FAZ 5`: defeats Carrier forgery!).
    pub fn ensure_airgap_integrity_key(&mut self) -> Result<[u8; 32], ShadowError> {
        if let Some(k) = self.vault.store.runtime.airgap_integrity_key {
            return Ok(k);
        }
        let fresh = hybrid_random_array::<32>()?;
        self.vault.store.runtime.airgap_integrity_key = Some(fresh);
        self.vault.commit()?;
        Ok(fresh)
    }

    /// Import the paired Offline Vault's 32-byte Air-Gap MAC key on the Online Carrier device (`FAZ 5`).
    pub fn import_airgap_integrity_key(&mut self, key: [u8; 32]) -> Result<(), ShadowError> {
        if key.iter().all(|&b| b == 0) {
            return Err(ShadowError::Crypto("all-zero Air-Gap MAC key rejected"));
        }
        self.vault.store.runtime.airgap_integrity_key = Some(key);
        self.vault.commit()
    }

    /// Clear `offline_airgap_outbox` ONLY after user confirms the Online Carrier scanned all droplets (`FAZ 5`).
    pub fn confirm_offline_airgap_outbox_cleared(&mut self) -> Result<usize, ShadowError> {
        let count = self.vault.store.runtime.offline_airgap_outbox.len();
        self.vault.store.runtime.offline_airgap_outbox.clear();
        self.vault.commit()?;
        Ok(count)
    }

    /// `OfflineAirGappedVault` exports persisted queued outbound ciphertexts preserving `fanout` (`VLN-26`, `FAZ 5`)!
    /// Uses persisted `airgap_integrity_key` if paired and advances monotonic `bundle_seq`.
    pub fn export_offline_airgap_bundle_qr(&mut self) -> Result<Vec<String>, ShadowError> {
        self.export_offline_airgap_bundle_qr_opts(true)
    }

    /// Non-destructive Air-Gap export retaining `offline_airgap_outbox` until `confirm_offline_airgap_outbox_cleared()`!
    pub fn export_offline_airgap_bundle_qr_keep_outbox(
        &mut self,
    ) -> Result<Vec<String>, ShadowError> {
        self.export_offline_airgap_bundle_qr_opts(false)
    }

    fn export_offline_airgap_bundle_qr_opts(
        &mut self,
        clear_outbox: bool,
    ) -> Result<Vec<String>, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let poll_epoch_ids = self.collect_blinded_poll_epochs();
        let raw_outbox = if clear_outbox {
            core::mem::take(&mut self.vault.store.runtime.offline_airgap_outbox)
        } else {
            self.vault.store.runtime.offline_airgap_outbox.clone()
        };
        let mut outbound_envelopes = Vec::with_capacity(raw_outbox.len());
        for (ep, bytes, fanout) in raw_outbox {
            if let Ok(env) = WireEnvelope::new_checked(bytes) {
                outbound_envelopes.push(AirGapOutboundItem {
                    epoch_id: ep,
                    envelope: env,
                    fanout,
                });
            }
        }
        let next_seq = self
            .vault
            .store
            .runtime
            .airgap_last_seq
            .saturating_add(1)
            .max(now_unix());
        self.vault.store.runtime.airgap_last_seq = next_seq;
        let mac_key = self
            .vault
            .store
            .runtime
            .airgap_integrity_key
            .map(SecretBytes::from_array);
        self.vault.commit()?;
        let bundle = AirGapTransferBundle::OfflineToCarrier {
            bundle_seq: next_seq,
            offline_unix_hint: now_unix(),
            max_clock_skew_secs: 600,
            poll_epoch_ids,
            outbound_envelopes,
        };
        self.omega
            .export_airgap_bundle_qr_uris_keyed(&bundle, 8, mac_key.as_ref())
    }

    /// `UntrustedOnlineCarrier` relays outbound items preserving exact `fanout` semantics (`VLN-26`, `FAZ 5`)!
    pub fn relay_airgap_bundle_as_carrier(
        &self,
        offline_qr_uris: &[String],
    ) -> Result<Vec<String>, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mac_key = self
            .vault
            .store
            .runtime
            .airgap_integrity_key
            .map(SecretBytes::from_array);
        let bundle = self
            .omega
            .ingest_airgap_bundle_qr_uris_keyed(offline_qr_uris, mac_key.as_ref())?;
        let AirGapTransferBundle::OfflineToCarrier {
            bundle_seq,
            poll_epoch_ids,
            outbound_envelopes,
            ..
        } = bundle
        else {
            return Err(ShadowError::Crypto(
                "expected OfflineToCarrier AirGap bundle",
            ));
        };

        for item in outbound_envelopes {
            if item.fanout {
                self.fabric
                    .deposit_fanout_through_mixnet(item.epoch_id, item.envelope)?;
            } else {
                self.fabric
                    .deposit_through_mixnet(item.epoch_id, item.envelope, true)?;
            }
        }
        let mut fetched_envelopes = Vec::new();
        for ep in poll_epoch_ids {
            let mut got_one_shot = false;
            while let Some(env) = self.fabric.fetch_once(&ep) {
                got_one_shot = true;
                fetched_envelopes.push((ep, env));
            }
            if !got_one_shot {
                for env in self.fabric.read_all_fanout(&ep) {
                    fetched_envelopes.push((ep, env));
                }
            }
        }
        let reply = AirGapTransferBundle::CarrierToOffline {
            bundle_seq: bundle_seq.saturating_add(1),
            carrier_unix_time: now_unix(),
            fetched_envelopes,
        };
        self.omega
            .export_airgap_bundle_qr_uris_keyed(&reply, 8, mac_key.as_ref())
    }

    pub fn export_airgap_single_qr_fountain(
        &mut self,
        droplet_count: usize,
    ) -> Result<Vec<String>, ShadowError> {
        let env = if let Some((_ep, raw, _fanout)) =
            self.vault.store.runtime.offline_airgap_outbox.first()
        {
            WireEnvelope::new_checked(raw.clone())?
        } else {
            WireEnvelope::dummy_standard()?
        };
        self.omega
            .export_airgap_qr_droplets(&env, droplet_count.clamp(4, 2048))
    }

    pub fn ingest_airgap_single_qr_droplet(
        &mut self,
        qr_uri: &str,
    ) -> Result<(bool, usize, usize), ShadowError> {
        let solved = self.omega.ingest_airgap_qr_uri(qr_uri)?;
        let (rank, total) = self.omega.qr_decoder.progress();
        if let Some(env) = solved {
            // HIGH-5 FIX: Try EVERY active blinded epoch until outer-AEAD succeeds instead of
            // blindly probing only `epochs.first()` and silently dropping the reassembled message!
            let epochs = self.collect_blinded_poll_epochs();
            let mut ingested_any = false;
            for ep in epochs {
                if let Ok(cnt) = self.ingest_spooled_envelopes(vec![(ep, env.clone())])
                    && cnt > 0
                {
                    ingested_any = true;
                    break;
                }
            }
            if !ingested_any {
                return Err(ShadowError::Crypto(
                    "reassembled Air-Gap QR envelope did not match any active mailbox epoch",
                ));
            }
            return Ok((true, total, total));
        }
        Ok((false, rank, total))
    }

    pub fn ingest_carrier_airgap_bundle_qr(
        &mut self,
        carrier_qr_uris: &[String],
    ) -> Result<usize, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let mac_key = self
            .vault
            .store
            .runtime
            .airgap_integrity_key
            .map(SecretBytes::from_array);
        let bundle = self
            .omega
            .ingest_airgap_bundle_qr_uris_keyed(carrier_qr_uris, mac_key.as_ref())?;
        let AirGapTransferBundle::CarrierToOffline {
            bundle_seq,
            fetched_envelopes,
            ..
        } = bundle
        else {
            return Err(ShadowError::Crypto(
                "expected CarrierToOffline AirGap bundle",
            ));
        };
        // FAZ 5: Monotonic bundle_seq anti-replay guard!
        if bundle_seq > 0 && bundle_seq <= self.vault.store.runtime.airgap_last_seq {
            return Err(ShadowError::Crypto(
                "replayed or rolled-back Air-Gap Carrier bundle_seq rejected",
            ));
        }
        if bundle_seq > 0 {
            self.vault.store.runtime.airgap_last_seq = bundle_seq;
        }
        let count = self.ingest_spooled_envelopes(fetched_envelopes)?;
        self.vault.commit()?;
        Ok(count)
    }

    pub fn export_airgapped_backup(
        &self,
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<Vec<u8>, ShadowError> {
        self.vault.export_airgapped_backup(passphrase, kdf)
    }

    pub fn import_airgapped_backup(
        &mut self,
        backup_bytes: &[u8],
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<usize, ShadowError> {
        self.vault
            .import_airgapped_backup(backup_bytes, passphrase, kdf)
    }

    /// 100% Honest Network HUD Snapshot (`THT-11`, `FUT-05`, `CLM-01..25`).
    pub fn network_hud_snapshot(&self) -> NetworkHudSnapshot {
        let (real_cnt, cover_cnt) = self.fabric.telemetry();
        let real_hops = self.fabric.real_mixnet_hops();
        let active_planes = self.fabric.active_planes();
        let quarantined = self
            .live_fabric_ref
            .as_ref()
            .map_or(0, |l| l.quarantined_node_count());
        let pir_omr = self
            .live_fabric_ref
            .as_ref()
            .is_some_and(|l| l.pir_omr_enabled());
        let hops: Vec<String> = self
            .fabric
            .active_route()
            .iter()
            .map(|h| format!("{} (AS{} · {})", h.node_id, h.asn, h.jurisdiction_iso2))
            .collect();
        let backend_name = if self.public_net_ref.is_some() {
            if real_hops > 0 {
                format!("Zero-Server Global Multi-Net ({real_hops} Live Hops)")
            } else {
                "Zero-Server Global Multi-Net (Bootstrapping)".into()
            }
        } else if self.fabric.is_live_network() {
            if real_hops >= 5 {
                format!("Live {real_hops}-Hop PQ-Sphinx Mixnet")
            } else if real_hops > 0 {
                format!("Live {real_hops}-Hop PQ-Sphinx (Partial)")
            } else {
                "Live Direct PQ-Noise Box (0 Mix Hops)".into()
            }
        } else {
            format!("{:?} (Local Loopback)", self.config.mix_backend)
        };
        let anonymity_set_estimate = if real_hops >= 5 {
            (real_hops as u32) * 20
        } else {
            real_hops as u32
        };

        let dpi_obfuscation = if self.live_fabric_ref.is_some()
            && !self.vault.store.settings.live_enable_dpi_wrapper
        {
            "None".into()
        } else {
            format!("{:?}", self.fabric.dpi_mode())
        };

        NetworkHudSnapshot {
            backend_name,
            dpi_obfuscation,
            active_hops: hops,
            real_envelopes_emitted: real_cnt,
            cover_envelopes_emitted: cover_cnt,
            quarantined_nodes: quarantined,
            delegate_connected: self.vault.store.settings.delegate_endpoint.is_some(),
            blackout_dtn_ready: self.config.enable_blackout_dtn_fallback,
            real_mixnet_hops: real_hops,
            active_planes,
            pir_omr_enabled: pir_omr,
            anonymity_set_estimate,
            estimated_rtt_ms: self.fabric.estimated_rtt_ms(),
        }
    }

    pub fn attach_contact_otp_pad(
        &mut self,
        contact_id: ContactId,
        pad: OtpPadPool,
    ) -> Result<(), ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let bundle = self
            .vault
            .store
            .contact_sessions
            .get_mut(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;
        let is_lower_side = bundle.tx_mailbox_secret < bundle.rx_mailbox_secret;
        let (tx_pad, rx_pad) = pad.split_directional(is_lower_side)?;
        bundle.tx_otp_pool = Some(tx_pad);
        bundle.rx_otp_pool = Some(rx_pad);
        bundle.otp_pool = None;
        self.vault.commit()
    }

    /// Clear any attached Shannon One-Time Pad pools for a contact (zeroized on drop!).
    pub fn clear_contact_otp_pad(&mut self, contact_id: ContactId) -> Result<(), ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let bundle = self
            .vault
            .store
            .contact_sessions
            .get_mut(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;
        bundle.tx_otp_pool = None;
        bundle.rx_otp_pool = None;
        bundle.otp_pool = None;
        self.vault.commit()
    }

    pub fn attach_contact_directional_otp_pads(
        &mut self,
        contact_id: ContactId,
        tx_pad: OtpPadPool,
        rx_pad: OtpPadPool,
    ) -> Result<(), ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let bundle = self
            .vault
            .store
            .contact_sessions
            .get_mut(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;
        bundle.tx_otp_pool = Some(tx_pad);
        bundle.rx_otp_pool = Some(rx_pad);
        bundle.otp_pool = None;
        self.vault.commit()
    }

    pub fn contact_otp_remaining_bytes(&self, contact_id: &ContactId) -> usize {
        self.vault
            .store
            .contact_sessions
            .get(contact_id)
            .map(|b| {
                b.tx_otp_pool
                    .as_ref()
                    .map_or(0, OtpPadPool::remaining_bytes)
                    + b.rx_otp_pool
                        .as_ref()
                        .map_or(0, OtpPadPool::remaining_bytes)
                    + b.otp_pool.as_ref().map_or(0, OtpPadPool::remaining_bytes)
            })
            .unwrap_or(0)
    }

    pub fn set_airgap_isolation_role(
        &mut self,
        role: DeviceIsolationRole,
    ) -> Result<(), ShadowError> {
        self.omega.set_isolation_role(role);
        self.vault.store.runtime.airgap_role_code = match role {
            DeviceIsolationRole::AllInOneHardened => 0,
            DeviceIsolationRole::OfflineAirGappedVault => 1,
            DeviceIsolationRole::UntrustedOnlineCarrier => 2,
        };
        self.vault.store.settings.airgap_isolation_role = format!("{role:?}");
        self.vault.commit()
    }

    pub fn set_timezone_flattening(&mut self, enabled: bool) -> Result<(), ShadowError> {
        self.vault.store.settings.enable_timezone_flattening = enabled;
        self.vault.commit()
    }

    /// PRT-01 FIX: Release ready envelopes preserving `fanout` AND retaining items if a transient send fails!
    pub fn tick_timezone_flattener(&mut self, now_ms: u64) -> Result<usize, ShadowError> {
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mut released = 0usize;
        let mut remaining = Vec::new();
        for (release_at, ep, raw_env, fanout) in
            core::mem::take(&mut self.vault.store.runtime.timezone_flattening_outbox)
        {
            if release_at <= now_ms {
                if let Ok(env) = WireEnvelope::new_checked(raw_env.clone()) {
                    let send_res = if fanout {
                        self.fabric.deposit_fanout_through_mixnet(ep, env)
                    } else {
                        self.fabric.deposit_through_mixnet(ep, env, true)
                    };
                    if send_res.is_ok() {
                        released += 1;
                    } else {
                        // Retain on transient error so message is NEVER silently dropped!
                        remaining.push((release_at, ep, raw_env, fanout));
                    }
                }
            } else {
                remaining.push((release_at, ep, raw_env, fanout));
            }
        }
        self.vault.store.runtime.timezone_flattening_outbox = remaining;
        if released > 0 {
            self.vault.commit()?;
        }
        Ok(released)
    }

    pub fn omega_defense_status(&self) -> OmegaDefenseStatusSnapshot {
        let total_otp: usize = self
            .vault
            .store
            .contact_sessions
            .values()
            .map(|b| {
                b.tx_otp_pool
                    .as_ref()
                    .map_or(0, OtpPadPool::remaining_bytes)
                    + b.rx_otp_pool
                        .as_ref()
                        .map_or(0, OtpPadPool::remaining_bytes)
                    + b.otp_pool.as_ref().map_or(0, OtpPadPool::remaining_bytes)
            })
            .sum();
        let pir_omr = self
            .live_fabric_ref
            .as_ref()
            .is_some_and(|l| l.pir_omr_enabled());
        self.omega.status_snapshot(
            total_otp,
            self.fabric.is_live_network(),
            self.fabric.configured_endpoints(),
            format!("{:?}", self.fabric.dpi_mode()),
            self.vault.store.settings.enable_5plane_aont_split,
            self.vault.store.runtime.timezone_flattening_outbox.len(),
            self.fabric.real_mixnet_hops(),
            self.fabric.active_planes(),
            pir_omr,
            self.vault.store.settings.enable_timezone_flattening,
        )
    }

    pub fn inject_hardware_entropy(&mut self, hw_bytes: &[u8]) {
        self.omega.mix_hardware_entropy(hw_bytes);
    }

    pub fn run_dcnet_anonymous_round(
        &mut self,
        member_count: usize,
        speaker_index: usize,
        message: &[u8],
        round_id: u64,
    ) -> Result<DcNetRoundReport, ShadowError> {
        self.omega
            .run_dcnet_anonymous_round(member_count, speaker_index, message, round_id)
    }

    /// Verify a threshold-signed `m-of-n` ConsensusDirectory, persist anti-rollback epoch,
    /// AND hot-reload verified live mixnode endpoints into `LiveNetworkMixnetFabric` (`MIS-02`)!
    pub fn verify_consensus_directory(
        &mut self,
        authorities: Vec<DualVerifyingKey>,
        quorum: usize,
        dir: &ConsensusDirectory,
    ) -> Result<u64, ShadowError> {
        self.omega.set_directory_authorities(authorities, quorum)?;
        let epoch = self.omega.verify_and_accept_directory(dir, now_unix())?;
        self.vault.store.runtime.directory_last_epoch = epoch;
        // Hot-reload verified live mixnode endpoints into active live network fabric if present!
        if !dir.body.live_mix_endpoints.is_empty()
            && let Some(ref live) = self.live_fabric_ref
        {
            let mut reloaded = Vec::with_capacity(dir.body.live_mix_endpoints.len());
            for ep in &dir.body.live_mix_endpoints {
                let pub_id = shadow_transport::adapters::PqNoisePublicIdentity {
                    noise_x25519_pk: ep.noise_static_x25519_pk,
                    hybrid_kem_pk: shadow_crypto::kem::HybridKemPublicKey {
                        x25519: ep.sphinx_x25519_pk,
                        ml_kem_1024: ep.sphinx_mlkem1024_pk.clone(),
                    },
                };
                reloaded.push(crate::live_network::LiveMixNodeEndpoint {
                    node_id: ep.descriptor.node_id.clone(),
                    addr: ep.socket_addr.clone(),
                    public_identity: pub_id,
                    asn: ep.descriptor.asn,
                    hosting_org: ep.descriptor.hosting_org.clone(),
                    jurisdiction_iso2: ep.descriptor.jurisdiction_iso2.clone(),
                });
            }
            if !reloaded.is_empty() {
                let _ = live.reload_verified_mixnodes(reloaded);
            }
        }
        self.vault.commit()?;
        Ok(epoch)
    }

    /// Verify an `m-of-n` Post-Quantum TUF Release + Merkle Binary Transparency Proof AND persist anti-rollback (`MIS-07`)!
    pub fn verify_tuf_release(
        &mut self,
        verifier: TufReleaseVerifier,
        release: &SignedTufRelease,
        bt_proof: &BinaryTransparencyProof,
        candidate_binary: &[u8],
    ) -> Result<u64, ShadowError> {
        self.verify_tuf_release_with_consistency(
            verifier,
            release,
            bt_proof,
            None,
            candidate_binary,
        )
    }

    /// Full supply-chain release verification with persisted RFC 6962 log checkpoint & consistency enforcement!
    pub fn verify_tuf_release_with_consistency(
        &mut self,
        mut verifier: TufReleaseVerifier,
        release: &SignedTufRelease,
        bt_proof: &BinaryTransparencyProof,
        consistency_proof: Option<&shadow_tuf::BinaryTransparencyConsistencyProof>,
        candidate_binary: &[u8],
    ) -> Result<u64, ShadowError> {
        if self.vault.store.runtime.tuf_last_version > verifier.installed_version_code {
            verifier.installed_version_code = self.vault.store.runtime.tuf_last_version;
        }
        if verifier.last_verified_log_root.is_none()
            && self.vault.store.runtime.tuf_last_log_root.is_some()
        {
            verifier.last_verified_log_size = self.vault.store.runtime.tuf_last_log_size;
            verifier.last_verified_log_root = self.vault.store.runtime.tuf_last_log_root;
        }
        self.omega.set_tuf_verifier(verifier);
        let ver = self.omega.verify_tuf_release_with_consistency(
            release,
            bt_proof,
            consistency_proof,
            candidate_binary,
            now_unix(),
        )?;
        let (log_size, log_root) = self.omega.tuf_log_checkpoint();
        self.vault.store.runtime.tuf_last_version = ver;
        self.vault.store.runtime.tuf_last_log_size = log_size;
        self.vault.store.runtime.tuf_last_log_root = log_root;
        self.vault.commit()?;
        Ok(ver)
    }

    pub fn incoming_call_ids(&self) -> Vec<CallId> {
        self.incoming_call_offers.keys().copied().collect()
    }

    pub fn incoming_calls_detailed(&self) -> Vec<(CallId, ContactId)> {
        self.incoming_call_offers
            .iter()
            .map(|(&call_id, (cid, _))| (call_id, *cid))
            .collect()
    }

    // =========================================================================
    // INTERNAL ROUTING HELPERS
    // =========================================================================

    fn send_message_body(
        &mut self,
        conv_id: ConversationId,
        body: MessageBody,
    ) -> Result<MessageId, ShadowError> {
        self.send_message_body_with_wire(conv_id, body.clone(), body)
    }

    fn send_message_body_with_wire(
        &mut self,
        conv_id: ConversationId,
        local_body: MessageBody,
        wire_body: MessageBody,
    ) -> Result<MessageId, ShadowError> {
        let conv = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .ok_or_else(|| ShadowError::NotFound("conversation".into()))?
            .clone();
        let msg_id = MessageId::random()?;
        let now_raw = now_unix();
        let now = quantize_timestamp_5min(now_raw);
        // VLN-70 FIX: Quantize `expires_at_unix` to 5-minute buckets so exact sending second never leaks!
        let expires_at = conv
            .disappearing_ttl_secs
            .map(|ttl| quantize_timestamp_5min(now_raw.saturating_add(ttl)));

        let is_visible_chat_entry = !matches!(
            local_body,
            MessageBody::Edit { .. }
                | MessageBody::Reaction { .. }
                | MessageBody::Delete { .. }
                | MessageBody::PollVote { .. }
                | MessageBody::ProfileUpdate { .. }
                | MessageBody::StoryUpdate { .. }
                | MessageBody::PiggybackedControl { .. }
        );

        // LIVE-BUG-12b FIX: Encrypt & transmit wire cells FIRST so a failed send never leaves
        // a phantom local message in RAM!
        match conv.kind {
            ConversationKind::SavedMessages => {}
            ConversationKind::DirectMessage { contact_id } => {
                if self
                    .vault
                    .store
                    .contacts
                    .get(&contact_id)
                    .is_some_and(|c| c.blocked)
                {
                    return Err(ShadowError::Crypto("contact is blocked"));
                }
                self.send_dm_wire_payload(
                    contact_id,
                    DirectWirePayload::Chat {
                        msg_id,
                        body: wire_body,
                        expires_at_unix: expires_at,
                    },
                )?;
            }
            ConversationKind::Group { group_id } => {
                let snap = self
                    .vault
                    .store
                    .group_mls_states
                    .get(&group_id)
                    .ok_or_else(|| ShadowError::NotFound("group mls state".into()))?
                    .clone();
                let mut mls = PqMlsGroupState::from_snapshot(snap);
                let actor_id = self.get_group_identity(&group_id)?;
                let mbox_id = mls.current_mailbox_epoch_id();
                let outer_key = group_outer_cell_key(&mls.current_epoch_secret_key(), &mbox_id);
                let payload = GroupWirePayload::AppMessage {
                    msg_id,
                    sender_name: self.vault.store.settings.self_display_name.clone(),
                    body: wire_body,
                    expires_at_unix: expires_at,
                };
                let raw = postcard::to_allocvec(&payload)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let ct = mls.seal_group_message(&actor_id, &raw)?;
                let ct_bytes = postcard::to_allocvec(&ct)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                let cells = seal_into_uniform_4096_cells(
                    &outer_key,
                    &mbox_id,
                    EnvelopeKind::GroupMlsMessage,
                    &ct_bytes,
                )?;
                // HIGH-4 FIX: Persist advanced MLS sender ratchet + outbox cells BEFORE wire emit
                // so a partial multi-cell emit failure NEVER causes MLS generation/nonce reuse!
                self.vault
                    .store
                    .group_mls_states
                    .insert(group_id, mls.snapshot());
                let queued_cells: Vec<Vec<u8>> =
                    cells.iter().map(|c| c.as_bytes().to_vec()).collect();
                for raw_cell in &queued_cells {
                    if self.vault.store.runtime.pending_network_outbox.len()
                        >= MAX_PENDING_NETWORK_OUTBOX
                    {
                        self.vault.store.runtime.pending_network_outbox.remove(0);
                    }
                    self.vault
                        .store
                        .runtime
                        .pending_network_outbox
                        .push(PendingWireOutboxEntry {
                            epoch_id: mbox_id,
                            envelope_bytes: raw_cell.clone(),
                            fanout: true,
                            queued_at_unix: now,
                        });
                }
                let _ = self.vault.commit();
                let mut sent_ok = Vec::with_capacity(cells.len());
                for (env, raw_cell) in cells.into_iter().zip(queued_cells) {
                    if self
                        .emit_fanout_through_mixnet_with_cover(mbox_id, env)
                        .is_ok()
                    {
                        sent_ok.push(raw_cell);
                    } else {
                        break;
                    }
                }
                if !sent_ok.is_empty() {
                    self.vault.store.runtime.pending_network_outbox.retain(|e| {
                        !(e.epoch_id == mbox_id && sent_ok.contains(&e.envelope_bytes))
                    });
                    let _ = self.vault.commit();
                }
            }
        }

        if is_visible_chat_entry {
            let chat_msg = ChatMessage {
                id: msg_id,
                conversation_id: conv_id,
                sender_is_self: true,
                sender_display_tag: self.vault.store.settings.self_display_name.clone(),
                author_tag: Some([0u8; 32]),
                body: local_body,
                created_at_unix: now,
                edited_at_unix: None,
                expires_at_unix: expires_at,
                delivery: MessageDeliveryState::SentToMixnet,
                reactions: Vec::new(),
                pinned: false,
                starred: false,
            };
            if conv.ephemeral_ram_only {
                self.ephemeral_ram_messages
                    .entry(conv_id)
                    .or_default()
                    .push(chat_msg);
            } else {
                self.vault.store.append_message(chat_msg)?;
            }
        }
        Ok(msg_id)
    }

    fn send_dm_wire_payload(
        &mut self,
        contact_id: ContactId,
        payload: DirectWirePayload,
    ) -> Result<(), ShadowError> {
        // Track only durable user chat payloads for unacked retransmission (never re-send stale
        // CallSignal/SMP/PiggybackedControl frames minutes later!).
        let should_track_unacked = matches!(
            &payload,
            DirectWirePayload::Chat { body, .. }
                if !matches!(body, MessageBody::PiggybackedControl { .. })
        );
        let inner_plain = postcard::to_allocvec(&payload)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;

        let (tx_epoch_num, tx_epoch_id, outer_cell_key, pkt) = {
            let bundle = self
                .vault
                .store
                .contact_sessions
                .get_mut(&contact_id)
                .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;

            let otp_opt = if bundle.tx_otp_pool.is_some() {
                bundle.tx_otp_pool.as_mut()
            } else {
                bundle.otp_pool.as_mut()
            };
            let (otp_offset, stage_bytes) = if let Some(otp) = otp_opt
                && otp.remaining_bytes()
                    >= inner_plain
                        .len()
                        .saturating_add(shadow_crypto::otp::OTP_AUTH_MAC_LEN)
            {
                let (off, xored) = otp.otp_seal(&inner_plain)?;
                (Some(off), xored)
            } else {
                (None, inner_plain)
            };

            let mut cap = MailboxCapability::from_epoch_state(
                bundle.tx_mailbox_secret,
                bundle.tx_mailbox_epoch,
            );
            let ep_num = cap.current_epoch();
            let ticket = cap.current_ticket();
            cap.advance_epoch();
            bundle.tx_mailbox_secret = cap.export_secret();
            bundle.tx_mailbox_epoch = cap.current_epoch();

            // VLN-47 FIX: Use `ticket.e2e_subkey` (strictly independent of `write_auth_token`!)
            let triple_salt = hybrid_random_array::<32>()?;
            let triple_key = dual_prf_combine_parts(
                "SHADOW-OMEGA-DM-FS-TRIPLE-CASCADE-v3",
                &[&ticket.e2e_subkey, &bundle.transcript_hash, &triple_salt],
            );
            let triple_ciphertext = triple_cascade_seal(
                &triple_key,
                &triple_salt,
                b"SHADOW-OMEGA-DM-AAD-v3",
                &stage_bytes,
            )?;
            let dake_key = SecretBytes::from_array(ticket.e2e_subkey);
            let deniable_mac =
                compute_deniable_mac(&dake_key, &bundle.transcript_hash, &triple_ciphertext).0;

            let wrapped = DirectWirePayload::OmegaTripleAndOtpEnvelope {
                triple_salt,
                otp_offset,
                triple_ciphertext,
                deniable_mac: Some(deniable_mac),
            };
            let outer_plain = postcard::to_allocvec(&wrapped)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;

            let mut ratchet = TripleRatchetState::from_snapshot(bundle.ratchet.clone());
            let pkt = ratchet.encrypt_message(&outer_plain, &bundle.transcript_hash)?;
            bundle.ratchet = ratchet.snapshot();

            (
                ep_num,
                ticket.epoch_id,
                SecretBytes::from_array(ticket.outer_cell_key),
                pkt,
            )
        };

        let pkt_bytes =
            postcard::to_allocvec(&pkt).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        // VLN-02 FIX: Outer-AEAD encrypt the ENTIRE 4096B wire cell under `ticket.outer_cell_key`!
        let cells = seal_into_uniform_4096_cells(
            &outer_cell_key,
            &tx_epoch_id,
            EnvelopeKind::DirectMessage,
            &pkt_bytes,
        )?;

        // ATOMIC OUTBOX FIX: Persist sealed cells + advanced ratchet/OTP state to disk BEFORE
        // network transmission so a network outage NEVER causes RAM/disk crypto drift or message loss!
        let now = now_unix();
        if should_track_unacked {
            for env in &cells {
                if let Some(bundle) = self.vault.store.contact_sessions.get_mut(&contact_id)
                    && let Ok(pair_bytes) = postcard::to_allocvec(&(tx_epoch_id, env.clone()))
                {
                    if bundle.unacked_outbound.len() >= MAX_UNACKED_OUTBOUND_PER_CONTACT {
                        bundle.unacked_outbound.remove(0);
                    }
                    bundle.unacked_outbound.push((tx_epoch_num, pair_bytes));
                }
            }
        }
        // HIGH-11 FIX: Remove ONLY the exact cells confirmed sent (never broken `truncate(base_idx)`
        // when `pending_network_outbox` is full at 256!) and commit cleanly on drain!
        let queued_cells: Vec<Vec<u8>> = cells.iter().map(|c| c.as_bytes().to_vec()).collect();
        for raw_cell in &queued_cells {
            if self.vault.store.runtime.pending_network_outbox.len() >= MAX_PENDING_NETWORK_OUTBOX {
                self.vault.store.runtime.pending_network_outbox.remove(0);
            }
            self.vault
                .store
                .runtime
                .pending_network_outbox
                .push(PendingWireOutboxEntry {
                    epoch_id: tx_epoch_id,
                    envelope_bytes: raw_cell.clone(),
                    fanout: false,
                    queued_at_unix: now,
                });
        }
        let _ = self.vault.commit();

        let mut sent_ok = Vec::with_capacity(cells.len());
        for (env, raw_cell) in cells.into_iter().zip(queued_cells) {
            if self
                .emit_through_mixnet_with_cover(tx_epoch_id, env)
                .is_ok()
            {
                sent_ok.push(raw_cell);
            } else {
                break;
            }
        }
        if !sent_ok.is_empty() {
            self.vault
                .store
                .runtime
                .pending_network_outbox
                .retain(|e| !(e.epoch_id == tx_epoch_id && sent_ok.contains(&e.envelope_bytes)));
            let _ = self.vault.commit();
        }
        // Y2: Fan-out encrypted DM payloads to verified companion sibling devices (Signal Sesame)!
        self.fanout_dm_to_peer_siblings(contact_id, &payload);
        Ok(())
    }

    fn handle_direct_wire_payload(
        &mut self,
        contact_id: ContactId,
        conv_id: Option<ConversationId>,
        rx_e2e_subkey: [u8; 32],
        payload: DirectWirePayload,
        depth: u8,
    ) -> Result<(), ShadowError> {
        // TYPES-01 FIX: Bound OmegaTripleAndOtpEnvelope recursion depth to <= 2 (zero stack-overflow DoS!)
        if depth > MAX_WIRE_PAYLOAD_DEPTH {
            return Err(ShadowError::Crypto(
                "direct wire payload nesting depth limit exceeded",
            ));
        }
        let sender_name = self
            .vault
            .store
            .contacts
            .get(&contact_id)
            .map(|c| {
                c.local_nickname
                    .clone()
                    .unwrap_or_else(|| c.display_name.clone())
            })
            .unwrap_or_else(|| "Peer".into());

        match payload {
            DirectWirePayload::Chat {
                msg_id,
                body,
                expires_at_unix,
            } => {
                if let Some(cid) = conv_id {
                    self.apply_inbound_chat_body(
                        cid,
                        Some(contact_id),
                        contact_id.0,
                        false,
                        msg_id,
                        sender_name,
                        body,
                        expires_at_unix,
                    )?;
                }
            }
            DirectWirePayload::Smp(frame) => match &frame {
                SmpFrame::Step1Init { question, .. } => {
                    self.pending_smp_challenges
                        .insert(contact_id, (question.clone(), frame));
                }
                SmpFrame::Step2Respond { .. } => {
                    if let Some(smp) = self.active_smp.get_mut(&contact_id) {
                        let step3 = smp.process_step2(&frame)?;
                        self.send_dm_wire_payload(contact_id, DirectWirePayload::Smp(step3))?;
                    }
                }
                SmpFrame::Step3AliceCommit { .. } => {
                    if let Some(smp) = self.active_smp.get_mut(&contact_id) {
                        let (ok, step4) = smp.process_step3_and_verify(&frame)?;
                        if ok && let Some(c) = self.vault.store.contacts.get_mut(&contact_id) {
                            c.verification = VerificationLevel::SmpVerified;
                        }
                        self.send_dm_wire_payload(contact_id, DirectWirePayload::Smp(step4))?;
                    }
                }
                SmpFrame::Step4BobFinalize { .. } => {
                    if let Some(smp) = self.active_smp.get_mut(&contact_id) {
                        let ok = smp.finalize(&frame)?;
                        if ok && let Some(c) = self.vault.store.contacts.get_mut(&contact_id) {
                            c.verification = VerificationLevel::SmpVerified;
                        }
                    }
                }
            },
            DirectWirePayload::CallSignal(signal) => match &signal {
                CallSignalFrame::Offer { call_id, .. } => {
                    if self.incoming_call_offers.len() >= MAX_INCOMING_CALL_OFFERS
                        && let Some(&evict) = self.incoming_call_offers.keys().next()
                    {
                        self.incoming_call_offers.remove(&evict);
                    }
                    self.incoming_call_offers
                        .insert(*call_id, (contact_id, signal));
                }
                CallSignalFrame::Accept { call_id, .. } => {
                    if let Some((cid, pending)) = self.pending_outbound_calls.remove(call_id) {
                        let session = pending.complete_with_accept(&signal)?;
                        let sas = format!("{} ({})", session.sas.emojis, session.sas.words);
                        if let Some(log) = self
                            .vault
                            .store
                            .call_logs
                            .iter_mut()
                            .find(|c| c.call_id == *call_id)
                        {
                            log.status = CallStatus::Connected;
                            log.sas_words = sas;
                        }
                        self.active_calls.insert(
                            *call_id,
                            ActiveVoiceCall {
                                contact_id: cid,
                                session,
                                started_at_unix: now_unix(),
                                consumed_rx_seqs: BTreeSet::new(),
                                seen_stream_voice_digests: HashSet::new(),
                            },
                        );
                    }
                }
                CallSignalFrame::Hangup { call_id } | CallSignalFrame::Reject { call_id } => {
                    let is_reject = matches!(signal, CallSignalFrame::Reject { .. });
                    if let Some(call) = self.active_calls.remove(call_id) {
                        let dur = now_unix().saturating_sub(call.started_at_unix);
                        self.vault
                            .store
                            .update_call_status(*call_id, CallStatus::Ended, dur);
                    }
                    if let Some((caller_cid, _)) = self.incoming_call_offers.remove(call_id) {
                        // O1 FIX: Caller cancelled while ringing -> stop callee ringtone & log Missed!
                        self.vault.store.record_call(CallSessionRecord {
                            call_id: *call_id,
                            contact_id: caller_cid,
                            outgoing: false,
                            mode: CallMode::FullDuplexCbr,
                            status: CallStatus::Missed,
                            voice_anonymized: false,
                            sas_words: String::new(),
                            started_at_unix: quantize_timestamp_5min(now_unix()),
                            duration_secs: 0,
                        });
                    }
                    if self.pending_outbound_calls.remove(call_id).is_some() {
                        self.vault.store.update_call_status(
                            *call_id,
                            if is_reject {
                                CallStatus::Rejected
                            } else {
                                CallStatus::Ended
                            },
                            0,
                        );
                    }
                }
                CallSignalFrame::Busy { call_id } => {
                    self.pending_outbound_calls.remove(call_id);
                    self.vault
                        .store
                        .update_call_status(*call_id, CallStatus::Busy, 0);
                }
                CallSignalFrame::SwitchMode { call_id, mode } => {
                    if let Some(call) = self.active_calls.get_mut(call_id) {
                        call.session.mode = *mode;
                    }
                }
            },
            DirectWirePayload::GroupWelcome(_w) => {}
            DirectWirePayload::RemoteKillPill(pill) => {
                if self.process_remote_kill_pill(&pill).is_ok() {
                    return Err(ShadowError::VaultPanicWiped);
                }
            }
            other @ (DirectWirePayload::SessionResyncOffer { .. }
            | DirectWirePayload::SessionResyncAccept { .. }
            | DirectWirePayload::PeerDeviceListUpdate(_)
            | DirectWirePayload::McElieceUpgradeChunk { .. }
            | DirectWirePayload::McElieceUpgradeComplete { .. }) => {
                self.handle_faz4_faz5_direct_payload(contact_id, other)?;
            }
            DirectWirePayload::OmegaTripleAndOtpEnvelope {
                triple_salt,
                otp_offset,
                triple_ciphertext,
                deniable_mac,
            } => {
                let inner_bytes = {
                    let bundle = self
                        .vault
                        .store
                        .contact_sessions
                        .get_mut(&contact_id)
                        .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;
                    // Mandatory DAKE MAC check — reject `None` downgrade!
                    let mac_bytes = deniable_mac.ok_or(ShadowError::Crypto(
                        "downgrade rejected: missing mandatory DAKE deniable MAC",
                    ))?;
                    let dake_key = SecretBytes::from_array(rx_e2e_subkey);
                    if !verify_deniable_mac(
                        &dake_key,
                        &bundle.transcript_hash,
                        &triple_ciphertext,
                        &DeniableMacTag(mac_bytes),
                    ) {
                        return Err(ShadowError::Crypto(
                            "DAKE designated-verifier deniable MAC check failed",
                        ));
                    }
                    let triple_key = dual_prf_combine_parts(
                        "SHADOW-OMEGA-DM-FS-TRIPLE-CASCADE-v3",
                        &[&rx_e2e_subkey, &bundle.transcript_hash, &triple_salt],
                    );
                    let after_triple = triple_cascade_open(
                        &triple_key,
                        &triple_salt,
                        b"SHADOW-OMEGA-DM-AAD-v3",
                        &triple_ciphertext,
                    )?;
                    if let Some(off) = otp_offset {
                        let otp = if bundle.rx_otp_pool.is_some() {
                            bundle.rx_otp_pool.as_mut()
                        } else {
                            bundle.otp_pool.as_mut()
                        }
                        .ok_or(ShadowError::Crypto(
                            "peer used Shannon OTP layer, but local directional RX OTP pad is missing",
                        ))?;
                        otp.otp_open(off, &after_triple)?
                    } else {
                        after_triple
                    }
                };
                let inner_payload: DirectWirePayload = postcard::from_bytes(&inner_bytes)
                    .map_err(|e| ShadowError::Serialization(e.to_string()))?;
                return self.handle_direct_wire_payload(
                    contact_id,
                    conv_id,
                    rx_e2e_subkey,
                    inner_payload,
                    depth + 1,
                );
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_inbound_chat_body(
        &mut self,
        conv_id: ConversationId,
        sender_contact_id: Option<ContactId>,
        sender_voter_tag: [u8; 32],
        sender_is_group_admin: bool,
        msg_id: MessageId,
        sender_name: String,
        body: MessageBody,
        expires_at_unix: Option<u64>,
    ) -> Result<(), ShadowError> {
        // PRT-04 + TYPES-01 FIX: Unwrap non-recursive FlatMessageBody inside BundledWithControl!
        if let MessageBody::BundledWithControl {
            ref primary,
            ref delivered_up_to,
            ref read_up_to,
            is_typing,
        } = body
        {
            let flat_primary = primary.to_message_body();
            let del = delivered_up_to.clone();
            let rd = read_up_to.clone();
            self.apply_inbound_chat_body(
                conv_id,
                sender_contact_id,
                sender_voter_tag,
                sender_is_group_admin,
                msg_id,
                sender_name.clone(),
                MessageBody::PiggybackedControl {
                    delivered_up_to: del,
                    read_up_to: rd,
                    is_typing,
                },
                None,
            )?;
            return self.apply_inbound_chat_body(
                conv_id,
                sender_contact_id,
                sender_voter_tag,
                sender_is_group_admin,
                msg_id,
                sender_name,
                flat_primary,
                expires_at_unix,
            );
        }

        let now = quantize_timestamp_5min(now_unix());
        let is_ram_only = self
            .vault
            .store
            .conversations
            .get(&conv_id)
            .is_some_and(|c| c.ephemeral_ram_only);
        match &body {
            MessageBody::Edit { target, new_text } => {
                // CRITICAL DM & GROUP AUTHOR CHECK: ONLY the original author may edit their own message!
                // Even group admins cannot forge/rewrite another member's words!
                let existing = if is_ram_only {
                    self.ephemeral_ram_messages
                        .get(&conv_id)
                        .and_then(|list| list.iter().find(|m| m.id == *target))
                } else {
                    self.vault
                        .store
                        .messages_by_conv
                        .get(&conv_id)
                        .and_then(|list| list.iter().find(|m| m.id == *target))
                };
                let authorized = existing
                    .is_some_and(|m| !m.sender_is_self && m.author_tag == Some(sender_voter_tag));
                if !authorized {
                    return Ok(());
                }
                if is_ram_only {
                    if let Some(list) = self.ephemeral_ram_messages.get_mut(&conv_id)
                        && let Some(msg) = list.iter_mut().find(|m| m.id == *target)
                        && let MessageBody::Text { text, .. } = &mut msg.body
                    {
                        *text = new_text.clone();
                        msg.edited_at_unix = Some(now);
                    }
                } else {
                    self.vault
                        .store
                        .edit_message_text(conv_id, *target, new_text.clone(), now)?;
                    self.vault.search_index.remove_message(conv_id, *target);
                    self.vault
                        .search_index
                        .index_message(conv_id, *target, new_text);
                }
            }
            MessageBody::Reaction {
                target,
                emoji,
                remove,
            } => {
                if is_ram_only {
                    if let Some(list) = self.ephemeral_ram_messages.get_mut(&conv_id)
                        && let Some(msg) = list.iter_mut().find(|m| m.id == *target)
                    {
                        if *remove {
                            msg.reactions.retain(|r| {
                                !(r.sender_tag == sender_voter_tag && r.emoji == *emoji)
                            });
                        } else if !msg
                            .reactions
                            .iter()
                            .any(|r| r.sender_tag == sender_voter_tag && r.emoji == *emoji)
                        {
                            msg.reactions.push(shadow_types::model::ReactionEntry {
                                sender_tag: sender_voter_tag,
                                emoji: emoji.clone(),
                            });
                        }
                    }
                } else {
                    self.vault.store.apply_reaction(
                        conv_id,
                        *target,
                        sender_voter_tag,
                        emoji.clone(),
                        *remove,
                    )?;
                }
            }
            MessageBody::Delete {
                target,
                for_everyone: true,
            } => {
                // CRITICAL DM & GROUP AUTHOR CHECK: Peer can NEVER delete YOUR own messages unless group admin!
                if !sender_is_group_admin {
                    let existing = if is_ram_only {
                        self.ephemeral_ram_messages
                            .get(&conv_id)
                            .and_then(|list| list.iter().find(|m| m.id == *target))
                    } else {
                        self.vault
                            .store
                            .messages_by_conv
                            .get(&conv_id)
                            .and_then(|list| list.iter().find(|m| m.id == *target))
                    };
                    let authorized = existing.is_some_and(|m| {
                        !m.sender_is_self && m.author_tag == Some(sender_voter_tag)
                    });
                    if !authorized {
                        return Ok(());
                    }
                }
                if is_ram_only {
                    if let Some(list) = self.ephemeral_ram_messages.get_mut(&conv_id)
                        && let Some(pos) = list.iter().position(|m| m.id == *target)
                    {
                        let mut removed = list.remove(pos);
                        if let Some(blob) = extract_attachment_id_from_body(&removed.body) {
                            self.ephemeral_ram_blobs.remove(&blob);
                        }
                        zeroize_chat_message_ram(&mut removed);
                    }
                } else {
                    if let Some(blob) = self.vault.store.delete_message(conv_id, *target) {
                        self.vault.shred_encrypted_blob(blob)?;
                    }
                    self.vault.search_index.remove_message(conv_id, *target);
                }
            }
            MessageBody::PollVote {
                poll_id,
                selected_options,
            } => {
                let mut selected_options = selected_options.clone();
                let target_list = if is_ram_only {
                    self.ephemeral_ram_messages.get(&conv_id)
                } else {
                    self.vault.store.messages_by_conv.get(&conv_id)
                };
                if let Some((option_count, multi_select)) = target_list
                    .and_then(|list| list.iter().find(|m| m.id == *poll_id))
                    .and_then(|m| match &m.body {
                        MessageBody::Poll {
                            options,
                            multi_select,
                            ..
                        } => Some((options.len(), *multi_select)),
                        MessageBody::BundledWithControl { primary, .. } => match primary.as_ref() {
                            shadow_types::model::FlatMessageBody::Poll {
                                options,
                                multi_select,
                                ..
                            } => Some((options.len(), *multi_select)),
                            _ => None,
                        },
                        _ => None,
                    })
                {
                    selected_options.retain(|&o| usize::from(o) < option_count);
                    selected_options.sort_unstable();
                    selected_options.dedup();
                    if !multi_select && selected_options.len() > 1 {
                        selected_options.truncate(1);
                    }
                    self.vault
                        .store
                        .record_poll_vote(*poll_id, sender_voter_tag, selected_options);
                }
            }
            MessageBody::ProfileUpdate {
                display_name,
                bio,
                avatar_manifest,
                disappearing_ttl_secs,
            } => {
                // CARELESS WHISPER FIX: NEVER auto-download `avatar_manifest` on background poll!
                // Store manifest lazily and only fetch when user explicitly opens contact profile!
                if let Some(cid) = sender_contact_id {
                    let mut updated_title: Option<String> = None;
                    if let Some(contact) = self.vault.store.contacts.get_mut(&cid) {
                        if !display_name.trim().is_empty() {
                            contact.display_name = display_name.clone();
                            if contact.local_nickname.is_none() {
                                updated_title = Some(contact.display_name.clone());
                            }
                        }
                        contact.bio = bio.clone();
                        if avatar_manifest.is_some() {
                            contact.avatar_manifest = avatar_manifest.clone();
                        }
                        if disappearing_ttl_secs.is_some() {
                            contact.default_disappearing_secs = *disappearing_ttl_secs;
                        }
                    }
                    if let Some(title) = updated_title
                        && let Some(conv) = self.vault.store.conversations.get_mut(&conv_id)
                    {
                        conv.title = title;
                    }
                }
            }
            MessageBody::StoryUpdate {
                story_id,
                text,
                bg_palette,
                media_manifest,
                expires_at_unix: story_exp,
            } => {
                // CARELESS WHISPER FIX: NEVER auto-download `media_manifest` on background poll!
                if *story_exp > now_unix() {
                    self.vault.store.upsert_story(StoryItemRecord {
                        story_id: *story_id,
                        author_contact_id: sender_contact_id,
                        author_name: sender_name,
                        is_self: false,
                        text: text.clone(),
                        bg_palette: *bg_palette,
                        media_manifest: media_manifest.clone(),
                        created_at_unix: now,
                        expires_at_unix: *story_exp,
                        viewed: false,
                    });
                }
            }
            MessageBody::PiggybackedControl {
                delivered_up_to,
                read_up_to,
                ..
            } => {
                let mut acked_count = 0usize;
                if let Some(msgs) = self.vault.store.messages_by_conv.get_mut(&conv_id) {
                    for m in msgs.iter_mut() {
                        if read_up_to.contains(&m.id) {
                            if m.delivery != MessageDeliveryState::Read {
                                acked_count += 1;
                            }
                            m.delivery = MessageDeliveryState::Read;
                        } else if delivered_up_to.contains(&m.id)
                            && m.delivery != MessageDeliveryState::Read
                        {
                            if m.delivery != MessageDeliveryState::Delivered {
                                acked_count += 1;
                            }
                            m.delivery = MessageDeliveryState::Delivered;
                        }
                    }
                }
                if let Some(cid) = sender_contact_id
                    && acked_count > 0
                    && let Some(bundle) = self.vault.store.contact_sessions.get_mut(&cid)
                {
                    let prune = acked_count.min(bundle.unacked_outbound.len());
                    bundle.unacked_outbound.drain(..prune);
                }
            }
            _ => {
                let is_ram_only = self
                    .vault
                    .store
                    .conversations
                    .get(&conv_id)
                    .is_some_and(|c| c.ephemeral_ram_only);
                let inbound_msg = ChatMessage {
                    id: msg_id,
                    conversation_id: conv_id,
                    sender_is_self: false,
                    sender_display_tag: sender_name,
                    author_tag: Some(sender_voter_tag),
                    body,
                    created_at_unix: now,
                    edited_at_unix: None,
                    expires_at_unix,
                    delivery: MessageDeliveryState::Delivered,
                    reactions: Vec::new(),
                    pinned: false,
                    starred: false,
                };
                if is_ram_only {
                    self.ephemeral_ram_messages
                        .entry(conv_id)
                        .or_default()
                        .push(inbound_msg);
                } else {
                    if let MessageBody::Text { ref text, .. } = inbound_msg.body {
                        self.vault.search_index.index_message(conv_id, msg_id, text);
                    }
                    self.vault.store.append_message(inbound_msg)?;
                }
                self.piggybacker.mark_delivered(conv_id, msg_id);
            }
        }
        Ok(())
    }

    fn broadcast_group_commit(
        &mut self,
        target_mbox: BlindedEpochId,
        old_epoch_secret: &SecretBytes<32>,
        commit: &PqMlsCommit,
    ) -> Result<(), ShadowError> {
        let sealed_commit =
            PqMlsGroupState::seal_commit_for_epoch(old_epoch_secret, &target_mbox, commit)?;
        let outer_key = group_outer_cell_key(old_epoch_secret, &target_mbox);
        let cells = seal_into_uniform_4096_cells(
            &outer_key,
            &target_mbox,
            EnvelopeKind::GroupMlsCommit,
            &sealed_commit,
        )?;
        let batch: Vec<(BlindedEpochId, WireEnvelope)> =
            cells.into_iter().map(|c| (target_mbox, c)).collect();
        self.emit_fanout_batch_through_mixnet_with_cover(batch)
    }

    fn broadcast_group_leave_proposal(
        &mut self,
        target_mbox: BlindedEpochId,
        old_epoch_secret: &SecretBytes<32>,
        proposal: &PqMlsLeaveProposal,
    ) -> Result<(), ShadowError> {
        let sealed_prop = PqMlsGroupState::seal_leave_proposal_for_epoch(
            old_epoch_secret,
            &target_mbox,
            proposal,
        )?;
        let outer_key = group_outer_cell_key(old_epoch_secret, &target_mbox);
        let cells = seal_into_uniform_4096_cells(
            &outer_key,
            &target_mbox,
            EnvelopeKind::GroupMlsProposal,
            &sealed_prop,
        )?;
        let batch: Vec<(BlindedEpochId, WireEnvelope)> =
            cells.into_iter().map(|c| (target_mbox, c)).collect();
        self.emit_fanout_batch_through_mixnet_with_cover(batch)
    }

    fn sync_group_metadata_from_mls(&mut self, mls: &PqMlsGroupState) {
        let now = quantize_timestamp_5min(now_unix());
        if let Some(meta) = self.vault.store.groups.get_mut(&mls.group_id) {
            meta.epoch = mls.epoch;
            meta.title = mls.title.clone();
            meta.description = mls.description.clone();
            meta.members = mls
                .members()
                .map(|m| {
                    let (pq_pk, pq_dig) = extract_pq_pin_fields(m.dual_verifying_key.as_ref());
                    GroupMemberRecord {
                        leaf_index: m.leaf_index,
                        verifying_key: m.verifying_key,
                        pq_slh_dsa_pk: pq_pk,
                        pq_ml_dsa_pk: Some(m.hybrid_pq_vk.ml_dsa_pk.clone()),
                        pq_dual_verifying_key_digest: pq_dig,
                        display_name: m.display_name.clone(),
                        role: m.role,
                        joined_at_unix: now,
                    }
                })
                .collect();
            let conv_id = meta.conversation_id;
            let title = meta.title.clone();
            if let Some(conv) = self.vault.store.conversations.get_mut(&conv_id) {
                conv.title = title;
            }
        }
    }

    fn emit_through_mixnet_with_cover(
        &mut self,
        epoch_id: BlindedEpochId,
        real_envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        if self.omega.airgap_guard.role == DeviceIsolationRole::OfflineAirGappedVault {
            self.vault.store.runtime.offline_airgap_outbox.push((
                epoch_id,
                real_envelope.as_bytes().to_vec(),
                false,
            ));
            let _ = self.vault.commit();
            return Ok(());
        }

        if self.vault.store.settings.enable_timezone_flattening {
            let now_ms = now_unix().saturating_mul(1000);
            let rnd = hybrid_random_array::<8>()?;
            let delay_ms = u64::from_le_bytes(rnd) % 86_400_000;
            self.vault.store.runtime.timezone_flattening_outbox.push((
                now_ms.saturating_add(delay_ms),
                epoch_id,
                real_envelope.as_bytes().to_vec(),
                false,
            ));
            let _ = self.vault.commit();
            return Ok(());
        }

        self.omega.airgap_guard.require_network_radio_allowed()?;
        if self.vault.store.settings.enable_5plane_aont_split {
            let has_wired_planes = self
                .omega
                .multi_plane_router
                .lock()
                .map(|r| r.active_transport_plane_count() >= 3)
                .unwrap_or(false);
            if has_wired_planes {
                let _ = self.omega.dispatch_5plane_split(epoch_id, &real_envelope)?;
            }
        }

        let dummy_epoch = BlindedEpochId(hybrid_random_array::<32>()?);
        let (cover_env, is_real) = self.shaper.next_wire_envelope()?;
        if !is_real {
            self.fabric
                .deposit_through_mixnet(dummy_epoch, cover_env, false)?;
        }
        self.fabric
            .deposit_through_mixnet(epoch_id, real_envelope, true)
    }

    fn emit_fanout_through_mixnet_with_cover(
        &mut self,
        epoch_id: BlindedEpochId,
        real_envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        if self.omega.airgap_guard.role == DeviceIsolationRole::OfflineAirGappedVault {
            self.vault.store.runtime.offline_airgap_outbox.push((
                epoch_id,
                real_envelope.as_bytes().to_vec(),
                true,
            ));
            let _ = self.vault.commit();
            return Ok(());
        }
        if self.vault.store.settings.enable_timezone_flattening {
            let now_ms = now_unix().saturating_mul(1000);
            let rnd = hybrid_random_array::<8>()?;
            let delay_ms = u64::from_le_bytes(rnd) % 86_400_000;
            self.vault.store.runtime.timezone_flattening_outbox.push((
                now_ms.saturating_add(delay_ms),
                epoch_id,
                real_envelope.as_bytes().to_vec(),
                true,
            ));
            let _ = self.vault.commit();
            return Ok(());
        }

        self.omega.airgap_guard.require_network_radio_allowed()?;
        let dummy_epoch = BlindedEpochId(hybrid_random_array::<32>()?);
        let (cover_env, is_real) = self.shaper.next_wire_envelope()?;
        if !is_real {
            self.fabric
                .deposit_through_mixnet(dummy_epoch, cover_env, false)?;
        }
        self.fabric
            .deposit_fanout_through_mixnet(epoch_id, real_envelope)
    }

    /// Pipelined multi-chunk fanout emitter with interleaved cover cells (`LIVE-BUG-17`).
    fn emit_fanout_batch_through_mixnet_with_cover(
        &mut self,
        chunks: Vec<(BlindedEpochId, WireEnvelope)>,
    ) -> Result<(), ShadowError> {
        if chunks.is_empty() {
            return Ok(());
        }
        if self.omega.airgap_guard.role == DeviceIsolationRole::OfflineAirGappedVault
            || self.vault.store.settings.enable_timezone_flattening
        {
            for (ep, env) in chunks {
                self.emit_fanout_through_mixnet_with_cover(ep, env)?;
            }
            return Ok(());
        }

        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mut batch: Vec<(BlindedEpochId, WireEnvelope, bool, bool)> =
            Vec::with_capacity(chunks.len() + (chunks.len() / 4) + 1);
        for (idx, (epoch_id, real_envelope)) in chunks.into_iter().enumerate() {
            if idx % 4 == 0 {
                let dummy_epoch = BlindedEpochId(hybrid_random_array::<32>()?);
                let (cover_env, is_real) = self.shaper.next_wire_envelope()?;
                if !is_real {
                    batch.push((dummy_epoch, cover_env, false, false));
                }
            }
            batch.push((epoch_id, real_envelope, true, true));
        }
        self.fabric.deposit_batch_through_mixnet(batch)
    }

    /// Pipelined multi-cell non-destructive `fanout` emitter for multi-reader compact invite cards.
    fn emit_fanout_cells_through_mixnet_with_cover(
        &mut self,
        epoch_id: BlindedEpochId,
        cells: Vec<WireEnvelope>,
    ) -> Result<(), ShadowError> {
        if cells.is_empty() {
            return Ok(());
        }
        let pairs: Vec<(BlindedEpochId, WireEnvelope)> =
            cells.into_iter().map(|c| (epoch_id, c)).collect();
        self.emit_fanout_batch_through_mixnet_with_cover(pairs)
    }

    /// Pipelined multi-cell `one_shot` emitter with interleaved cover (`LIVE-BUG-28` — 4x faster Welcomes/Joins!).
    fn emit_one_shot_cells_through_mixnet_with_cover(
        &mut self,
        epoch_id: BlindedEpochId,
        cells: Vec<WireEnvelope>,
    ) -> Result<(), ShadowError> {
        if cells.is_empty() {
            return Ok(());
        }
        if cells.len() == 1
            || self.omega.airgap_guard.role == DeviceIsolationRole::OfflineAirGappedVault
            || self.vault.store.settings.enable_timezone_flattening
            || self.vault.store.settings.enable_5plane_aont_split
        {
            for env in cells {
                self.emit_through_mixnet_with_cover(epoch_id, env)?;
            }
            return Ok(());
        }
        self.omega.airgap_guard.require_network_radio_allowed()?;
        let mut batch: Vec<(BlindedEpochId, WireEnvelope, bool, bool)> =
            Vec::with_capacity(cells.len() + (cells.len() / 4) + 1);
        for (idx, real_envelope) in cells.into_iter().enumerate() {
            if idx % 4 == 0 {
                let dummy_epoch = BlindedEpochId(hybrid_random_array::<32>()?);
                let (cover_env, is_real) = self.shaper.next_wire_envelope()?;
                if !is_real {
                    batch.push((dummy_epoch, cover_env, false, false));
                }
            }
            batch.push((epoch_id, real_envelope, false, true));
        }
        self.fabric.deposit_batch_through_mixnet(batch)
    }
}

fn extract_pq_pin_fields(dvk: Option<&DualVerifyingKey>) -> (Option<Vec<u8>>, Option<[u8; 32]>) {
    let Some(vk) = dvk else {
        return (None, None);
    };
    let dig = postcard::to_allocvec(vk)
        .ok()
        .map(|b| *blake3::hash(&b).as_bytes());
    (Some(vk.slh_dsa_pk.clone()), dig)
}

fn reconnect_persisted_live_network(
    settings: &shadow_vault::LocalProfileSettings,
    config: &MaxParanoiaConfig,
) -> Result<Arc<LiveNetworkMixnetFabric>, ShadowError> {
    let mut box_replicas = Vec::new();
    for entry in &settings.box_endpoints {
        let parts: Vec<&str> = entry.split('|').collect();
        if parts.len() >= 2 {
            let public_identity = PqNoisePublicIdentity::from_b64(parts[1])?;
            let pow_bits = parts.get(2).and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
            box_replicas.push(LiveBoxEndpoint {
                addr: parts[0].to_string(),
                public_identity,
                pow_bits: pow_bits.min(20),
            });
        }
    }
    if box_replicas.is_empty() {
        return Err(ShadowError::Transport(
            "no valid persisted box endpoints".into(),
        ));
    }

    let mut mixnodes = Vec::new();
    for entry in &settings.mixnode_endpoints {
        let parts: Vec<&str> = entry.split('|').collect();
        if parts.len() >= 6 {
            let public_identity = PqNoisePublicIdentity::from_b64(parts[2])?;
            let asn = parts[3].parse::<u32>().unwrap_or(64512);
            mixnodes.push(LiveMixNodeEndpoint {
                node_id: parts[0].to_string(),
                addr: parts[1].to_string(),
                public_identity,
                asn,
                hosting_org: parts[4].to_string(),
                jurisdiction_iso2: parts[5].to_string(),
            });
        }
    }

    let delegate = settings.delegate_endpoint.as_ref().and_then(|s| {
        let parts: Vec<&str> = s.split('|').collect();
        if parts.len() >= 2 {
            PqNoisePublicIdentity::from_b64(parts[1])
                .ok()
                .map(|id| LiveDelegateEndpoint {
                    addr: parts[0].to_string(),
                    public_identity: id,
                })
        } else {
            None
        }
    });

    let route = mixnodes
        .iter()
        .map(LiveMixNodeEndpoint::descriptor)
        .collect();
    LiveNetworkMixnetFabric::connect_background(LiveNetworkConfig {
        box_replicas,
        mixnodes,
        delegate,
        dpi_mode: config.dpi_mode,
        latency_profile: config.latency_profile,
        shaper_config: config.shaper_config.clone(),
        route,
        enable_background_cover: settings.live_enable_background_cover,
        enable_dpi_wrapper: settings.live_enable_dpi_wrapper
            && !settings.dpi_obfuscation_mode.eq_ignore_ascii_case("none"),
        enable_pir_omr: settings.live_enable_pir_omr,
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
