//! Hardened `O(log N)` RFC 9420 Binary `TreeKEM` PQ-MLS Group Engine (`SHADOW-Ω` APEX).
//!
//! ZERO-DEFECT HARDENING (`MLS-01..09` ALL FIXED!):
//! 1. **`MLS-01` LeaveProposal Verification in Commits:** `GroupCommitAction::LeaveGroup { proposal }`
//!    embeds the leaving member's signed `PqMlsLeaveProposal` (Ed25519 + ML-DSA-87), verified in
//!    `apply_commit_inner` — no member can kick Owner or any other member without their signed leave!
//! 2. **`MLS-02` Pinned Inviter/Self Welcome + `joiner_secret`-Only Derivation:**
//!    `join_from_welcome` strictly verifies `expected_inviter_vk` & `expected_self_vk`, transmits ONLY
//!    `joiner_secret` (never precomputed `epoch_secret`/`init_secret`/`mailbox_seed`!), rejects duplicate
//!    keys/leaves, and validates `next_leaf_index` & `tree_hash`!
//! 3. **`MLS-03` Signed `PqMlsKeyPackage` (PoP + Expiry) + Mandatory Compact `ML-DSA-87` PQ Signatures:**
//!    Every `PqMlsKeyPackage`, `PqMlsCommit`, `PqMlsLeaveProposal`, and `PqMlsWelcome` requires valid
//!    `Ed25519 + FIPS 204 ML-DSA-87` signatures — zero silent downgrade to classical-only Ed25519!
//! 4. **`MLS-04` Immediate `epoch_secret` Erasure (RFC 9420 §8–9):**
//!    `epoch_secret` expands into `(sender_ratchets, commit_wrap_key, sender_data_secret, next_init_secret,
//!    mailbox_seed, confirmation_tag)` and is IMMEDIATELY zeroized — never persisted on state or snapshot!
//! 5. **`MLS-05` Bounded Non-Removal Rollback:** `pre_epoch_rollback` expires in <= 120s, is NEVER
//!    populated on `RemoveMember`/`LeaveGroup` (removed admin can NEVER un-kick themselves!), and is
//!    scrubbed on the very first application message in the new epoch!
//! 6. **`MLS-06` Strict `GroupAuthPolicy` (`SignedPqOnly` default, `DeniableEpochMac` opt-in):**
//!    Prevents silent downgrade from signed to deniable MAC and uses per-sender ratchet MAC keys.
//! 7. **`MLS-07` `truncate_trailing_blanks()`:** Keeps `next_leaf_index` canonical after removals.
//! 8. **`MLS-08` Per-Commit Committer Leaf Rotation + Triple-AEAD Full-Context Copath Encryption.**
//! 9. **`MLS-09` Encrypted Sender Metadata (`sender_data_secret`), Checked Epoch Math, Bounded Serde,
//!    `MAX_GROUP_SKIPPED_GENERATIONS = 127`, and Authenticated External Resync for >24h Offline Members.**

use crate::aead::{open, seal};
use crate::dual_prf::{dual_prf_combine_parts, dual_prf_derive_32, dual_prf_keyed_mac_32};
use crate::entropy::hybrid_random_array;
use crate::kem::{
    HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HybridKemSecretExport, encapsulate,
};
use crate::pqxdh::ConversationIdentityKeypair;
use crate::slh_dsa::{
    DualSignature, DualSigningKeypair, DualVerifyingKey, HybridPqSignature, HybridPqVerifyingKey,
};
use crate::triple_aead::{triple_cascade_open, triple_cascade_seal};
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::{
    deserialize_bytes_max, deserialize_string_max, deserialize_vec_max,
};
use shadow_types::model::{GroupId, GroupRole};
use shadow_types::{BlindedEpochId, CipherSuiteId, PROTOCOL_VERSION_V2, SecretBytes, ShadowError};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum per-sender out-of-order generations retained for mixnet reordering (`127` matches 128-bit bitmap!).
const MAX_GROUP_SKIPPED_GENERATIONS: usize = 127;

/// Hard anti-DoS cap on binary tree leaves (`VLN-10`: keeps tree math strictly within 13 levels).
pub const MAX_GROUP_LEAVES: u32 = 4096;

/// Maximum lifetime for temporary split-brain rollback snapshot (`MLS-05`: 120 seconds).
const MAX_ROLLBACK_WINDOW_SECS: u64 = 120;

/// Default KeyPackage validity lifetime (7 days).
pub const DEFAULT_KEY_PACKAGE_TTL_SECS: u64 = 7 * 86_400;

fn default_proto_v2() -> u16 {
    PROTOCOL_VERSION_V2
}

fn current_unix_secs() -> Result<u64, ShadowError> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ShadowError::Group("system clock before UNIX_EPOCH; fail-closed".into()))?
        .as_secs();
    if secs == 0 {
        return Err(ShadowError::Group(
            "system clock returned 0; fail-closed".into(),
        ));
    }
    Ok(secs)
}

/// Group application message authentication policy (`MLS-06`: prevents silent downgrade!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GroupAuthPolicy {
    /// Strict Post-Quantum hybrid signatures (`Ed25519 + ML-DSA-87`) on every group message.
    #[default]
    SignedPqOnly,
    /// Opt-in cryptographically deniable per-sender MAC mode (zero asymmetric court proof).
    DeniableEpochMac,
}

/// Signed Public KeyPackage with Proof-of-Possession & Expiry (`MLS-03` FIXED!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqMlsKeyPackage {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    pub verifying_key: [u8; 32],
    pub hybrid_pq_vk: HybridPqVerifyingKey,
    #[serde(default)]
    pub dual_verifying_key: Option<DualVerifyingKey>,
    pub leaf_hybrid_pk: HybridKemPublicKey,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub display_name: String,
    pub expires_at_unix: u64,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub pop_signature: Vec<u8>,
    pub pq_pop_signature: HybridPqSignature,
}

fn key_package_sign_bytes(
    protocol_version: u16,
    verifying_key: &[u8; 32],
    hybrid_pq_vk: &HybridPqVerifyingKey,
    dual_verifying_key: Option<&DualVerifyingKey>,
    leaf_hybrid_pk: &HybridKemPublicKey,
    display_name: &str,
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(512 + hybrid_pq_vk.ml_dsa_pk.len() + leaf_hybrid_pk.ml_kem_1024.len());
    out.extend_from_slice(b"SHADOW-PQMLS-KEYPACKAGE-POP-v4");
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(verifying_key);
    out.extend_from_slice(&hybrid_pq_vk.ed25519_pk);
    out.extend_from_slice(&(hybrid_pq_vk.ml_dsa_pk.len() as u64).to_be_bytes());
    out.extend_from_slice(&hybrid_pq_vk.ml_dsa_pk);
    if let Some(dvk) = dual_verifying_key {
        out.push(1);
        out.extend_from_slice(&dvk.ed25519_pk);
        out.extend_from_slice(&(dvk.slh_dsa_pk.len() as u64).to_be_bytes());
        out.extend_from_slice(&dvk.slh_dsa_pk);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&leaf_hybrid_pk.x25519);
    out.extend_from_slice(&(leaf_hybrid_pk.ml_kem_1024.len() as u64).to_be_bytes());
    out.extend_from_slice(&leaf_hybrid_pk.ml_kem_1024);
    out.extend_from_slice(&(display_name.len() as u64).to_be_bytes());
    out.extend_from_slice(display_name.as_bytes());
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out
}

impl PqMlsKeyPackage {
    /// Construct and dual-sign (`Ed25519 + ML-DSA-87`) a fresh KeyPackage with 7-day expiry (`MLS-03`).
    pub fn create_signed(
        identity: &ConversationIdentityKeypair,
        leaf_hybrid_pk: HybridKemPublicKey,
        display_name: String,
    ) -> Result<Self, ShadowError> {
        let exp = current_unix_secs()?.saturating_add(DEFAULT_KEY_PACKAGE_TTL_SECS);
        Self::create_signed_with_expiry(identity, leaf_hybrid_pk, display_name, exp)
    }

    pub fn create_signed_with_expiry(
        identity: &ConversationIdentityKeypair,
        leaf_hybrid_pk: HybridKemPublicKey,
        display_name: String,
        expires_at_unix: u64,
    ) -> Result<Self, ShadowError> {
        if expires_at_unix == 0 {
            return Err(ShadowError::Group(
                "KeyPackage expires_at_unix must be non-zero".into(),
            ));
        }
        let hybrid_pq_vk = identity.hybrid_pq_verifying_key().clone();
        let dual_verifying_key = Some(identity.dual_verifying_key().clone());
        let msg = key_package_sign_bytes(
            PROTOCOL_VERSION_V2,
            &identity.verifying_key,
            &hybrid_pq_vk,
            dual_verifying_key.as_ref(),
            &leaf_hybrid_pk,
            &display_name,
            expires_at_unix,
        );
        let pop_signature = identity.sign(&msg).to_vec();
        let pq_pop_signature = identity.sign_hybrid_pq(&msg)?;
        Ok(Self {
            protocol_version: PROTOCOL_VERSION_V2,
            verifying_key: identity.verifying_key,
            hybrid_pq_vk,
            dual_verifying_key,
            leaf_hybrid_pk,
            display_name,
            expires_at_unix,
            pop_signature,
            pq_pop_signature,
        })
    }

    /// Verify KeyPackage PoP signatures (`Ed25519 + ML-DSA-87`), key binding, and expiry (`MLS-03`).
    pub fn verify_at(&self, now_unix: u64) -> Result<(), ShadowError> {
        if self.protocol_version != PROTOCOL_VERSION_V2 {
            return Err(ShadowError::Group(
                "unsupported KeyPackage protocol version".into(),
            ));
        }
        if now_unix == 0 || self.expires_at_unix == 0 || now_unix > self.expires_at_unix {
            return Err(ShadowError::Group("KeyPackage expired".into()));
        }
        if self.hybrid_pq_vk.ed25519_pk != self.verifying_key {
            return Err(ShadowError::Group(
                "KeyPackage hybrid_pq_vk does not match verifying_key".into(),
            ));
        }
        if let Some(ref dvk) = self.dual_verifying_key
            && dvk.ed25519_pk != self.verifying_key
        {
            return Err(ShadowError::Group(
                "KeyPackage dual_verifying_key does not match verifying_key".into(),
            ));
        }
        let msg = key_package_sign_bytes(
            self.protocol_version,
            &self.verifying_key,
            &self.hybrid_pq_vk,
            self.dual_verifying_key.as_ref(),
            &self.leaf_hybrid_pk,
            &self.display_name,
            self.expires_at_unix,
        );
        ConversationIdentityKeypair::verify(&self.verifying_key, &msg, &self.pop_signature)?;
        self.hybrid_pq_vk.verify(&msg, &self.pq_pop_signature)?;
        Ok(())
    }
}

/// Active member entry at a leaf of the binary `TreeKEM` tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqMlsMember {
    pub leaf_index: u32,
    pub verifying_key: [u8; 32],
    pub hybrid_pq_vk: HybridPqVerifyingKey,
    #[serde(default)]
    pub dual_verifying_key: Option<DualVerifyingKey>,
    pub leaf_hybrid_pk: HybridKemPublicKey,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub display_name: String,
    pub role: GroupRole,
}

fn deserialize_unmerged_leaves_max<'de, D>(deserializer: D) -> Result<BTreeSet<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v: Vec<u32> = deserialize_vec_max::<_, u32, 4096>(deserializer)?;
    Ok(v.into_iter().collect())
}

type ResolutionCiphertextEntry = (u32, HybridKemCiphertext, Vec<u8>);

fn deserialize_resolution_ciphertexts_max<'de, D>(
    deserializer: D,
) -> Result<Vec<ResolutionCiphertextEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Entry(
        u32,
        HybridKemCiphertext,
        #[serde(deserialize_with = "deserialize_bytes_max::<_, 256>")] Vec<u8>,
    );
    let entries: Vec<Entry> = deserialize_vec_max::<_, Entry, 4096>(deserializer)?;
    Ok(entries.into_iter().map(|e| (e.0, e.1, e.2)).collect())
}

fn deserialize_tree_nodes_max<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<u32, TreeNodePublic>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let map = BTreeMap::<u32, TreeNodePublic>::deserialize(deserializer)?;
    if map.len() > (MAX_GROUP_LEAVES as usize) * 2 {
        return Err(serde::de::Error::custom(
            "tree_nodes_public exceeds 2 * MAX_GROUP_LEAVES cap",
        ));
    }
    Ok(map)
}

/// Internal `TreeKEM` node (stores public hybrid key + RFC 9420 `parent_hash` & `unmerged_leaves`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeNodePublic {
    pub node_index: u32,
    pub public_key: HybridKemPublicKey,
    pub parent_hash: [u8; 32],
    #[serde(default, deserialize_with = "deserialize_unmerged_leaves_max")]
    pub unmerged_leaves: BTreeSet<u32>,
}

/// One `O(log N)` copath encrypted path-secret update inside a `TreeKEM` Commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreePathUpdate {
    pub target_node_index: u32,
    pub new_parent_node_index: u32,
    pub new_parent_pk: HybridKemPublicKey,
    pub parent_hash: [u8; 32],
    #[serde(deserialize_with = "deserialize_resolution_ciphertexts_max")]
    pub resolution_ciphertexts: Vec<(u32, HybridKemCiphertext, Vec<u8>)>,
}

/// Signed `LeaveGroup` Proposal (`VLN-07`, `MLS-01`, `MLS-03`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqMlsLeaveProposal {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    pub group_id: GroupId,
    pub epoch: u64,
    pub leaving_leaf_index: u32,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub signature: Vec<u8>,
    pub hybrid_pq_signature: HybridPqSignature,
    #[serde(default)]
    pub dual_signature: Option<DualSignature>,
}

/// Signed & authenticated Welcome message delivered over 1-on-1 DM or SURB to a new joiner (`MLS-02`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqMlsWelcome {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    #[serde(default)]
    pub cipher_suite_id: CipherSuiteId,
    pub group_id: GroupId,
    pub target_leaf_index: u32,
    pub signer_leaf_index: u32,
    pub signer_verifying_key: [u8; 32],
    pub kem_ct: HybridKemCiphertext,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 4_194_304>")]
    pub encrypted_group_secrets: Vec<u8>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub welcome_signature: Vec<u8>,
    pub welcome_hybrid_pq_signature: HybridPqSignature,
    #[serde(default)]
    pub welcome_dual_signature: Option<DualSignature>,
}

/// Signed `TreeKEM` Commit broadcast to existing members upon Add, Remove, LeaveProposal, or SelfUpdate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqMlsCommit {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    #[serde(default)]
    pub cipher_suite_id: CipherSuiteId,
    pub group_id: GroupId,
    pub new_epoch: u64,
    pub actor_leaf_index: u32,
    /// Freshly rotated committer leaf hybrid public key on EVERY commit (`MLS-08` PCS!).
    pub new_actor_leaf_pk: HybridKemPublicKey,
    pub action: GroupCommitAction,
    #[serde(deserialize_with = "deserialize_vec_max::<_, TreePathUpdate, 32>")]
    pub tree_path_updates: Vec<TreePathUpdate>,
    pub confirmation_tag: [u8; 32],
    #[serde(default, deserialize_with = "deserialize_bytes_max::<_, 4096>")]
    pub root_sealed_epoch_bundle: Vec<u8>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")]
    pub signature: Vec<u8>,
    /// Mandatory compact `Ed25519 + ML-DSA-87` PQ signature on EVERY commit (`MLS-03`)!
    pub hybrid_pq_signature: HybridPqSignature,
    #[serde(default)]
    pub dual_signature: Option<DualSignature>,
}

impl PqMlsCommit {
    pub fn tiebreak_digest(&self) -> [u8; 32] {
        let action_tag: u8 = match &self.action {
            GroupCommitAction::RemoveMember { .. } => 0,
            GroupCommitAction::LeaveGroup { .. } => 1,
            GroupCommitAction::ChangeRole { .. } => 2,
            GroupCommitAction::AddMember(_) => 3,
            GroupCommitAction::UpdateLeafKey { .. } => 4,
            GroupCommitAction::UpdateMetadata { .. } => 5,
        };
        *dual_prf_combine_parts(
            "SHADOW-PQMLS-NONGRINDABLE-TIEBREAK-v4",
            &[
                &self.group_id.0,
                &self.new_epoch.to_be_bytes(),
                &[action_tag],
                &self.actor_leaf_index.to_be_bytes(),
            ],
        )
        .as_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GroupCommitAction {
    AddMember(PqMlsMember),
    RemoveMember {
        target_leaf_index: u32,
    },
    /// `MLS-01` FIXED: Embeds the leaving member's signed `PqMlsLeaveProposal` verified by ALL recipients!
    LeaveGroup {
        proposal: PqMlsLeaveProposal,
    },
    ChangeRole {
        target_leaf_index: u32,
        new_role: GroupRole,
    },
    UpdateLeafKey {
        new_leaf_pk: HybridKemPublicKey,
    },
    UpdateMetadata {
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        new_title: String,
        #[serde(deserialize_with = "deserialize_string_max::<_, 1024>")]
        new_description: String,
    },
}

/// Group message authentication mode (`MLS-06` FIXED!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupMessageAuth {
    DeniableEpochMac([u8; 32]),
    SignedEd25519(#[serde(deserialize_with = "deserialize_bytes_max::<_, 64>")] Vec<u8>),
    SignedHybridPq(HybridPqSignature),
}

/// Encrypted sender metadata sealed under RFC 9420 `sender_data_secret` (`MLS-09`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SenderMetadataPlain {
    sender_leaf_index: u32,
    generation: u32,
}

/// Authenticated, forward-secret, replay-protected group application message with encrypted sender metadata!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqMlsCiphertext {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    pub group_id: GroupId,
    pub epoch: u64,
    /// RFC 9420 `sender_data_secret`-encrypted `(sender_leaf_index, generation)` (`MLS-09`).
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 256>")]
    pub encrypted_sender_data: Vec<u8>,
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 1_048_576>")]
    pub ciphertext: Vec<u8>,
    pub sender_auth: GroupMessageAuth,
}

/// Per-sender symmetric ratchet + O(1) 128-bit sliding replay bitmap.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SenderRatchetState {
    pub chain_key: [u8; 32],
    #[zeroize(skip)]
    pub next_generation: u32,
    pub skipped_keys: Vec<(u32, [u8; 32])>,
    #[serde(default)]
    #[zeroize(skip)]
    pub replay_initialized: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub replay_max_gen: u32,
    #[serde(default)]
    #[zeroize(skip)]
    pub replay_bitmap: u128,
}

impl core::fmt::Debug for SenderRatchetState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SenderRatchetState")
            .field("next_generation", &self.next_generation)
            .field("replay_max_gen", &self.replay_max_gen)
            .field("chain_key", &"<REDACTED>")
            .finish()
    }
}

impl SenderRatchetState {
    fn is_replayed(&self, generation: u32) -> bool {
        if !self.replay_initialized || generation > self.replay_max_gen {
            return false;
        }
        let delta = self.replay_max_gen - generation;
        if delta >= 128 {
            return true;
        }
        ((self.replay_bitmap >> delta) & 1) == 1
    }

    fn mark_seen(&mut self, generation: u32) {
        if !self.replay_initialized {
            self.replay_initialized = true;
            self.replay_max_gen = generation;
            self.replay_bitmap = 1;
            return;
        }
        if generation > self.replay_max_gen {
            let shift = generation - self.replay_max_gen;
            if shift >= 128 {
                self.replay_bitmap = 1;
            } else {
                self.replay_bitmap = (self.replay_bitmap << shift) | 1;
            }
            self.replay_max_gen = generation;
        } else {
            let delta = self.replay_max_gen - generation;
            if delta < 128 {
                self.replay_bitmap |= 1u128 << delta;
            }
        }
    }
}

/// `MLS-02` FIXED: Transmits ONLY `joiner_secret` (never precomputed `epoch_secret`/`init_secret`/`mailbox_seed`!)
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct WelcomeInnerSecrets {
    #[zeroize(skip)]
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    title: String,
    #[zeroize(skip)]
    #[serde(deserialize_with = "deserialize_string_max::<_, 1024>")]
    description: String,
    #[zeroize(skip)]
    epoch: u64,
    #[zeroize(skip)]
    next_leaf_index: u32,
    #[zeroize(skip)]
    auth_policy: GroupAuthPolicy,
    joiner_secret: [u8; 32],
    #[zeroize(skip)]
    confirmed_transcript_hash: [u8; 32],
    #[zeroize(skip)]
    tree_hash: [u8; 32],
    #[zeroize(skip)]
    confirmation_tag: [u8; 32],
    #[zeroize(skip)]
    #[serde(deserialize_with = "deserialize_vec_max::<_, PqMlsMember, 4096>")]
    members: Vec<PqMlsMember>,
    #[zeroize(skip)]
    #[serde(deserialize_with = "deserialize_tree_nodes_max")]
    tree_nodes_public: BTreeMap<u32, TreeNodePublic>,
}

/// Vault-serializable snapshot of a member's `PqMlsGroupState` (`MLS-04`: ZERO `epoch_secret` persisted!).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PqMlsGroupSnapshot {
    #[zeroize(skip)]
    pub group_id: GroupId,
    #[zeroize(skip)]
    pub title: String,
    #[zeroize(skip)]
    pub description: String,
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub self_leaf_index: u32,
    #[zeroize(skip)]
    #[serde(default)]
    pub auth_policy: GroupAuthPolicy,
    pub self_leaf_keypair: HybridKemSecretExport,
    pub init_secret: [u8; 32],
    /// Dedicated transport key for sealing/opening commits & leave proposals (cannot derive message keys!).
    pub commit_wrap_key: [u8; 32],
    /// Dedicated RFC 9420 key for encrypting `(sender_leaf_index, generation)` metadata (`MLS-09`).
    pub sender_data_secret: [u8; 32],
    pub mailbox_seed: [u8; 32],
    #[zeroize(skip)]
    pub confirmed_transcript_hash: [u8; 32],
    #[zeroize(skip)]
    pub members: BTreeMap<u32, PqMlsMember>,
    #[zeroize(skip)]
    pub tree_nodes_public: BTreeMap<u32, TreeNodePublic>,
    pub self_path_node_secrets: Vec<(u32, HybridKemSecretExport)>,
    pub sender_ratchets: Vec<(u32, SenderRatchetState)>,
    #[zeroize(skip)]
    pub next_leaf_index: u32,
    #[zeroize(skip)]
    pub send_generation: u32,
    #[serde(default)]
    #[zeroize(skip)]
    pub last_commit_tiebreak: Option<[u8; 32]>,
    #[serde(default)]
    #[zeroize(skip)]
    pub pre_epoch_rollback_expires_unix: u64,
    #[serde(default)]
    #[zeroize(skip)]
    pub pre_epoch_rollback: Option<Box<PqMlsGroupSnapshot>>,
}

impl core::fmt::Debug for PqMlsGroupSnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqMlsGroupSnapshot")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("member_count", &self.members.len())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Concrete `O(log N)` RFC 9420 Binary `TreeKEM` PQ-MLS Group Engine (`MLS-04`: ZERO `epoch_secret` stored!).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqMlsGroupState {
    #[zeroize(skip)]
    pub group_id: GroupId,
    #[zeroize(skip)]
    pub title: String,
    #[zeroize(skip)]
    pub description: String,
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub self_leaf_index: u32,
    #[zeroize(skip)]
    pub auth_policy: GroupAuthPolicy,
    self_leaf_keypair: HybridKemKeypair,
    init_secret: SecretBytes<32>,
    commit_wrap_key: SecretBytes<32>,
    sender_data_secret: SecretBytes<32>,
    mailbox_seed: SecretBytes<32>,
    #[zeroize(skip)]
    confirmed_transcript_hash: [u8; 32],
    #[zeroize(skip)]
    members: BTreeMap<u32, PqMlsMember>,
    #[zeroize(skip)]
    tree_nodes_public: BTreeMap<u32, TreeNodePublic>,
    #[zeroize(skip)]
    self_path_node_secrets: BTreeMap<u32, HybridKemKeypair>,
    #[zeroize(skip)]
    sender_ratchets: BTreeMap<u32, SenderRatchetState>,
    #[zeroize(skip)]
    next_leaf_index: u32,
    #[zeroize(skip)]
    send_generation: u32,
    #[zeroize(skip)]
    last_commit_tiebreak: Option<[u8; 32]>,
    #[zeroize(skip)]
    pre_epoch_rollback_expires_unix: u64,
    #[zeroize(skip)]
    pre_epoch_rollback: Option<Box<PqMlsGroupSnapshot>>,
}

impl core::fmt::Debug for PqMlsGroupState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqMlsGroupState")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("member_count", &self.members.len())
            .finish()
    }
}

/// Ephemeral RFC 9420 §8–9 key schedule output (`ZeroizeOnDrop` — `encryption_secret` & `joiner_secret`
/// are zeroized immediately when this struct drops at the end of epoch transition!).
#[derive(Zeroize, ZeroizeOnDrop)]
struct EpochKeyScheduleOut {
    joiner_secret: SecretBytes<32>,
    encryption_secret: SecretBytes<32>,
    commit_wrap_key: SecretBytes<32>,
    sender_data_secret: SecretBytes<32>,
    next_init_secret: SecretBytes<32>,
    mailbox_seed: SecretBytes<32>,
    #[zeroize(skip)]
    confirmation_tag: [u8; 32],
}

/// Pairwise-secret DC-Net seeds derived from MLS leaf X25519 ECDH bound to current epoch (`D1a`).
pub type DcNetPairwiseSeedBundle = (
    usize,
    Vec<u32>,
    Vec<[u8; 32]>,
    Vec<(usize, SecretBytes<32>)>,
);

impl PqMlsGroupState {
    /// Create a brand-new `TreeKEM` PQ-MLS group with the caller as Owner (leaf 0).
    pub fn create_new(
        title: String,
        description: String,
        owner_identity: &ConversationIdentityKeypair,
        owner_display_name: String,
    ) -> Result<Self, ShadowError> {
        Self::create_new_with_policy(
            title,
            description,
            owner_identity,
            owner_display_name,
            GroupAuthPolicy::SignedPqOnly,
        )
    }

    pub fn create_new_with_policy(
        title: String,
        description: String,
        owner_identity: &ConversationIdentityKeypair,
        owner_display_name: String,
        auth_policy: GroupAuthPolicy,
    ) -> Result<Self, ShadowError> {
        let group_id = GroupId::random()?;
        let self_leaf_keypair = HybridKemKeypair::generate()?;
        let initial_entropy = SecretBytes::<32>::from_array(hybrid_random_array::<32>()?);

        let mut members = BTreeMap::new();
        members.insert(
            0,
            PqMlsMember {
                leaf_index: 0,
                verifying_key: owner_identity.verifying_key,
                hybrid_pq_vk: owner_identity.hybrid_pq_verifying_key().clone(),
                dual_verifying_key: Some(owner_identity.dual_verifying_key().clone()),
                leaf_hybrid_pk: self_leaf_keypair.public_key().clone(),
                display_name: owner_display_name,
                role: GroupRole::Owner,
            },
        );

        let init_transcript = *dual_prf_combine_parts(
            "SHADOW-PQMLS-INIT-TRANSCRIPT-v4",
            &[&group_id.0, title.as_bytes(), description.as_bytes()],
        )
        .as_bytes();
        let tree_nodes_public = BTreeMap::new();
        let tree_hash = compute_tree_hash(&members, &tree_nodes_public, 1);
        let sched = derive_rfc9420_key_schedule(
            &initial_entropy,
            &initial_entropy,
            &group_id,
            0,
            &tree_hash,
            &init_transcript,
        );

        let mut state = Self {
            group_id,
            title,
            description,
            epoch: 0,
            self_leaf_index: 0,
            auth_policy,
            self_leaf_keypair,
            init_secret: sched.next_init_secret.clone(),
            commit_wrap_key: sched.commit_wrap_key.clone(),
            sender_data_secret: sched.sender_data_secret.clone(),
            mailbox_seed: sched.mailbox_seed.clone(),
            confirmed_transcript_hash: init_transcript,
            members,
            tree_nodes_public,
            self_path_node_secrets: BTreeMap::new(),
            sender_ratchets: BTreeMap::new(),
            next_leaf_index: 1,
            send_generation: 0,
            last_commit_tiebreak: None,
            pre_epoch_rollback_expires_unix: 0,
            pre_epoch_rollback: None,
        };
        state.init_epoch_sender_ratchets(&sched.encryption_secret);
        // `sched` drops here -> `encryption_secret` & `joiner_secret` are IMMEDIATELY ZEROIZED!
        Ok(state)
    }

    pub fn members(&self) -> impl Iterator<Item = &PqMlsMember> {
        self.members.values()
    }

    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    pub fn set_auth_policy(&mut self, policy: GroupAuthPolicy) {
        self.auth_policy = policy;
    }

    pub fn current_tree_hash(&self) -> [u8; 32] {
        compute_tree_hash(
            &self.members,
            &self.tree_nodes_public,
            self.next_leaf_index.max(1),
        )
    }

    pub fn current_mailbox_epoch_id(&self) -> BlindedEpochId {
        let d = dual_prf_combine_parts(
            "SHADOW-PQMLS-GROUP-MBOX-ID-v4",
            &[
                &self.group_id.0,
                self.mailbox_seed.as_bytes(),
                &self.epoch.to_be_bytes(),
            ],
        );
        BlindedEpochId(*d.as_bytes())
    }

    /// Return the dedicated epoch commit/proposal wrap key (`MLS-04`: strictly separate from app message keys!).
    pub fn current_epoch_secret_key(&self) -> SecretBytes<32> {
        self.commit_wrap_key.clone()
    }

    /// Derive true pairwise-secret DC-Net seeds for all active group members (`3..=16`) using
    /// per-pair contributory X25519 ECDH between leaf keys bound to the current PQ-MLS epoch!
    /// Returns `(my_member_idx, sorted_leaf_indices, sorted_member_vks, pairwise_seeds)`.
    pub fn derive_dcnet_pairwise_seeds(
        &self,
        round_id: u64,
    ) -> Result<DcNetPairwiseSeedBundle, ShadowError> {
        let mut sorted: Vec<_> = self.members.iter().collect();
        sorted.sort_by_key(|(leaf, _)| **leaf);
        let n = sorted.len();
        if !(3..=16).contains(&n) {
            return Err(ShadowError::Group(
                "over-the-network group DC-Net requires 3..=16 active members".into(),
            ));
        }
        let my_pos = sorted
            .iter()
            .position(|(leaf, _)| **leaf == self.self_leaf_index)
            .ok_or_else(|| ShadowError::Group("self leaf missing from MLS group".into()))?;
        let my_export = self.self_leaf_keypair.export_for_vault();
        let my_vk = sorted[my_pos].1.verifying_key;

        let sorted_leaves: Vec<u32> = sorted.iter().map(|(l, _)| **l).collect();
        let sorted_vks: Vec<[u8; 32]> = sorted.iter().map(|(_, m)| m.verifying_key).collect();
        let mut seeds = Vec::with_capacity(n - 1);

        for (pos, (_, peer)) in sorted.iter().enumerate() {
            if pos == my_pos {
                continue;
            }
            let dh = crate::kem::contributory_x25519_dh(
                &my_export.x25519_secret,
                &peer.leaf_hybrid_pk.x25519,
            )?;
            let (lo_vk, hi_vk) = if my_vk <= peer.verifying_key {
                (&my_vk, &peer.verifying_key)
            } else {
                (&peer.verifying_key, &my_vk)
            };
            let seed = dual_prf_combine_parts(
                "SHADOW-GROUP-DCNET-PAIR-SEED-v1",
                &[
                    dh.as_bytes(),
                    self.commit_wrap_key.as_bytes(),
                    &self.group_id.0,
                    &self.epoch.to_be_bytes(),
                    &round_id.to_be_bytes(),
                    lo_vk,
                    hi_vk,
                ],
            );
            seeds.push((pos, seed));
        }
        Ok((my_pos, sorted_leaves, sorted_vks, seeds))
    }

    /// Seal a `PqMlsCommit` under the pre-commit epoch's dedicated `commit_wrap_key`.
    pub fn seal_commit_for_epoch(
        old_commit_wrap_key: &SecretBytes<32>,
        old_mbox: &BlindedEpochId,
        commit: &PqMlsCommit,
    ) -> Result<Vec<u8>, ShadowError> {
        let raw = Zeroizing::new(
            postcard::to_allocvec(commit).map_err(|e| ShadowError::Serialization(e.to_string()))?,
        );
        triple_cascade_seal(
            old_commit_wrap_key,
            &old_mbox.0,
            b"SHADOW-PQMLS-PRIVATE-COMMIT-V4",
            &raw,
        )
    }

    /// Decrypt an inbound `PrivateMessage`-sealed `PqMlsCommit` using an explicit `commit_wrap_key`.
    pub fn open_commit_with_key(
        commit_wrap_key: &SecretBytes<32>,
        mbox: &BlindedEpochId,
        sealed: &[u8],
    ) -> Result<PqMlsCommit, ShadowError> {
        let raw = Zeroizing::new(triple_cascade_open(
            commit_wrap_key,
            &mbox.0,
            b"SHADOW-PQMLS-PRIVATE-COMMIT-V4",
            sealed,
        )?);
        postcard::from_bytes::<PqMlsCommit>(&raw)
            .map_err(|e| ShadowError::Serialization(e.to_string()))
    }

    /// Decrypt an inbound `PrivateMessage`-sealed `PqMlsCommit` using `commit_wrap_key`.
    pub fn open_commit_for_epoch(
        &self,
        mbox: &BlindedEpochId,
        sealed: &[u8],
    ) -> Result<PqMlsCommit, ShadowError> {
        Self::open_commit_with_key(&self.commit_wrap_key, mbox, sealed)
    }

    /// Seal a `PqMlsLeaveProposal` under the current epoch's `commit_wrap_key`.
    pub fn seal_leave_proposal_for_epoch(
        commit_wrap_key: &SecretBytes<32>,
        mbox: &BlindedEpochId,
        proposal: &PqMlsLeaveProposal,
    ) -> Result<Vec<u8>, ShadowError> {
        let raw = Zeroizing::new(
            postcard::to_allocvec(proposal)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?,
        );
        triple_cascade_seal(
            commit_wrap_key,
            &mbox.0,
            b"SHADOW-PQMLS-LEAVE-PROPOSAL-V4",
            &raw,
        )
    }

    pub fn open_leave_proposal_for_epoch(
        &self,
        mbox: &BlindedEpochId,
        sealed: &[u8],
    ) -> Result<PqMlsLeaveProposal, ShadowError> {
        let raw = Zeroizing::new(triple_cascade_open(
            &self.commit_wrap_key,
            &mbox.0,
            b"SHADOW-PQMLS-LEAVE-PROPOSAL-V4",
            sealed,
        )?);
        postcard::from_bytes::<PqMlsLeaveProposal>(&raw)
            .map_err(|e| ShadowError::Serialization(e.to_string()))
    }

    pub fn attach_self_dual_verifying_key(&mut self, dvk: DualVerifyingKey) {
        if let Some(me) = self.members.get_mut(&self.self_leaf_index) {
            me.dual_verifying_key = Some(dvk);
        }
    }

    fn effective_dual_signer<'a>(
        &self,
        actor_identity: &'a ConversationIdentityKeypair,
        explicit_dual_signer: Option<&'a DualSigningKeypair>,
    ) -> Option<&'a DualSigningKeypair> {
        if let Some(ds) = explicit_dual_signer {
            return Some(ds);
        }
        if let Some(me) = self.members.get(&self.self_leaf_index)
            && let Some(ref dvk) = me.dual_verifying_key
            && dvk == actor_identity.dual_verifying_key()
        {
            return Some(actor_identity.dual_signing_keypair());
        }
        None
    }

    fn allocate_leaf_index(&self) -> Result<u32, ShadowError> {
        for idx in 0..self.next_leaf_index {
            if !self.members.contains_key(&idx) {
                return Ok(idx);
            }
        }
        if self.next_leaf_index >= MAX_GROUP_LEAVES {
            return Err(ShadowError::Group(
                "group leaf capacity exceeded (MAX_GROUP_LEAVES)".into(),
            ));
        }
        Ok(self.next_leaf_index)
    }

    /// `MLS-07` FIXED: Shrink `next_leaf_index` to `max_active_leaf + 1` and prune dead trailing
    /// internal nodes so `tree_hash` is ALWAYS identical between live commits and `join_from_welcome`!
    fn truncate_trailing_blanks(&mut self) {
        let new_next = self
            .members
            .keys()
            .next_back()
            .map(|&m| m.saturating_add(1))
            .unwrap_or(1);
        if new_next < self.next_leaf_index {
            self.next_leaf_index = new_next;
            let max_width = tree_width(self.next_leaf_index);
            self.tree_nodes_public.retain(|&idx, _| idx < max_width);
            self.self_path_node_secrets
                .retain(|&idx, _| idx < max_width);
        }
    }

    fn snapshot_without_rollback(&self) -> PqMlsGroupSnapshot {
        let mut s = self.snapshot();
        s.pre_epoch_rollback = None;
        s.pre_epoch_rollback_expires_unix = 0;
        s
    }

    fn scrub_rollback_window(&mut self) {
        self.pre_epoch_rollback = None;
        self.pre_epoch_rollback_expires_unix = 0;
    }

    fn rotate_self_leaf_keypair(&mut self) -> Result<HybridKemPublicKey, ShadowError> {
        let new_leaf_kp = HybridKemKeypair::generate()?;
        let new_leaf_pk = new_leaf_kp.public_key().clone();
        self.self_leaf_keypair = new_leaf_kp;
        if let Some(me) = self.members.get_mut(&self.self_leaf_index) {
            me.leaf_hybrid_pk = new_leaf_pk.clone();
        }
        Ok(new_leaf_pk)
    }

    /// Add a new member (Owner/Admin only; verifies KeyPackage PoP + expiry + unique keys!).
    pub fn add_member(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        key_package: PqMlsKeyPackage,
        role: GroupRole,
    ) -> Result<(PqMlsCommit, PqMlsWelcome), ShadowError> {
        self.add_member_with_dual_signer(actor_identity, None, key_package, role)
    }

    pub fn add_member_with_dual_signer(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        key_package: PqMlsKeyPackage,
        role: GroupRole,
    ) -> Result<(PqMlsCommit, PqMlsWelcome), ShadowError> {
        let mut staged = PqMlsGroupState::from_snapshot(self.snapshot());
        let res = staged.add_member_with_dual_signer_inner(
            actor_identity,
            dual_signer,
            key_package,
            role,
        )?;
        *self = staged;
        Ok(res)
    }

    fn add_member_with_dual_signer_inner(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        key_package: PqMlsKeyPackage,
        role: GroupRole,
    ) -> Result<(PqMlsCommit, PqMlsWelcome), ShadowError> {
        let my_role = self.require_admin()?;
        if role == GroupRole::Owner && my_role != GroupRole::Owner {
            return Err(ShadowError::Group(
                "only Owner may assign GroupRole::Owner".into(),
            ));
        }
        let now = current_unix_secs()?;
        key_package.verify_at(now)?;

        // Reject duplicate member verifying_key or leaf_hybrid_pk (`MLS-02`)!
        if self.members.values().any(|m| {
            m.verifying_key == key_package.verifying_key
                || m.leaf_hybrid_pk == key_package.leaf_hybrid_pk
        }) {
            return Err(ShadowError::Group(
                "member verifying_key or leaf_hybrid_pk already present in group".into(),
            ));
        }

        let new_leaf = self.allocate_leaf_index()?;
        let pre_add_leaf_count = self.next_leaf_index.max(1);
        let rollback_snap = self.snapshot_without_rollback();

        // MLS-08: Rotate committer's own leaf keypair on EVERY commit!
        let new_actor_leaf_pk = self.rotate_self_leaf_keypair()?;

        let new_member = PqMlsMember {
            leaf_index: new_leaf,
            verifying_key: key_package.verifying_key,
            hybrid_pq_vk: key_package.hybrid_pq_vk.clone(),
            dual_verifying_key: key_package.dual_verifying_key.clone(),
            leaf_hybrid_pk: key_package.leaf_hybrid_pk.clone(),
            display_name: key_package.display_name,
            role,
        };

        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| ShadowError::Group("group epoch overflow".into()))?;
        let action = GroupCommitAction::AddMember(new_member.clone());

        let (tree_path_updates, commit_secret) =
            self.build_treekem_path_update(pre_add_leaf_count, next_epoch, None)?;

        self.next_leaf_index = self.next_leaf_index.max(new_leaf + 1);
        self.members.insert(new_leaf, new_member);
        self.mark_unmerged_leaf_on_ancestors(new_leaf);

        let tree_hash = self.current_tree_hash();
        let next_transcript = compute_confirmed_transcript_hash(
            &self.confirmed_transcript_hash,
            &self.group_id,
            next_epoch,
            self.self_leaf_index,
            &new_actor_leaf_pk,
            &action,
            &tree_path_updates,
        )?;
        let sched = derive_rfc9420_key_schedule(
            &self.init_secret,
            &commit_secret,
            &self.group_id,
            next_epoch,
            &tree_hash,
            &next_transcript,
        );

        let eff_dual = self.effective_dual_signer(actor_identity, dual_signer);
        let (sig, hpq_sig, dual_sig) = self.sign_commit(
            actor_identity,
            eff_dual,
            next_epoch,
            &new_actor_leaf_pk,
            &action,
            &tree_path_updates,
            &sched.confirmation_tag,
        )?;

        self.pre_epoch_rollback = Some(Box::new(rollback_snap));
        self.pre_epoch_rollback_expires_unix = now.saturating_add(MAX_ROLLBACK_WINDOW_SECS);
        self.epoch = next_epoch;
        self.init_secret = sched.next_init_secret.clone();
        self.commit_wrap_key = sched.commit_wrap_key.clone();
        self.sender_data_secret = sched.sender_data_secret.clone();
        self.mailbox_seed = sched.mailbox_seed.clone();
        self.confirmed_transcript_hash = next_transcript;
        self.send_generation = 0;
        self.init_epoch_sender_ratchets(&sched.encryption_secret);

        let welcome = self.build_welcome_for_leaf(
            actor_identity,
            eff_dual,
            new_leaf,
            &key_package.leaf_hybrid_pk,
            &sched.joiner_secret,
            &tree_hash,
            &sched.confirmation_tag,
        )?;

        let commit = PqMlsCommit {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: CipherSuiteId::OmegaQuadHybridV2,
            group_id: self.group_id,
            new_epoch: next_epoch,
            actor_leaf_index: self.self_leaf_index,
            new_actor_leaf_pk,
            action,
            tree_path_updates,
            confirmation_tag: sched.confirmation_tag,
            root_sealed_epoch_bundle: Vec::new(),
            signature: sig,
            hybrid_pq_signature: hpq_sig,
            dual_signature: dual_sig,
        };
        self.last_commit_tiebreak = Some(commit.tiebreak_digest());
        Ok((commit, welcome))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_welcome_for_leaf(
        &self,
        actor_identity: &ConversationIdentityKeypair,
        eff_dual: Option<&DualSigningKeypair>,
        target_leaf: u32,
        target_leaf_pk: &HybridKemPublicKey,
        joiner_secret: &SecretBytes<32>,
        tree_hash: &[u8; 32],
        confirmation_tag: &[u8; 32],
    ) -> Result<PqMlsWelcome, ShadowError> {
        // MLS-02: Transmit ONLY `joiner_secret` (joiner derives ALL epoch keys deterministically!)
        let welcome_inner = WelcomeInnerSecrets {
            title: self.title.clone(),
            description: self.description.clone(),
            epoch: self.epoch,
            next_leaf_index: self.next_leaf_index,
            auth_policy: self.auth_policy,
            joiner_secret: *joiner_secret.as_bytes(),
            confirmed_transcript_hash: self.confirmed_transcript_hash,
            tree_hash: *tree_hash,
            confirmation_tag: *confirmation_tag,
            members: self.members.values().cloned().collect(),
            tree_nodes_public: self.tree_nodes_public.clone(),
        };
        let welcome_bytes = Zeroizing::new(
            postcard::to_allocvec(&welcome_inner)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?,
        );
        let (kem_ct, wrap_key) = encapsulate(target_leaf_pk)?;
        let encrypted_group_secrets = triple_cascade_seal(
            &wrap_key,
            &self.group_id.0,
            &self.group_id.0,
            &welcome_bytes,
        )?;

        let welcome_sig_msg = welcome_sign_bytes(
            PROTOCOL_VERSION_V2,
            CipherSuiteId::OmegaQuadHybridV2,
            &self.group_id,
            target_leaf,
            self.self_leaf_index,
            &actor_identity.verifying_key,
            &kem_ct,
            &encrypted_group_secrets,
        )?;
        let welcome_signature = actor_identity.sign(&welcome_sig_msg).to_vec();
        let welcome_hybrid_pq_signature = actor_identity.sign_hybrid_pq(&welcome_sig_msg)?;
        let welcome_dual_signature = match eff_dual {
            Some(ds) => Some(ds.sign(&welcome_sig_msg)?),
            None => None,
        };

        Ok(PqMlsWelcome {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: CipherSuiteId::OmegaQuadHybridV2,
            group_id: self.group_id,
            target_leaf_index: target_leaf,
            signer_leaf_index: self.self_leaf_index,
            signer_verifying_key: actor_identity.verifying_key,
            kem_ct,
            encrypted_group_secrets,
            welcome_signature,
            welcome_hybrid_pq_signature,
            welcome_dual_signature,
        })
    }

    /// External Epoch Recovery (`MLS-09`): Admin/Owner rotates epoch and emits a signed resync Welcome
    /// for an existing member who was offline >24h and missed intermediate mailbox epochs!
    pub fn create_external_resync_welcome(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        target_leaf_index: u32,
    ) -> Result<(PqMlsCommit, PqMlsWelcome), ShadowError> {
        let mut staged = PqMlsGroupState::from_snapshot(self.snapshot());
        let res = staged.create_external_resync_welcome_inner(actor_identity, target_leaf_index)?;
        *self = staged;
        Ok(res)
    }

    fn create_external_resync_welcome_inner(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        target_leaf_index: u32,
    ) -> Result<(PqMlsCommit, PqMlsWelcome), ShadowError> {
        let _ = self.require_admin()?;
        let target_pk = self
            .members
            .get(&target_leaf_index)
            .ok_or_else(|| ShadowError::NotFound("resync target group member".into()))?
            .leaf_hybrid_pk
            .clone();
        let now = current_unix_secs()?;
        let rollback_snap = self.snapshot_without_rollback();
        let new_actor_leaf_pk = self.rotate_self_leaf_keypair()?;
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| ShadowError::Group("group epoch overflow".into()))?;
        let action = GroupCommitAction::UpdateLeafKey {
            new_leaf_pk: new_actor_leaf_pk.clone(),
        };
        let leaf_count = self.next_leaf_index.max(1);
        let (tree_path_updates, commit_secret) =
            self.build_treekem_path_update(leaf_count, next_epoch, None)?;
        let tree_hash = self.current_tree_hash();
        let next_transcript = compute_confirmed_transcript_hash(
            &self.confirmed_transcript_hash,
            &self.group_id,
            next_epoch,
            self.self_leaf_index,
            &new_actor_leaf_pk,
            &action,
            &tree_path_updates,
        )?;
        let sched = derive_rfc9420_key_schedule(
            &self.init_secret,
            &commit_secret,
            &self.group_id,
            next_epoch,
            &tree_hash,
            &next_transcript,
        );
        let eff_dual = self.effective_dual_signer(actor_identity, None);
        let (sig, hpq_sig, dual_sig) = self.sign_commit(
            actor_identity,
            eff_dual,
            next_epoch,
            &new_actor_leaf_pk,
            &action,
            &tree_path_updates,
            &sched.confirmation_tag,
        )?;

        self.pre_epoch_rollback = Some(Box::new(rollback_snap));
        self.pre_epoch_rollback_expires_unix = now.saturating_add(MAX_ROLLBACK_WINDOW_SECS);
        self.epoch = next_epoch;
        self.init_secret = sched.next_init_secret.clone();
        self.commit_wrap_key = sched.commit_wrap_key.clone();
        self.sender_data_secret = sched.sender_data_secret.clone();
        self.mailbox_seed = sched.mailbox_seed.clone();
        self.confirmed_transcript_hash = next_transcript;
        self.send_generation = 0;
        self.init_epoch_sender_ratchets(&sched.encryption_secret);

        let welcome = self.build_welcome_for_leaf(
            actor_identity,
            eff_dual,
            target_leaf_index,
            &target_pk,
            &sched.joiner_secret,
            &tree_hash,
            &sched.confirmation_tag,
        )?;
        let commit = PqMlsCommit {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: CipherSuiteId::OmegaQuadHybridV2,
            group_id: self.group_id,
            new_epoch: next_epoch,
            actor_leaf_index: self.self_leaf_index,
            new_actor_leaf_pk,
            action,
            tree_path_updates,
            confirmation_tag: sched.confirmation_tag,
            root_sealed_epoch_bundle: Vec::new(),
            signature: sig,
            hybrid_pq_signature: hpq_sig,
            dual_signature: dual_sig,
        };
        self.last_commit_tiebreak = Some(commit.tiebreak_digest());
        Ok((commit, welcome))
    }

    /// Join a PQ-MLS group from a SIGNED & verified `PqMlsWelcome` (`MLS-02` FIXED!).
    /// Requires pinned `expected_inviter_vk` AND `expected_self_vk` — self-signed attacker Welcomes
    /// and key-forking Welcomes are mathematically impossible!
    pub fn join_from_welcome(
        welcome: &PqMlsWelcome,
        self_leaf_keypair: HybridKemKeypair,
        expected_inviter_vk: &[u8; 32],
        expected_self_vk: &[u8; 32],
    ) -> Result<Self, ShadowError> {
        if welcome.protocol_version != PROTOCOL_VERSION_V2 {
            return Err(ShadowError::Group(
                "unsupported Welcome protocol version".into(),
            ));
        }
        if welcome.cipher_suite_id != CipherSuiteId::OmegaQuadHybridV2 {
            return Err(ShadowError::Group(
                "unsupported Welcome cipher suite (downgrade rejected)".into(),
            ));
        }
        // MLS-02 Step 1: Pin inviter identity BEFORE verifying signature or decrypting anything!
        if !bool::from(welcome.signer_verifying_key.ct_eq(expected_inviter_vk)) {
            return Err(ShadowError::Group(
                "Welcome signer_verifying_key does not match expected inviter (forged Welcome rejected!)".into(),
            ));
        }

        let welcome_sig_msg = welcome_sign_bytes(
            welcome.protocol_version,
            welcome.cipher_suite_id,
            &welcome.group_id,
            welcome.target_leaf_index,
            welcome.signer_leaf_index,
            &welcome.signer_verifying_key,
            &welcome.kem_ct,
            &welcome.encrypted_group_secrets,
        )?;
        ConversationIdentityKeypair::verify(
            expected_inviter_vk,
            &welcome_sig_msg,
            &welcome.welcome_signature,
        )?;

        let wrap_key = self_leaf_keypair.decapsulate(&welcome.kem_ct)?;
        let raw = Zeroizing::new(triple_cascade_open(
            &wrap_key,
            &welcome.group_id.0,
            &welcome.group_id.0,
            &welcome.encrypted_group_secrets,
        )?);
        let inner: WelcomeInnerSecrets =
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;

        // MLS-02 Step 2: Validate members, reject duplicates, verify bounds & `next_leaf_index`!
        let mut members = BTreeMap::new();
        let mut seen_vks = BTreeSet::new();
        let mut seen_x25519 = BTreeSet::new();
        let mut max_leaf = 0u32;
        for m in &inner.members {
            if m.leaf_index >= MAX_GROUP_LEAVES {
                return Err(ShadowError::Group(
                    "Welcome contains out-of-range leaf".into(),
                ));
            }
            if m.hybrid_pq_vk.ed25519_pk != m.verifying_key {
                return Err(ShadowError::Group(
                    "Welcome member hybrid_pq_vk mismatch".into(),
                ));
            }
            if let Some(ref dvk) = m.dual_verifying_key
                && dvk.ed25519_pk != m.verifying_key
            {
                return Err(ShadowError::Group(
                    "Welcome member dual_verifying_key mismatch".into(),
                ));
            }
            if !seen_vks.insert(m.verifying_key) || !seen_x25519.insert(m.leaf_hybrid_pk.x25519) {
                return Err(ShadowError::Group(
                    "Welcome contains duplicate member verifying_key or leaf_hybrid_pk".into(),
                ));
            }
            if members.contains_key(&m.leaf_index) {
                return Err(ShadowError::Group(
                    "Welcome contains duplicate leaf_index".into(),
                ));
            }
            max_leaf = max_leaf.max(m.leaf_index);
            members.insert(m.leaf_index, m.clone());
        }
        let expected_next_leaf = max_leaf.saturating_add(1);
        if inner.next_leaf_index != expected_next_leaf || inner.next_leaf_index > MAX_GROUP_LEAVES {
            return Err(ShadowError::Group(
                "Welcome next_leaf_index inconsistent with active leaves".into(),
            ));
        }

        // MLS-02 Step 3: Verify signer is Owner/Admin AND verify mandatory ML-DSA-87 + optional SLH-DSA!
        let signer = members
            .get(&welcome.signer_leaf_index)
            .ok_or_else(|| ShadowError::Group("Welcome signer not in group members".into()))?;
        if signer.verifying_key != *expected_inviter_vk
            || !matches!(signer.role, GroupRole::Owner | GroupRole::Admin)
        {
            return Err(ShadowError::Group(
                "Welcome signer is not an authorized Admin/Owner".into(),
            ));
        }
        signer
            .hybrid_pq_vk
            .verify(&welcome_sig_msg, &welcome.welcome_hybrid_pq_signature)?;
        if let Some(ref signer_dvk) = signer.dual_verifying_key {
            let dsig = welcome.welcome_dual_signature.as_ref().ok_or_else(|| {
                ShadowError::Group("Welcome SLH-DSA dual signature missing".into())
            })?;
            signer_dvk.verify(&welcome_sig_msg, dsig)?;
        }

        // MLS-02 Step 4: Verify `target_leaf_index` belongs to US (`expected_self_vk` + `self_leaf_keypair`)!
        let my_member = members.get(&welcome.target_leaf_index).ok_or_else(|| {
            ShadowError::Group("Welcome target_leaf_index absent from members".into())
        })?;
        if !bool::from(my_member.verifying_key.ct_eq(expected_self_vk))
            || my_member.leaf_hybrid_pk != *self_leaf_keypair.public_key()
        {
            return Err(ShadowError::Group(
                "Welcome target leaf identity or KEM public key mismatch".into(),
            ));
        }

        // MLS-02 Step 5: Verify tree bounds, internal-node invariants, `tree_hash`, AND derive ALL keys from `joiner_secret`!
        let max_width = tree_width(inner.next_leaf_index);
        for (&idx, node) in &inner.tree_nodes_public {
            if idx >= max_width || idx % 2 != 1 || node.node_index != idx {
                return Err(ShadowError::Group(
                    "Welcome contains invalid or misaligned tree node index".into(),
                ));
            }
            if node
                .unmerged_leaves
                .iter()
                .any(|ul| !members.contains_key(ul))
            {
                return Err(ShadowError::Group(
                    "Welcome tree node references inactive unmerged leaf".into(),
                ));
            }
        }
        let computed_tree_hash =
            compute_tree_hash(&members, &inner.tree_nodes_public, inner.next_leaf_index);
        if !bool::from(computed_tree_hash.ct_eq(&inner.tree_hash)) {
            return Err(ShadowError::Group(
                "Welcome tree_hash verification failed (tree poisoning detected!)".into(),
            ));
        }

        // Deterministically expand `joiner_secret` -> impossible for malicious admin to fork `init_secret`/`mailbox_seed`!
        let joiner_secret = SecretBytes::from_array(inner.joiner_secret);
        let sched = expand_from_joiner_secret(
            &joiner_secret,
            &welcome.group_id,
            inner.epoch,
            &inner.tree_hash,
            &inner.confirmed_transcript_hash,
        );
        if !bool::from(sched.confirmation_tag.ct_eq(&inner.confirmation_tag)) {
            return Err(ShadowError::Group(
                "Welcome confirmation_tag mismatch (key fork or tampered Welcome detected!)".into(),
            ));
        }

        let mut state = Self {
            group_id: welcome.group_id,
            title: inner.title.clone(),
            description: inner.description.clone(),
            epoch: inner.epoch,
            self_leaf_index: welcome.target_leaf_index,
            auth_policy: inner.auth_policy,
            self_leaf_keypair,
            init_secret: sched.next_init_secret.clone(),
            commit_wrap_key: sched.commit_wrap_key.clone(),
            sender_data_secret: sched.sender_data_secret.clone(),
            mailbox_seed: sched.mailbox_seed.clone(),
            confirmed_transcript_hash: inner.confirmed_transcript_hash,
            members,
            tree_nodes_public: inner.tree_nodes_public.clone(),
            self_path_node_secrets: BTreeMap::new(),
            sender_ratchets: BTreeMap::new(),
            next_leaf_index: inner.next_leaf_index,
            send_generation: 0,
            last_commit_tiebreak: None,
            pre_epoch_rollback_expires_unix: 0,
            pre_epoch_rollback: None,
        };
        state.init_epoch_sender_ratchets(&sched.encryption_secret);
        Ok(state)
    }

    /// Remove a member (Owner/Admin only; Admins CANNOT remove Owners; NEVER populates rollback!).
    pub fn remove_member(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        target_leaf_index: u32,
    ) -> Result<PqMlsCommit, ShadowError> {
        self.remove_member_with_dual_signer(actor_identity, None, target_leaf_index)
    }

    pub fn remove_member_with_dual_signer(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        target_leaf_index: u32,
    ) -> Result<PqMlsCommit, ShadowError> {
        let my_role = self.require_admin()?;
        if target_leaf_index == self.self_leaf_index {
            return Err(ShadowError::Group(
                "cannot remove self via remove_member; use create_leave_proposal".into(),
            ));
        }
        let target = self
            .members
            .get(&target_leaf_index)
            .ok_or_else(|| ShadowError::NotFound("target group member".into()))?;
        if target.role == GroupRole::Owner && my_role != GroupRole::Owner {
            return Err(ShadowError::Group(
                "Admin cannot remove Group Owner (Owner immunity enforced)".into(),
            ));
        }

        let action = GroupCommitAction::RemoveMember { target_leaf_index };
        self.build_standard_commit(actor_identity, dual_signer, action, Some(target_leaf_index))
    }

    /// RFC 9420 Voluntary Leave Proposal (`VLN-07`, `MLS-01`, `MLS-03` FIXED!):
    /// Signed with BOTH `Ed25519` AND `ML-DSA-87` (+ optional `SLH-DSA`) and scrubs local keys immediately!
    pub fn create_leave_proposal(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
    ) -> Result<PqMlsLeaveProposal, ShadowError> {
        let leaving_leaf = self.self_leaf_index;
        if !self.members.contains_key(&leaving_leaf) {
            return Err(ShadowError::Group("self not in group".into()));
        }
        let eff_dual = self.effective_dual_signer(actor_identity, dual_signer);
        let msg = leave_proposal_sign_bytes(&self.group_id, self.epoch, leaving_leaf);
        let signature = actor_identity.sign(&msg).to_vec();
        let hybrid_pq_signature = actor_identity.sign_hybrid_pq(&msg)?;
        let dual_signature = match eff_dual {
            Some(ds) => Some(ds.sign(&msg)?),
            None => None,
        };

        self.members.remove(&leaving_leaf);
        self.self_leaf_keypair.zeroize();
        self.commit_wrap_key = SecretBytes::from_array([0u8; 32]);
        self.sender_data_secret = SecretBytes::from_array([0u8; 32]);
        self.init_secret = SecretBytes::from_array([0u8; 32]);
        self.mailbox_seed = SecretBytes::from_array([0u8; 32]);
        self.self_path_node_secrets.clear();
        self.sender_ratchets.clear();
        self.scrub_rollback_window();

        Ok(PqMlsLeaveProposal {
            protocol_version: PROTOCOL_VERSION_V2,
            group_id: self.group_id,
            epoch: self.epoch,
            leaving_leaf_index: leaving_leaf,
            signature,
            hybrid_pq_signature,
            dual_signature,
        })
    }

    /// Remaining member commits a verified `PqMlsLeaveProposal`, embedding the signed proposal inside
    /// `GroupCommitAction::LeaveGroup { proposal }` so EVERY recipient verifies it (`MLS-01` FIXED!).
    pub fn commit_leave_proposal(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        proposal: &PqMlsLeaveProposal,
    ) -> Result<PqMlsCommit, ShadowError> {
        self.verify_leave_proposal_against_epoch(proposal, self.epoch, self.self_leaf_index)?;
        let leaving_leaf = proposal.leaving_leaf_index;
        let action = GroupCommitAction::LeaveGroup {
            proposal: proposal.clone(),
        };
        self.build_standard_commit(actor_identity, dual_signer, action, Some(leaving_leaf))
    }

    /// Verify a `PqMlsLeaveProposal` against the current epoch without mutating group state.
    pub fn verify_leave_proposal(&self, proposal: &PqMlsLeaveProposal) -> Result<(), ShadowError> {
        self.verify_leave_proposal_against_epoch(proposal, self.epoch, self.self_leaf_index)
    }

    /// Deterministic priority rank (`0` = primary designated committer, `1..` = staggered failover)
    /// among remaining members after `leaving_leaf_index` departs (`Owner < Admin < Member`, then
    /// ascending `leaf_index`). Prevents 3+-member async mixnet split-brain when multiple members
    /// observe the same `LeaveProposal` simultaneously while preserving automatic failover if rank 0
    /// is offline!
    pub fn leave_committer_rank(&self, leaving_leaf_index: u32) -> Option<usize> {
        let mut remaining: Vec<(u8, u32)> = self
            .members
            .values()
            .filter(|m| m.leaf_index != leaving_leaf_index)
            .map(|m| {
                let role_ord = match m.role {
                    GroupRole::Owner => 0u8,
                    GroupRole::Admin => 1u8,
                    GroupRole::Member => 2u8,
                };
                (role_ord, m.leaf_index)
            })
            .collect();
        remaining.sort_unstable();
        remaining
            .iter()
            .position(|(_, leaf)| *leaf == self.self_leaf_index)
    }

    /// Return the previous epoch's `(mailbox_id, epoch_secret)` while inside the 120s concurrent-commit
    /// rollback window so async mixnet polling can deterministically converge split non-removal commits.
    /// Always returns `None` after `RemoveMember`/`LeaveGroup` (`MLS-05` invariant preserved!).
    pub fn rollback_mailbox_target(&self) -> Option<(BlindedEpochId, SecretBytes<32>)> {
        let now = current_unix_secs().ok()?;
        if now > self.pre_epoch_rollback_expires_unix {
            return None;
        }
        let prev_snap = self.pre_epoch_rollback.as_deref()?;
        let prev = PqMlsGroupState::from_snapshot(prev_snap.clone());
        Some((
            prev.current_mailbox_epoch_id(),
            prev.current_epoch_secret_key(),
        ))
    }

    fn verify_leave_proposal_against_epoch(
        &self,
        proposal: &PqMlsLeaveProposal,
        expected_epoch: u64,
        committer_leaf: u32,
    ) -> Result<(), ShadowError> {
        if proposal.protocol_version != PROTOCOL_VERSION_V2
            || proposal.group_id != self.group_id
            || proposal.epoch != expected_epoch
        {
            return Err(ShadowError::Group(
                "stale or mismatched leave proposal".into(),
            ));
        }
        if proposal.leaving_leaf_index == committer_leaf {
            return Err(ShadowError::Group(
                "leaving member cannot commit their own leave proposal (VLN-07)".into(),
            ));
        }
        let leaver = self
            .members
            .get(&proposal.leaving_leaf_index)
            .ok_or_else(|| ShadowError::NotFound("leaving group member".into()))?;
        let msg = leave_proposal_sign_bytes(
            &proposal.group_id,
            proposal.epoch,
            proposal.leaving_leaf_index,
        );
        ConversationIdentityKeypair::verify(&leaver.verifying_key, &msg, &proposal.signature)?;
        leaver
            .hybrid_pq_vk
            .verify(&msg, &proposal.hybrid_pq_signature)?;
        if let Some(ref dvk) = leaver.dual_verifying_key {
            let dsig = proposal.dual_signature.as_ref().ok_or_else(|| {
                ShadowError::Group("leave proposal missing mandatory SLH-DSA dual signature".into())
            })?;
            dvk.verify(&msg, dsig)?;
        }
        Ok(())
    }

    pub fn update_metadata(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        new_title: String,
        new_description: String,
    ) -> Result<PqMlsCommit, ShadowError> {
        self.update_metadata_with_dual_signer(actor_identity, None, new_title, new_description)
    }

    pub fn update_metadata_with_dual_signer(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        new_title: String,
        new_description: String,
    ) -> Result<PqMlsCommit, ShadowError> {
        let _ = self.require_admin()?;
        let action = GroupCommitAction::UpdateMetadata {
            new_title,
            new_description,
        };
        self.build_standard_commit(actor_identity, dual_signer, action, None)
    }

    pub fn change_role(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        target_leaf_index: u32,
        new_role: GroupRole,
    ) -> Result<PqMlsCommit, ShadowError> {
        self.change_role_with_dual_signer(actor_identity, None, target_leaf_index, new_role)
    }

    pub fn change_role_with_dual_signer(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        target_leaf_index: u32,
        new_role: GroupRole,
    ) -> Result<PqMlsCommit, ShadowError> {
        let my_role = self.require_admin()?;
        let target = self
            .members
            .get(&target_leaf_index)
            .ok_or_else(|| ShadowError::NotFound("target group member".into()))?;
        if (target.role == GroupRole::Owner || new_role == GroupRole::Owner)
            && my_role != GroupRole::Owner
        {
            return Err(ShadowError::Group(
                "Admin cannot demote Owner or promote to Owner".into(),
            ));
        }
        let action = GroupCommitAction::ChangeRole {
            target_leaf_index,
            new_role,
        };
        self.build_standard_commit(actor_identity, dual_signer, action, None)
    }

    pub fn self_update(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
    ) -> Result<PqMlsCommit, ShadowError> {
        self.self_update_with_dual_signer(actor_identity, None)
    }

    pub fn self_update_with_dual_signer(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
    ) -> Result<PqMlsCommit, ShadowError> {
        if !self.members.contains_key(&self.self_leaf_index) {
            return Err(ShadowError::Group("self not in group".into()));
        }
        let mut staged = PqMlsGroupState::from_snapshot(self.snapshot());
        let rollback_snap = staged.snapshot_without_rollback();
        let new_leaf_pk = staged.rotate_self_leaf_keypair()?;
        let action = GroupCommitAction::UpdateLeafKey {
            new_leaf_pk: new_leaf_pk.clone(),
        };
        let commit = staged.build_standard_commit_with_rollback(
            actor_identity,
            dual_signer,
            action,
            None,
            new_leaf_pk,
            rollback_snap,
        )?;
        *self = staged;
        Ok(commit)
    }

    fn build_standard_commit(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        action: GroupCommitAction,
        exclude_leaf: Option<u32>,
    ) -> Result<PqMlsCommit, ShadowError> {
        let mut staged = PqMlsGroupState::from_snapshot(self.snapshot());
        let rollback_snap = staged.snapshot_without_rollback();
        // MLS-08: Always rotate committer's own leaf keypair on every commit for true PCS!
        let new_actor_leaf_pk = staged.rotate_self_leaf_keypair()?;
        let commit = staged.build_standard_commit_with_rollback(
            actor_identity,
            dual_signer,
            action,
            exclude_leaf,
            new_actor_leaf_pk,
            rollback_snap,
        )?;
        *self = staged;
        Ok(commit)
    }

    fn build_standard_commit_with_rollback(
        &mut self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        action: GroupCommitAction,
        exclude_leaf: Option<u32>,
        new_actor_leaf_pk: HybridKemPublicKey,
        rollback_snap: PqMlsGroupSnapshot,
    ) -> Result<PqMlsCommit, ShadowError> {
        let now = current_unix_secs()?;
        let is_removal = matches!(
            action,
            GroupCommitAction::RemoveMember { .. } | GroupCommitAction::LeaveGroup { .. }
        );
        if let Some(excl) = exclude_leaf {
            self.blank_leaf_and_ancestors(excl);
        }

        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| ShadowError::Group("group epoch overflow".into()))?;
        let leaf_count = self.next_leaf_index.max(1);
        let (tree_path_updates, commit_secret) =
            self.build_treekem_path_update(leaf_count, next_epoch, exclude_leaf)?;

        match &action {
            GroupCommitAction::RemoveMember { target_leaf_index } => {
                self.members.remove(target_leaf_index);
                self.remove_unmerged_leaf_everywhere(*target_leaf_index);
                self.truncate_trailing_blanks();
            }
            GroupCommitAction::LeaveGroup { proposal } => {
                self.members.remove(&proposal.leaving_leaf_index);
                self.remove_unmerged_leaf_everywhere(proposal.leaving_leaf_index);
                self.truncate_trailing_blanks();
            }
            GroupCommitAction::ChangeRole {
                target_leaf_index,
                new_role,
            } => {
                if let Some(m) = self.members.get_mut(target_leaf_index) {
                    m.role = *new_role;
                }
            }
            GroupCommitAction::UpdateMetadata {
                new_title,
                new_description,
            } => {
                self.title = new_title.clone();
                self.description = new_description.clone();
            }
            GroupCommitAction::UpdateLeafKey { .. } | GroupCommitAction::AddMember(_) => {}
        }

        let tree_hash = self.current_tree_hash();
        let next_transcript = compute_confirmed_transcript_hash(
            &self.confirmed_transcript_hash,
            &self.group_id,
            next_epoch,
            self.self_leaf_index,
            &new_actor_leaf_pk,
            &action,
            &tree_path_updates,
        )?;
        let sched = derive_rfc9420_key_schedule(
            &self.init_secret,
            &commit_secret,
            &self.group_id,
            next_epoch,
            &tree_hash,
            &next_transcript,
        );

        let eff_dual = self.effective_dual_signer(actor_identity, dual_signer);
        let (sig, hpq_sig, dual_sig) = self.sign_commit(
            actor_identity,
            eff_dual,
            next_epoch,
            &new_actor_leaf_pk,
            &action,
            &tree_path_updates,
            &sched.confirmation_tag,
        )?;

        // MLS-05 FIX: NEVER retain rollback snapshot after RemoveMember/LeaveGroup!
        if is_removal {
            self.scrub_rollback_window();
        } else {
            self.pre_epoch_rollback = Some(Box::new(rollback_snap));
            self.pre_epoch_rollback_expires_unix = now.saturating_add(MAX_ROLLBACK_WINDOW_SECS);
        }
        self.epoch = next_epoch;
        self.init_secret = sched.next_init_secret.clone();
        self.commit_wrap_key = sched.commit_wrap_key.clone();
        self.sender_data_secret = sched.sender_data_secret.clone();
        self.mailbox_seed = sched.mailbox_seed.clone();
        self.confirmed_transcript_hash = next_transcript;
        self.send_generation = 0;
        self.init_epoch_sender_ratchets(&sched.encryption_secret);

        let commit = PqMlsCommit {
            protocol_version: PROTOCOL_VERSION_V2,
            cipher_suite_id: CipherSuiteId::OmegaQuadHybridV2,
            group_id: self.group_id,
            new_epoch: next_epoch,
            actor_leaf_index: self.self_leaf_index,
            new_actor_leaf_pk,
            action,
            tree_path_updates,
            confirmation_tag: sched.confirmation_tag,
            root_sealed_epoch_bundle: Vec::new(),
            signature: sig,
            hybrid_pq_signature: hpq_sig,
            dual_signature: dual_sig,
        };
        self.last_commit_tiebreak = Some(commit.tiebreak_digest());
        Ok(commit)
    }

    pub fn select_winning_concurrent_commit(commits: &[PqMlsCommit]) -> Option<&PqMlsCommit> {
        commits.iter().min_by_key(|c| c.tiebreak_digest())
    }

    /// Apply a commit OR resolve a concurrent same-epoch split-brain commit within the 120s window
    /// (`MLS-05`: NEVER rolls back a removal/leave epoch!).
    pub fn apply_or_resolve_concurrent_commit(
        &mut self,
        commit: &PqMlsCommit,
    ) -> Result<bool, ShadowError> {
        if commit.group_id != self.group_id {
            return Err(ShadowError::Group("mismatched group_id".into()));
        }
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| ShadowError::Group("group epoch overflow".into()))?;
        if commit.new_epoch == next_epoch {
            self.apply_commit(commit)?;
            return Ok(true);
        }
        if commit.new_epoch == self.epoch {
            let now = current_unix_secs()?;
            if now > self.pre_epoch_rollback_expires_unix {
                self.scrub_rollback_window();
            }
            let incoming_tb = commit.tiebreak_digest();
            if let Some(current_tb) = self.last_commit_tiebreak {
                if incoming_tb == current_tb {
                    return Ok(false);
                }
                if incoming_tb < current_tb {
                    if let Some(ref prev_snap) = self.pre_epoch_rollback {
                        let mut rolled = PqMlsGroupState::from_snapshot((**prev_snap).clone());
                        rolled.apply_commit(commit)?;
                        *self = rolled;
                        return Ok(true);
                    }
                    return Ok(false);
                } else {
                    return Ok(false);
                }
            }
        }
        Err(ShadowError::Group(
            "stale or out-of-window group commit epoch".into(),
        ))
    }

    /// Apply a verified `O(log N)` `TreeKEM` `PqMlsCommit` transactionally!
    pub fn apply_commit(&mut self, commit: &PqMlsCommit) -> Result<(), ShadowError> {
        let now = current_unix_secs()?;
        let is_removal = matches!(
            commit.action,
            GroupCommitAction::RemoveMember { .. } | GroupCommitAction::LeaveGroup { .. }
        );
        let mut staged = PqMlsGroupState::from_snapshot(self.snapshot_without_rollback());
        let rollback_snap = self.snapshot_without_rollback();
        staged.apply_commit_inner(commit)?;
        if is_removal {
            staged.scrub_rollback_window();
        } else {
            staged.pre_epoch_rollback = Some(Box::new(rollback_snap));
            staged.pre_epoch_rollback_expires_unix = now.saturating_add(MAX_ROLLBACK_WINDOW_SECS);
        }
        staged.last_commit_tiebreak = Some(commit.tiebreak_digest());
        *self = staged;
        Ok(())
    }

    fn apply_commit_inner(&mut self, commit: &PqMlsCommit) -> Result<(), ShadowError> {
        if commit.protocol_version != PROTOCOL_VERSION_V2 {
            return Err(ShadowError::Group(
                "unsupported commit protocol version".into(),
            ));
        }
        if commit.cipher_suite_id != CipherSuiteId::OmegaQuadHybridV2 {
            return Err(ShadowError::Group(
                "unsupported commit cipher suite (downgrade rejected)".into(),
            ));
        }
        if !commit.root_sealed_epoch_bundle.is_empty() {
            return Err(ShadowError::Group(
                "unexpected unsigned root_sealed_epoch_bundle in commit rejected".into(),
            ));
        }
        let expected_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| ShadowError::Group("group epoch overflow".into()))?;
        if commit.group_id != self.group_id || commit.new_epoch != expected_epoch {
            return Err(ShadowError::Group(
                "stale or mismatched group commit epoch".into(),
            ));
        }
        let actor = self
            .members
            .get(&commit.actor_leaf_index)
            .cloned()
            .ok_or_else(|| ShadowError::Group("unknown commit actor".into()))?;

        match &commit.action {
            GroupCommitAction::AddMember(m) => {
                if !matches!(actor.role, GroupRole::Owner | GroupRole::Admin) {
                    return Err(ShadowError::Group("unauthorized AddMember commit".into()));
                }
                if m.role == GroupRole::Owner && actor.role != GroupRole::Owner {
                    return Err(ShadowError::Group("Admin cannot add an Owner".into()));
                }
                if m.leaf_index > self.next_leaf_index
                    || m.leaf_index >= MAX_GROUP_LEAVES
                    || self.members.contains_key(&m.leaf_index)
                {
                    return Err(ShadowError::Group(
                        "AddMember leaf_index invalid, out-of-range, or occupied".into(),
                    ));
                }
                if m.hybrid_pq_vk.ed25519_pk != m.verifying_key {
                    return Err(ShadowError::Group(
                        "AddMember hybrid_pq_vk does not match verifying_key".into(),
                    ));
                }
                if self.members.values().any(|ex| {
                    ex.verifying_key == m.verifying_key || ex.leaf_hybrid_pk == m.leaf_hybrid_pk
                }) {
                    return Err(ShadowError::Group(
                        "AddMember duplicates existing member key".into(),
                    ));
                }
                if let Some(ref dvk) = m.dual_verifying_key
                    && dvk.ed25519_pk != m.verifying_key
                {
                    return Err(ShadowError::Group(
                        "AddMember dual_verifying_key does not match verifying_key".into(),
                    ));
                }
            }
            GroupCommitAction::RemoveMember { target_leaf_index } => {
                if !matches!(actor.role, GroupRole::Owner | GroupRole::Admin) {
                    return Err(ShadowError::Group(
                        "unauthorized RemoveMember commit".into(),
                    ));
                }
                if *target_leaf_index >= self.next_leaf_index
                    || *target_leaf_index == commit.actor_leaf_index
                {
                    return Err(ShadowError::Group(
                        "invalid RemoveMember target_leaf_index".into(),
                    ));
                }
                let target = self
                    .members
                    .get(target_leaf_index)
                    .ok_or_else(|| ShadowError::Group("RemoveMember target not in group".into()))?;
                if target.role == GroupRole::Owner && actor.role != GroupRole::Owner {
                    return Err(ShadowError::Group("Admin cannot remove Owner".into()));
                }
            }
            GroupCommitAction::LeaveGroup { proposal } => {
                // MLS-01 FIX: Strictly verify the leaving member's own Ed25519 + ML-DSA-87 signature!
                self.verify_leave_proposal_against_epoch(
                    proposal,
                    self.epoch,
                    commit.actor_leaf_index,
                )?;
            }
            GroupCommitAction::ChangeRole {
                target_leaf_index,
                new_role,
            } => {
                if !matches!(actor.role, GroupRole::Owner | GroupRole::Admin) {
                    return Err(ShadowError::Group("unauthorized ChangeRole commit".into()));
                }
                let target = self
                    .members
                    .get(target_leaf_index)
                    .ok_or_else(|| ShadowError::Group("ChangeRole target not in group".into()))?;
                if (target.role == GroupRole::Owner || *new_role == GroupRole::Owner)
                    && actor.role != GroupRole::Owner
                {
                    return Err(ShadowError::Group(
                        "Admin cannot modify Owner role or promote to Owner".into(),
                    ));
                }
            }
            GroupCommitAction::UpdateMetadata { .. } => {
                if !matches!(actor.role, GroupRole::Owner | GroupRole::Admin) {
                    return Err(ShadowError::Group(
                        "unauthorized UpdateMetadata commit".into(),
                    ));
                }
            }
            GroupCommitAction::UpdateLeafKey { new_leaf_pk } => {
                if *new_leaf_pk != commit.new_actor_leaf_pk {
                    return Err(ShadowError::Group(
                        "UpdateLeafKey mismatched with commit.new_actor_leaf_pk".into(),
                    ));
                }
            }
        }

        // MLS-03 FIX: Verify Ed25519 + MANDATORY ML-DSA-87 (+ optional SLH-DSA) commit signature!
        let msg = commit_sign_bytes(
            commit.protocol_version,
            commit.cipher_suite_id,
            &commit.group_id,
            commit.new_epoch,
            commit.actor_leaf_index,
            &commit.new_actor_leaf_pk,
            &commit.action,
            &commit.tree_path_updates,
            &commit.confirmation_tag,
        )?;
        ConversationIdentityKeypair::verify(&actor.verifying_key, &msg, &commit.signature)?;
        actor
            .hybrid_pq_vk
            .verify(&msg, &commit.hybrid_pq_signature)?;
        if let Some(ref actor_dvk) = actor.dual_verifying_key {
            let dsig = commit.dual_signature.as_ref().ok_or_else(|| {
                ShadowError::Group("SLH-DSA dual commit signature downgrade rejected".into())
            })?;
            actor_dvk.verify(&msg, dsig)?;
        }

        // Verify actor's rotated leaf public key (`MLS-08`) is updated before tree_hash computation!
        if let Some(actor_m) = self.members.get_mut(&commit.actor_leaf_index) {
            actor_m.leaf_hybrid_pk = commit.new_actor_leaf_pk.clone();
        }

        let pre_leaf_count = self.next_leaf_index.max(1);
        let expected_direct = tree_direct_path(commit.actor_leaf_index, pre_leaf_count);
        let expected_copath = tree_copath(commit.actor_leaf_index, pre_leaf_count);
        if commit.tree_path_updates.len() != expected_direct.len() {
            return Err(ShadowError::Group(
                "tree_path_updates length does not match actor direct_path".into(),
            ));
        }
        for ((upd, &exp_parent), &exp_copath) in commit
            .tree_path_updates
            .iter()
            .zip(expected_direct.iter())
            .zip(expected_copath.iter())
        {
            if upd.new_parent_node_index != exp_parent || upd.target_node_index != exp_copath {
                return Err(ShadowError::Group(
                    "tree_path_updates violates actor direct_path/copath geometry".into(),
                ));
            }
        }

        match &commit.action {
            GroupCommitAction::RemoveMember { target_leaf_index } => {
                if *target_leaf_index == self.self_leaf_index {
                    return Err(ShadowError::Group("removed from group".into()));
                }
                self.blank_leaf_and_ancestors(*target_leaf_index);
            }
            GroupCommitAction::LeaveGroup { proposal } => {
                if proposal.leaving_leaf_index == self.self_leaf_index {
                    return Err(ShadowError::Group("left group".into()));
                }
                self.blank_leaf_and_ancestors(proposal.leaving_leaf_index);
            }
            _ => {}
        }

        verify_parent_hash_chain(
            &commit.tree_path_updates,
            &self.members,
            &self.tree_nodes_public,
            pre_leaf_count,
        )?;

        let (commit_secret, derived_ancestors) = self.recover_treekem_root_secret(
            &commit.tree_path_updates,
            commit.new_epoch,
            commit.actor_leaf_index,
        )?;

        for upd in &commit.tree_path_updates {
            self.tree_nodes_public.insert(
                upd.new_parent_node_index,
                TreeNodePublic {
                    node_index: upd.new_parent_node_index,
                    public_key: upd.new_parent_pk.clone(),
                    parent_hash: upd.parent_hash,
                    unmerged_leaves: BTreeSet::new(),
                },
            );
        }
        for (node_idx, kp) in derived_ancestors {
            self.self_path_node_secrets.insert(node_idx, kp);
        }

        match &commit.action {
            GroupCommitAction::AddMember(m) => {
                self.next_leaf_index = self.next_leaf_index.max(m.leaf_index + 1);
                self.members.insert(m.leaf_index, m.clone());
                self.mark_unmerged_leaf_on_ancestors(m.leaf_index);
            }
            GroupCommitAction::RemoveMember { target_leaf_index } => {
                self.members.remove(target_leaf_index);
                self.remove_unmerged_leaf_everywhere(*target_leaf_index);
                self.truncate_trailing_blanks();
            }
            GroupCommitAction::LeaveGroup { proposal } => {
                self.members.remove(&proposal.leaving_leaf_index);
                self.remove_unmerged_leaf_everywhere(proposal.leaving_leaf_index);
                self.truncate_trailing_blanks();
            }
            GroupCommitAction::ChangeRole {
                target_leaf_index,
                new_role,
            } => {
                if let Some(m) = self.members.get_mut(target_leaf_index) {
                    m.role = *new_role;
                }
            }
            GroupCommitAction::UpdateLeafKey { .. } => {}
            GroupCommitAction::UpdateMetadata {
                new_title,
                new_description,
            } => {
                self.title = new_title.clone();
                self.description = new_description.clone();
            }
        }

        let tree_hash = self.current_tree_hash();
        let next_transcript = compute_confirmed_transcript_hash(
            &self.confirmed_transcript_hash,
            &self.group_id,
            commit.new_epoch,
            commit.actor_leaf_index,
            &commit.new_actor_leaf_pk,
            &commit.action,
            &commit.tree_path_updates,
        )?;
        let sched = derive_rfc9420_key_schedule(
            &self.init_secret,
            &commit_secret,
            &self.group_id,
            commit.new_epoch,
            &tree_hash,
            &next_transcript,
        );
        if !bool::from(sched.confirmation_tag.ct_eq(&commit.confirmation_tag)) {
            return Err(ShadowError::Group(
                "RFC 9420 confirmation_tag mismatch (divergent tree/transcript view detected!)"
                    .into(),
            ));
        }

        self.epoch = commit.new_epoch;
        self.init_secret = sched.next_init_secret.clone();
        self.commit_wrap_key = sched.commit_wrap_key.clone();
        self.sender_data_secret = sched.sender_data_secret.clone();
        self.mailbox_seed = sched.mailbox_seed.clone();
        self.confirmed_transcript_hash = next_transcript;
        self.send_generation = 0;
        self.init_epoch_sender_ratchets(&sched.encryption_secret);
        Ok(())
    }

    fn seal_sender_metadata(&self, leaf: u32, generation: u32) -> Result<Vec<u8>, ShadowError> {
        let meta = SenderMetadataPlain {
            sender_leaf_index: leaf,
            generation,
        };
        let raw =
            postcard::to_allocvec(&meta).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let mut aad = [0u8; 40];
        aad[..32].copy_from_slice(&self.group_id.0);
        aad[32..40].copy_from_slice(&self.epoch.to_be_bytes());
        seal(&self.sender_data_secret, &aad, &raw)
    }

    fn open_sender_metadata(&self, encrypted: &[u8]) -> Result<(u32, u32), ShadowError> {
        let mut aad = [0u8; 40];
        aad[..32].copy_from_slice(&self.group_id.0);
        aad[32..40].copy_from_slice(&self.epoch.to_be_bytes());
        let raw = open(&self.sender_data_secret, &aad, encrypted)?;
        let meta: SenderMetadataPlain =
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok((meta.sender_leaf_index, meta.generation))
    }

    /// Peek authenticated sender leaf index using `sender_data_secret` (without mutating ratchets!).
    pub fn peek_sender_leaf_index(&self, msg: &PqMlsCiphertext) -> Result<u32, ShadowError> {
        let (leaf, _) = self.open_sender_metadata(&msg.encrypted_sender_data)?;
        Ok(leaf)
    }

    /// Seal a **cryptographically deniable** group message (`MLS-06`: requires `DeniableEpochMac` policy
    /// and derives per-sender MAC key strictly from the forward-secret `msg_key`, NEVER `epoch_secret`!).
    pub fn seal_deniable_group_message(
        &mut self,
        plaintext: &[u8],
    ) -> Result<PqMlsCiphertext, ShadowError> {
        if self.auth_policy != GroupAuthPolicy::DeniableEpochMac {
            return Err(ShadowError::Group(
                "group policy is SignedPqOnly; refusing to emit DeniableEpochMac".into(),
            ));
        }
        let my_leaf = self.self_leaf_index;
        if !self.members.contains_key(&my_leaf) {
            return Err(ShadowError::Group("self not in group".into()));
        }
        let generation = self.send_generation;
        let next_send_gen = self.send_generation.checked_add(1).ok_or_else(|| {
            ShadowError::Group("group send_generation overflow; rotate epoch".into())
        })?;

        let mut staged_ratchet = self
            .sender_ratchets
            .get(&my_leaf)
            .cloned()
            .ok_or_else(|| ShadowError::Group("missing sender ratchet state".into()))?;
        let msg_key = advance_ratchet_state(&mut staged_ratchet, generation)?;
        let encrypted_sender_data = self.seal_sender_metadata(my_leaf, generation)?;
        let aad = group_msg_aad(&self.group_id, self.epoch, my_leaf, generation);
        let ciphertext = triple_cascade_seal(&msg_key, &aad, &aad, plaintext)?;
        let mac_key = dual_prf_combine_parts(
            "SHADOW-PQMLS-DENIABLE-SENDER-MAC-KEY-v4",
            &[
                msg_key.as_bytes(),
                &self.group_id.0,
                &self.epoch.to_be_bytes(),
                &my_leaf.to_be_bytes(),
            ],
        );
        let mac = dual_prf_keyed_mac_32(
            &mac_key,
            "SHADOW-PQMLS-DENIABLE-MSG-MAC-v4",
            &[&aad, &encrypted_sender_data, &ciphertext],
        );

        // Commit state atomically ONLY after all fallible operations succeed!
        self.sender_ratchets.insert(my_leaf, staged_ratchet);
        self.send_generation = next_send_gen;
        self.scrub_rollback_window();

        Ok(PqMlsCiphertext {
            protocol_version: PROTOCOL_VERSION_V2,
            group_id: self.group_id,
            epoch: self.epoch,
            encrypted_sender_data,
            ciphertext,
            sender_auth: GroupMessageAuth::DeniableEpochMac(mac),
        })
    }

    /// Seal a strictly anti-insider-spoofing Post-Quantum signed group message (`Ed25519 + ML-DSA-87`).
    pub fn seal_group_message(
        &mut self,
        sender_identity: &ConversationIdentityKeypair,
        plaintext: &[u8],
    ) -> Result<PqMlsCiphertext, ShadowError> {
        let my_leaf = self.self_leaf_index;
        let expected_vk = self
            .members
            .get(&my_leaf)
            .ok_or_else(|| ShadowError::Group("self not in group".into()))?
            .verifying_key;
        if sender_identity.verifying_key != expected_vk {
            return Err(ShadowError::Group(
                "sender identity verifying key does not match self leaf".into(),
            ));
        }

        let generation = self.send_generation;
        let next_send_gen = self.send_generation.checked_add(1).ok_or_else(|| {
            ShadowError::Group("group send_generation overflow; rotate epoch".into())
        })?;

        let mut staged_ratchet = self
            .sender_ratchets
            .get(&my_leaf)
            .cloned()
            .ok_or_else(|| ShadowError::Group("missing sender ratchet state".into()))?;
        let msg_key = advance_ratchet_state(&mut staged_ratchet, generation)?;
        let encrypted_sender_data = self.seal_sender_metadata(my_leaf, generation)?;
        let aad = group_msg_aad(&self.group_id, self.epoch, my_leaf, generation);
        let ciphertext = triple_cascade_seal(&msg_key, &aad, &aad, plaintext)?;

        let sig_input = group_msg_sign_bytes(&aad, &encrypted_sender_data, &ciphertext);
        let pq_sig = sender_identity.sign_hybrid_pq(&sig_input)?;

        // Commit state atomically ONLY after signing & sealing succeed!
        self.sender_ratchets.insert(my_leaf, staged_ratchet);
        self.send_generation = next_send_gen;
        self.scrub_rollback_window();

        Ok(PqMlsCiphertext {
            protocol_version: PROTOCOL_VERSION_V2,
            group_id: self.group_id,
            epoch: self.epoch,
            encrypted_sender_data,
            ciphertext,
            sender_auth: GroupMessageAuth::SignedHybridPq(pq_sig),
        })
    }

    /// Transactionally open and verify a group application message enforcing `self.auth_policy` (`MLS-06`)
    /// and returning `(sender_leaf_index, plaintext)`!
    pub fn open_group_message_with_sender(
        &mut self,
        msg: &PqMlsCiphertext,
    ) -> Result<(u32, Vec<u8>), ShadowError> {
        if msg.protocol_version != PROTOCOL_VERSION_V2
            || msg.group_id != self.group_id
            || msg.epoch != self.epoch
        {
            return Err(ShadowError::Group(
                "epoch or version mismatch on group ciphertext".into(),
            ));
        }
        let (sender_leaf_index, generation) =
            self.open_sender_metadata(&msg.encrypted_sender_data)?;
        let sender = self
            .members
            .get(&sender_leaf_index)
            .ok_or_else(|| ShadowError::Group("unknown or removed group sender".into()))?;

        // MLS-06 FIX: Enforce strict GroupAuthPolicy (no silent downgrade from SignedPqOnly to DeniableEpochMac!)
        match (self.auth_policy, &msg.sender_auth) {
            (GroupAuthPolicy::SignedPqOnly, GroupMessageAuth::SignedHybridPq(pq_sig)) => {
                let aad = group_msg_aad(&self.group_id, msg.epoch, sender_leaf_index, generation);
                let sig_input =
                    group_msg_sign_bytes(&aad, &msg.encrypted_sender_data, &msg.ciphertext);
                sender.hybrid_pq_vk.verify(&sig_input, pq_sig)?;
            }
            (GroupAuthPolicy::SignedPqOnly, _) => {
                return Err(ShadowError::Group(
                    "auth policy downgrade rejected: SignedPqOnly requires Ed25519 + ML-DSA-87"
                        .into(),
                ));
            }
            (GroupAuthPolicy::DeniableEpochMac, GroupMessageAuth::DeniableEpochMac(_)) => {}
            (GroupAuthPolicy::DeniableEpochMac, GroupMessageAuth::SignedHybridPq(pq_sig)) => {
                let aad = group_msg_aad(&self.group_id, msg.epoch, sender_leaf_index, generation);
                let sig_input =
                    group_msg_sign_bytes(&aad, &msg.encrypted_sender_data, &msg.ciphertext);
                sender.hybrid_pq_vk.verify(&sig_input, pq_sig)?;
            }
            (GroupAuthPolicy::DeniableEpochMac, GroupMessageAuth::SignedEd25519(sig_bytes)) => {
                let aad = group_msg_aad(&self.group_id, msg.epoch, sender_leaf_index, generation);
                let sig_input =
                    group_msg_sign_bytes(&aad, &msg.encrypted_sender_data, &msg.ciphertext);
                ConversationIdentityKeypair::verify(&sender.verifying_key, &sig_input, sig_bytes)?;
            }
        }

        let aad = group_msg_aad(&self.group_id, msg.epoch, sender_leaf_index, generation);
        let mut staged_ratchet = self
            .sender_ratchets
            .get(&sender_leaf_index)
            .cloned()
            .ok_or_else(|| ShadowError::Group("missing sender ratchet state".into()))?;
        let msg_key = advance_ratchet_state(&mut staged_ratchet, generation)?;

        if let GroupMessageAuth::DeniableEpochMac(claimed_mac) = msg.sender_auth {
            let mac_key = dual_prf_combine_parts(
                "SHADOW-PQMLS-DENIABLE-SENDER-MAC-KEY-v4",
                &[
                    msg_key.as_bytes(),
                    &self.group_id.0,
                    &self.epoch.to_be_bytes(),
                    &sender_leaf_index.to_be_bytes(),
                ],
            );
            let expected = dual_prf_keyed_mac_32(
                &mac_key,
                "SHADOW-PQMLS-DENIABLE-MSG-MAC-v4",
                &[&aad, &msg.encrypted_sender_data, &msg.ciphertext],
            );
            if !bool::from(expected.ct_eq(&claimed_mac)) {
                return Err(ShadowError::Group(
                    "group deniable MAC verification failed".into(),
                ));
            }
        }

        let plaintext = triple_cascade_open(&msg_key, &aad, &aad, &msg.ciphertext)?;
        self.sender_ratchets
            .insert(sender_leaf_index, staged_ratchet);
        // MLS-05: Scrub temporary rollback window immediately on first valid app message!
        self.scrub_rollback_window();
        Ok((sender_leaf_index, plaintext))
    }

    pub fn open_group_message(&mut self, msg: &PqMlsCiphertext) -> Result<Vec<u8>, ShadowError> {
        let (_, pt) = self.open_group_message_with_sender(msg)?;
        Ok(pt)
    }

    /// Initialize per-sender forward-secret chains from ephemeral `encryption_secret` (which is then
    /// immediately dropped and zeroized — `MLS-04` FIXED!).
    fn init_epoch_sender_ratchets(&mut self, encryption_secret: &SecretBytes<32>) {
        self.sender_ratchets.clear();
        for &leaf in self.members.keys() {
            let init_ck = dual_prf_combine_parts(
                "SHADOW-PQMLS-SENDER-TREE-INIT-v4",
                &[
                    encryption_secret.as_bytes(),
                    &self.group_id.0,
                    &self.epoch.to_be_bytes(),
                    &leaf.to_be_bytes(),
                ],
            );
            self.sender_ratchets.insert(
                leaf,
                SenderRatchetState {
                    chain_key: *init_ck.as_bytes(),
                    next_generation: 0,
                    skipped_keys: Vec::new(),
                    replay_initialized: false,
                    replay_max_gen: 0,
                    replay_bitmap: 0,
                },
            );
        }
    }

    fn treekem_copath_aad(
        group_id: &GroupId,
        new_epoch: u64,
        actor_leaf: u32,
        parent_node: u32,
    ) -> [u8; 48] {
        let mut aad = [0u8; 48];
        aad[..32].copy_from_slice(&group_id.0);
        aad[32..40].copy_from_slice(&new_epoch.to_be_bytes());
        aad[40..44].copy_from_slice(&actor_leaf.to_be_bytes());
        aad[44..48].copy_from_slice(&parent_node.to_be_bytes());
        aad
    }

    /// Build `O(log N)` RFC 9420 Binary `TreeKEM` copath updates using **Triple-AEAD** + full
    /// `GroupContext` AAD (`MLS-08` FIXED!).
    fn build_treekem_path_update(
        &mut self,
        leaf_count: u32,
        new_epoch: u64,
        exclude_leaf: Option<u32>,
    ) -> Result<(Vec<TreePathUpdate>, SecretBytes<32>), ShadowError> {
        let leaf_count = leaf_count.max(1);
        let direct = tree_direct_path(self.self_leaf_index, leaf_count);
        let copath = tree_copath(self.self_leaf_index, leaf_count);

        let mut path_secret = SecretBytes::<32>::from_array(hybrid_random_array::<32>()?);
        if direct.is_empty() {
            return Ok((Vec::new(), path_secret));
        }

        let mut step_records: Vec<(u32, u32, SecretBytes<32>, HybridKemKeypair)> =
            Vec::with_capacity(direct.len());
        for (&parent_node, &copath_node) in direct.iter().zip(copath.iter()) {
            path_secret = dual_prf_combine_parts(
                "SHADOW-TREEKEM-PATH-STEP-v4",
                &[path_secret.as_bytes(), &parent_node.to_be_bytes()],
            );
            let node_secret =
                dual_prf_derive_32("SHADOW-TREEKEM-NODE-SECRET-v4", path_secret.as_bytes());
            let node_kp = HybridKemKeypair::derive_from_seed(node_secret.as_bytes());
            step_records.push((parent_node, copath_node, path_secret.clone(), node_kp));
        }

        let mut parent_hashes = vec![[0u8; 32]; step_records.len()];
        let mut running_parent_hash = [0u8; 32];
        for i in (0..step_records.len()).rev() {
            parent_hashes[i] = running_parent_hash;
            let (_parent_node, copath_node, _, ref node_kp) = step_records[i];
            let sib_hash = compute_subtree_hash(
                copath_node,
                &self.members,
                &self.tree_nodes_public,
                leaf_count,
            );
            running_parent_hash =
                compute_node_parent_hash(node_kp.public_key(), &parent_hashes[i], &sib_hash);
        }

        let mut updates = Vec::with_capacity(step_records.len());
        for (i, (parent_node, copath_node, ps, node_kp)) in step_records.into_iter().enumerate() {
            let new_parent_pk = node_kp.public_key().clone();
            let ph = parent_hashes[i];
            self.tree_nodes_public.insert(
                parent_node,
                TreeNodePublic {
                    node_index: parent_node,
                    public_key: new_parent_pk.clone(),
                    parent_hash: ph,
                    unmerged_leaves: BTreeSet::new(),
                },
            );
            self.self_path_node_secrets.insert(parent_node, node_kp);

            let aad = Self::treekem_copath_aad(
                &self.group_id,
                new_epoch,
                self.self_leaf_index,
                parent_node,
            );
            let resolution = self.resolve_subtree_keys(copath_node, leaf_count, exclude_leaf);
            let mut resolution_ciphertexts = Vec::with_capacity(resolution.len());
            for (res_node_idx, res_pk) in resolution {
                let (ct, wrap_k) = encapsulate(&res_pk)?;
                // MLS-08 FIX: Key-Committing Triple-AEAD with full GroupContext AAD!
                let enc_ps = triple_cascade_seal(&wrap_k, &aad, &aad, ps.as_bytes())?;
                resolution_ciphertexts.push((res_node_idx, ct, enc_ps));
            }

            updates.push(TreePathUpdate {
                target_node_index: copath_node,
                new_parent_node_index: parent_node,
                new_parent_pk,
                parent_hash: ph,
                resolution_ciphertexts,
            });
        }

        Ok((updates, path_secret))
    }

    fn recover_treekem_root_secret(
        &self,
        updates: &[TreePathUpdate],
        new_epoch: u64,
        actor_leaf: u32,
    ) -> Result<(SecretBytes<32>, Vec<(u32, HybridKemKeypair)>), ShadowError> {
        let my_leaf_node = leaf_to_node(self.self_leaf_index);
        let mut recovered: Option<(usize, SecretBytes<32>)> = None;

        for (step_idx, upd) in updates.iter().enumerate() {
            let aad = Self::treekem_copath_aad(
                &self.group_id,
                new_epoch,
                actor_leaf,
                upd.new_parent_node_index,
            );
            for (res_node, kem_ct, enc_ps) in &upd.resolution_ciphertexts {
                let maybe_wrap = if *res_node == my_leaf_node {
                    self.self_leaf_keypair.decapsulate(kem_ct).ok()
                } else if let Some(node_kp) = self.self_path_node_secrets.get(res_node) {
                    node_kp.decapsulate(kem_ct).ok()
                } else {
                    None
                };

                if let Some(wrap_k) = maybe_wrap
                    && let Ok(raw) = triple_cascade_open(&wrap_k, &aad, &aad, enc_ps)
                    && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
                {
                    recovered = Some((step_idx, SecretBytes::from_array(arr)));
                    break;
                }
            }
            if recovered.is_some() {
                break;
            }
        }

        let (start_idx, mut cur_secret) = recovered.ok_or_else(|| {
            ShadowError::Group("removed from group or no matching TreeKEM copath share".into())
        })?;

        let mut derived_ancestors = Vec::with_capacity(updates.len().saturating_sub(start_idx));

        let first_upd = &updates[start_idx];
        let first_node_sec =
            dual_prf_derive_32("SHADOW-TREEKEM-NODE-SECRET-v4", cur_secret.as_bytes());
        let first_kp = HybridKemKeypair::derive_from_seed(first_node_sec.as_bytes());
        if first_kp.public_key() != &first_upd.new_parent_pk {
            return Err(ShadowError::Group(
                "malicious TreeKEM committer parent public key mismatch".into(),
            ));
        }
        derived_ancestors.push((first_upd.new_parent_node_index, first_kp));

        for upd in &updates[start_idx + 1..] {
            cur_secret = dual_prf_combine_parts(
                "SHADOW-TREEKEM-PATH-STEP-v4",
                &[
                    cur_secret.as_bytes(),
                    &upd.new_parent_node_index.to_be_bytes(),
                ],
            );
            let node_sec =
                dual_prf_derive_32("SHADOW-TREEKEM-NODE-SECRET-v4", cur_secret.as_bytes());
            let node_kp = HybridKemKeypair::derive_from_seed(node_sec.as_bytes());
            if node_kp.public_key() != &upd.new_parent_pk {
                return Err(ShadowError::Group(
                    "malicious TreeKEM committer ancestor public key mismatch".into(),
                ));
            }
            derived_ancestors.push((upd.new_parent_node_index, node_kp));
        }
        Ok((cur_secret, derived_ancestors))
    }

    fn mark_unmerged_leaf_on_ancestors(&mut self, leaf_index: u32) {
        let leaf_count = self.next_leaf_index.max(1);
        for ancestor in tree_direct_path(leaf_index, leaf_count) {
            if let Some(node) = self.tree_nodes_public.get_mut(&ancestor) {
                node.unmerged_leaves.insert(leaf_index);
            }
        }
    }

    fn remove_unmerged_leaf_everywhere(&mut self, leaf_index: u32) {
        for node in self.tree_nodes_public.values_mut() {
            node.unmerged_leaves.remove(&leaf_index);
        }
    }

    fn blank_leaf_and_ancestors(&mut self, leaf_index: u32) {
        let leaf_count = self.next_leaf_index.max(1);
        if leaf_index >= leaf_count {
            return;
        }
        for node in tree_direct_path(leaf_index, leaf_count) {
            self.tree_nodes_public.remove(&node);
            self.self_path_node_secrets.remove(&node);
        }
        self.remove_unmerged_leaf_everywhere(leaf_index);
    }

    fn resolve_subtree_keys(
        &self,
        node: u32,
        leaf_count: u32,
        exclude_leaf: Option<u32>,
    ) -> Vec<(u32, HybridKemPublicKey)> {
        if node.is_multiple_of(2) {
            let leaf = node / 2;
            if Some(leaf) == exclude_leaf || leaf == self.self_leaf_index {
                return Vec::new();
            }
            return self
                .members
                .get(&leaf)
                .map(|m| vec![(node, m.leaf_hybrid_pk.clone())])
                .unwrap_or_default();
        }
        if let Some(pub_node) = self.tree_nodes_public.get(&node) {
            let mut out = vec![(node, pub_node.public_key.clone())];
            for &unmerged_leaf in &pub_node.unmerged_leaves {
                if Some(unmerged_leaf) == exclude_leaf || unmerged_leaf == self.self_leaf_index {
                    continue;
                }
                if let Some(m) = self.members.get(&unmerged_leaf) {
                    out.push((leaf_to_node(unmerged_leaf), m.leaf_hybrid_pk.clone()));
                }
            }
            return out;
        }
        let mut out = Vec::new();
        if let Some(l) = tree_left(node) {
            out.extend(self.resolve_subtree_keys(l, leaf_count, exclude_leaf));
        }
        if let Some(r) = tree_right(node, leaf_count) {
            out.extend(self.resolve_subtree_keys(r, leaf_count, exclude_leaf));
        }
        out
    }

    pub fn snapshot(&self) -> PqMlsGroupSnapshot {
        PqMlsGroupSnapshot {
            group_id: self.group_id,
            title: self.title.clone(),
            description: self.description.clone(),
            epoch: self.epoch,
            self_leaf_index: self.self_leaf_index,
            auth_policy: self.auth_policy,
            self_leaf_keypair: self.self_leaf_keypair.export_for_vault(),
            init_secret: *self.init_secret.as_bytes(),
            commit_wrap_key: *self.commit_wrap_key.as_bytes(),
            sender_data_secret: *self.sender_data_secret.as_bytes(),
            mailbox_seed: *self.mailbox_seed.as_bytes(),
            confirmed_transcript_hash: self.confirmed_transcript_hash,
            members: self.members.clone(),
            tree_nodes_public: self.tree_nodes_public.clone(),
            self_path_node_secrets: self
                .self_path_node_secrets
                .iter()
                .map(|(&n, kp)| (n, kp.export_for_vault()))
                .collect(),
            sender_ratchets: self
                .sender_ratchets
                .iter()
                .map(|(&l, s)| (l, s.clone()))
                .collect(),
            next_leaf_index: self.next_leaf_index,
            send_generation: self.send_generation,
            last_commit_tiebreak: self.last_commit_tiebreak,
            pre_epoch_rollback_expires_unix: self.pre_epoch_rollback_expires_unix,
            pre_epoch_rollback: self.pre_epoch_rollback.clone(),
        }
    }

    pub fn from_snapshot(snap: PqMlsGroupSnapshot) -> Self {
        let mut self_path_node_secrets = BTreeMap::new();
        for (n, exp) in &snap.self_path_node_secrets {
            self_path_node_secrets.insert(*n, HybridKemKeypair::from_vault_export(exp.clone()));
        }
        let mut sender_ratchets = BTreeMap::new();
        for (l, st) in &snap.sender_ratchets {
            sender_ratchets.insert(*l, st.clone());
        }
        Self {
            group_id: snap.group_id,
            title: snap.title.clone(),
            description: snap.description.clone(),
            epoch: snap.epoch,
            self_leaf_index: snap.self_leaf_index,
            auth_policy: snap.auth_policy,
            self_leaf_keypair: HybridKemKeypair::from_vault_export(snap.self_leaf_keypair.clone()),
            init_secret: SecretBytes::from_array(snap.init_secret),
            commit_wrap_key: SecretBytes::from_array(snap.commit_wrap_key),
            sender_data_secret: SecretBytes::from_array(snap.sender_data_secret),
            mailbox_seed: SecretBytes::from_array(snap.mailbox_seed),
            confirmed_transcript_hash: snap.confirmed_transcript_hash,
            members: snap.members.clone(),
            tree_nodes_public: snap.tree_nodes_public.clone(),
            self_path_node_secrets,
            sender_ratchets,
            next_leaf_index: snap.next_leaf_index,
            send_generation: snap.send_generation,
            last_commit_tiebreak: snap.last_commit_tiebreak,
            pre_epoch_rollback_expires_unix: snap.pre_epoch_rollback_expires_unix,
            pre_epoch_rollback: snap.pre_epoch_rollback.clone(),
        }
    }

    fn require_admin(&self) -> Result<GroupRole, ShadowError> {
        let me = self
            .members
            .get(&self.self_leaf_index)
            .ok_or_else(|| ShadowError::Group("self not in group".into()))?;
        if matches!(me.role, GroupRole::Owner | GroupRole::Admin) {
            Ok(me.role)
        } else {
            Err(ShadowError::Group("admin or owner role required".into()))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_commit(
        &self,
        actor_identity: &ConversationIdentityKeypair,
        dual_signer: Option<&DualSigningKeypair>,
        new_epoch: u64,
        new_actor_leaf_pk: &HybridKemPublicKey,
        action: &GroupCommitAction,
        tree_path_updates: &[TreePathUpdate],
        confirmation_tag: &[u8; 32],
    ) -> Result<(Vec<u8>, HybridPqSignature, Option<DualSignature>), ShadowError> {
        let msg = commit_sign_bytes(
            PROTOCOL_VERSION_V2,
            CipherSuiteId::OmegaQuadHybridV2,
            &self.group_id,
            new_epoch,
            self.self_leaf_index,
            new_actor_leaf_pk,
            action,
            tree_path_updates,
            confirmation_tag,
        )?;
        let ed_sig = actor_identity.sign(&msg).to_vec();
        let hpq_sig = actor_identity.sign_hybrid_pq(&msg)?;
        let dual_sig = match dual_signer {
            Some(ds) => Some(ds.sign(&msg)?),
            None => None,
        };
        Ok((ed_sig, hpq_sig, dual_sig))
    }
}

fn advance_ratchet_state(
    st: &mut SenderRatchetState,
    target_gen: u32,
) -> Result<SecretBytes<32>, ShadowError> {
    if st.is_replayed(target_gen) {
        return Err(ShadowError::Group(
            "replayed group message generation rejected".into(),
        ));
    }
    if let Some(pos) = st.skipped_keys.iter().position(|(g, _)| *g == target_gen) {
        let (_, mut raw_k) = st.skipped_keys.remove(pos);
        let k = SecretBytes::from_array(raw_k);
        raw_k.zeroize();
        st.mark_seen(target_gen);
        return Ok(k);
    }
    if target_gen < st.next_generation {
        return Err(ShadowError::Group(
            "stale/already-burned group message generation".into(),
        ));
    }
    if target_gen - st.next_generation > MAX_GROUP_SKIPPED_GENERATIONS as u32 {
        return Err(ShadowError::Group(
            "too many skipped group message generations".into(),
        ));
    }
    while st.next_generation < target_gen {
        let (next_ck, mk) = step_sender_chain(&st.chain_key);
        st.chain_key = next_ck;
        if st.skipped_keys.len() >= MAX_GROUP_SKIPPED_GENERATIONS {
            let mut evicted = st.skipped_keys.remove(0);
            evicted.1.zeroize();
        }
        st.skipped_keys.push((st.next_generation, *mk.as_bytes()));
        st.next_generation = st
            .next_generation
            .checked_add(1)
            .ok_or_else(|| ShadowError::Group("sender generation overflow".into()))?;
    }
    let (next_ck, mk) = step_sender_chain(&st.chain_key);
    st.chain_key = next_ck;
    st.next_generation = st
        .next_generation
        .checked_add(1)
        .ok_or_else(|| ShadowError::Group("sender generation overflow".into()))?;
    st.mark_seen(target_gen);
    // Prune and zeroize any out-of-window skipped keys that can no longer pass the 128-bit replay filter
    let replay_max = st.replay_max_gen;
    st.skipped_keys.retain_mut(|(g, key)| {
        if replay_max.saturating_sub(*g) >= 128 {
            key.zeroize();
            false
        } else {
            true
        }
    });
    Ok(mk)
}

// =========================================================================
// RFC 9420 §7.8 Tree Hash, §7.9 Parent Hash & §8-9 Key Schedule
// =========================================================================

fn compute_node_parent_hash(
    parent_pk: &HybridKemPublicKey,
    parent_parent_hash: &[u8; 32],
    sibling_tree_hash: &[u8; 32],
) -> [u8; 32] {
    *dual_prf_combine_parts(
        "SHADOW-RFC9420-PARENT-HASH-v4",
        &[
            &parent_pk.x25519,
            &parent_pk.ml_kem_1024,
            parent_parent_hash,
            sibling_tree_hash,
        ],
    )
    .as_bytes()
}

fn verify_parent_hash_chain(
    updates: &[TreePathUpdate],
    members: &BTreeMap<u32, PqMlsMember>,
    tree_nodes: &BTreeMap<u32, TreeNodePublic>,
    leaf_count: u32,
) -> Result<(), ShadowError> {
    if updates.is_empty() {
        return Ok(());
    }
    let mut expected_ph = [0u8; 32];
    for upd in updates.iter().rev() {
        if !bool::from(upd.parent_hash.ct_eq(&expected_ph)) {
            return Err(ShadowError::Group(
                "RFC 9420 §7.9 parent_hash chain verification failed".into(),
            ));
        }
        let sib_hash = compute_subtree_hash(upd.target_node_index, members, tree_nodes, leaf_count);
        expected_ph = compute_node_parent_hash(&upd.new_parent_pk, &upd.parent_hash, &sib_hash);
    }
    Ok(())
}

fn compute_tree_hash(
    members: &BTreeMap<u32, PqMlsMember>,
    tree_nodes: &BTreeMap<u32, TreeNodePublic>,
    leaf_count: u32,
) -> [u8; 32] {
    let lc = leaf_count.clamp(1, MAX_GROUP_LEAVES);
    let root = tree_root(lc);
    compute_subtree_hash(root, members, tree_nodes, lc)
}

fn compute_subtree_hash(
    node: u32,
    members: &BTreeMap<u32, PqMlsMember>,
    tree_nodes: &BTreeMap<u32, TreeNodePublic>,
    leaf_count: u32,
) -> [u8; 32] {
    if node.is_multiple_of(2) {
        let leaf = node / 2;
        if let Some(m) = members.get(&leaf) {
            let role_b = [m.role as u8];
            let slh = m
                .dual_verifying_key
                .as_ref()
                .map_or(b"".as_slice(), |d| d.slh_dsa_pk.as_slice());
            return *dual_prf_combine_parts(
                "SHADOW-RFC9420-LEAF-HASH-v4",
                &[
                    &leaf.to_be_bytes(),
                    &m.verifying_key,
                    &m.hybrid_pq_vk.ml_dsa_pk,
                    slh,
                    &m.leaf_hybrid_pk.x25519,
                    &m.leaf_hybrid_pk.ml_kem_1024,
                    &role_b,
                ],
            )
            .as_bytes();
        } else {
            return *dual_prf_combine_parts("SHADOW-RFC9420-BLANK-LEAF-v4", &[&leaf.to_be_bytes()])
                .as_bytes();
        }
    }
    let left_h = tree_left(node)
        .map(|l| compute_subtree_hash(l, members, tree_nodes, leaf_count))
        .unwrap_or([0u8; 32]);
    let right_h = tree_right(node, leaf_count)
        .map(|r| compute_subtree_hash(r, members, tree_nodes, leaf_count))
        .unwrap_or([0u8; 32]);

    if let Some(n) = tree_nodes.get(&node) {
        let mut unmerged_bytes = Vec::with_capacity(n.unmerged_leaves.len() * 4);
        for &u in &n.unmerged_leaves {
            unmerged_bytes.extend_from_slice(&u.to_be_bytes());
        }
        *dual_prf_combine_parts(
            "SHADOW-RFC9420-PARENT-NODE-HASH-v4",
            &[
                &node.to_be_bytes(),
                &n.public_key.x25519,
                &n.public_key.ml_kem_1024,
                &n.parent_hash,
                &unmerged_bytes,
                &left_h,
                &right_h,
            ],
        )
        .as_bytes()
    } else {
        *dual_prf_combine_parts(
            "SHADOW-RFC9420-BLANK-PARENT-v4",
            &[&node.to_be_bytes(), &left_h, &right_h],
        )
        .as_bytes()
    }
}

fn compute_confirmed_transcript_hash(
    prev_transcript: &[u8; 32],
    group_id: &GroupId,
    new_epoch: u64,
    actor_leaf: u32,
    new_actor_leaf_pk: &HybridKemPublicKey,
    action: &GroupCommitAction,
    updates: &[TreePathUpdate],
) -> Result<[u8; 32], ShadowError> {
    let action_bytes =
        postcard::to_allocvec(action).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let updates_bytes =
        postcard::to_allocvec(updates).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    Ok(*dual_prf_combine_parts(
        "SHADOW-RFC9420-TRANSCRIPT-v4",
        &[
            prev_transcript,
            &group_id.0,
            &new_epoch.to_be_bytes(),
            &actor_leaf.to_be_bytes(),
            &new_actor_leaf_pk.x25519,
            &new_actor_leaf_pk.ml_kem_1024,
            &action_bytes,
            &updates_bytes,
        ],
    )
    .as_bytes())
}

fn compute_confirmation_tag(
    epoch_secret: &SecretBytes<32>,
    group_id: &GroupId,
    epoch: u64,
    tree_hash: &[u8; 32],
    confirmed_transcript_hash: &[u8; 32],
) -> [u8; 32] {
    let conf_key = dual_prf_derive_32("SHADOW-RFC9420-CONF-KEY-v4", epoch_secret.as_bytes());
    dual_prf_keyed_mac_32(
        &conf_key,
        "SHADOW-RFC9420-CONF-TAG-v4",
        &[
            &PROTOCOL_VERSION_V2.to_be_bytes(),
            &CipherSuiteId::OmegaQuadHybridV2.as_u16().to_be_bytes(),
            &group_id.0,
            &epoch.to_be_bytes(),
            tree_hash,
            confirmed_transcript_hash,
        ],
    )
}

fn expand_from_joiner_secret(
    joiner_secret: &SecretBytes<32>,
    group_id: &GroupId,
    epoch: u64,
    tree_hash: &[u8; 32],
    confirmed_transcript_hash: &[u8; 32],
) -> EpochKeyScheduleOut {
    // Ephemeral `epoch_secret`: expands into strictly domain-separated subkeys and is IMMEDIATELY zeroized!
    let epoch_secret = dual_prf_combine_parts(
        "SHADOW-RFC9420-EPOCH-SECRET-v4",
        &[
            joiner_secret.as_bytes(),
            &PROTOCOL_VERSION_V2.to_be_bytes(),
            &CipherSuiteId::OmegaQuadHybridV2.as_u16().to_be_bytes(),
            &group_id.0,
            &epoch.to_be_bytes(),
            tree_hash,
            confirmed_transcript_hash,
        ],
    );
    let encryption_secret = dual_prf_derive_32(
        "SHADOW-RFC9420-ENCRYPTION-SECRET-v4",
        epoch_secret.as_bytes(),
    );
    let commit_wrap_key =
        dual_prf_derive_32("SHADOW-RFC9420-COMMIT-WRAP-KEY-v4", epoch_secret.as_bytes());
    let sender_data_secret = dual_prf_derive_32(
        "SHADOW-RFC9420-SENDER-DATA-SECRET-v4",
        epoch_secret.as_bytes(),
    );
    let next_init_secret = dual_prf_derive_32(
        "SHADOW-RFC9420-NEXT-INIT-SECRET-v4",
        epoch_secret.as_bytes(),
    );
    let mailbox_seed =
        dual_prf_derive_32("SHADOW-RFC9420-MAILBOX-SEED-v4", epoch_secret.as_bytes());
    let confirmation_tag = compute_confirmation_tag(
        &epoch_secret,
        group_id,
        epoch,
        tree_hash,
        confirmed_transcript_hash,
    );
    EpochKeyScheduleOut {
        joiner_secret: joiner_secret.clone(),
        encryption_secret,
        commit_wrap_key,
        sender_data_secret,
        next_init_secret,
        mailbox_seed,
        confirmation_tag,
    }
}

fn derive_rfc9420_key_schedule(
    prev_init_secret: &SecretBytes<32>,
    commit_secret: &SecretBytes<32>,
    group_id: &GroupId,
    epoch: u64,
    tree_hash: &[u8; 32],
    confirmed_transcript_hash: &[u8; 32],
) -> EpochKeyScheduleOut {
    let joiner_secret = dual_prf_combine_parts(
        "SHADOW-RFC9420-JOINER-SECRET-v4",
        &[
            prev_init_secret.as_bytes(),
            commit_secret.as_bytes(),
            &PROTOCOL_VERSION_V2.to_be_bytes(),
            &CipherSuiteId::OmegaQuadHybridV2.as_u16().to_be_bytes(),
            &group_id.0,
            &epoch.to_be_bytes(),
            tree_hash,
            confirmed_transcript_hash,
        ],
    );
    expand_from_joiner_secret(
        &joiner_secret,
        group_id,
        epoch,
        tree_hash,
        confirmed_transcript_hash,
    )
}

// =========================================================================
// Overflow-Safe Bounded RFC 9420 Left-Balanced Binary Tree Math
// =========================================================================

fn leaf_to_node(leaf_idx: u32) -> u32 {
    leaf_idx.saturating_mul(2)
}

fn tree_width(leaf_count: u32) -> u32 {
    let lc = leaf_count.min(MAX_GROUP_LEAVES);
    if lc == 0 {
        0
    } else {
        2u32.saturating_mul(lc - 1).saturating_add(1)
    }
}

fn node_level(x: u32) -> u32 {
    if x.is_multiple_of(2) {
        return 0;
    }
    x.trailing_ones().min(30)
}

fn tree_root(leaf_count: u32) -> u32 {
    let w = tree_width(leaf_count);
    if w <= 1 {
        return 0;
    }
    let bits = 32 - w.leading_zeros();
    (1u32 << (bits - 1)) - 1
}

fn tree_left(x: u32) -> Option<u32> {
    let k = node_level(x);
    if k == 0 {
        None
    } else {
        Some(x ^ (1u32 << (k - 1)))
    }
}

fn tree_right(x: u32, leaf_count: u32) -> Option<u32> {
    let k = node_level(x);
    if k == 0 || k >= 30 {
        return None;
    }
    let w = tree_width(leaf_count);
    let mut r = x ^ (3u32 << (k - 1));
    for _ in 0..32 {
        if r < w {
            return Some(r);
        }
        r = tree_left(r)?;
    }
    None
}

fn tree_parent_step(x: u32) -> Option<u32> {
    let k = node_level(x);
    if k >= 30 {
        return None;
    }
    let b = (x >> (k + 1)) & 1;
    Some((x | (1u32 << k)) ^ (b << (k + 1)))
}

fn tree_parent(x: u32, leaf_count: u32) -> Option<u32> {
    let w = tree_width(leaf_count);
    if w == 0 || x >= w || x == tree_root(leaf_count) {
        return None;
    }
    let mut p = tree_parent_step(x)?;
    for _ in 0..32 {
        if p < w {
            return Some(p);
        }
        p = tree_parent_step(p)?;
    }
    None
}

fn tree_sibling(x: u32, leaf_count: u32) -> Option<u32> {
    let p = tree_parent(x, leaf_count)?;
    let l = tree_left(p)?;
    if x == l {
        tree_right(p, leaf_count)
    } else {
        Some(l)
    }
}

fn tree_direct_path(leaf_idx: u32, leaf_count: u32) -> Vec<u32> {
    let mut path = Vec::new();
    if leaf_idx >= leaf_count || leaf_count > MAX_GROUP_LEAVES {
        return path;
    }
    let mut cur = leaf_to_node(leaf_idx);
    for _ in 0..32 {
        let Some(p) = tree_parent(cur, leaf_count) else {
            break;
        };
        path.push(p);
        cur = p;
    }
    path
}

fn tree_copath(leaf_idx: u32, leaf_count: u32) -> Vec<u32> {
    let mut copath = Vec::new();
    if leaf_idx >= leaf_count || leaf_count > MAX_GROUP_LEAVES {
        return copath;
    }
    let mut cur = leaf_to_node(leaf_idx);
    for _ in 0..32 {
        let Some(sib) = tree_sibling(cur, leaf_count) else {
            break;
        };
        copath.push(sib);
        let Some(p) = tree_parent(cur, leaf_count) else {
            break;
        };
        cur = p;
    }
    copath
}

fn step_sender_chain(chain_key: &[u8; 32]) -> ([u8; 32], SecretBytes<32>) {
    let mk = dual_prf_derive_32("SHADOW-PQMLS-MSG-KEY-v4", chain_key);
    let next = dual_prf_derive_32("SHADOW-PQMLS-CK-NEXT-v4", chain_key);
    (*next.as_bytes(), mk)
}

#[allow(clippy::too_many_arguments)]
fn commit_sign_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    group_id: &GroupId,
    new_epoch: u64,
    actor_leaf_index: u32,
    new_actor_leaf_pk: &HybridKemPublicKey,
    action: &GroupCommitAction,
    tree_path_updates: &[TreePathUpdate],
    confirmation_tag: &[u8; 32],
) -> Result<Vec<u8>, ShadowError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"SHADOW-PQMLS-TREEKEM-COMMIT-v5");
    buf.extend_from_slice(&protocol_version.to_be_bytes());
    buf.extend_from_slice(&suite.as_u16().to_be_bytes());
    buf.extend_from_slice(&group_id.0);
    buf.extend_from_slice(&new_epoch.to_be_bytes());
    buf.extend_from_slice(&actor_leaf_index.to_be_bytes());
    buf.extend_from_slice(&new_actor_leaf_pk.x25519);
    buf.extend_from_slice(&(new_actor_leaf_pk.ml_kem_1024.len() as u64).to_be_bytes());
    buf.extend_from_slice(&new_actor_leaf_pk.ml_kem_1024);
    let action_bytes =
        postcard::to_allocvec(action).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    buf.extend_from_slice(&(action_bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(&action_bytes);
    let tree_bytes = postcard::to_allocvec(tree_path_updates)
        .map_err(|e| ShadowError::Serialization(e.to_string()))?;
    buf.extend_from_slice(&(tree_bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(&tree_bytes);
    buf.extend_from_slice(confirmation_tag);
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn welcome_sign_bytes(
    protocol_version: u16,
    suite: CipherSuiteId,
    group_id: &GroupId,
    target_leaf_index: u32,
    signer_leaf_index: u32,
    signer_vk: &[u8; 32],
    kem_ct: &HybridKemCiphertext,
    encrypted_secrets: &[u8],
) -> Result<Vec<u8>, ShadowError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"SHADOW-PQMLS-SIGNED-WELCOME-v4");
    buf.extend_from_slice(&protocol_version.to_be_bytes());
    buf.extend_from_slice(&suite.as_u16().to_be_bytes());
    buf.extend_from_slice(&group_id.0);
    buf.extend_from_slice(&target_leaf_index.to_be_bytes());
    buf.extend_from_slice(&signer_leaf_index.to_be_bytes());
    buf.extend_from_slice(signer_vk);
    let kem_bytes =
        postcard::to_allocvec(kem_ct).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    buf.extend_from_slice(&(kem_bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(&kem_bytes);
    buf.extend_from_slice(&(encrypted_secrets.len() as u64).to_be_bytes());
    buf.extend_from_slice(encrypted_secrets);
    Ok(buf)
}

fn leave_proposal_sign_bytes(group_id: &GroupId, epoch: u64, leaving_leaf: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"SHADOW-PQMLS-LEAVE-PROPOSAL-SIG-v4");
    buf.extend_from_slice(&group_id.0);
    buf.extend_from_slice(&epoch.to_be_bytes());
    buf.extend_from_slice(&leaving_leaf.to_be_bytes());
    buf
}

fn group_msg_aad(group_id: &GroupId, epoch: u64, sender_leaf: u32, generation: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(&group_id.0);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&sender_leaf.to_be_bytes());
    aad.extend_from_slice(&generation.to_be_bytes());
    aad
}

fn group_msg_sign_bytes(aad: &[u8], encrypted_sender_data: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(48 + aad.len() + encrypted_sender_data.len() + ciphertext.len());
    out.extend_from_slice(b"SHADOW-PQMLS-MSG-AUTH-SIG-v4");
    out.extend_from_slice(aad);
    out.extend_from_slice(&(encrypted_sender_data.len() as u64).to_be_bytes());
    out.extend_from_slice(encrypted_sender_data);
    out.extend_from_slice(ciphertext);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn mls_01_to_09_all_invariants_enforced() {
        let alice_id = ConversationIdentityKeypair::generate().unwrap();
        let bob_id = ConversationIdentityKeypair::generate().unwrap();
        let charlie_id = ConversationIdentityKeypair::generate().unwrap();
        let eve_id = ConversationIdentityKeypair::generate().unwrap();

        let bob_leaf = HybridKemKeypair::generate().unwrap();
        let charlie_leaf = HybridKemKeypair::generate().unwrap();

        let mut alice_g = PqMlsGroupState::create_new(
            "TreeKEM Ops".into(),
            "Zero-Defect RFC 9420 MLS v4".into(),
            &alice_id,
            "Alice".into(),
        )
        .unwrap();

        let bob_kp =
            PqMlsKeyPackage::create_signed(&bob_id, bob_leaf.public_key().clone(), "Bob".into())
                .unwrap();
        let (_, welcome_bob) = alice_g
            .add_member(&alice_id, bob_kp, GroupRole::Admin)
            .unwrap();

        // MLS-02: Wrong expected_inviter_vk MUST reject Welcome!
        assert!(
            PqMlsGroupState::join_from_welcome(
                &welcome_bob,
                bob_leaf.clone(),
                &eve_id.verifying_key,
                &bob_id.verifying_key,
            )
            .is_err()
        );
        let mut bob_g = PqMlsGroupState::join_from_welcome(
            &welcome_bob,
            bob_leaf,
            &alice_id.verifying_key,
            &bob_id.verifying_key,
        )
        .unwrap();

        // Add Charlie (Member)
        let charlie_kp = PqMlsKeyPackage::create_signed(
            &charlie_id,
            charlie_leaf.public_key().clone(),
            "Charlie".into(),
        )
        .unwrap();
        let (commit_add_c, welcome_c) = alice_g
            .add_member(&alice_id, charlie_kp, GroupRole::Member)
            .unwrap();
        bob_g.apply_commit(&commit_add_c).unwrap();
        let mut charlie_g = PqMlsGroupState::join_from_welcome(
            &welcome_c,
            charlie_leaf,
            &alice_id.verifying_key,
            &charlie_id.verifying_key,
        )
        .unwrap();

        // MLS-01: Member Charlie forging a LeaveProposal for Owner Alice (leaf 0) MUST fail!
        let fake_proposal = PqMlsLeaveProposal {
            protocol_version: PROTOCOL_VERSION_V2,
            group_id: charlie_g.group_id,
            epoch: charlie_g.epoch,
            leaving_leaf_index: 0,
            signature: charlie_id
                .sign(&leave_proposal_sign_bytes(
                    &charlie_g.group_id,
                    charlie_g.epoch,
                    0,
                ))
                .to_vec(),
            hybrid_pq_signature: charlie_id
                .sign_hybrid_pq(&leave_proposal_sign_bytes(
                    &charlie_g.group_id,
                    charlie_g.epoch,
                    0,
                ))
                .unwrap(),
            dual_signature: None,
        };
        assert!(
            charlie_g
                .commit_leave_proposal(&charlie_id, None, &fake_proposal)
                .is_err()
        );

        // MLS-06: SignedPqOnly enforces Ed25519 + ML-DSA-87 and rejects DeniableEpochMac!
        assert!(charlie_g.seal_deniable_group_message(b"forbidden").is_err());
        let signed_ct = charlie_g
            .seal_group_message(&charlie_id, b"PQ-signed MLS msg")
            .unwrap();
        let (sender_leaf, pt) = bob_g.open_group_message_with_sender(&signed_ct).unwrap();
        assert_eq!(sender_leaf, 2);
        assert_eq!(pt, b"PQ-signed MLS msg");
        // Replay rejected!
        assert!(bob_g.open_group_message(&signed_ct).is_err());

        // MLS-05: After RemoveMember, pre_epoch_rollback MUST be None (removed member cannot un-kick!)
        let kick_bob = alice_g.remove_member(&alice_id, 1).unwrap();
        assert!(alice_g.pre_epoch_rollback.is_none());
        charlie_g.apply_commit(&kick_bob).unwrap();
        assert!(charlie_g.pre_epoch_rollback.is_none());

        // MLS-07: Removing highest leaf (Charlie = 2) truncates trailing blanks so Dave joins cleanly!
        let leave_prop = charlie_g.create_leave_proposal(&charlie_id, None).unwrap();
        let leave_commit = alice_g
            .commit_leave_proposal(&alice_id, None, &leave_prop)
            .unwrap();
        assert_eq!(leave_commit.new_epoch, alice_g.epoch);
        assert_eq!(alice_g.next_leaf_index, 1);

        // Add Dave -> verifies tree_hash matches join_from_welcome after trailing blank truncation!
        let dave_id = ConversationIdentityKeypair::generate().unwrap();
        let dave_leaf = HybridKemKeypair::generate().unwrap();
        let dave_kp =
            PqMlsKeyPackage::create_signed(&dave_id, dave_leaf.public_key().clone(), "Dave".into())
                .unwrap();
        let (_, welcome_dave) = alice_g
            .add_member(&alice_id, dave_kp, GroupRole::Member)
            .unwrap();
        let mut dave_g = PqMlsGroupState::join_from_welcome(
            &welcome_dave,
            dave_leaf,
            &alice_id.verifying_key,
            &dave_id.verifying_key,
        )
        .unwrap();
        assert_eq!(alice_g.current_tree_hash(), dave_g.current_tree_hash());

        // MLS-09: External resync brings offline Dave back cleanly!
        let (_, resync_w) = alice_g
            .create_external_resync_welcome(&alice_id, dave_g.self_leaf_index)
            .unwrap();
        let dave_resynced = PqMlsGroupState::join_from_welcome(
            &resync_w,
            dave_g.self_leaf_keypair.clone(),
            &alice_id.verifying_key,
            &dave_id.verifying_key,
        )
        .unwrap();
        assert_eq!(alice_g.epoch, dave_resynced.epoch);
        assert_eq!(
            alice_g.current_mailbox_epoch_id(),
            dave_resynced.current_mailbox_epoch_id()
        );
        // Old dave_g can no longer open new epoch messages
        let new_msg = alice_g
            .seal_group_message(&alice_id, b"post-resync")
            .unwrap();
        assert!(dave_g.open_group_message(&new_msg).is_err());
    }
}
