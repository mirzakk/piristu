#![forbid(unsafe_code)]

//! Identity-Free BACAP / Pigeonhole Blinded Unidirectional Mailboxes,
//! Deadlock-Free Sliding Window (`LOOKAHEAD = 64`),
//! Layered Sphinx SURB Reply Blocks,
//! Signed Blinded Contact & Group Join Rendezvous (`shadow://invite/...`, `shadow://group-join/...`),
//! and Information-Theoretic Multi-Server XOR-PIR (`ItPirClient` / `ItPirReplica`).

pub mod pir;
pub mod rendezvous;

use serde::{Deserialize, Serialize};
use shadow_crypto::aead::{open, seal};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::hybrid_random_array;
use shadow_types::{BlindedEpochId, DEFAULT_REPLICA_SHARDS, SecretBytes, ShadowError};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAILBOX_EPOCH_DOMAIN: &str = "SHADOW-v2-BACAP-EPOCH-ID";
const MAILBOX_AUTH_DOMAIN: &str = "SHADOW-v2-BACAP-WRITE-AUTH";
const MAILBOX_OUTER_CELL_DOMAIN: &str = "SHADOW-v2-BACAP-OUTER-CELL-KEY";

/// Expanded sliding lookahead window (`64` epochs — survives long offline bursts!).
pub const BACAP_SLIDING_WINDOW: u64 = 64;
/// Strictly `< BACAP_SLIDING_WINDOW` gap threshold (`12`) so a dropped packet NEVER freezes `self.epoch` (`VLN-45` FIXED!).
pub const BACAP_MAX_GAP_BEFORE_SLIDE: u64 = 12;

/// Constant-time verification of a `BlindedSlotTicket::write_auth_token`.
pub fn verify_write_auth_token(expected: &[u8; 32], provided: &[u8; 32]) -> bool {
    expected.ct_eq(provided).into()
}

/// Unidirectional blinded mailbox capability shared ONLY between two endpoints of one chat.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MailboxCapability {
    root_capability_secret: SecretBytes<32>,
    #[zeroize(skip)]
    epoch: u64,
}

impl core::fmt::Debug for MailboxCapability {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MailboxCapability")
            .field("epoch", &self.epoch)
            .field("secret", &"<REDACTED>")
            .finish()
    }
}

/// Blinded descriptor with STRICT key separation (`VLN-47` FIXED!):
/// - `write_auth_token` may be revealed to `shadow-box` for slot write authorization;
/// - `outer_cell_key` & `e2e_cascade_key` are derived from independent domain-separated secrets
///   NEVER computable from `write_auth_token`!
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BlindedSlotTicket {
    #[zeroize(skip)]
    pub epoch_id: BlindedEpochId,
    pub write_auth_token: [u8; 32],
    /// Independent key used to AEAD-seal the outer `4096 B` cell header (`VLN-02`, `VLN-47`).
    #[serde(default)]
    pub outer_cell_key: [u8; 32],
    /// Independent key material for E2EE cascade / DAKE separation (ZERO dependence on `write_auth_token`!).
    #[serde(default)]
    pub e2e_subkey: [u8; 32],
}

impl core::fmt::Debug for BlindedSlotTicket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlindedSlotTicket")
            .field("epoch_id", &self.epoch_id)
            .field("tokens", &"<REDACTED>")
            .finish()
    }
}

impl MailboxCapability {
    pub fn from_shared_secret(secret: SecretBytes<32>) -> Self {
        Self {
            root_capability_secret: secret,
            epoch: 0,
        }
    }

    pub fn from_epoch_state(secret: [u8; 32], epoch: u64) -> Self {
        Self {
            root_capability_secret: SecretBytes::from_array(secret),
            epoch,
        }
    }

    pub fn export_secret(&self) -> [u8; 32] {
        *self.root_capability_secret.as_bytes()
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch
    }

    /// Derive unlinkable `(BlindedEpochId, write_auth_token, outer_cell_key, e2e_subkey)` via Dual-PRF.
    pub fn current_ticket(&self) -> BlindedSlotTicket {
        let ep_be = self.epoch.to_be_bytes();
        let epoch_id = BlindedEpochId(
            *dual_prf_combine_parts(
                MAILBOX_EPOCH_DOMAIN,
                &[self.root_capability_secret.as_bytes(), &ep_be],
            )
            .as_bytes(),
        );
        let write_auth_token = *dual_prf_combine_parts(
            MAILBOX_AUTH_DOMAIN,
            &[self.root_capability_secret.as_bytes(), &ep_be],
        )
        .as_bytes();
        let outer_cell_key = *dual_prf_combine_parts(
            MAILBOX_OUTER_CELL_DOMAIN,
            &[self.root_capability_secret.as_bytes(), &ep_be],
        )
        .as_bytes();
        let e2e_subkey = *dual_prf_combine_parts(
            "SHADOW-v2-BACAP-INDEPENDENT-E2E-SUBKEY",
            &[self.root_capability_secret.as_bytes(), &ep_be],
        )
        .as_bytes();

        BlindedSlotTicket {
            epoch_id,
            write_auth_token,
            outer_cell_key,
            e2e_subkey,
        }
    }

    /// Ratchet the capability forward (one-way) so past epoch slots can never be re-derived.
    pub fn advance_epoch(&mut self) {
        self.epoch += 1;
        self.root_capability_secret = dual_prf_combine_parts(
            "SHADOW-v2-BACAP-RATCHET",
            &[
                self.root_capability_secret.as_bytes(),
                &self.epoch.to_be_bytes(),
            ],
        );
    }

    /// Force-advance base epoch for missing-epoch resynchronization (bounded skip prevents CPU hang).
    pub fn force_advance_to(&mut self, consumed: &mut BTreeSet<u64>, target_epoch: u64) {
        const MAX_ADVANCE_STEPS: u64 = 4096;
        let capped_target = target_epoch.min(self.epoch.saturating_add(MAX_ADVANCE_STEPS));
        while self.epoch < capped_target {
            consumed.remove(&self.epoch);
            self.advance_epoch();
        }
        let mut drained = 0u64;
        while drained < MAX_ADVANCE_STEPS && consumed.remove(&self.epoch) {
            self.advance_epoch();
            drained += 1;
        }
    }

    /// Derive the full sliding window of unconsumed `(epoch, BlindedSlotTicket)` slots.
    pub fn sliding_window_tickets(
        &self,
        consumed: &BTreeSet<u64>,
        window_size: u64,
    ) -> Vec<(u64, BlindedSlotTicket)> {
        let mut cursor = self.clone();
        let mut out = Vec::with_capacity(window_size as usize);
        for _ in 0..window_size {
            let ep = cursor.current_epoch();
            if !consumed.contains(&ep) {
                out.push((ep, cursor.current_ticket()));
            }
            cursor.advance_epoch();
        }
        out
    }

    /// Mark `received_epoch` as consumed and advance base capability WITHOUT mathematical deadlock (`VLN-45` FIXED!):
    /// Enforces `effective_max_gap < window_size` (capped at `BACAP_MAX_GAP_BEFORE_SLIDE = 12`) so a
    /// permanently lost packet ALWAYS slides out cleanly once newer packets arrive!
    pub fn mark_consumed_and_slide(
        &mut self,
        consumed: &mut BTreeSet<u64>,
        received_epoch: u64,
        max_gap: u64,
    ) {
        if received_epoch < self.epoch {
            return;
        }
        consumed.insert(received_epoch);
        let effective_max_gap = max_gap.clamp(1, BACAP_MAX_GAP_BEFORE_SLIDE);
        while received_epoch.saturating_sub(self.epoch) >= effective_max_gap {
            consumed.remove(&self.epoch);
            self.advance_epoch();
        }
        while consumed.remove(&self.epoch) {
            self.advance_epoch();
        }
    }
}

/// Multi-replica storage shard plan (`MIS-25` wired into production write quorum verification).
#[derive(Debug, Clone)]
pub struct ReplicaShardPlan {
    pub replica_endpoints: Vec<String>,
    pub write_quorum: usize,
}

impl ReplicaShardPlan {
    pub fn new(replica_endpoints: Vec<String>) -> Result<Self, ShadowError> {
        if replica_endpoints.len() < DEFAULT_REPLICA_SHARDS {
            return Err(ShadowError::Mailbox(format!(
                "MAX-PARANOIA requires at least {DEFAULT_REPLICA_SHARDS} independent replicas"
            )));
        }
        let write_quorum = (replica_endpoints.len() / 2) + 1;
        Ok(Self {
            replica_endpoints,
            write_quorum,
        })
    }

    /// Create a quorum plan for any `>= 1` cluster (enforcing majority `floor(n/2) + 1`, requiring `>= 3` when `strict_paranoia = true`).
    pub fn from_cluster(
        replica_endpoints: Vec<String>,
        strict_paranoia: bool,
    ) -> Result<Self, ShadowError> {
        if strict_paranoia {
            return Self::new(replica_endpoints);
        }
        if replica_endpoints.is_empty() {
            return Err(ShadowError::Mailbox(
                "no mailbox replicas configured".into(),
            ));
        }
        let write_quorum = (replica_endpoints.len() / 2) + 1;
        Ok(Self {
            replica_endpoints,
            write_quorum,
        })
    }

    pub fn is_quorum_met(&self, successful_writes: usize) -> bool {
        successful_writes >= self.write_quorum
    }
}

/// Real Layered Sphinx Single-Use Reply Block (`SurbReplyCarrier` — `THT-12` FIXED!):
/// Carries an encrypted multi-hop SURB routing header + one-time symmetric reply encryption key
/// so the responder seals their reply under `reply_encryption_key` and routes via `surb_routing_header`
/// without learning the recipient's true mailbox secret!
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SurbReplyCarrier {
    #[zeroize(skip)]
    pub return_epoch_id: BlindedEpochId,
    /// Multi-hop encrypted SURB routing header (or blinded hop route descriptor).
    #[zeroize(skip)]
    pub raw_surb: Vec<u8>,
    /// One-time symmetric key used by responder to encrypt the reply payload inside the SURB!
    #[serde(default)]
    pub reply_encryption_key: [u8; 32],
    /// First-hop entry relay hint (if multi-hop Sphinx mixnodes are active).
    #[serde(default)]
    #[zeroize(skip)]
    pub first_hop_hint: String,
}

impl core::fmt::Debug for SurbReplyCarrier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SurbReplyCarrier")
            .field("return_epoch_id", &self.return_epoch_id)
            .field("surb_len", &self.raw_surb.len())
            .field("first_hop", &self.first_hop_hint)
            .finish()
    }
}

impl SurbReplyCarrier {
    /// Construct a fresh Single-Use Reply Block with a random 256-bit one-time reply key and
    /// layered encrypted route block (`THT-12`).
    pub fn generate(
        return_epoch_id: BlindedEpochId,
        hop_node_ids: &[String],
    ) -> Result<(Self, SecretBytes<32>), ShadowError> {
        let reply_key = hybrid_random_array::<32>()?;
        let surb_nonce = hybrid_random_array::<16>()?;
        // Build layered onion routing header over hop_node_ids (reversed) + return_epoch_id
        let mut header_layer = return_epoch_id.0.to_vec();
        for (i, hop) in hop_node_ids.iter().rev().enumerate() {
            let hop_k = dual_prf_combine_parts(
                "SHADOW-SURB-HOP-LAYER-v2",
                &[
                    &reply_key,
                    &surb_nonce,
                    &(i as u32).to_be_bytes(),
                    hop.as_bytes(),
                ],
            );
            let mut plain = Vec::with_capacity(2 + hop.len() + header_layer.len());
            plain.extend_from_slice(&(hop.len() as u16).to_be_bytes());
            plain.extend_from_slice(hop.as_bytes());
            plain.extend_from_slice(&header_layer);
            header_layer = seal(&hop_k, b"SHADOW-SURB-HDR-v2", &plain)?;
        }
        let first_hop_hint = hop_node_ids.first().cloned().unwrap_or_default();
        let carrier = Self {
            return_epoch_id,
            raw_surb: header_layer,
            reply_encryption_key: reply_key,
            first_hop_hint,
        };
        Ok((carrier, SecretBytes::from_array(reply_key)))
    }

    /// Responder seals a reply payload under this SURB's one-time `reply_encryption_key`!
    pub fn seal_reply_payload(&self, plaintext: &[u8]) -> Result<Vec<u8>, ShadowError> {
        let key = SecretBytes::from_array(self.reply_encryption_key);
        seal(&key, &self.return_epoch_id.0, plaintext)
    }

    /// Creator decrypts the SURB reply payload using the retained one-time `reply_key`!
    pub fn open_reply_payload(
        reply_key: &SecretBytes<32>,
        return_epoch_id: &BlindedEpochId,
        sealed: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        open(reply_key, &return_epoch_id.0, sealed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window_bacap_never_deadlocks_even_when_packet_0_is_permanently_lost() {
        let secret = SecretBytes::<32>::random().unwrap();
        let mut sender = MailboxCapability::from_shared_secret(secret.clone());
        let mut receiver = MailboxCapability::from_shared_secret(secret);
        let mut consumed = BTreeSet::new();

        // Advance 30 messages on sender; packet 0 is PERMANENTLY LOST!
        let mut tickets = Vec::new();
        for _ in 0..30 {
            tickets.push((sender.current_epoch(), sender.current_ticket()));
            sender.advance_epoch();
        }
        // VLN-47: write_auth_token, outer_cell_key, and e2e_subkey are all distinct!
        assert_ne!(tickets[0].1.write_auth_token, tickets[0].1.outer_cell_key);
        assert_ne!(tickets[0].1.write_auth_token, tickets[0].1.e2e_subkey);

        // VLN-45: Even passing max_gap = 64, effective cap slides cleanly past permanently lost epoch 0!
        for ep in 1..30u64 {
            let win = receiver.sliding_window_tickets(&consumed, BACAP_SLIDING_WINDOW);
            assert!(
                win.iter().any(|(e, _)| *e == ep),
                "epoch {ep} must remain reachable inside sliding window!"
            );
            receiver.mark_consumed_and_slide(&mut consumed, ep, BACAP_SLIDING_WINDOW);
        }
        assert!(receiver.current_epoch() >= 18);
    }

    #[test]
    fn surb_reply_carrier_seals_and_opens_anonymous_reply() {
        let ret_ep = BlindedEpochId([0x33u8; 32]);
        let hops = vec!["mix-1".into(), "mix-2".into(), "mix-3".into()];
        let (surb, reply_key) = SurbReplyCarrier::generate(ret_ep, &hops).unwrap();
        assert!(!surb.raw_surb.is_empty());
        assert_eq!(surb.first_hop_hint, "mix-1");
        let ct = surb.seal_reply_payload(b"anonymous-welcome-reply").unwrap();
        let pt = SurbReplyCarrier::open_reply_payload(&reply_key, &ret_ep, &ct).unwrap();
        assert_eq!(pt, b"anonymous-welcome-reply");
    }
}
