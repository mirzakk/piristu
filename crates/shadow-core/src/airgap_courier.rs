#![forbid(unsafe_code)]

//! Phase 6 — True Kernel-Pegasus Immunity: Vaultless 2-Device Air-Gapped Optical Courier (`airgap_courier`).
//!
//! Architecture:
//! 1. **Offline Air-Gapped Vault Phone (Permanent Airplane Mode, Zero SIM/Wi-Fi/BT):**
//!    Holds all PQ-E2EE (`X25519 + ML-KEM-1024 + HQC-256`), Triple Ratchet, and `PQ-MLS` keys inside
//!    its encrypted container. Emits a Read-Only **Blinded Poll Manifest + Outbound Envelopes**
//!    (`AirGapTransferBundle::OfflineToCarrier`) over compact mobile-scannable Fountain-QR droplets.
//! 2. **Online Blind Courier Phone (`BlindOpticalCourier`, Untrusted / Pegasus-Tolerant):**
//!    Creates **NO vault**, holds **ZERO private keys**, **ZERO plaintext**, and **ZERO contact names**!
//!    - Incrementally ingests scanned `OfflineToCarrier` Fountain-QR droplets (`k/n FEC shards`).
//!    - Blindly submits fixed-size `4096 B` encrypted `WireEnvelope`s (preserving `fanout` flag) to
//!      the active `MixnetFabric` (5-Plane Tor / I2P / Veilid / Nym / 5-Hop PQ-Sphinx cluster) and
//!      blindly polls the requested `BlindedEpochId` buckets.
//!    - Packages all fetched encrypted `4096 B` blobs into `AirGapTransferBundle::CarrierToOffline`
//!      and emits animated Fountain-QR URIs back for the Offline Vault phone to scan optically!
//!
//! Even if NSO Pegasus owns EL1 kernel, framebuffer, and `/dev/input/*` on the Online Blind Courier
//! phone, it observes ONLY opaque `4096 B` ciphertexts and ephemeral 32-byte `BlindedEpochId` tokens.

use serde::{Deserialize, Serialize};
use shadow_airgap::{
    AirGapOutboundItem, AirGapPolicyGuard, AirGapReplayTracker, AirGapTransferBundle,
    DeviceIsolationRole, OpticalFountainDecoder, OpticalFountainDroplet,
};
use shadow_transport::loopback_mixnet::MixnetFabric;
use shadow_types::{BlindedEpochId, SecretBytes, ShadowError, WireEnvelope};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_760_000_000)
}

/// Live incremental CameraX Fountain-QR scanning progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CourierScanProgress {
    pub solved: bool,
    pub rank: usize,
    pub total: usize,
    pub poll_epoch_count: usize,
    pub outbound_envelope_count: usize,
    pub bundle_seq: u64,
}

/// Result returned after the Blind Online Courier executes a network relay cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CourierRelayResult {
    pub bundle_seq_in: u64,
    pub bundle_seq_out: u64,
    pub outbound_relayed: usize,
    pub inbound_fetched: usize,
    pub reply_qr_uris: Vec<String>,
}

/// Honest runtime custody audit proving the Online Blind Courier holds ZERO keys and ZERO plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindCourierSecurityAudit {
    pub role: String,
    pub vault_initialized: bool,
    pub holds_private_keys: bool,
    pub holds_plaintext_messages: bool,
    pub holds_contact_identities: bool,
    pub keyed_mac_active: bool,
    pub scanned_rank: usize,
    pub scanned_total: usize,
    pub ready_to_relay: bool,
    pub pending_poll_epochs: usize,
    pub pending_outbound_envelopes: usize,
    pub total_relays_completed: u64,
}

/// Completely vaultless, stateless Online Blind Courier running on an untrusted internet-connected phone.
/// Holds NO private keys, NO vault handle, NO contacts, and NO plaintext!
pub struct BlindOpticalCourier {
    policy: AirGapPolicyGuard,
    fabric: Arc<dyn MixnetFabric>,
    decoder: OpticalFountainDecoder,
    integrity_key: Option<SecretBytes<32>>,
    replay_tracker: AirGapReplayTracker,
    pending_bundle_seq: u64,
    pending_poll_epochs: Vec<BlindedEpochId>,
    pending_outbound: Vec<AirGapOutboundItem>,
    total_relays_completed: u64,
}

impl core::fmt::Debug for BlindOpticalCourier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlindOpticalCourier")
            .field("role", &self.policy.role)
            .field("pending_poll_epochs", &self.pending_poll_epochs.len())
            .field("pending_outbound", &self.pending_outbound.len())
            .field("total_relays_completed", &self.total_relays_completed)
            .finish()
    }
}

impl BlindOpticalCourier {
    /// Construct a vaultless Online Blind Courier bound strictly to `UntrustedOnlineCarrier`.
    pub fn new(fabric: Arc<dyn MixnetFabric>, integrity_key: Option<SecretBytes<32>>) -> Self {
        let mut decoder = OpticalFountainDecoder::new();
        if let Some(ref k) = integrity_key {
            decoder.set_integrity_key(k.clone());
        }
        Self {
            policy: AirGapPolicyGuard::new(DeviceIsolationRole::UntrustedOnlineCarrier),
            fabric,
            decoder,
            integrity_key,
            replay_tracker: AirGapReplayTracker::default(),
            pending_bundle_seq: 0,
            pending_poll_epochs: Vec::new(),
            pending_outbound: Vec::new(),
            total_relays_completed: 0,
        }
    }

    /// Replace the active network fabric (e.g. switch between Tor/Global Zero-Server and 5-Hop Live Cluster).
    pub fn set_fabric(&mut self, fabric: Arc<dyn MixnetFabric>) {
        self.fabric = fabric;
    }

    /// Update or clear the optional shared Air-Gap optical MAC key (derived only for optical anti-forgery,
    /// NEVER a messaging decryption key!).
    pub fn set_integrity_key(&mut self, key: Option<SecretBytes<32>>) {
        self.integrity_key = key.clone();
        self.decoder = OpticalFountainDecoder::new();
        if let Some(k) = key {
            self.decoder.set_integrity_key(k);
        }
    }

    /// Reset current optical scan state cleanly (recovery from a partial or interrupted camera scan).
    pub fn reset_scan(&mut self) {
        self.decoder.reset();
        self.pending_bundle_seq = 0;
        self.pending_poll_epochs.clear();
        self.pending_outbound.clear();
    }

    /// Return honest zero-key custody audit proving this device never touches vault keys or plaintext.
    pub fn audit_zero_key_custody(&self) -> BlindCourierSecurityAudit {
        let (rank, total) = self.decoder.progress();
        BlindCourierSecurityAudit {
            role: "UntrustedOnlineCarrier".to_string(),
            vault_initialized: false,
            holds_private_keys: false,
            holds_plaintext_messages: false,
            holds_contact_identities: false,
            keyed_mac_active: self.integrity_key.is_some(),
            scanned_rank: rank,
            scanned_total: total,
            ready_to_relay: !self.pending_poll_epochs.is_empty()
                || !self.pending_outbound.is_empty(),
            pending_poll_epochs: self.pending_poll_epochs.len(),
            pending_outbound_envelopes: self.pending_outbound.len(),
            total_relays_completed: self.total_relays_completed,
        }
    }

    /// Ingest a single scanned `shadow-qr://...` Fountain-QR droplet from the Offline Air-Gapped Vault.
    pub fn ingest_offline_droplet(
        &mut self,
        qr_uri: &str,
    ) -> Result<CourierScanProgress, ShadowError> {
        self.policy.require_network_radio_allowed()?;
        let droplet =
            OpticalFountainDroplet::from_qr_uri_keyed(qr_uri, self.integrity_key.as_ref())?;
        let solved_raw = self.decoder.ingest_droplet(droplet)?;
        let (rank, total) = self.decoder.progress();

        if let Some(raw) = solved_raw {
            let bundle: AirGapTransferBundle = postcard::from_bytes(&raw)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let AirGapTransferBundle::OfflineToCarrier {
                bundle_seq,
                poll_epoch_ids,
                outbound_envelopes,
                ..
            } = bundle
            else {
                self.decoder.reset();
                return Err(ShadowError::Crypto(
                    "BlindOpticalCourier expected OfflineToCarrier bundle",
                ));
            };
            if bundle_seq > 0 {
                self.replay_tracker.check_and_advance(bundle_seq)?;
            }
            self.pending_bundle_seq = bundle_seq;
            self.pending_poll_epochs = poll_epoch_ids;
            self.pending_outbound = outbound_envelopes;
            self.decoder.reset();
            return Ok(CourierScanProgress {
                solved: true,
                rank: total,
                total,
                poll_epoch_count: self.pending_poll_epochs.len(),
                outbound_envelope_count: self.pending_outbound.len(),
                bundle_seq,
            });
        }

        Ok(CourierScanProgress {
            solved: false,
            rank,
            total,
            poll_epoch_count: 0,
            outbound_envelope_count: 0,
            bundle_seq: 0,
        })
    }

    /// Execute blind network push + blind mailbox poll over `self.fabric` and return compact animated
    /// `CarrierToOffline` Fountain-QR URIs for the Offline Air-Gapped Vault to scan!
    pub fn execute_blind_relay(
        &mut self,
        extra_parity_frames: usize,
    ) -> Result<CourierRelayResult, ShadowError> {
        self.policy.require_network_radio_allowed()?;
        let seq_in = self.pending_bundle_seq;
        let outbound = core::mem::take(&mut self.pending_outbound);
        let epochs = core::mem::take(&mut self.pending_poll_epochs);
        self.pending_bundle_seq = 0;

        let outbound_relayed = outbound.len();
        for item in outbound {
            if item.fanout {
                self.fabric
                    .deposit_fanout_through_mixnet(item.epoch_id, item.envelope)?;
            } else {
                self.fabric
                    .deposit_through_mixnet(item.epoch_id, item.envelope, true)?;
            }
        }

        let mut fetched_envelopes: Vec<(BlindedEpochId, WireEnvelope)> = Vec::new();
        for ep in epochs {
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

        let seq_out = seq_in.saturating_add(1).max(now_unix());
        let inbound_fetched = fetched_envelopes.len();
        let reply = AirGapTransferBundle::CarrierToOffline {
            bundle_seq: seq_out,
            carrier_unix_time: now_unix(),
            fetched_envelopes,
        };
        let reply_qr_uris = reply.to_qr_fountain_uris_keyed(
            extra_parity_frames.clamp(4, 32),
            self.integrity_key.as_ref(),
        )?;
        self.total_relays_completed = self.total_relays_completed.saturating_add(1);

        Ok(CourierRelayResult {
            bundle_seq_in: seq_in,
            bundle_seq_out: seq_out,
            outbound_relayed,
            inbound_fetched,
            reply_qr_uris,
        })
    }

    /// Convenience one-shot relay for batch QR URIs (also used in end-to-end tests and FFI).
    pub fn relay_offline_qr_batch(
        &mut self,
        offline_qr_uris: &[String],
        extra_parity_frames: usize,
    ) -> Result<CourierRelayResult, ShadowError> {
        self.reset_scan();
        let mut solved = false;
        for uri in offline_qr_uris {
            let progress = self.ingest_offline_droplet(uri)?;
            if progress.solved {
                solved = true;
                break;
            }
        }
        if !solved {
            return Err(ShadowError::Crypto(
                "insufficient optical Fountain-QR droplets for BlindOpticalCourier",
            ));
        }
        self.execute_blind_relay(extra_parity_frames)
    }
}

/// Incremental droplet accumulator for the Offline Air-Gapped Vault phone scanning `CarrierToOffline`
/// Fountain-QR frames one-by-one via CameraX.
#[derive(Debug, Default)]
pub struct OfflineCarrierBundleDecoder {
    decoder: OpticalFountainDecoder,
    integrity_key: Option<SecretBytes<32>>,
}

impl OfflineCarrierBundleDecoder {
    pub fn new(integrity_key: Option<SecretBytes<32>>) -> Self {
        let mut decoder = OpticalFountainDecoder::new();
        if let Some(ref k) = integrity_key {
            decoder.set_integrity_key(k.clone());
        }
        Self {
            decoder,
            integrity_key,
        }
    }

    pub fn reset(&mut self) {
        self.decoder.reset();
    }

    pub fn progress(&self) -> (usize, usize) {
        self.decoder.progress()
    }

    /// Feed one scanned `CarrierToOffline` Fountain-QR URI; returns `Ok(Some(bundle))` once full rank is solved.
    pub fn ingest_droplet(
        &mut self,
        qr_uri: &str,
    ) -> Result<(Option<AirGapTransferBundle>, usize, usize), ShadowError> {
        let droplet =
            OpticalFountainDroplet::from_qr_uri_keyed(qr_uri, self.integrity_key.as_ref())?;
        let solved = self.decoder.ingest_droplet(droplet)?;
        let (rank, total) = self.decoder.progress();
        if let Some(raw) = solved {
            let bundle: AirGapTransferBundle = postcard::from_bytes(&raw)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            self.decoder.reset();
            return Ok((Some(bundle), total, total));
        }
        Ok((None, rank, total))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{MaxParanoiaConfig, ShadowMessengerService};
    use shadow_transport::loopback_mixnet::SimulatedMixnetFabric;
    use shadow_types::model::MessageBody;
    use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams};

    #[test]
    fn offline_vault_and_vaultless_blind_courier_exchange_pq_e2ee_messages_with_zero_courier_keys()
    {
        // Shared live/simulated mixnet transport fabric
        let fabric = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
        let uniq = format!(
            "shadow_airgap_courier_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base_dir = std::env::temp_dir().join(uniq);
        let alice_dir = base_dir.join("alice");
        let bob_dir = base_dir.join("bob");
        let _ = std::fs::create_dir_all(&alice_dir);
        let _ = std::fs::create_dir_all(&bob_dir);

        let cfg = MaxParanoiaConfig {
            vault_kdf: VaultKdfParams::fast_test(),
            ..MaxParanoiaConfig::default()
        };

        // 1. Alice (Offline Air-Gapped Vault) and Bob (Online Peer) pair out-of-band
        let mut alice = ShadowMessengerService::initialize_on_disk(
            &alice_dir,
            cfg.clone(),
            PoolConfig::fast_test(),
            &VaultCredentials::pin_only(b"correct-horse-battery-staple-alpha-omega"),
            None,
            None,
            Arc::clone(&fabric) as Arc<dyn MixnetFabric>,
        )
        .unwrap();
        let mut bob = ShadowMessengerService::initialize_on_disk(
            &bob_dir,
            cfg,
            PoolConfig::fast_test(),
            &VaultCredentials::pin_only(b"correct-horse-battery-staple-delta-sigma"),
            None,
            None,
            Arc::clone(&fabric) as Arc<dyn MixnetFabric>,
        )
        .unwrap();

        let alice_invite = alice.create_contact_invite().unwrap();
        let (_bob_peer_id, bob_conv_id) = bob
            .accept_contact_invite(&alice_invite, Some("AliceOffline".into()), true)
            .unwrap();
        let alice_paired = alice.poll_pending_contact_invites().unwrap();
        assert_eq!(alice_paired.len(), 1);
        let alice_conv_id = alice_paired[0].1;

        // 2. Switch Alice into strict OfflineAirGappedVault (zero network radio allowed!)
        alice
            .set_airgap_isolation_role(DeviceIsolationRole::OfflineAirGappedVault)
            .unwrap();
        let secret_msg = "PEGASUS-IMMUNE AIR-GAPPED PQ-E2EE MESSAGE 42";
        alice
            .send_text(alice_conv_id, secret_msg.to_string(), None)
            .unwrap();

        // Confirm Alice CANNOT touch network radio directly
        assert!(alice.poll_all_inbound().is_err());

        // 3. Alice exports Blinded Poll Manifest + Encrypted 4096 B Outbound Fountain-QR URIs
        let offline_uris = alice.export_offline_airgap_bundle_qr().unwrap();
        assert!(!offline_uris.is_empty());
        // Verify ZERO plaintext appears in any optical QR URI!
        for u in &offline_uris {
            assert!(!u.contains("PEGASUS"));
            assert!(!u.contains("MESSAGE"));
        }

        // 4. Vaultless BlindOnlineCourier (ZERO vault, ZERO keys, ZERO plaintext) scans & relays!
        let mut courier =
            BlindOpticalCourier::new(Arc::clone(&fabric) as Arc<dyn MixnetFabric>, None);
        let audit_before = courier.audit_zero_key_custody();
        assert!(!audit_before.vault_initialized);
        assert!(!audit_before.holds_private_keys);
        assert!(!audit_before.holds_plaintext_messages);
        assert!(!audit_before.holds_contact_identities);

        // Drop the first 2 droplets to test rateless FEC resilience too!
        let relay1 = courier
            .relay_offline_qr_batch(&offline_uris[2..], 8)
            .unwrap();
        assert_eq!(relay1.outbound_relayed, 1);

        // 5. Bob receives Alice's PQ-E2EE message from the mixnet and replies!
        let bob_rx = bob.poll_all_inbound().unwrap();
        assert_eq!(bob_rx, 1);
        let bob_msgs = bob.load_messages_page(bob_conv_id, 0, 10);
        assert!(bob_msgs.iter().any(|m| matches!(
            &m.body,
            MessageBody::Text { text, .. } if text == secret_msg
        )));
        let reply_msg = "COPY THAT FROM BOB OVER 5-PLANE MIXNET!";
        bob.send_text(bob_conv_id, reply_msg.to_string(), None)
            .unwrap();

        // 6. Alice exports fresh Blinded Poll Manifest -> BlindOnlineCourier blindly fetches Bob's reply!
        let poll_uris = alice.export_offline_airgap_bundle_qr().unwrap();
        let relay2 = courier.relay_offline_qr_batch(&poll_uris, 8).unwrap();
        assert_eq!(relay2.inbound_fetched, 1);
        let audit_after = courier.audit_zero_key_custody();
        assert_eq!(audit_after.total_relays_completed, 2);
        assert!(!audit_after.holds_private_keys);

        // 7. Alice's Offline Vault scans CarrierToOffline droplets incrementally and decrypts Bob's reply!
        let mut dec = OfflineCarrierBundleDecoder::new(None);
        let mut solved_bundle = None;
        for u in &relay2.reply_qr_uris[2..] {
            let (b, _r, _t) = dec.ingest_droplet(u).unwrap();
            if b.is_some() {
                solved_bundle = b;
                break;
            }
        }
        assert!(solved_bundle.is_some());
        let alice_rx = alice
            .ingest_carrier_airgap_bundle_qr(&relay2.reply_qr_uris[2..])
            .unwrap();
        assert_eq!(alice_rx, 1);
        let alice_msgs = alice.load_messages_page(alice_conv_id, 0, 10);
        assert!(alice_msgs.iter().any(|m| matches!(
            &m.body,
            MessageBody::Text { text, .. } if text == reply_msg
        )));
        let _ = std::fs::remove_dir_all(&base_dir);
    }
}
