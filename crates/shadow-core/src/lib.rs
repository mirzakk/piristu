#![forbid(unsafe_code)]

//! SHADOW-Ω Unified Client Core Orchestrator (MAX-PARANOIA Zero-Defect Defaults).
//!
//! Coordinates all 8 defense layers inside a single memory-safe Rust engine:
//! - Layer 1: Anti-DPI Obfuscation (AmneziaWG / QUIC-MASQUE / WebTunnel / Snowflake + LoRa RS-FEC + Blackout DTN)
//! - Layer 2: Real 5-Hop Constant-Size PQ-Sphinx Mixnet (`shadow-mixnode`) + `m-of-n` Directory + Diversity/Canary
//! - Layer 3: Continuous Constant-Rate Poisson Shaper (`AsyncPoissonDriver`) + Zero-Leak Bundled Piggybacker
//! - Layer 4: Deadlock-Free Sliding-Window BACAP (`64`) + Signed Blinded Invites + XOR-PIR + `N=2048` RLWE-PIR / Compact `1312 B` PQ-OMR + Groove
//! - Layer 5: Quad-PQXDH + Continuous Transactional SPQR + RFC 9420 TreeKEM PQ-MLS + Ristretto255 ZK-SMP + Mutual OTP
//! - Layer 6: Truly Headerless 3-Slot `blob_cache_0.bin` Plausible-Deniability Vault + StrongBox Shred + Locked Spooler
//! - Layer 7: Multi-Format Pure-Rust CDR + Non-Rigid Anti-PRNU + MP4 Scrubber + Uniform 4096B Files + LPC-McAdams Voice
//! - Layer 8: Thin Hardened Android Shell via real `jni` C-ABI (`shadow-ffi`) + `ParcelFileDescriptor` Isolated CDR

pub mod airgap_courier;
pub mod human_shield;
pub mod live_network;
pub mod locked_spooler;
pub mod omega;
pub mod service;

pub use service::{GroupDcNetRoundStatus, McElieceUpgradeStatus, ShadowMessengerService};

use shadow_cdr::StrictCdrGuard;
use shadow_crypto::{
    aead::seal, kem::HybridKemKeypair, padding::seal_into_uniform_4096_cells,
    ratchet::TripleRatchetState,
};
use shadow_mailbox::MailboxCapability;
use shadow_transport::{
    adapters::MixBackendKind,
    diversity::{DiversityGuard, DiversityPolicy},
    obfuscation::{DpiObfuscationMode, TransportLatencyProfile},
    shaper::{ConstantRatePoissonShaper, ShaperConfig},
};
use shadow_types::{EnvelopeKind, SecretBytes, ShadowError};
use shadow_vault::{PlausibleDeniabilityVault, VaultKdfParams};

/// Uncompromising MAX-PARANOIA configuration (zero optimization shortcuts).
#[derive(Debug, Clone)]
pub struct MaxParanoiaConfig {
    pub mix_backend: MixBackendKind,
    pub dpi_mode: DpiObfuscationMode,
    pub latency_profile: TransportLatencyProfile,
    pub diversity_policy: DiversityPolicy,
    pub shaper_config: ShaperConfig,
    pub vault_kdf: VaultKdfParams,
    pub enable_oblivious_delegate: bool,
    pub enable_blackout_dtn_fallback: bool,
}

impl Default for MaxParanoiaConfig {
    fn default() -> Self {
        Self {
            mix_backend: MixBackendKind::ShadowPqSphinx5Hop,
            dpi_mode: DpiObfuscationMode::AmneziaWg,
            latency_profile: TransportLatencyProfile::Terrestrial,
            diversity_policy: DiversityPolicy::default(),
            shaper_config: ShaperConfig::default(),
            vault_kdf: VaultKdfParams::max_paranoia(),
            enable_oblivious_delegate: true,
            enable_blackout_dtn_fallback: true,
        }
    }
}

/// Low-level engine facade preserved for lightweight bootstrap tests.
#[derive(Debug)]
pub struct ShadowEngine {
    pub config: MaxParanoiaConfig,
    pub diversity_guard: DiversityGuard,
    pub traffic_shaper: ConstantRatePoissonShaper,
    pub cdr_guard: StrictCdrGuard,
    pub vault: PlausibleDeniabilityVault,
    ephemeral_identity: HybridKemKeypair,
}

impl ShadowEngine {
    /// Boot a fresh MAX-PARANOIA SHADOW engine instance.
    pub fn bootstrap(config: MaxParanoiaConfig) -> Result<Self, ShadowError> {
        let vault = PlausibleDeniabilityVault::create_empty(config.vault_kdf)?;
        let diversity_guard = DiversityGuard::new(config.diversity_policy.clone());
        let traffic_shaper = ConstantRatePoissonShaper::new(config.shaper_config.clone());
        let ephemeral_identity = HybridKemKeypair::generate()?;

        Ok(Self {
            config,
            diversity_guard,
            traffic_shaper,
            cdr_guard: StrictCdrGuard::default(),
            vault,
            ephemeral_identity,
        })
    }

    pub fn onboarding_public_key(&self) -> &shadow_crypto::kem::HybridKemPublicKey {
        self.ephemeral_identity.public_key()
    }

    /// Encrypt, outer-seal into exact uniform `4096 B` cell(s) (`VLN-02`), and queue into constant-rate shaper.
    pub fn queue_direct_message(
        &mut self,
        ratchet: &mut TripleRatchetState,
        mailbox: &mut MailboxCapability,
        plaintext: &[u8],
    ) -> Result<(), ShadowError> {
        let msg_key = ratchet.next_send_message_key()?;
        let ticket = mailbox.current_ticket();
        let sealed_inner = seal(&msg_key, &ticket.epoch_id.0, plaintext)?;
        let outer_key = SecretBytes::from_array(ticket.outer_cell_key);
        let cells = seal_into_uniform_4096_cells(
            &outer_key,
            &ticket.epoch_id,
            EnvelopeKind::DirectMessage,
            &sealed_inner,
        )?;
        for env in cells {
            self.traffic_shaper.enqueue_real(env);
        }
        mailbox.advance_epoch();
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use shadow_types::STANDARD_ENVELOPE_BYTES;

    #[test]
    fn end_to_end_skeleton_queues_outer_sealed_uniform_4096b_envelope() {
        let cfg = MaxParanoiaConfig {
            vault_kdf: VaultKdfParams::fast_test(),
            ..MaxParanoiaConfig::default()
        };
        let mut engine = ShadowEngine::bootstrap(cfg).expect("bootstrap");
        let mut ratchet =
            TripleRatchetState::from_pqxdh_root(SecretBytes::<32>::random().unwrap()).unwrap();
        let mut mailbox =
            MailboxCapability::from_shared_secret(SecretBytes::<32>::random().unwrap());

        engine
            .queue_direct_message(&mut ratchet, &mut mailbox, b"hello from max paranoia core")
            .expect("queue");
        assert_eq!(engine.traffic_shaper.pending_real(), 1);
        assert_eq!(mailbox.current_epoch(), 1);

        let (wire, is_real) = engine.traffic_shaper.next_wire_envelope().unwrap();
        assert!(is_real);
        assert_eq!(wire.len(), STANDARD_ENVELOPE_BYTES);
    }
}
