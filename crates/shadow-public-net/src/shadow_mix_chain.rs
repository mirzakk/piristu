//! Peer-Assisted **Shadow Mix Chain** (`2–3` Hop PQ-Sphinx Poisson Delay Relays over Tor/I2P/Veilid)
//! & **Delayed-Release Pre-Loading Queue** (`shadow-public-net` Phase 2/3).
//!
//! Even when using zero-server public dead-drops (Nostr/I2P/Veilid/BEP-44), direct drop-and-fetch
//! correlation could still be attempted by a global timing adversary watching drop timestamps.
//! `ShadowMixChain` wraps every `4096 B` `WireEnvelope` inside a constant-size (`13,248 B`)
//! `2..=3`-hop `PqSphinxPacket` routed through volunteer peer `.onion` / I2P / Veilid relays,
//! each holding the packet for an independent CSPRNG exponential Poisson delay BEFORE forwarding
//! or dropping at the final dead-drop slot!

use serde::{Deserialize, Serialize};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_crypto::kem::HybridKemPublicKey;
use shadow_transport::adapters::{
    PqSphinxPacket, PqSphinxPeelOutcome, SphinxFinalInstruction, SphinxHopTarget, SphinxReplayCache,
};
use shadow_types::{BlindedEpochId, ShadowError, WireEnvelope};
use std::collections::VecDeque;
use std::time::Duration;

/// Public descriptor of a peer-assisted Shadow Mix relay reachable over `.onion`, `.b32.i2p`, or Veilid.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRelayDescriptor {
    pub node_id: String,
    /// Overlay endpoint (`<id>.onion:443`, `<hash>.b32.i2p:443`, or `veilid://<route>`).
    pub overlay_addr: String,
    pub kem_pk: HybridKemPublicKey,
    pub mean_poisson_delay_ms: u64,
}

/// Peer-assisted `2..=3`-hop PQ-Sphinx mix chain builder & relay peel engine.
#[derive(Debug)]
pub struct ShadowMixChain {
    relays: Vec<PeerRelayDescriptor>,
    replay_cache: SphinxReplayCache,
}

impl ShadowMixChain {
    pub fn new(relays: Vec<PeerRelayDescriptor>) -> Self {
        Self {
            relays,
            replay_cache: SphinxReplayCache::new(8192),
        }
    }

    pub fn relay_count(&self) -> usize {
        self.relays.len()
    }

    /// Select `2` or `3` distinct peer relays randomly using hybrid CSPRNG and wrap `envelope`
    /// into a constant-size `13,248 B` `PqSphinxPacket` targeting `target_epoch`!
    pub fn wrap_for_peer_chain(
        &self,
        hop_count: usize,
        target_epoch: BlindedEpochId,
        final_deaddrop_addr: &str,
        envelope: &WireEnvelope,
    ) -> Result<(String, PqSphinxPacket), ShadowError> {
        let clamped_hops = hop_count.clamp(2, 3);
        if self.relays.len() < clamped_hops {
            return Err(ShadowError::Transport(format!(
                "ShadowMixChain requires >= {clamped_hops} peer relays, have {}",
                self.relays.len()
            )));
        }

        // Fisher-Yates CSPRNG sample without replacement
        let mut indices: Vec<usize> = (0..self.relays.len()).collect();
        for i in 0..clamped_hops {
            let mut r = [0u8; 8];
            fill_hybrid_random(&mut r)?;
            let j = i + (u64::from_le_bytes(r) as usize % (indices.len() - i));
            indices.swap(i, j);
        }

        let mut hops = Vec::with_capacity(clamped_hops);
        for &idx in &indices[..clamped_hops] {
            let r = &self.relays[idx];
            hops.push(SphinxHopTarget {
                node_id: r.node_id.clone(),
                next_addr: r.overlay_addr.clone(),
                kem_pk: r.kem_pk.clone(),
            });
        }
        let first_addr = hops[0].next_addr.clone();
        let pkt = PqSphinxPacket::wrap_route(
            &hops,
            SphinxFinalInstruction::BoxPut {
                box_addr: final_deaddrop_addr.to_string(),
                epoch_id: target_epoch.0,
                fanout: false,
                ttl_secs: 86_400,
                write_auth_token: None,
                pow_nonce: 0,
                pow_bits: 0,
            },
            envelope,
        )?;
        Ok((first_addr, pkt))
    }

    /// Sample an independent exponential Poisson holding delay for a relay hop.
    pub fn sample_hop_delay(mean_ms: u64) -> Result<Duration, ShadowError> {
        let mut r = [0u8; 8];
        fill_hybrid_random(&mut r)?;
        let u = ((u64::from_be_bytes(r) >> 11) as f64 + 1.0) / ((1u64 << 53) as f64);
        let ms = (-(u.ln()) * (mean_ms.max(50) as f64)).clamp(25.0, 15_000.0);
        Ok(Duration::from_millis(ms as u64))
    }

    /// Relay node helper: verify MAC + anti-replay and peel one layer from an inbound `PqSphinxPacket`.
    pub fn peel_and_deduplicate(
        &mut self,
        node_id: &str,
        node_kp: &shadow_crypto::kem::HybridKemKeypair,
        packet: &PqSphinxPacket,
    ) -> Result<PqSphinxPeelOutcome, ShadowError> {
        let outcome = packet.peel_hop(node_id, node_kp)?;
        let tag = match &outcome {
            PqSphinxPeelOutcome::Forward { replay_tag, .. }
            | PqSphinxPeelOutcome::FinalDeliver { replay_tag, .. } => *replay_tag,
        };
        self.replay_cache.check_and_insert(tag)?;
        Ok(outcome)
    }
}

/// Delayed-Release Pre-Loading Queue: allows envelopes to be pre-staged across future randomized
/// release timestamps so an observer cannot correlate local UI send actions with dead-drop deposits!
#[derive(Debug, Default)]
pub struct DelayedReleaseQueue {
    items: VecDeque<(u64, BlindedEpochId, WireEnvelope)>,
}

impl DelayedReleaseQueue {
    pub fn enqueue_with_random_delay(
        &mut self,
        now_ms: u64,
        min_delay_ms: u64,
        max_delay_ms: u64,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<u64, ShadowError> {
        const MAX_DELAY_MS: u64 = 86_400_000; // 24h hard cap preventing u64 overflow / div-by-zero
        let lo = min_delay_ms.min(MAX_DELAY_MS);
        let hi = max_delay_ms.clamp(lo, MAX_DELAY_MS);
        let span = hi.saturating_sub(lo).saturating_add(1);
        let mut r = [0u8; 8];
        fill_hybrid_random(&mut r)?;
        let jitter = u64::from_le_bytes(r) % span;
        let release_at = now_ms.saturating_add(lo.saturating_add(jitter));
        if self.items.len() >= 512 {
            self.items.pop_front();
        }
        self.items.push_back((release_at, epoch_id, envelope));
        Ok(release_at)
    }

    pub fn drain_ready(&mut self, now_ms: u64) -> Vec<(BlindedEpochId, WireEnvelope)> {
        let mut ready = Vec::new();
        let mut pending = VecDeque::with_capacity(self.items.len());
        while let Some((ts, ep, env)) = self.items.pop_front() {
            if ts <= now_ms {
                ready.push((ep, env));
            } else {
                pending.push_back((ts, ep, env));
            }
        }
        self.items = pending;
        ready
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}
