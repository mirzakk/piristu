//! 5-Network Orthogonal Multi-Path Threshold Split Router (`THT-05`, `VLN-65` FIXED).
//!
//! ZERO-DEFECT HARDENING:
//! - **Non-destructive PEEK before POP (`VLN-65`)**: `receive_reconstructed` checks that `>= 3`
//!   healthy planes currently hold a share BEFORE popping any share, preventing permanent packet
//!   destruction when shares arrive asynchronously!
//! - **Bounded Queue & Epoch Eviction (`VLN-65`)**: Strictly caps `MAX_PENDING_EPOCHS = 256` and
//!   `MAX_SHARES_PER_PLANE_EPOCH = 32` so dropped/unmatched epochs NEVER leak RAM!
//! - **Pluggable Real Plane Transports (`THT-05`)**: Each of the 5 disjoint planes can register a
//!   real `PlaneShareTransport` sink/source (e.g. distinct `shadow-mixnode` / `shadow-box` / WebRTC /
//!   DTN queues), and quarantined planes receive real random decoy shares on their wire sink!

use crate::canary::{CanaryMonitor, DisjointNetworkPlane};
use shadow_aont::{NetworkShare, combine_verified_subsets, split_multi_network_blinded};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::{BlindedEpochId, SecretBytes, ShadowError, WireEnvelope};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

const MAX_PENDING_EPOCHS: usize = 256;
const MAX_SHARES_PER_PLANE_EPOCH: usize = 32;

/// Pluggable transport backend for one disjoint network plane (`THT-05`).
pub trait PlaneShareTransport: Send + Sync + core::fmt::Debug {
    fn plane(&self) -> DisjointNetworkPlane;
    fn send_share(
        &self,
        target_epoch: BlindedEpochId,
        share: NetworkShare,
    ) -> Result<(), ShadowError>;
    fn poll_share(
        &self,
        target_epoch: &BlindedEpochId,
    ) -> Result<Option<NetworkShare>, ShadowError>;
}

/// Multi-plane 5-network threshold split router with non-destructive peek, bounded RAM,
/// pluggable real per-plane transports, and active poisoned-share self-healing!
#[derive(Debug)]
pub struct FivePlaneSplitRouter {
    pub canary: CanaryMonitor,
    plane_queues: HashMap<(DisjointNetworkPlane, BlindedEpochId), VecDeque<NetworkShare>>,
    epoch_order: VecDeque<BlindedEpochId>,
    plane_transports: HashMap<DisjointNetworkPlane, Arc<dyn PlaneShareTransport>>,
}

impl FivePlaneSplitRouter {
    pub fn new() -> Result<Self, ShadowError> {
        Ok(Self {
            canary: CanaryMonitor::new_max_paranoia()?,
            plane_queues: HashMap::new(),
            epoch_order: VecDeque::new(),
            plane_transports: HashMap::new(),
        })
    }

    /// Attach a real network transport backend for a specific disjoint plane (`THT-05`).
    pub fn register_plane_transport(&mut self, transport: Arc<dyn PlaneShareTransport>) {
        self.plane_transports.insert(transport.plane(), transport);
    }

    pub fn active_transport_plane_count(&self) -> usize {
        if self.plane_transports.is_empty() {
            self.canary.healthy_plane_count()
        } else {
            self.plane_transports
                .keys()
                .filter(|&&p| self.canary.is_plane_healthy(p))
                .count()
        }
    }

    fn record_epoch_and_evict(&mut self, epoch: BlindedEpochId) {
        if !self.epoch_order.contains(&epoch) {
            self.epoch_order.push_back(epoch);
            while self.epoch_order.len() > MAX_PENDING_EPOCHS {
                if let Some(evicted) = self.epoch_order.pop_front() {
                    for plane in DisjointNetworkPlane::ALL_FIVE {
                        self.plane_queues.remove(&(plane, evicted));
                    }
                }
            }
        }
    }

    fn push_local_share(
        &mut self,
        plane: DisjointNetworkPlane,
        epoch: BlindedEpochId,
        share: NetworkShare,
    ) {
        self.record_epoch_and_evict(epoch);
        let q = self.plane_queues.entry((plane, epoch)).or_default();
        if q.len() >= MAX_SHARES_PER_PLANE_EPOCH {
            q.pop_front();
        }
        q.push_back(share);
    }

    /// Split `envelope` into 5 unlinkable `(3, 5)` AONT+Shamir shares (blinded per plane using
    /// `session_plane_secret` so a Global Passive Adversary sees ZERO shared IDs across planes!).
    pub fn dispatch_split_3_of_5_blinded(
        &mut self,
        session_plane_secret: &SecretBytes<32>,
        epoch_counter: u64,
        target_epoch: BlindedEpochId,
        envelope: &WireEnvelope,
    ) -> Result<usize, ShadowError> {
        let _ = self.canary.evaluate_active_attacks();
        let shares = split_multi_network_blinded(
            envelope.as_bytes(),
            3,
            5,
            session_plane_secret.as_bytes(),
            epoch_counter,
        )?;

        let mut healthy_dispatched = 0usize;
        for (plane, share) in DisjointNetworkPlane::ALL_FIVE.into_iter().zip(shares) {
            if self.canary.is_plane_healthy(plane) {
                if let Some(transport) = self.plane_transports.get(&plane) {
                    if transport.send_share(target_epoch, share.clone()).is_ok() {
                        healthy_dispatched += 1;
                    } else {
                        self.canary.report_poisoned_plane(plane);
                    }
                } else {
                    self.push_local_share(plane, target_epoch, share);
                    healthy_dispatched += 1;
                }
            } else {
                // Active attack on this plane! Emit a pure random decoy share of identical byte length!
                let mut decoy_y = vec![0u8; share.y_bytes.len()];
                fill_hybrid_random(&mut decoy_y)?;
                let mut decoy_tag = [0u8; 32];
                fill_hybrid_random(&mut decoy_tag)?;
                let decoy = NetworkShare {
                    plane_blinded_tag: decoy_tag,
                    share_x: share.share_x,
                    threshold_k: share.threshold_k,
                    y_bytes: decoy_y,
                };
                if let Some(transport) = self.plane_transports.get(&plane) {
                    let _ = transport.send_share(target_epoch, decoy);
                }
            }
        }

        if healthy_dispatched < 3 {
            return Err(ShadowError::Transport(
                "fewer than 3 healthy disjoint network planes remain — halting real emission!"
                    .into(),
            ));
        }
        Ok(healthy_dispatched)
    }

    /// Backwards-compatible wrapper deriving an ephemeral per-epoch blinding secret from `target_epoch`.
    pub fn dispatch_split_3_of_5(
        &mut self,
        target_epoch: BlindedEpochId,
        envelope: &WireEnvelope,
    ) -> Result<usize, ShadowError> {
        let ep_secret = SecretBytes::from_array(target_epoch.0);
        self.dispatch_split_3_of_5_blinded(&ep_secret, 0, target_epoch, envelope)
    }

    /// Adaptive Verifiable `(k, m)` Splitting (`K1` FIX — eliminates `(3, 5)` live WAN blackholes!):
    /// - Filters `verified_ready_planes` strictly to planes currently healthy in `CanaryMonitor`.
    /// - When `m >= 3` verified-ready healthy planes exist: evaluates the `(3, 5)` Shamir+AONT
    ///   polynomial and dispatches each plane's canonical `share_x = (plane as u8) + 1` share ONLY
    ///   to those `m` verified-ready planes (never dropping required shares into unready/dead planes!).
    /// - When `m == 1 || m == 2`: replicates the full outer-AEAD sealed `WireEnvelope` as `threshold_k = 1`
    ///   shares across all `m` verified-ready planes so 0 messages are ever blackholed!
    pub fn dispatch_split_adaptive_blinded(
        &mut self,
        session_plane_secret: &SecretBytes<32>,
        epoch_counter: u64,
        target_epoch: BlindedEpochId,
        envelope: &WireEnvelope,
        verified_ready_planes: &[DisjointNetworkPlane],
    ) -> Result<(u8, usize), ShadowError> {
        let _ = self.canary.evaluate_active_attacks();
        let mut eligible: Vec<DisjointNetworkPlane> = Vec::new();
        for &plane in verified_ready_planes {
            if self.canary.is_plane_healthy(plane) && !eligible.contains(&plane) {
                eligible.push(plane);
            }
        }
        if eligible.is_empty() {
            return Err(ShadowError::Transport(
                "no verified-ready healthy network planes available for adaptive dispatch".into(),
            ));
        }

        if eligible.len() >= 3 {
            let shares = split_multi_network_blinded(
                envelope.as_bytes(),
                3,
                5,
                session_plane_secret.as_bytes(),
                epoch_counter,
            )?;
            let mut dispatched = 0usize;
            for plane in &eligible {
                let idx = usize::from(*plane as u8);
                let Some(share) = shares.get(idx).cloned() else {
                    continue;
                };
                if let Some(transport) = self.plane_transports.get(plane) {
                    if transport.send_share(target_epoch, share).is_ok() {
                        dispatched += 1;
                    } else {
                        self.canary.report_poisoned_plane(*plane);
                    }
                } else {
                    self.push_local_share(*plane, target_epoch, share);
                    dispatched += 1;
                }
            }
            if dispatched >= 3 {
                return Ok((3, dispatched));
            }
            // Fallback to k=1 replication across any remaining healthy ready planes if a send failed
            // mid-flight so the envelope is NEVER lost into an unrecoverable `< 3` share hole!
        }

        let mut replicated = 0usize;
        for plane in eligible {
            if !self.canary.is_plane_healthy(plane) {
                continue;
            }
            let rep_share = NetworkShare {
                plane_blinded_tag: target_epoch.0,
                share_x: (plane as u8) + 1,
                threshold_k: 1,
                y_bytes: envelope.as_bytes().to_vec(),
            };
            if let Some(transport) = self.plane_transports.get(&plane) {
                if transport.send_share(target_epoch, rep_share).is_ok() {
                    replicated += 1;
                }
            } else {
                self.push_local_share(plane, target_epoch, rep_share);
                replicated += 1;
            }
        }
        if replicated == 0 {
            return Err(ShadowError::Transport(
                "adaptive fallback replication failed on all verified-ready planes".into(),
            ));
        }
        Ok((1, replicated))
    }

    /// Convenience wrapper for `dispatch_split_adaptive_blinded` using `target_epoch` as blinding key.
    pub fn dispatch_split_adaptive(
        &mut self,
        target_epoch: BlindedEpochId,
        envelope: &WireEnvelope,
        verified_ready_planes: &[DisjointNetworkPlane],
    ) -> Result<(u8, usize), ShadowError> {
        let ep_secret = SecretBytes::from_array(target_epoch.0);
        self.dispatch_split_adaptive_blinded(
            &ep_secret,
            0,
            target_epoch,
            envelope,
            verified_ready_planes,
        )
    }

    /// Deliver an externally received share for `(plane, target_epoch)` into the bounded staging queue,
    /// enforcing Byzantine anti-slander `share.share_x == (plane as u8) + 1` validation upfront.
    pub fn ingest_external_share(
        &mut self,
        plane: DisjointNetworkPlane,
        target_epoch: BlindedEpochId,
        share: NetworkShare,
    ) {
        let expected_x = (plane as u8) + 1;
        if share.share_x != expected_x {
            self.canary.report_poisoned_plane(plane);
            return;
        }
        self.push_local_share(plane, target_epoch, share);
    }

    /// Inject a tampered/poisoned share directly onto a specific plane (used by Red-Team testing).
    pub fn poison_queued_plane_share(
        &mut self,
        plane: DisjointNetworkPlane,
        target_epoch: &BlindedEpochId,
    ) -> bool {
        if let Some(q) = self.plane_queues.get_mut(&(plane, *target_epoch))
            && let Some(front) = q.front_mut()
            && !front.y_bytes.is_empty()
        {
            front.y_bytes[0] ^= 0xFF;
            return true;
        }
        false
    }

    /// Pull any newly arrived shares from registered physical plane transports into staging queues,
    /// enforcing Byzantine anti-slander verification (`share.share_x == expected_plane_x`) so a
    /// compromised plane CANNOT forge another plane's x-index to frame an honest plane!
    fn pull_and_verify_plane_transports(&mut self, target_epoch: &BlindedEpochId) {
        let transports: Vec<(DisjointNetworkPlane, Arc<dyn PlaneShareTransport>)> = self
            .plane_transports
            .iter()
            .map(|(&p, t)| (p, Arc::clone(t)))
            .collect();
        for (plane, transport) in transports {
            if self.canary.is_plane_healthy(plane)
                && let Ok(Some(share)) = transport.poll_share(target_epoch)
            {
                let expected_x = (plane as u8) + 1;
                if share.share_x != expected_x {
                    // Active Byzantine slander attempt: plane lied about its share_x index!
                    // Quarantine the ACTUAL delivering plane immediately and drop the forged share!
                    self.canary.report_poisoned_plane(plane);
                    continue;
                }
                self.push_local_share(plane, *target_epoch, share);
            }
        }
    }

    /// Execute one real end-to-end self-loop Canary Probe round across EVERY registered physical
    /// `PlaneShareTransport`! Issues a fresh replay-protected token per plane, transmits it over
    /// the plane, polls it back, and records honest RTT/loss health in `CanaryMonitor`!
    pub fn run_live_canary_probe_round(&mut self, seq: u64) -> Result<usize, ShadowError> {
        let transports: Vec<(DisjointNetworkPlane, Arc<dyn PlaneShareTransport>)> = self
            .plane_transports
            .iter()
            .map(|(&p, t)| (p, Arc::clone(t)))
            .collect();
        let mut verified = 0usize;
        for (plane, transport) in transports {
            let token = self.canary.issue_canary_token(plane, seq);
            let canary_epoch = BlindedEpochId(token);
            let mut canary_y = vec![0u8; 64];
            canary_y[..32].copy_from_slice(&token);
            let canary_share = NetworkShare {
                plane_blinded_tag: token,
                share_x: (plane as u8) + 1,
                threshold_k: 3,
                y_bytes: canary_y,
            };
            let t0 = std::time::Instant::now();
            if transport.send_share(canary_epoch, canary_share).is_ok()
                && let Ok(Some(returned)) = transport.poll_share(&canary_epoch)
                && returned.y_bytes.len() >= 32
            {
                let mut ret_tok = [0u8; 32];
                ret_tok.copy_from_slice(&returned.y_bytes[..32]);
                let rtt_ms = t0.elapsed().as_millis().min(u64::MAX as u128) as u64;
                if self
                    .canary
                    .verify_returning_canary(plane, seq, &ret_tok, rtt_ms)
                {
                    verified += 1;
                }
            }
        }
        Ok(verified)
    }

    /// Collect shares arriving across all available planes WITHOUT destroying partial arrivals (`VLN-65` FIXED!).
    /// Peeks first to ensure `>= 3` healthy planes have shares ready, verifies `share.share_x == plane_x`
    /// anti-slander invariants, runs Byzantine `combine_verified_subsets`, quarantines poisoned planes in
    /// `CanaryMonitor`, and returns `WireEnvelope`!
    pub fn receive_reconstructed(
        &mut self,
        target_epoch: &BlindedEpochId,
    ) -> Result<Option<WireEnvelope>, ShadowError> {
        self.pull_and_verify_plane_transports(target_epoch);

        // 0. Fast-path: if any healthy plane delivered a k=1 replicated outer-AEAD cell (adaptive
        //    1-of-1 / 1-of-2 fallback), consume and return it cleanly without waiting for 3 planes!
        for plane in DisjointNetworkPlane::ALL_FIVE {
            if !self.canary.is_plane_healthy(plane) {
                continue;
            }
            if let Some(q) = self.plane_queues.get_mut(&(plane, *target_epoch))
                && let Some(front) = q.front()
                && front.threshold_k == 1
                && let Ok(env) = WireEnvelope::new_checked(front.y_bytes.clone())
            {
                let _ = q.pop_front();
                if q.is_empty() {
                    self.plane_queues.remove(&(plane, *target_epoch));
                }
                return Ok(Some(env));
            }
        }

        // 1. Inspect front shares non-destructively: ONLY pop & quarantine entries whose share_x
        //    mismatches their delivering plane (forged slander), preserving all valid front shares!
        let mut peeked_planes = Vec::new();
        let mut peeked_shares = Vec::new();
        let mut delivering_plane_for_x = HashMap::new();
        for plane in DisjointNetworkPlane::ALL_FIVE {
            if !self.canary.is_plane_healthy(plane) {
                continue;
            }
            let expected_x = (plane as u8) + 1;
            let mut valid_front = None;
            if let Some(q) = self.plane_queues.get_mut(&(plane, *target_epoch)) {
                while let Some(front) = q.front() {
                    if front.share_x != expected_x {
                        let _ = q.pop_front();
                        self.canary.report_poisoned_plane(plane);
                    } else {
                        valid_front = Some(front.clone());
                        break;
                    }
                }
                if q.is_empty() {
                    self.plane_queues.remove(&(plane, *target_epoch));
                }
            }
            if let Some(share) = valid_front {
                delivering_plane_for_x.insert(share.share_x, plane);
                peeked_planes.push(plane);
                peeked_shares.push(share);
            }
        }

        if peeked_shares.len() < 3 {
            // Preserve valid partial shares until >= 3 healthy planes have delivered!
            return Ok(None);
        }

        let healthy_plane_count = DisjointNetworkPlane::ALL_FIVE
            .into_iter()
            .filter(|&p| self.canary.is_plane_healthy(p))
            .count();

        match combine_verified_subsets(&peeked_shares) {
            Ok((raw, poisoned_xs)) => {
                // Consume the participating front shares ONLY after reconstruction succeeded!
                for plane in peeked_planes {
                    if let Some(q) = self.plane_queues.get_mut(&(plane, *target_epoch)) {
                        let _ = q.pop_front();
                        if q.is_empty() {
                            self.plane_queues.remove(&(plane, *target_epoch));
                        }
                    }
                }
                for bad_x in &poisoned_xs {
                    if let Some(&actual_plane) = delivering_plane_for_x.get(bad_x) {
                        self.canary.report_poisoned_plane(actual_plane);
                    } else if let Some(bad_plane) = DisjointNetworkPlane::from_share_x(*bad_x) {
                        self.canary.report_poisoned_plane(bad_plane);
                    }
                }
                Ok(Some(WireEnvelope::new_checked(raw)?))
            }
            Err(e) => {
                // If fewer than all healthy planes have arrived, keep honest shares staged so a
                // subsequent healthy plane can resolve the 3-of-5 threshold!
                if peeked_planes.len() < healthy_plane_count {
                    return Ok(None);
                }
                // All healthy planes delivered and reconstruction still failed: evict the stale set.
                for plane in peeked_planes {
                    if let Some(q) = self.plane_queues.get_mut(&(plane, *target_epoch)) {
                        let _ = q.pop_front();
                        if q.is_empty() {
                            self.plane_queues.remove(&(plane, *target_epoch));
                        }
                    }
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn five_plane_router_preserves_partial_arrivals_survives_poisoning_and_quarantines() {
        let mut router = FivePlaneSplitRouter::new().unwrap();
        let epoch = BlindedEpochId([0x77; 32]);
        let original = WireEnvelope::dummy_standard().unwrap();
        let secret = SecretBytes::<32>::random().unwrap();

        // Test non-destructive peek when only 2 shares arrive first!
        let shares =
            split_multi_network_blinded(original.as_bytes(), 3, 5, secret.as_bytes(), 99).unwrap();
        router.ingest_external_share(DisjointNetworkPlane::NymFiveHop, epoch, shares[0].clone());
        router.ingest_external_share(
            DisjointNetworkPlane::KatzenpostEchomixPq,
            epoch,
            shares[1].clone(),
        );
        // Must return Ok(None) WITHOUT popping shares 0 & 1!
        assert!(router.receive_reconstructed(&epoch).unwrap().is_none());
        // 3rd share arrives asynchronously -> recovers exact original!
        router.ingest_external_share(
            DisjointNetworkPlane::VerifiableVrfMix,
            epoch,
            shares[2].clone(),
        );
        assert_eq!(
            router.receive_reconstructed(&epoch).unwrap().unwrap(),
            original
        );

        // Full 5-plane dispatch + 2 Byzantine poisoned planes!
        let epoch2 = BlindedEpochId([0x88; 32]);
        let sent = router
            .dispatch_split_3_of_5_blinded(&secret, 42, epoch2, &original)
            .unwrap();
        assert_eq!(sent, 5);

        assert!(router.poison_queued_plane_share(DisjointNetworkPlane::NymFiveHop, &epoch2));
        assert!(router.poison_queued_plane_share(DisjointNetworkPlane::StegozoaWebRtc, &epoch2));

        let recovered = router.receive_reconstructed(&epoch2).unwrap().unwrap();
        assert_eq!(recovered, original);
        assert!(
            !router
                .canary
                .is_plane_healthy(DisjointNetworkPlane::NymFiveHop)
        );
        assert!(
            !router
                .canary
                .is_plane_healthy(DisjointNetworkPlane::StegozoaWebRtc)
        );
        assert!(
            router
                .canary
                .is_plane_healthy(DisjointNetworkPlane::KatzenpostEchomixPq)
        );
    }
}
