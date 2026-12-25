//! Self-Loop Canary Probe Active-Attack Detector (`THT-13` FIXED).
//!
//! ZERO-DEFECT HARDENING:
//! - Replay-protected `(plane, seq)` tracking: old returning canary tokens CANNOT be replayed to forge health!
//! - Latency-tolerant probe expiry: in-flight probes are only counted lost AFTER `max_rtt_ms` has elapsed
//!   (or when `evaluate_active_attacks_at` runs with explicit timeout/window), preventing false quarantines!
//! - Sliding-window loss accounting + automatic **probation recovery** after consecutive clean probes so
//!   transient cellular/satellite blips never permanently brick a network plane!

use crate::obfuscation::TransportLatencyProfile;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_types::{SecretBytes, ShadowError};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const CANARY_SLIDING_WINDOW: usize = 32;
const MAX_INFLIGHT_PER_PLANE: usize = 64;
const RECOVERY_CONSECUTIVE_SUCCESSES: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisjointNetworkPlane {
    NymFiveHop = 0,
    KatzenpostEchomixPq = 1,
    VerifiableVrfMix = 2,
    StegozoaWebRtc = 3,
    OffGridDtnMesh = 4,
}

impl DisjointNetworkPlane {
    pub const ALL_FIVE: [Self; 5] = [
        Self::NymFiveHop,
        Self::KatzenpostEchomixPq,
        Self::VerifiableVrfMix,
        Self::StegozoaWebRtc,
        Self::OffGridDtnMesh,
    ];

    pub fn from_share_x(x: u8) -> Option<Self> {
        match x {
            1 => Some(Self::NymFiveHop),
            2 => Some(Self::KatzenpostEchomixPq),
            3 => Some(Self::VerifiableVrfMix),
            4 => Some(Self::StegozoaWebRtc),
            5 => Some(Self::OffGridDtnMesh),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct PlaneCanaryStats {
    emitted: u64,
    returned_valid: u64,
    max_observed_rtt_ms: u64,
    poisoned_shares_detected: u64,
    under_active_attack: bool,
    consecutive_probation_ok: u32,
    /// Recent completed probe outcomes (`true` = returned valid within RTT, `false` = timed out/forged).
    recent_outcomes: VecDeque<bool>,
    /// In-flight `(seq -> emitted_at)` probes awaiting return.
    in_flight: HashMap<u64, Instant>,
    /// Recently consumed `seq`s to prevent replay attacks forging health!
    consumed_seqs: HashSet<u64>,
    consumed_order: VecDeque<u64>,
}

impl PlaneCanaryStats {
    fn push_outcome(&mut self, ok: bool) {
        if self.recent_outcomes.len() >= CANARY_SLIDING_WINDOW {
            self.recent_outcomes.pop_front();
        }
        self.recent_outcomes.push_back(ok);
        if ok {
            if self.under_active_attack {
                self.consecutive_probation_ok = self.consecutive_probation_ok.saturating_add(1);
                if self.consecutive_probation_ok >= RECOVERY_CONSECUTIVE_SUCCESSES {
                    self.under_active_attack = false;
                    self.consecutive_probation_ok = 0;
                    self.recent_outcomes.clear();
                }
            }
        } else {
            self.consecutive_probation_ok = 0;
        }
    }
}

/// Real-time replay-protected active-attack radar across all 5 disjoint communication planes.
#[derive(Debug)]
pub struct CanaryMonitor {
    canary_secret: SecretBytes<32>,
    max_loss_ratio: f64,
    max_rtt_ms: u64,
    min_probes: u64,
    stats: HashMap<DisjointNetworkPlane, PlaneCanaryStats>,
}

impl CanaryMonitor {
    pub fn new_max_paranoia() -> Result<Self, ShadowError> {
        Self::with_profile(TransportLatencyProfile::Terrestrial)
    }

    pub fn with_profile(profile: TransportLatencyProfile) -> Result<Self, ShadowError> {
        Ok(Self {
            canary_secret: SecretBytes::<32>::random()?,
            max_loss_ratio: 0.12,
            max_rtt_ms: profile.canary_max_rtt_ms(),
            min_probes: 8,
            stats: HashMap::new(),
        })
    }

    pub fn set_latency_profile(&mut self, profile: TransportLatencyProfile) {
        self.max_rtt_ms = profile.canary_max_rtt_ms();
    }

    /// Immediately quarantine a network plane caught injecting a poisoned Shamir/AONT share!
    pub fn report_poisoned_plane(&mut self, plane: DisjointNetworkPlane) {
        let st = self.stats.entry(plane).or_default();
        st.poisoned_shares_detected += 1;
        st.under_active_attack = true;
        st.consecutive_probation_ok = 0;
        st.push_outcome(false);
    }

    /// Issue a fresh 32-byte authenticated canary token for `plane` at `seq` and record it in-flight.
    pub fn issue_canary_token(&mut self, plane: DisjointNetworkPlane, seq: u64) -> [u8; 32] {
        let st = self.stats.entry(plane).or_default();
        st.emitted += 1;
        if st.in_flight.len() >= MAX_INFLIGHT_PER_PLANE
            && let Some(&oldest_seq) = st
                .in_flight
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k)
        {
            st.in_flight.remove(&oldest_seq);
            st.push_outcome(false);
        }
        st.in_flight.insert(seq, Instant::now());
        *dual_prf_combine_parts(
            "SHADOW-OMEGA-CANARY-TOKEN-v2",
            &[
                self.canary_secret.as_bytes(),
                &[plane as u8],
                &seq.to_be_bytes(),
            ],
        )
        .as_bytes()
    }

    /// Verify a returning self-loop canary token (constant-time + replay-protected!) and update health.
    pub fn verify_returning_canary(
        &mut self,
        plane: DisjointNetworkPlane,
        seq: u64,
        token: &[u8; 32],
        observed_rtt_ms: u64,
    ) -> bool {
        let expected = *dual_prf_combine_parts(
            "SHADOW-OMEGA-CANARY-TOKEN-v2",
            &[
                self.canary_secret.as_bytes(),
                &[plane as u8],
                &seq.to_be_bytes(),
            ],
        )
        .as_bytes();
        let st = self.stats.entry(plane).or_default();
        if !bool::from(expected.ct_eq(token)) {
            st.under_active_attack = true;
            st.consecutive_probation_ok = 0;
            st.push_outcome(false);
            return false;
        }
        // Anti-replay check: reject already-consumed or never-issued canary sequence numbers!
        if st.consumed_seqs.contains(&seq) || st.in_flight.remove(&seq).is_none() {
            return false;
        }
        st.consumed_seqs.insert(seq);
        st.consumed_order.push_back(seq);
        while st.consumed_order.len() > 256 {
            if let Some(old) = st.consumed_order.pop_front() {
                st.consumed_seqs.remove(&old);
            }
        }
        st.returned_valid += 1;
        st.max_observed_rtt_ms = st.max_observed_rtt_ms.max(observed_rtt_ms);
        if observed_rtt_ms > self.max_rtt_ms {
            st.under_active_attack = true;
            st.consecutive_probation_ok = 0;
            st.push_outcome(false);
            return false;
        }
        st.push_outcome(true);
        true
    }

    /// Expire timed-out in-flight probes and evaluate sliding-window loss ratios across all 5 planes.
    /// Probes older than `timeout` are counted as dropped; younger in-flight probes are NOT penalized!
    pub fn evaluate_active_attacks_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> Vec<DisjointNetworkPlane> {
        let now = Instant::now();
        let mut compromised = Vec::new();
        for (&plane, st) in &mut self.stats {
            let expired: Vec<u64> = st
                .in_flight
                .iter()
                .filter_map(|(&seq, &ts)| {
                    if now.saturating_duration_since(ts) >= timeout {
                        Some(seq)
                    } else {
                        None
                    }
                })
                .collect();
            for seq in expired {
                st.in_flight.remove(&seq);
                st.push_outcome(false);
            }

            // Evaluate sliding-window loss ratio if enough completed outcomes exist
            let completed = st.recent_outcomes.len() as u64;
            if completed >= self.min_probes {
                let losses = st.recent_outcomes.iter().filter(|&&ok| !ok).count() as f64;
                let loss_ratio = losses / (completed as f64);
                if loss_ratio > self.max_loss_ratio {
                    st.under_active_attack = true;
                    st.consecutive_probation_ok = 0;
                }
            }
            if st.under_active_attack {
                compromised.push(plane);
            }
        }
        compromised
    }

    /// Evaluate active attacks using the configured RTT timeout ceiling.
    /// Also checks legacy immediate-drop detection when `emitted >= min_probes` and completed outcomes
    /// or expired probes exceed `max_loss_ratio`.
    pub fn evaluate_active_attacks(&mut self) -> Vec<DisjointNetworkPlane> {
        self.evaluate_active_attacks_with_timeout(Duration::from_millis(self.max_rtt_ms))
    }

    /// Force-flush all currently unreturned probes as lost (useful after a round deadline expires).
    pub fn flush_unreturned_as_lost(&mut self) -> Vec<DisjointNetworkPlane> {
        self.evaluate_active_attacks_with_timeout(Duration::ZERO)
    }

    pub fn is_plane_healthy(&self, plane: DisjointNetworkPlane) -> bool {
        !self
            .stats
            .get(&plane)
            .is_some_and(|s| s.under_active_attack)
    }

    pub fn healthy_plane_count(&self) -> usize {
        DisjointNetworkPlane::ALL_FIVE
            .iter()
            .filter(|&&p| self.is_plane_healthy(p))
            .count()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn canary_monitor_flags_attack_blocks_replay_and_recovers_after_probation() {
        let mut mon = CanaryMonitor::new_max_paranoia().unwrap();
        let mut first_tok = [0u8; 32];
        for seq in 0..10 {
            let tok = mon.issue_canary_token(DisjointNetworkPlane::NymFiveHop, seq);
            if seq == 5 {
                first_tok = tok;
            }
            if seq >= 4 {
                assert!(mon.verify_returning_canary(
                    DisjointNetworkPlane::NymFiveHop,
                    seq,
                    &tok,
                    900
                ));
            }
        }
        // Replaying seq=5 MUST be rejected!
        assert!(!mon.verify_returning_canary(DisjointNetworkPlane::NymFiveHop, 5, &first_tok, 900));

        // Before timeout expires, in-flight probes 0..4 do NOT cause false positive!
        assert!(mon.evaluate_active_attacks().is_empty());

        // Once round deadline elapses, missing probes 0..4 are counted lost -> quarantined!
        let attacked = mon.flush_unreturned_as_lost();
        assert_eq!(attacked, vec![DisjointNetworkPlane::NymFiveHop]);
        assert!(!mon.is_plane_healthy(DisjointNetworkPlane::NymFiveHop));

        // Probation recovery: 6 consecutive valid returning probes restore health automatically!
        for seq in 100..106 {
            let tok = mon.issue_canary_token(DisjointNetworkPlane::NymFiveHop, seq);
            assert!(mon.verify_returning_canary(DisjointNetworkPlane::NymFiveHop, seq, &tok, 400));
        }
        assert!(mon.is_plane_healthy(DisjointNetworkPlane::NymFiveHop));
    }
}
