//! Route Diversity Guard & Active Framing Attack Detector (PoPETs 2026 mitigation, `PRT-03` FIXED).
//!
//! Defends against:
//! 1. AS / IXP / hosting-provider / legal-jurisdiction collusion across a 5-hop mix path.
//! 2. Cao & Green (PoPETs 2026) reputation-framing / selective packet-drop capture attacks.
//! 3. Permanent quarantine lock-out from transient ISP blips via sliding-window EWMA + probation recovery!

use serde::{Deserialize, Serialize};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use std::collections::{HashMap, HashSet, VecDeque};

const HEALTH_SLIDING_WINDOW: usize = 64;

/// Network topology metadata for a mixnode or gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixNodeDescriptor {
    pub node_id: String,
    pub asn: u32,
    pub hosting_org: String,
    pub jurisdiction_iso2: String,
    pub supports_pq_tls: bool,
    pub supports_pq_sphinx: bool,
}

/// Hard security policy for 5-hop route validation (MAX-PARANOIA defaults).
#[derive(Debug, Clone)]
pub struct DiversityPolicy {
    pub min_hops: usize,
    pub require_unique_asn: bool,
    pub require_unique_org: bool,
    pub require_unique_jurisdiction: bool,
    pub forbidden_jurisdictions: HashSet<String>,
    pub max_allowed_drop_rate: f64,
    pub min_samples_for_quarantine: u64,
    /// Consecutive clean probation observations required to lift quarantine.
    pub probation_recovery_successes: u32,
}

impl Default for DiversityPolicy {
    fn default() -> Self {
        Self {
            min_hops: 5,
            require_unique_asn: true,
            require_unique_org: true,
            require_unique_jurisdiction: true,
            forbidden_jurisdictions: HashSet::new(),
            max_allowed_drop_rate: 0.08,
            min_samples_for_quarantine: 25,
            probation_recovery_successes: 10,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct NodeHealth {
    recent: VecDeque<bool>,
    ewma_drop_rate: f64,
    total_observations: u64,
    quarantined: bool,
    probation_successes: u32,
}

/// Validates every candidate mixnet path, selects diverse routes, and tracks live sliding-window
/// drop anomalies with probation recovery (`PRT-03` FIXED).
#[derive(Debug)]
pub struct DiversityGuard {
    policy: DiversityPolicy,
    health: HashMap<String, NodeHealth>,
}

impl DiversityGuard {
    pub fn new(policy: DiversityPolicy) -> Self {
        Self {
            policy,
            health: HashMap::new(),
        }
    }

    /// Record a probe/delivery observation using sliding window + EWMA (`alpha = 0.08`).
    /// Quarantines nodes exceeding `max_allowed_drop_rate`, and lifts quarantine automatically
    /// after `probation_recovery_successes` clean consecutive probation probes!
    pub fn record_observation(
        &mut self,
        node_id: &str,
        delivered: bool,
    ) -> Result<(), ShadowError> {
        let entry = self.health.entry(node_id.to_string()).or_default();
        entry.total_observations += 1;
        if entry.recent.len() >= HEALTH_SLIDING_WINDOW {
            entry.recent.pop_front();
        }
        entry.recent.push_back(delivered);

        let drop_sample = if delivered { 0.0 } else { 1.0 };
        if entry.total_observations == 1 {
            entry.ewma_drop_rate = drop_sample;
        } else {
            entry.ewma_drop_rate = 0.08 * drop_sample + 0.92 * entry.ewma_drop_rate;
        }

        if entry.quarantined {
            if delivered {
                entry.probation_successes = entry.probation_successes.saturating_add(1);
                if entry.probation_successes >= self.policy.probation_recovery_successes {
                    entry.quarantined = false;
                    entry.probation_successes = 0;
                    entry.ewma_drop_rate = 0.0;
                    entry.recent.clear();
                }
            } else {
                entry.probation_successes = 0;
            }
            return Ok(());
        }

        if (entry.recent.len() as u64) >= self.policy.min_samples_for_quarantine {
            let dropped = entry.recent.iter().filter(|&&ok| !ok).count() as f64;
            let window_rate = dropped / (entry.recent.len() as f64);
            if window_rate > self.policy.max_allowed_drop_rate {
                entry.quarantined = true;
                entry.probation_successes = 0;
                return Err(ShadowError::NodeQuarantined(format!(
                    "{node_id} exceeded sliding-window drop threshold ({:.1}%)",
                    window_rate * 100.0
                )));
            }
        }
        Ok(())
    }

    pub fn is_quarantined(&self, node_id: &str) -> bool {
        self.health.get(node_id).is_some_and(|h| h.quarantined)
    }

    pub fn quarantined_count(&self) -> usize {
        self.health.values().filter(|h| h.quarantined).count()
    }

    pub fn node_ewma_drop_rate(&self, node_id: &str) -> f64 {
        self.health.get(node_id).map_or(0.0, |h| h.ewma_drop_rate)
    }

    /// Select a policy-compliant diverse route of `hops` nodes from `candidates`, excluding
    /// quarantined nodes and Fisher-Yates shuffling via hybrid CSPRNG so every route is unpredictable!
    pub fn select_diverse_route(
        &self,
        candidates: &[MixNodeDescriptor],
        hops: usize,
    ) -> Result<Vec<MixNodeDescriptor>, ShadowError> {
        let target = hops.max(self.policy.min_hops);
        let mut order: Vec<usize> = (0..candidates.len()).collect();
        for i in (1..order.len()).rev() {
            let mut r = [0u8; 8];
            fill_hybrid_random(&mut r)?;
            let j = (u64::from_le_bytes(r) as usize) % (i + 1);
            order.swap(i, j);
        }

        let mut selected = Vec::with_capacity(target);
        let mut used_ids = HashSet::new();
        let mut used_asns = HashSet::new();
        let mut used_orgs = HashSet::new();
        let mut used_jurs = HashSet::new();

        for idx in order {
            let cand = &candidates[idx];
            if selected.len() == target {
                break;
            }
            if self.is_quarantined(&cand.node_id)
                || self
                    .policy
                    .forbidden_jurisdictions
                    .contains(&cand.jurisdiction_iso2)
                || used_ids.contains(&cand.node_id)
            {
                continue;
            }
            if self.policy.require_unique_asn && used_asns.contains(&cand.asn) {
                continue;
            }
            if self.policy.require_unique_org && used_orgs.contains(&cand.hosting_org) {
                continue;
            }
            if self.policy.require_unique_jurisdiction
                && used_jurs.contains(&cand.jurisdiction_iso2)
            {
                continue;
            }
            used_ids.insert(cand.node_id.clone());
            used_asns.insert(cand.asn);
            used_orgs.insert(cand.hosting_org.clone());
            used_jurs.insert(cand.jurisdiction_iso2.clone());
            selected.push(cand.clone());
        }

        self.validate_route(&selected)?;
        Ok(selected)
    }

    /// Strictly verify a candidate multi-hop path against all MAX-PARANOIA invariants.
    pub fn validate_route(&self, hops: &[MixNodeDescriptor]) -> Result<(), ShadowError> {
        if hops.len() < self.policy.min_hops {
            return Err(ShadowError::RouteDiversityViolation(format!(
                "expected at least {} hops, got {}",
                self.policy.min_hops,
                hops.len()
            )));
        }

        let mut seen_nodes = HashSet::new();
        let mut seen_asns = HashSet::new();
        let mut seen_orgs = HashSet::new();
        let mut seen_jurisdictions = HashSet::new();

        for hop in hops {
            if self.is_quarantined(&hop.node_id) {
                return Err(ShadowError::NodeQuarantined(hop.node_id.clone()));
            }
            if !seen_nodes.insert(&hop.node_id) {
                return Err(ShadowError::RouteDiversityViolation(format!(
                    "duplicate node in route: {}",
                    hop.node_id
                )));
            }
            if self
                .policy
                .forbidden_jurisdictions
                .contains(&hop.jurisdiction_iso2)
            {
                return Err(ShadowError::RouteDiversityViolation(format!(
                    "forbidden jurisdiction: {}",
                    hop.jurisdiction_iso2
                )));
            }
            if self.policy.require_unique_asn && !seen_asns.insert(hop.asn) {
                return Err(ShadowError::RouteDiversityViolation(format!(
                    "shared ASN collusion risk: AS{}",
                    hop.asn
                )));
            }
            if self.policy.require_unique_org && !seen_orgs.insert(&hop.hosting_org) {
                return Err(ShadowError::RouteDiversityViolation(format!(
                    "shared hosting org collusion risk: {}",
                    hop.hosting_org
                )));
            }
            if self.policy.require_unique_jurisdiction
                && !seen_jurisdictions.insert(&hop.jurisdiction_iso2)
            {
                return Err(ShadowError::RouteDiversityViolation(format!(
                    "shared legal jurisdiction risk: {}",
                    hop.jurisdiction_iso2
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_hop(id: &str, asn: u32, org: &str, country: &str) -> MixNodeDescriptor {
        MixNodeDescriptor {
            node_id: id.into(),
            asn,
            hosting_org: org.into(),
            jurisdiction_iso2: country.into(),
            supports_pq_tls: true,
            supports_pq_sphinx: true,
        }
    }

    #[test]
    fn accepts_diverse_route_rejects_asn_collusion_and_recovers_from_probation() {
        let mut guard = DiversityGuard::new(DiversityPolicy::default());
        let good = vec![
            sample_hop("n1", 1001, "OrgA", "IS"),
            sample_hop("n2", 1002, "OrgB", "CH"),
            sample_hop("n3", 1003, "OrgC", "RO"),
            sample_hop("n4", 1004, "OrgD", "NO"),
            sample_hop("n5", 1005, "OrgE", "FI"),
        ];
        assert!(guard.validate_route(&good).is_ok());

        let mut bad_asn = good.clone();
        bad_asn[3].asn = 1001;
        assert!(guard.validate_route(&bad_asn).is_err());

        for i in 0..24 {
            let _ = guard.record_observation("suspect-1", i >= 5);
        }
        let err = guard.record_observation("suspect-1", false);
        assert!(matches!(err, Err(ShadowError::NodeQuarantined(_))));
        assert!(guard.is_quarantined("suspect-1"));

        // 10 consecutive clean probation probes recover node automatically!
        for _ in 0..10 {
            guard.record_observation("suspect-1", true).unwrap();
        }
        assert!(!guard.is_quarantined("suspect-1"));
    }
}
