//! Plane 5 — Optional Nym Mainnet Gateway Slot / Local Plane-5 Bus.
//!
//! Current Maturity: Local share-bus scaffold for optional Nym zk-nym gateway integration.
//! For production live 5-hop PQ-Sphinx mixnet routing today, use `LiveNetworkMixnetFabric`
//! (`crates/shadow-core/src/live_network.rs`) with `servers/shadow-mixnode`, `servers/shadow-box`,
//! and `servers/shadow-delegate`.

use crate::config::{PlaneBootstrapState, PlaneStatusReport};
use crate::roaming::RoamingController;
use shadow_aont::NetworkShare;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_transport::canary::DisjointNetworkPlane;
use shadow_transport::multipath::PlaneShareTransport;
use shadow_types::{BlindedEpochId, ShadowError};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

type Plane5Store = HashMap<[u8; 32], VecDeque<NetworkShare>>;

/// Plane 5: Optional Nym Mainnet Sphinx Gateway (with zk-nym token) or Custom Shadow Cluster Plane.
pub struct NymOrClusterPlane {
    gateway_uri: Option<String>,
    local_simulation_only: bool,
    state: Mutex<PlaneBootstrapState>,
    local_store: Arc<Mutex<Plane5Store>>,
    shares_sent: AtomicU64,
    shares_received: AtomicU64,
    circuit_purges: AtomicU64,
}

impl core::fmt::Debug for NymOrClusterPlane {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NymOrClusterPlane")
            .field("gateway_uri", &self.gateway_uri)
            .field("local_simulation_only", &self.local_simulation_only)
            .finish()
    }
}

impl NymOrClusterPlane {
    pub fn new(
        gateway_uri: Option<String>,
        local_simulation_only: bool,
        shared_store: Option<Arc<Mutex<Plane5Store>>>,
    ) -> Self {
        let state = if local_simulation_only {
            PlaneBootstrapState::Ready {
                circuit_hops: 5,
                rtt_ms: 22,
            }
        } else if gateway_uri.is_some() {
            PlaneBootstrapState::Degraded {
                reason: "Optional Nym gateway client adapter planned for v1.2.x (use configure_live_network for 5-hop PQ-Sphinx clusters)".into(),
            }
        } else {
            PlaneBootstrapState::Disabled
        };
        Self {
            gateway_uri,
            local_simulation_only,
            state: Mutex::new(state),
            local_store: shared_store.unwrap_or_else(|| Arc::new(Mutex::new(HashMap::new()))),
            shares_sent: AtomicU64::new(0),
            shares_received: AtomicU64::new(0),
            circuit_purges: AtomicU64::new(0),
        }
    }

    pub fn shared_store(&self) -> Arc<Mutex<Plane5Store>> {
        Arc::clone(&self.local_store)
    }

    pub fn set_disabled(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Disabled;
    }

    pub fn on_roaming_purge(&self) {
        self.circuit_purges.fetch_add(1, Ordering::Relaxed);
    }

    pub fn spawn_roaming_watcher(self: &Arc<Self>, roaming: &RoamingController) {
        let mut rx = roaming.subscribe_purge();
        let plane = Arc::clone(self);
        tokio::spawn(async move {
            while rx.recv().await.is_ok() {
                plane.on_roaming_purge();
            }
        });
    }

    pub fn status_report(&self) -> PlaneStatusReport {
        PlaneStatusReport {
            plane_id: "plane5_nym_or_cluster".into(),
            display_name: if self.gateway_uri.is_some() {
                "Nym Mainnet / Custom 5-Hop Cluster".into()
            } else {
                "Optional Nym Mainnet (Disabled)".into()
            },
            state: self.state.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            shares_sent: self.shares_sent.load(Ordering::Relaxed),
            shares_received: self.shares_received.load(Ordering::Relaxed),
            circuit_purges: self.circuit_purges.load(Ordering::Relaxed),
        }
    }

    fn slot_key(epoch: &BlindedEpochId) -> [u8; 32] {
        *dual_prf_combine_parts("SHADOW-NYM-CLUSTER-SLOT-V1", &[&epoch.0]).as_bytes()
    }
}

impl PlaneShareTransport for NymOrClusterPlane {
    fn plane(&self) -> DisjointNetworkPlane {
        DisjointNetworkPlane::OffGridDtnMesh
    }

    fn send_share(
        &self,
        target_epoch: BlindedEpochId,
        share: NetworkShare,
    ) -> Result<(), ShadowError> {
        const MAX_NYM_STORE_KEYS: usize = 4_096;
        let key = Self::slot_key(&target_epoch);
        {
            let mut store = self.local_store.lock().unwrap_or_else(|e| e.into_inner());
            if store.len() >= MAX_NYM_STORE_KEYS
                && !store.contains_key(&key)
                && let Some(evict_k) = store.keys().next().copied()
            {
                store.remove(&evict_k);
            }
            let q = store.entry(key).or_default();
            if q.len() >= 64 {
                q.pop_front();
            }
            q.push_back(share);
        }
        self.shares_sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_share(
        &self,
        target_epoch: &BlindedEpochId,
    ) -> Result<Option<NetworkShare>, ShadowError> {
        let key = Self::slot_key(target_epoch);
        let mut store = self.local_store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(q) = store.get_mut(&key) else {
            return Ok(None);
        };
        let item = q.pop_front();
        if q.is_empty() {
            store.remove(&key);
        }
        if item.is_some() {
            self.shares_received.fetch_add(1, Ordering::Relaxed);
        }
        Ok(item)
    }
}
