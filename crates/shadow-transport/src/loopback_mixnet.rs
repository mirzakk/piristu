//! Realistic 5-Hop In-Process Mixnet Router & Sharded Blinded Mailbox Hub (Zero-Panic).
//!
//! Includes optional packet-drop & reordering chaos injector for Red-Team sliding-window tests!

use crate::adapters::{BoxFuture, MixBackendKind, MixTransport};
use crate::diversity::{DiversityGuard, DiversityPolicy, MixNodeDescriptor};
use crate::obfuscation::DpiObfuscationMode;
use shadow_types::{BlindedEpochId, ShadowError, WireEnvelope};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Unified transport & blinded mailbox fabric contract implemented by BOTH:
/// 1. `SimulatedMixnetFabric` (in-process deterministic loopback & chaos simulator for unit tests),
/// 2. `LiveNetworkMixnetFabric` (REAL live TCP/UDP `PQ-Noise` + DPI obfuscation + `AsyncPoissonDriver`
///    + live `shadow-box` / `shadow-delegate` production servers!).
pub trait MixnetFabric: Send + Sync + core::fmt::Debug {
    fn active_route(&self) -> &[MixNodeDescriptor];
    fn deposit_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError>;
    fn deposit_fanout_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        self.deposit_through_mixnet(epoch_id, envelope, true)
    }
    fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope>;
    /// Pipelined concurrent batch one-shot fetch for BACAP sliding-window & CBR voice RX polling.
    fn fetch_once_batch(&self, epoch_ids: &[BlindedEpochId]) -> Vec<Option<WireEnvelope>> {
        epoch_ids.iter().map(|ep| self.fetch_once(ep)).collect()
    }
    fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope>;
    /// Pipelined batch deposit for multi-chunk attachments (`LIVE-BUG-17` — preserves identical 5-hop PQ-Sphinx!).
    fn deposit_batch_through_mixnet(
        &self,
        items: Vec<(BlindedEpochId, WireEnvelope, bool, bool)>,
    ) -> Result<(), ShadowError> {
        for (epoch_id, envelope, fanout, is_real) in items {
            if fanout {
                self.deposit_fanout_through_mixnet(epoch_id, envelope)?;
            } else {
                self.deposit_through_mixnet(epoch_id, envelope, is_real)?;
            }
        }
        Ok(())
    }
    /// Pipelined batch fanout read for multi-chunk attachment downloads (`LIVE-BUG-17`).
    fn read_all_fanout_batch(&self, epoch_ids: &[BlindedEpochId]) -> Vec<Vec<WireEnvelope>> {
        epoch_ids
            .iter()
            .map(|ep| self.read_all_fanout(ep))
            .collect()
    }
    fn telemetry(&self) -> (u64, u64);
    fn is_live_network(&self) -> bool {
        false
    }
    /// Honest count of real external PQ-Sphinx mixnode hops actually configured (0 = simulated/direct).
    fn real_mixnet_hops(&self) -> usize {
        0
    }
    /// Honest count of active healthy disjoint network planes actually delivering traffic.
    fn active_planes(&self) -> usize {
        1
    }
    fn configured_endpoints(&self) -> Vec<String> {
        Vec::new()
    }
    fn dpi_mode(&self) -> DpiObfuscationMode {
        DpiObfuscationMode::AmneziaWg
    }
    fn set_dpi_mode(&self, _mode: DpiObfuscationMode) {}
    /// Instant roaming circuit/connection pool purge hook (overridden by live network fabrics).
    fn notify_roaming_purge(&self) {}
    /// True when the fabric runs over high-latency multi-hop public circuits (e.g. Tor+Nostr)
    /// where live CBR voice calls should multiplex onto 1 persistent blinded stream bucket per
    /// direction instead of polling 16 distinct per-frame buckets every 200 ms (`O1` FIX).
    fn prefers_single_stream_voice_bucket(&self) -> bool {
        false
    }
    /// Honest estimated round-trip latency in milliseconds for voice call transport guidance (`O1`).
    fn estimated_rtt_ms(&self) -> u32 {
        if self.is_live_network() { 220 } else { 15 }
    }
}

/// Shared 5-hop simulated mixnet fabric + multi-replica blinded mailbox store.
#[derive(Debug)]
pub struct SimulatedMixnetFabric {
    route: Vec<MixNodeDescriptor>,
    guard: Mutex<DiversityGuard>,
    mailboxes: Mutex<HashMap<BlindedEpochId, VecDeque<WireEnvelope>>>,
    real_emitted: Mutex<u64>,
    cover_emitted: Mutex<u64>,
    /// Optional Red-Team chaos knob: drop every `N`-th real packet (`0` = no artificial loss).
    drop_every_nth_real: Mutex<u64>,
    dpi_mode: Mutex<DpiObfuscationMode>,
}

impl SimulatedMixnetFabric {
    /// Boot a 5-hop ASN/Org/Jurisdiction-diverse mixnet fabric (`IS -> CH -> RO -> NO -> FI`).
    pub fn new_five_hop_diverse() -> Result<Arc<Self>, ShadowError> {
        let route = vec![
            MixNodeDescriptor {
                node_id: "entry-gw-is-01".into(),
                asn: 49101,
                hosting_org: "Reykjavik Privacy Coop".into(),
                jurisdiction_iso2: "IS".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
            MixNodeDescriptor {
                node_id: "mix-L1-ch-02".into(),
                asn: 58202,
                hosting_org: "Zurich Mix Foundation".into(),
                jurisdiction_iso2: "CH".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
            MixNodeDescriptor {
                node_id: "mix-L2-ro-03".into(),
                asn: 61303,
                hosting_org: "Bucharest Relay Guild".into(),
                jurisdiction_iso2: "RO".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
            MixNodeDescriptor {
                node_id: "mix-L3-no-04".into(),
                asn: 62404,
                hosting_org: "Oslo Fjord Nodes".into(),
                jurisdiction_iso2: "NO".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
            MixNodeDescriptor {
                node_id: "exit-gw-fi-05".into(),
                asn: 63505,
                hosting_org: "Helsinki Anon Net".into(),
                jurisdiction_iso2: "FI".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
        ];

        let guard = DiversityGuard::new(DiversityPolicy::default());
        guard.validate_route(&route)?;

        Ok(Arc::new(Self {
            route,
            guard: Mutex::new(guard),
            mailboxes: Mutex::new(HashMap::new()),
            real_emitted: Mutex::new(0),
            cover_emitted: Mutex::new(0),
            drop_every_nth_real: Mutex::new(0),
            dpi_mode: Mutex::new(DpiObfuscationMode::AmneziaWg),
        }))
    }

    pub fn active_route(&self) -> &[MixNodeDescriptor] {
        &self.route
    }

    /// Enable deterministic chaos packet loss (`every_n = 5` drops 20% of real packets).
    pub fn set_chaos_drop_every_nth(&self, every_n: u64) {
        *self
            .drop_every_nth_real
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = every_n;
    }

    /// Route a fixed-size envelope through all 5 validated mix hops into a blinded mailbox slot.
    pub fn deposit_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError> {
        {
            let guard = self.guard.lock().unwrap_or_else(|e| e.into_inner());
            guard.validate_route(&self.route)?;
        }
        if is_real {
            let mut real_cnt = self.real_emitted.lock().unwrap_or_else(|e| e.into_inner());
            *real_cnt += 1;
            let drop_mod = *self
                .drop_every_nth_real
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if drop_mod > 0 && (*real_cnt).is_multiple_of(drop_mod) {
                // Simulate mixnet drop silently!
                return Ok(());
            }
            drop(real_cnt);
            self.mailboxes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(epoch_id)
                .or_default()
                .push_back(envelope);
        } else {
            *self.cover_emitted.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        }
        Ok(())
    }

    /// Consume-once fetch from a blinded DM/Invite/SURB mailbox slot.
    pub fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope> {
        let mut map = self.mailboxes.lock().unwrap_or_else(|e| e.into_inner());
        let q = map.get_mut(epoch_id)?;
        let item = q.pop_front();
        if q.is_empty() {
            map.remove(epoch_id);
        }
        item
    }

    /// Non-destructive fanout read from a Group / File Chunk blinded mailbox slot.
    pub fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope> {
        self.mailboxes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(epoch_id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn telemetry(&self) -> (u64, u64) {
        (
            *self.real_emitted.lock().unwrap_or_else(|e| e.into_inner()),
            *self.cover_emitted.lock().unwrap_or_else(|e| e.into_inner()),
        )
    }
}

impl MixnetFabric for SimulatedMixnetFabric {
    fn active_route(&self) -> &[MixNodeDescriptor] {
        SimulatedMixnetFabric::active_route(self)
    }

    fn deposit_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError> {
        SimulatedMixnetFabric::deposit_through_mixnet(self, epoch_id, envelope, is_real)
    }

    fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope> {
        SimulatedMixnetFabric::fetch_once(self, epoch_id)
    }

    fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope> {
        SimulatedMixnetFabric::read_all_fanout(self, epoch_id)
    }

    fn telemetry(&self) -> (u64, u64) {
        SimulatedMixnetFabric::telemetry(self)
    }

    fn dpi_mode(&self) -> DpiObfuscationMode {
        *self.dpi_mode.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_dpi_mode(&self, mode: DpiObfuscationMode) {
        *self.dpi_mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    }
}

/// Client adapter implementing `MixTransport` backed by `SimulatedMixnetFabric`.
#[derive(Debug, Clone)]
pub struct SimulatedMixnetAdapter {
    fabric: Arc<SimulatedMixnetFabric>,
    inbound_epoch: BlindedEpochId,
}

impl SimulatedMixnetAdapter {
    pub fn new(fabric: Arc<SimulatedMixnetFabric>, inbound_epoch: BlindedEpochId) -> Self {
        Self {
            fabric,
            inbound_epoch,
        }
    }
}

impl MixTransport for SimulatedMixnetAdapter {
    fn backend_kind(&self) -> MixBackendKind {
        MixBackendKind::InMemoryTestLoopback
    }

    fn active_route(&self) -> &[MixNodeDescriptor] {
        self.fabric.active_route()
    }

    fn send_envelope<'a>(
        &'a self,
        recipient_route_tag: &'a [u8],
        envelope: WireEnvelope,
    ) -> BoxFuture<'a, Result<(), ShadowError>> {
        Box::pin(async move {
            let epoch_arr: [u8; 32] = recipient_route_tag.try_into().map_err(|_| {
                ShadowError::Transport("expected 32-byte BlindedEpochId tag".into())
            })?;
            self.fabric
                .deposit_through_mixnet(BlindedEpochId(epoch_arr), envelope, true)
        })
    }

    fn recv_envelope<'a>(&'a self) -> BoxFuture<'a, Result<WireEnvelope, ShadowError>> {
        Box::pin(async move {
            self.fabric
                .fetch_once(&self.inbound_epoch)
                .ok_or_else(|| ShadowError::Transport("no envelope ready".into()))
        })
    }
}
