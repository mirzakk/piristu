//! Unified **`GlobalZeroServerFabric`** (`MixnetFabric` Implementation) Orchestrating
//! 5 Orthogonal Global Planes (`Tor` + `I2P Hidden` + `Veilid WSS` + `BitTorrent BEP-44` + `Nym/Cluster`)
//! with `(3, 5)` AONT+Shamir Splitting, Staggered Activation, & Instant Roaming Circuit Purge!

use crate::bep44_plane::Bep44MainlinePlane;
use crate::config::{GlobalNetProfile, PlaneStatusReport, PublicNetConfig};
use crate::i2p_plane::{DEFAULT_TOR_PROXIED_I2P_RESEEDS, I2pHiddenPlane};
use crate::nym_plane::NymOrClusterPlane;
use crate::roaming::{RoamingController, StaggerSchedule};
use crate::tor_plane::TorNostrDeadDropPlane;
use crate::veilid_plane::VeilidDhtWssPlane;
use sha2::{Digest, Sha256};
use shadow_aont::NetworkShare;
use shadow_transport::diversity::MixNodeDescriptor;
use shadow_transport::loopback_mixnet::MixnetFabric;
use shadow_transport::multipath::{FivePlaneSplitRouter, PlaneShareTransport};
use shadow_transport::obfuscation::DpiObfuscationMode;
use shadow_types::{BlindedEpochId, ShadowError, WireEnvelope};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const MAX_FANOUT_EPOCHS: usize = 1_024;
const MAX_SEEN_ENVELOPE_DIGESTS: usize = 4_096;

#[derive(Debug, Clone, Copy)]
struct EnabledPlanes {
    tor: bool,
    i2p: bool,
    veilid: bool,
    bep44: bool,
    nym: bool,
}

impl EnabledPlanes {
    fn for_profile(profile: GlobalNetProfile) -> Self {
        match profile {
            GlobalNetProfile::SinglePlaneTorOnly => Self {
                tor: true,
                i2p: false,
                veilid: false,
                bep44: false,
                nym: false,
            },
            GlobalNetProfile::BalancedDualPlane => Self {
                tor: true,
                i2p: false,
                veilid: false,
                bep44: true,
                nym: false,
            },
            GlobalNetProfile::MaxParanoiaMultiPlane => Self {
                tor: true,
                i2p: true,
                veilid: true,
                bep44: true,
                nym: false,
            },
            GlobalNetProfile::CustomShadowCluster => Self {
                tor: false,
                i2p: false,
                veilid: false,
                bep44: false,
                nym: true,
            },
            GlobalNetProfile::HybridGlobalPlusCluster => Self {
                tor: true,
                i2p: true,
                veilid: true,
                bep44: true,
                nym: true,
            },
        }
    }

    fn count(self) -> usize {
        usize::from(self.tor)
            + usize::from(self.i2p)
            + usize::from(self.veilid)
            + usize::from(self.bep44)
            + usize::from(self.nym)
    }
}

type SeenEnvelopeCache = (VecDeque<[u8; 32]>, HashSet<[u8; 32]>);

/// Unified Zero-Server Global Multi-Network Fabric usable directly as `Arc<dyn MixnetFabric>`!
pub struct GlobalZeroServerFabric {
    config: PublicNetConfig,
    enabled: EnabledPlanes,
    roaming: Arc<RoamingController>,
    watchers_spawned: AtomicBool,
    stagger: StaggerSchedule,
    runtime: Option<Arc<tokio::runtime::Runtime>>,
    tor_plane: Arc<TorNostrDeadDropPlane>,
    i2p_plane: Arc<I2pHiddenPlane>,
    veilid_plane: Arc<VeilidDhtWssPlane>,
    bep44_plane: Arc<Bep44MainlinePlane>,
    nym_plane: Arc<NymOrClusterPlane>,
    router: Mutex<FivePlaneSplitRouter>,
    peer_mix_chain: Mutex<Option<crate::shadow_mix_chain::ShadowMixChain>>,
    delayed_release: Mutex<crate::shadow_mix_chain::DelayedReleaseQueue>,
    fanout_mirror: Mutex<HashMap<BlindedEpochId, VecDeque<WireEnvelope>>>,
    seen_envelopes: Mutex<SeenEnvelopeCache>,
    route_descriptors: Vec<MixNodeDescriptor>,
    dpi_mode: Mutex<DpiObfuscationMode>,
    real_emitted: AtomicU64,
    cover_emitted: AtomicU64,
    peer_mix_chain_dispatches: AtomicU64,
}

impl core::fmt::Debug for GlobalZeroServerFabric {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GlobalZeroServerFabric")
            .field("profile", &self.config.profile)
            .field("circuit_epoch", &self.roaming.current_epoch())
            .field("real_emitted", &self.real_emitted.load(Ordering::Relaxed))
            .field("cover_emitted", &self.cover_emitted.load(Ordering::Relaxed))
            .finish()
    }
}

impl GlobalZeroServerFabric {
    /// Construct a new `GlobalZeroServerFabric` wired strictly to the planes enabled by `config.profile`!
    pub fn new(config: PublicNetConfig) -> Result<Arc<Self>, ShadowError> {
        let mut enabled = EnabledPlanes::for_profile(config.profile);
        // PRIVACY GUARD (CRITICAL-3): In live WAN mode, `MaxParanoiaMultiPlane` MUST NOT expose
        // the device's raw public IP via UDP BitTorrent Mainline DHT unless a SOCKS5 UDP proxy is
        // configured! Users who explicitly want Tor + BEP-44 DHT can select `BalancedDualPlane`
        // or `HybridGlobalPlusCluster`.
        if !config.local_simulation_only
            && config.profile == GlobalNetProfile::MaxParanoiaMultiPlane
            && config.socks5_udp_proxy.is_none()
        {
            enabled.bep44 = false;
        }
        let roaming = Arc::new(RoamingController::new());
        let stagger = if config.local_simulation_only {
            StaggerSchedule::immediate_for_test()
        } else {
            StaggerSchedule::sample(config.stagger_min_secs, config.stagger_max_secs)?
        };

        let runtime = if config.local_simulation_only {
            None
        } else {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(3)
                .thread_name("shadow-pubnet")
                .enable_all()
                .build()
                .map_err(|e| ShadowError::Transport(format!("pubnet tokio runtime: {e}")))?;
            Some(Arc::new(rt))
        };

        let tor_plane = Arc::new(TorNostrDeadDropPlane::new(
            config.pluggable_transport.clone(),
            config.custom_bridges.clone(),
            config.nostr_dead_drop_relays.clone(),
            config.k_anon_prefix_bits,
            config.local_simulation_only,
            config.cache_dir.clone(),
            None,
        ));
        let i2p_plane = Arc::new(I2pHiddenPlane::new_with_relays(
            config.local_simulation_only,
            config.i2p_garlic_relays.clone(),
            None,
        )?);
        let veilid_plane = Arc::new(VeilidDhtWssPlane::new(
            config.veilid_wss_bootstraps.clone(),
            config.local_simulation_only,
            None,
        ));
        let bep44_plane = Arc::new(Bep44MainlinePlane::new_with_cache(
            config.bep44_bootstrap_nodes.clone(),
            config.cache_dir.clone(),
            config.socks5_udp_proxy.clone(),
            config.local_simulation_only,
            None,
        ));
        let nym_plane = Arc::new(NymOrClusterPlane::new(
            config.nym_gateway_uri.clone(),
            config.local_simulation_only,
            None,
        ));
        if let Some(ref rt) = runtime {
            let h = rt.handle().clone();
            tor_plane.set_runtime_handle(h.clone());
            i2p_plane.set_runtime_handle(h.clone());
            veilid_plane.set_runtime_handle(h.clone());
            bep44_plane.set_runtime_handle(h.clone());
            nym_plane.set_runtime_handle(h);
        }

        let mut router = FivePlaneSplitRouter::new()?;
        let mut route_descriptors = Vec::new();
        if enabled.tor {
            router.register_plane_transport(Arc::clone(&tor_plane) as Arc<dyn PlaneShareTransport>);
            route_descriptors.push(MixNodeDescriptor {
                node_id: "plane1-tor-arti".into(),
                asn: 0,
                hosting_org: "Tor Global Volunteer Network".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            });
        } else {
            tor_plane.set_disabled();
        }
        if enabled.i2p {
            router.register_plane_transport(Arc::clone(&i2p_plane) as Arc<dyn PlaneShareTransport>);
            route_descriptors.push(MixNodeDescriptor {
                node_id: "plane2-i2p-emissary".into(),
                asn: 0,
                hosting_org: "I2P Hidden NTCP2 Elligator2".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            });
        } else {
            i2p_plane.set_disabled();
        }
        if enabled.veilid {
            router.register_plane_transport(
                Arc::clone(&veilid_plane) as Arc<dyn PlaneShareTransport>
            );
            route_descriptors.push(MixNodeDescriptor {
                node_id: "plane3-veilid-wss".into(),
                asn: 0,
                hosting_org: "Veilid Safety-Route DHT".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            });
        } else {
            veilid_plane.set_disabled();
        }
        if enabled.bep44 {
            router
                .register_plane_transport(Arc::clone(&bep44_plane) as Arc<dyn PlaneShareTransport>);
            route_descriptors.push(MixNodeDescriptor {
                node_id: "plane4-bep44-dht".into(),
                asn: 0,
                hosting_org: "BitTorrent Mainline BEP-44".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            });
        } else {
            bep44_plane.set_disabled();
        }
        if enabled.nym {
            router.register_plane_transport(Arc::clone(&nym_plane) as Arc<dyn PlaneShareTransport>);
            route_descriptors.push(MixNodeDescriptor {
                node_id: "plane5-nym-cluster".into(),
                asn: 0,
                hosting_org: "Nym Mainnet / Shadow Cluster".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            });
        } else {
            nym_plane.set_disabled();
        }

        let peer_mix_chain = if config.peer_mix_relays.len() >= 2 {
            Some(crate::shadow_mix_chain::ShadowMixChain::new(
                config.peer_mix_relays.clone(),
            ))
        } else {
            None
        };

        Ok(Arc::new(Self {
            config,
            enabled,
            roaming,
            watchers_spawned: AtomicBool::new(false),
            stagger,
            runtime,
            tor_plane,
            i2p_plane,
            veilid_plane,
            bep44_plane,
            nym_plane,
            router: Mutex::new(router),
            peer_mix_chain: Mutex::new(peer_mix_chain),
            delayed_release: Mutex::new(crate::shadow_mix_chain::DelayedReleaseQueue::default()),
            fanout_mirror: Mutex::new(HashMap::new()),
            seen_envelopes: Mutex::new((VecDeque::new(), HashSet::new())),
            route_descriptors,
            dpi_mode: Mutex::new(DpiObfuscationMode::WebTunnel),
            real_emitted: AtomicU64::new(0),
            cover_emitted: AtomicU64::new(0),
            peer_mix_chain_dispatches: AtomicU64::new(0),
        }))
    }

    /// Attach a live 5-hop PQ-Sphinx `LiveNetworkMixnetFabric` (or cluster) to Plane 5!
    pub fn attach_cluster_fabric(&self, cluster: Arc<dyn MixnetFabric>) {
        self.nym_plane.attach_cluster_fabric(cluster);
    }

    /// Configure peer-assisted 2–3 hop `ShadowMixChain` relay descriptors at runtime.
    pub fn configure_peer_mix_chain(
        &self,
        relays: Vec<crate::shadow_mix_chain::PeerRelayDescriptor>,
    ) {
        let mut g = self
            .peer_mix_chain
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *g = if relays.len() >= 2 {
            Some(crate::shadow_mix_chain::ShadowMixChain::new(relays))
        } else {
            None
        };
    }

    /// Number of envelopes routed through 2–3 hop Peer-Assisted `ShadowMixChain` PQ-Sphinx relays (`Y9`).
    pub fn peer_mix_chain_dispatches(&self) -> u64 {
        self.peer_mix_chain_dispatches.load(Ordering::Relaxed)
    }

    /// Export any still-pending `DelayedReleaseQueue` items so shutdown/lock persists them without RAM loss (`Y9`).
    pub fn export_pending_delayed_release(&self) -> Vec<(BlindedEpochId, WireEnvelope)> {
        self.delayed_release
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain_ready(u64::MAX)
    }

    /// Flush any delayed-release envelopes whose randomized release timestamp has arrived!
    pub fn drain_delayed_release_now(&self) -> usize {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let ready = self
            .delayed_release
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain_ready(now_ms);
        let mut flushed = 0usize;
        for (ep, env) in ready {
            if self.dispatch_immediate(ep, env, true).is_ok() {
                flushed += 1;
            }
        }
        flushed
    }

    /// Spawn staggered multi-network activation tasks (`0s` for Plane 1 Tor; `8..=45s` randomized
    /// jitter for secondary planes!) and wire every enabled plane to `RoamingController` (once!).
    /// Safe to invoke from synchronous Android JNI threads via the fabric's dedicated Tokio runtime!
    pub fn spawn_staggered_bootstrap(self: &Arc<Self>) {
        if self.watchers_spawned.swap(true, Ordering::AcqRel) {
            return;
        }
        let handle = match self
            .runtime
            .as_ref()
            .map(|r| r.handle().clone())
            .or_else(|| tokio::runtime::Handle::try_current().ok())
        {
            Some(h) => h,
            None => return,
        };
        let _guard = handle.enter();
        if self.enabled.tor {
            self.tor_plane.spawn_roaming_watcher(&self.roaming);
        }
        if self.enabled.i2p {
            self.i2p_plane.spawn_roaming_watcher(&self.roaming);
        }
        if self.enabled.veilid {
            self.veilid_plane.spawn_roaming_watcher(&self.roaming);
        }
        if self.enabled.bep44 {
            self.bep44_plane.spawn_roaming_watcher(&self.roaming);
        }
        if self.enabled.nym {
            self.nym_plane.spawn_roaming_watcher(&self.roaming);
        }

        let d0 = self.stagger.plane_delays[0];
        let d1 = self.stagger.plane_delays[1];
        let d2 = self.stagger.plane_delays[2];
        let d3 = self.stagger.plane_delays[3];
        let d4 = self.stagger.plane_delays[4];

        if self.enabled.tor {
            let tor = Arc::clone(&self.tor_plane);
            tokio::spawn(async move {
                if !d0.is_zero() {
                    tokio::time::sleep(d0).await;
                }
                let _ = tor.bootstrap_embedded_tor().await;
            });
        }

        if self.enabled.i2p {
            let i2p = Arc::clone(&self.i2p_plane);
            let tor = Arc::clone(&self.tor_plane);
            let local_sim = self.config.local_simulation_only;
            tokio::spawn(async move {
                if !d1.is_zero() {
                    tokio::time::sleep(d1).await;
                }
                if local_sim {
                    i2p.mark_reseeded_and_ready(Vec::new());
                    return;
                }
                let mut reseed_blobs = Vec::new();
                #[cfg(feature = "embedded-tor")]
                {
                    // Wait briefly for Tor plane readiness before Tor-proxied .su3 reseed fetch
                    for _ in 0..20 {
                        if tor.is_ready() {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    if tor.is_ready() {
                        for host in DEFAULT_TOR_PROXIED_I2P_RESEEDS {
                            if let Ok(su3) = i2p
                                .fetch_su3_reseed_via_tor(&tor, host, "/i2pseeds.su3")
                                .await
                            {
                                reseed_blobs.push(su3);
                                break;
                            }
                        }
                    }
                }
                #[cfg(not(feature = "embedded-tor"))]
                {
                    let _ = (&tor, DEFAULT_TOR_PROXIED_I2P_RESEEDS);
                }
                // Boot real embedded emissary-core Hidden-Mode Router + live SAMv3 session!
                let _ = i2p.start_live_embedded_router(reseed_blobs).await;
            });
        }

        if self.enabled.veilid {
            let veilid = Arc::clone(&self.veilid_plane);
            tokio::spawn(async move {
                if !d2.is_zero() {
                    tokio::time::sleep(d2).await;
                }
                let _ = veilid.probe_wss_bootstrap().await;
            });
        }

        if self.enabled.bep44 {
            let bep44 = Arc::clone(&self.bep44_plane);
            tokio::spawn(async move {
                if !d3.is_zero() {
                    tokio::time::sleep(d3).await;
                }
                let _ = bep44.start_live_mainline_dht();
            });
        }

        if self.enabled.nym {
            let nym = Arc::clone(&self.nym_plane);
            tokio::spawn(async move {
                if !d4.is_zero() {
                    tokio::time::sleep(d4).await;
                }
                let _ = nym.connect_gateway().await;
            });
        }

        // Y9 FIX: Automatic 500ms background Tokio drainer for `DelayedReleaseQueue` so queued
        // delayed-release cells transmit automatically even when the user is idle!
        if self.config.delayed_release_window_ms.1 > 0 {
            let weak_self = Arc::downgrade(self);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
                loop {
                    tick.tick().await;
                    let Some(fab) = weak_self.upgrade() else {
                        break;
                    };
                    let _ = fab.drain_delayed_release_now();
                }
            });
        }
    }

    /// Trigger instant circuit & socket purge across all enabled planes (called on Wi-Fi ↔ 4G/5G roaming!).
    /// Avoids double-purging when `spawn_staggered_bootstrap` watchers are already subscribed.
    pub fn notify_network_roaming_change(&self) -> u64 {
        let ep = self.roaming.purge_all_circuits_and_sockets();
        if !self.watchers_spawned.load(Ordering::Acquire) {
            if self.enabled.tor {
                self.tor_plane.on_roaming_purge();
            }
            if self.enabled.i2p {
                self.i2p_plane.on_roaming_purge();
            }
            if self.enabled.veilid {
                self.veilid_plane.on_roaming_purge();
            }
            if self.enabled.bep44 {
                self.bep44_plane.on_roaming_purge();
            }
            if self.enabled.nym {
                self.nym_plane.on_roaming_purge();
            }
        }
        ep
    }

    pub fn roaming_epoch(&self) -> u64 {
        self.roaming.current_epoch()
    }

    pub fn stagger_schedule(&self) -> &StaggerSchedule {
        &self.stagger
    }

    pub fn plane_reports(&self) -> Vec<PlaneStatusReport> {
        vec![
            self.tor_plane.status_report(),
            self.i2p_plane.status_report(),
            self.veilid_plane.status_report(),
            self.bep44_plane.status_report(),
            self.nym_plane.status_report(),
        ]
    }

    pub fn profile(&self) -> GlobalNetProfile {
        self.config.profile
    }

    fn record_envelope_if_fresh(&self, epoch_id: &BlindedEpochId, env: &WireEnvelope) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(epoch_id.0);
        hasher.update(env.as_bytes());
        let digest_bytes = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest_bytes);
        let mut guard = self
            .seen_envelopes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !guard.1.insert(key) {
            return false;
        }
        guard.0.push_back(key);
        while guard.0.len() > MAX_SEEN_ENVELOPE_DIGESTS {
            if let Some(old) = guard.0.pop_front() {
                guard.1.remove(&old);
            }
        }
        true
    }

    fn push_fanout_mirror_dedup(&self, epoch_id: BlindedEpochId, envelope: WireEnvelope) {
        let mut fm = self.fanout_mirror.lock().unwrap_or_else(|e| e.into_inner());
        if fm.len() >= MAX_FANOUT_EPOCHS
            && !fm.contains_key(&epoch_id)
            && let Some(evict_k) = fm.keys().next().copied()
        {
            fm.remove(&evict_k);
        }
        let q = fm.entry(epoch_id).or_default();
        if q.iter()
            .any(|existing| existing.as_bytes() == envelope.as_bytes())
        {
            return;
        }
        if q.len() >= 256 {
            q.pop_front();
        }
        q.push_back(envelope);
    }
    /// Return ONLY the enabled disjoint planes that are genuinely verified `Ready` (`K1` FIX!).
    pub fn verified_ready_planes(&self) -> Vec<shadow_transport::canary::DisjointNetworkPlane> {
        use crate::config::PlaneBootstrapState;
        use shadow_transport::canary::DisjointNetworkPlane;
        let mut out = Vec::with_capacity(5);
        if self.enabled.tor
            && matches!(
                self.tor_plane.status_report().state,
                PlaneBootstrapState::Ready { .. }
            )
        {
            out.push(DisjointNetworkPlane::NymFiveHop);
        }
        if self.enabled.i2p
            && matches!(
                self.i2p_plane.status_report().state,
                PlaneBootstrapState::Ready { .. }
            )
        {
            out.push(DisjointNetworkPlane::KatzenpostEchomixPq);
        }
        if self.enabled.veilid
            && matches!(
                self.veilid_plane.status_report().state,
                PlaneBootstrapState::Ready { .. }
            )
        {
            out.push(DisjointNetworkPlane::VerifiableVrfMix);
        }
        if self.enabled.bep44
            && matches!(
                self.bep44_plane.status_report().state,
                PlaneBootstrapState::Ready { .. }
            )
        {
            out.push(DisjointNetworkPlane::StegozoaWebRtc);
        }
        if self.enabled.nym
            && matches!(
                self.nym_plane.status_report().state,
                PlaneBootstrapState::Ready { .. }
            )
        {
            out.push(DisjointNetworkPlane::OffGridDtnMesh);
        }
        out
    }

    fn dispatch_immediate(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError> {
        // Y9 FIX: When Peer-Assisted `ShadowMixChain` (>= 2 peer relays) is configured, wrap the
        // envelope inside a constant-size 13,248 B 2-3 hop PQ-Sphinx packet and dispatch it to the
        // entry peer relay asynchronously over `.onion` / SAMv3 / TCP!
        let mix_hop_pkt = {
            let chain_guard = self
                .peer_mix_chain
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref chain) = *chain_guard
                && chain.relay_count() >= 2
            {
                let hops = chain.relay_count().clamp(2, 3);
                let final_drop = self
                    .config
                    .nostr_dead_drop_relays
                    .first()
                    .map(String::as_str)
                    .unwrap_or("deaddrop://tor-nostr");
                chain
                    .wrap_for_peer_chain(hops, epoch_id, final_drop, &envelope)
                    .ok()
            } else {
                None
            }
        };
        if let Some((first_addr, sphinx_pkt)) = mix_hop_pkt {
            self.peer_mix_chain_dispatches
                .fetch_add(1, Ordering::Relaxed);
            if !self.config.local_simulation_only
                && let Some(rt) = self
                    .runtime
                    .as_ref()
                    .map(|r| r.handle().clone())
                    .or_else(|| tokio::runtime::Handle::try_current().ok())
                && let Ok(raw_pkt) = postcard::to_allocvec(&sphinx_pkt)
            {
                let tor = Arc::clone(&self.tor_plane);
                rt.spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    let framed_len = (raw_pkt.len() as u32).to_be_bytes();
                    if first_addr.contains(".onion") {
                        #[cfg(feature = "embedded-tor")]
                        {
                            let (h, p) = first_addr
                                .rsplit_once(':')
                                .and_then(|(h, p)| p.parse::<u16>().ok().map(|pn| (h, pn)))
                                .unwrap_or((first_addr.as_str(), 443));
                            if let Ok(mut s) = tor.open_tor_stream(h, p).await {
                                let _ = s.write_all(&framed_len).await;
                                let _ = s.write_all(&raw_pkt).await;
                                let _ = s.flush().await;
                            }
                        }
                        #[cfg(not(feature = "embedded-tor"))]
                        let _ = (&tor, framed_len, raw_pkt);
                    } else if let Ok(Ok(mut tcp)) = tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        tokio::net::TcpStream::connect(&first_addr),
                    )
                    .await
                    {
                        let _ = tcp.write_all(&framed_len).await;
                        let _ = tcp.write_all(&raw_pkt).await;
                        let _ = tcp.flush().await;
                    }
                });
            }
        }

        // K1 FIX: Adaptive Verifiable `(k, m)` dispatch strictly over `verified_ready_planes`!
        // - >= 3 verified-ready planes -> genuine `(3, m)` Shamir+AONT strictly across ready planes!
        // - 1 or 2 verified-ready planes -> `k=1` full outer-AEAD cell replication (ZERO blackhole!)
        // - 0 ready planes during initial Tor bootstrap -> enqueue onto enabled Tor/enabled planes so
        //   Plane 1 buffers cells in `pending_live_publishes` and flushes automatically upon bootstrap!
        let ready = self.verified_ready_planes();
        if !ready.is_empty() {
            let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
            let _ = r.dispatch_split_adaptive(epoch_id, &envelope, &ready)?;
        } else {
            let share = NetworkShare {
                plane_blinded_tag: epoch_id.0,
                share_x: 1,
                threshold_k: 1,
                y_bytes: envelope.as_bytes().to_vec(),
            };
            let mut sent = 0usize;
            if self.enabled.tor && self.tor_plane.send_share(epoch_id, share.clone()).is_ok() {
                sent += 1;
            }
            if self.enabled.bep44 && self.bep44_plane.send_share(epoch_id, share.clone()).is_ok() {
                sent += 1;
            }
            if self.enabled.nym && self.nym_plane.send_share(epoch_id, share).is_ok() {
                sent += 1;
            }
            if sent == 0 {
                return Err(ShadowError::Transport(
                    "no enabled public transport plane accepted envelope".into(),
                ));
            }
        }
        if is_real {
            self.real_emitted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cover_emitted.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl MixnetFabric for GlobalZeroServerFabric {
    fn active_route(&self) -> &[MixNodeDescriptor] {
        &self.route_descriptors
    }

    fn deposit_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError> {
        let (min_ms, max_ms) = self.config.delayed_release_window_ms;
        if is_real && max_ms > 0 {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            self.delayed_release
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .enqueue_with_random_delay(now_ms, min_ms, max_ms, epoch_id, envelope)?;
            return Ok(());
        }
        self.dispatch_immediate(epoch_id, envelope, is_real)
    }

    fn deposit_fanout_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        self.push_fanout_mirror_dedup(epoch_id, envelope.clone());
        self.dispatch_immediate(epoch_id, envelope, true)
    }

    fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope> {
        let _ = self.drain_delayed_release_now();
        // K1 FIX: Always try `FivePlaneSplitRouter::receive_reconstructed` first — it seamlessly
        // reconstructs BOTH adaptive `(3, m)` Shamir+AONT shares AND `k=1` replicated cells!
        for _ in 0..32 {
            let candidate = {
                let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
                r.receive_reconstructed(epoch_id).ok().flatten()
            };
            let Some(env) = candidate else {
                break;
            };
            if self.record_envelope_if_fresh(epoch_id, &env) {
                return Some(env);
            }
        }
        None
    }

    fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope> {
        // Drain all newly arrived cells from live/simulated transport planes and retain them
        // non-destructively so multi-cell invites, group commits, and multi-reader peers all succeed.
        for _ in 0..128 {
            let Some(env) = self.fetch_once(epoch_id) else {
                break;
            };
            self.push_fanout_mirror_dedup(*epoch_id, env);
        }
        let fm = self.fanout_mirror.lock().unwrap_or_else(|e| e.into_inner());
        fm.get(epoch_id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn telemetry(&self) -> (u64, u64) {
        (
            self.real_emitted.load(Ordering::Relaxed),
            self.cover_emitted.load(Ordering::Relaxed),
        )
    }

    fn is_live_network(&self) -> bool {
        !self.config.local_simulation_only
    }

    fn real_mixnet_hops(&self) -> usize {
        // Honest telemetry: report 0 in local simulation mode or before any live plane is Ready.
        // Reports the maximum verified live circuit hop count across all 5 live-wired planes!
        if self.config.local_simulation_only {
            return 0;
        }
        let mut hops = 0usize;
        for report in self.plane_reports() {
            if let crate::config::PlaneBootstrapState::Ready { circuit_hops, .. } = report.state {
                hops = hops.max(usize::from(circuit_hops));
            }
        }
        hops
    }

    fn active_planes(&self) -> usize {
        if self.config.local_simulation_only {
            return self
                .router
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active_transport_plane_count();
        }
        self.enabled.count()
    }

    fn configured_endpoints(&self) -> Vec<String> {
        let mut eps = Vec::new();
        eps.extend(self.config.nostr_dead_drop_relays.iter().cloned());
        eps.extend(self.config.veilid_wss_bootstraps.iter().cloned());
        eps.extend(self.config.bep44_bootstrap_nodes.iter().cloned());
        eps
    }

    fn dpi_mode(&self) -> DpiObfuscationMode {
        *self.dpi_mode.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_dpi_mode(&self, mode: DpiObfuscationMode) {
        *self.dpi_mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    }

    fn notify_roaming_purge(&self) {
        let _ = self.notify_network_roaming_change();
    }

    fn prefers_single_stream_voice_bucket(&self) -> bool {
        !self.config.local_simulation_only
    }

    fn estimated_rtt_ms(&self) -> u32 {
        if self.config.local_simulation_only {
            return 15;
        }
        let mut best: Option<u32> = None;
        for report in self.plane_reports() {
            if let crate::config::PlaneBootstrapState::Ready { rtt_ms, .. } = report.state {
                let r = rtt_ms.max(250);
                best = Some(best.map_or(r, |b| b.min(r)));
            }
        }
        best.unwrap_or(1_850)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::{BridgeLineSpec, PluggableTransportConfig};
    use crate::i2p_plane::validate_i2p_su3_reseed_header;
    use crate::shadow_mix_chain::{DelayedReleaseQueue, PeerRelayDescriptor, ShadowMixChain};
    use crate::tor_plane::KAnonBucketTag;
    use shadow_crypto::kem::HybridKemKeypair;
    use shadow_transport::adapters::PqSphinxPeelOutcome;

    #[test]
    fn global_zero_server_5plane_aont_roundtrip_roaming_purge_bridge_parser_and_shadow_mix_chain() {
        // 1. Bridge Line Parser (obfs4, webtunnel, snowflake, conjure, xtls-reality)
        let b_obfs4 = BridgeLineSpec::parse(
            "Bridge obfs4 198.51.100.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abcd1234 iat-mode=1",
        )
        .unwrap();
        assert!(matches!(
            b_obfs4.transport,
            PluggableTransportConfig::Obfs4 { iat_mode: 1, .. }
        ));

        let b_wt = BridgeLineSpec::parse(
            "Bridge webtunnel [2001:db8::1]:443 BBBB url=https://cdn.example.org/secret-path-99",
        )
        .unwrap();
        assert!(matches!(
            b_wt.transport,
            PluggableTransportConfig::WebTunnel { .. }
        ));

        let b_sf = BridgeLineSpec::parse(
            "Bridge snowflake 192.0.2.3:80 CCCC url=https://snowflake-broker.torproject.net/ fronts=cdn.sstatic.net",
        )
        .unwrap();
        assert!(matches!(
            b_sf.transport,
            PluggableTransportConfig::Snowflake { .. }
        ));

        let b_real = BridgeLineSpec::parse(
            "reality 203.0.113.5:443 sni=www.cloudflare.com pbk=abc123 sid=deadbeef",
        )
        .unwrap();
        assert!(matches!(
            b_real.transport,
            PluggableTransportConfig::XtlsReality { .. }
        ));

        // 2. Staggered startup schedule enforces randomized 8..=45s intervals between planes!
        let sched = StaggerSchedule::sample(8, 45).unwrap();
        assert_eq!(sched.plane_delays[0].as_secs(), 0);
        for i in 1..5 {
            let delta = sched.plane_delays[i].as_secs() - sched.plane_delays[i - 1].as_secs();
            assert!((8..=45).contains(&delta));
        }

        // 3. k-Anonymous Nostr prefix bucket (8..=12 bit coarse tag hides exact epoch!)
        let ep = BlindedEpochId([0xAB; 32]);
        let b10 = KAnonBucketTag::derive(&ep, 10);
        assert!(b10.bucket_hex.starts_with("shk10_"));

        // 4. I2P .su3 reseed header validation
        let mut fake_su3 = vec![0u8; 64];
        fake_su3[..6].copy_from_slice(b"I2Psu3");
        assert!(validate_i2p_su3_reseed_header(&fake_su3).is_ok());
        assert!(validate_i2p_su3_reseed_header(b"NOT_SU3").is_err());

        // 5. Full 5-plane GlobalZeroServerFabric AONT (3-of-5) split -> Tor + I2P + Veilid + BEP-44 + Nym -> Reconstruct!
        let cfg = PublicNetConfig {
            profile: GlobalNetProfile::HybridGlobalPlusCluster,
            local_simulation_only: true,
            ..Default::default()
        };
        let fabric = GlobalZeroServerFabric::new(cfg).unwrap();
        assert_eq!(fabric.active_planes(), 5);
        // Verify profile-aware plane counts (MaxParanoia = 4, Balanced = 2, SingleTor = 1)
        let f4 = GlobalZeroServerFabric::new(PublicNetConfig {
            profile: GlobalNetProfile::MaxParanoiaMultiPlane,
            local_simulation_only: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(f4.active_planes(), 4);
        let f1 = GlobalZeroServerFabric::new(PublicNetConfig {
            profile: GlobalNetProfile::SinglePlaneTorOnly,
            local_simulation_only: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(f1.active_planes(), 1);
        // Honest telemetry: local simulation mode must report 0 real network hops.
        assert_eq!(fabric.real_mixnet_hops(), 0);
        assert_eq!(
            TorNostrDeadDropPlane::parse_relay_endpoint("wss://relay.example.org/ws"),
            Some(("relay.example.org".into(), 443, true))
        );
        assert_eq!(
            TorNostrDeadDropPlane::parse_relay_endpoint("ws://deadbeef.onion:8080"),
            Some(("deadbeef.onion".into(), 8080, false))
        );
        assert_eq!(TorNostrDeadDropPlane::parse_relay_endpoint("invalid"), None);

        let original = WireEnvelope::dummy_standard().unwrap();
        fabric
            .deposit_through_mixnet(ep, original.clone(), true)
            .unwrap();
        let recovered = fabric.fetch_once(&ep).unwrap();
        assert_eq!(recovered, original);

        // Roaming circuit purge increments epoch & triggers all 5 plane purges!
        let before_ep = fabric.roaming_epoch();
        let after_ep = fabric.notify_network_roaming_change();
        assert_eq!(after_ep, before_ep + 1);
        assert!(fabric.plane_reports().iter().all(|r| r.circuit_purges >= 1));

        // 6. Peer-Assisted 3-Hop Shadow Mix Chain + Delayed-Release Pre-Loading!
        let kps: Vec<HybridKemKeypair> = (0..3)
            .map(|_| HybridKemKeypair::generate().unwrap())
            .collect();
        let relays: Vec<PeerRelayDescriptor> = kps
            .iter()
            .enumerate()
            .map(|(i, kp)| PeerRelayDescriptor {
                node_id: format!("peer-relay-{i}"),
                overlay_addr: format!("peer{i}aaaa.onion:443"),
                kem_pk: kp.public_key().clone(),
                mean_poisson_delay_ms: 250,
            })
            .collect();
        let mut chain = ShadowMixChain::new(relays.clone());
        let (_first, mut pkt) = chain
            .wrap_for_peer_chain(3, ep, "deaddrop.onion:443", &original)
            .unwrap();
        // Peel all 3 hops in sequence regardless of Fisher-Yates order!
        let mut delivered = None;
        for _ in 0..3 {
            let mut matched = None;
            for (i, kp) in kps.iter().enumerate() {
                if let Ok(outcome) = chain.peel_and_deduplicate(&relays[i].node_id, kp, &pkt) {
                    matched = Some(outcome);
                    break;
                }
            }
            match matched.unwrap() {
                PqSphinxPeelOutcome::Forward { next_packet, .. } => pkt = *next_packet,
                PqSphinxPeelOutcome::FinalDeliver { envelope, .. } => {
                    delivered = Some(envelope);
                    break;
                }
            }
        }
        assert_eq!(delivered.unwrap(), original);

        let mut drq = DelayedReleaseQueue::default();
        let rel_ts = drq
            .enqueue_with_random_delay(1_000, 500, 1_500, ep, original)
            .unwrap();
        assert!(drq.drain_ready(1_200).is_empty() || rel_ts <= 1_200);
        assert_eq!(
            drq.drain_ready(3_000).len() + usize::from(rel_ts <= 1_200),
            1
        );
    }
}
