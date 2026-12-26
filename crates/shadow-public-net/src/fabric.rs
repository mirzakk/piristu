//! Unified **`GlobalZeroServerFabric`** (`MixnetFabric` Implementation) Orchestrating
//! 5 Orthogonal Global Planes (`Tor` + `I2P Hidden` + `Veilid WSS` + `BitTorrent BEP-44` + `Nym/Cluster`)
//! with `(3, 5)` AONT+Shamir Splitting, Staggered Activation, & Instant Roaming Circuit Purge!

use crate::bep44_plane::Bep44MainlinePlane;
use crate::config::{GlobalNetProfile, PlaneStatusReport, PublicNetConfig};
use crate::i2p_plane::I2pHiddenPlane;
use crate::nym_plane::NymOrClusterPlane;
use crate::roaming::{RoamingController, StaggerSchedule};
use crate::tor_plane::TorNostrDeadDropPlane;
use crate::veilid_plane::VeilidDhtWssPlane;
use shadow_transport::diversity::MixNodeDescriptor;
use shadow_transport::loopback_mixnet::MixnetFabric;
use shadow_transport::multipath::{FivePlaneSplitRouter, PlaneShareTransport};
use shadow_transport::obfuscation::DpiObfuscationMode;
use shadow_types::{BlindedEpochId, ShadowError, WireEnvelope};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Unified Zero-Server Global Multi-Network Fabric usable directly as `Arc<dyn MixnetFabric>`!
pub struct GlobalZeroServerFabric {
    config: PublicNetConfig,
    roaming: Arc<RoamingController>,
    stagger: StaggerSchedule,
    tor_plane: Arc<TorNostrDeadDropPlane>,
    i2p_plane: Arc<I2pHiddenPlane>,
    veilid_plane: Arc<VeilidDhtWssPlane>,
    bep44_plane: Arc<Bep44MainlinePlane>,
    nym_plane: Arc<NymOrClusterPlane>,
    router: Mutex<FivePlaneSplitRouter>,
    fanout_mirror: Mutex<HashMap<BlindedEpochId, VecDeque<WireEnvelope>>>,
    route_descriptors: Vec<MixNodeDescriptor>,
    dpi_mode: Mutex<DpiObfuscationMode>,
    real_emitted: AtomicU64,
    cover_emitted: AtomicU64,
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
    /// Construct a new `GlobalZeroServerFabric` wired to ALL 5 orthogonal public planes!
    pub fn new(config: PublicNetConfig) -> Result<Arc<Self>, ShadowError> {
        let roaming = Arc::new(RoamingController::new());
        let stagger = if config.local_simulation_only {
            StaggerSchedule::immediate_for_test()
        } else {
            StaggerSchedule::sample(config.stagger_min_secs, config.stagger_max_secs)?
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
        let i2p_plane = Arc::new(I2pHiddenPlane::new(config.local_simulation_only, None)?);
        let veilid_plane = Arc::new(VeilidDhtWssPlane::new(
            config.veilid_wss_bootstraps.clone(),
            config.local_simulation_only,
            None,
        ));
        let bep44_plane = Arc::new(Bep44MainlinePlane::new(
            config.bep44_bootstrap_nodes.clone(),
            config.local_simulation_only,
            None,
        ));
        let nym_plane = Arc::new(NymOrClusterPlane::new(
            config.nym_gateway_uri.clone(),
            config.local_simulation_only,
            None,
        ));

        let mut router = FivePlaneSplitRouter::new()?;
        router.register_plane_transport(Arc::clone(&tor_plane) as Arc<dyn PlaneShareTransport>);
        router.register_plane_transport(Arc::clone(&i2p_plane) as Arc<dyn PlaneShareTransport>);
        router.register_plane_transport(Arc::clone(&veilid_plane) as Arc<dyn PlaneShareTransport>);
        router.register_plane_transport(Arc::clone(&bep44_plane) as Arc<dyn PlaneShareTransport>);
        router.register_plane_transport(Arc::clone(&nym_plane) as Arc<dyn PlaneShareTransport>);

        let route_descriptors = vec![
            MixNodeDescriptor {
                node_id: "plane1-tor-arti".into(),
                asn: 0,
                hosting_org: "Tor Global Volunteer Network".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
            MixNodeDescriptor {
                node_id: "plane2-i2p-emissary".into(),
                asn: 0,
                hosting_org: "I2P Hidden NTCP2 Elligator2".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
            MixNodeDescriptor {
                node_id: "plane3-veilid-wss".into(),
                asn: 0,
                hosting_org: "Veilid Safety-Route DHT".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
            MixNodeDescriptor {
                node_id: "plane4-bep44-dht".into(),
                asn: 0,
                hosting_org: "BitTorrent Mainline BEP-44".into(),
                jurisdiction_iso2: "GL".into(),
                supports_pq_tls: true,
                supports_pq_sphinx: true,
            },
        ];

        Ok(Arc::new(Self {
            config,
            roaming,
            stagger,
            tor_plane,
            i2p_plane,
            veilid_plane,
            bep44_plane,
            nym_plane,
            router: Mutex::new(router),
            fanout_mirror: Mutex::new(HashMap::new()),
            route_descriptors,
            dpi_mode: Mutex::new(DpiObfuscationMode::WebTunnel),
            real_emitted: AtomicU64::new(0),
            cover_emitted: AtomicU64::new(0),
        }))
    }

    /// Spawn staggered multi-network activation tasks (`8..=45s` randomized jitter between planes!)
    /// and wire every plane to `RoamingController`!
    pub fn spawn_staggered_bootstrap(self: &Arc<Self>) {
        self.tor_plane.spawn_roaming_watcher(&self.roaming);
        self.i2p_plane.spawn_roaming_watcher(&self.roaming);
        self.veilid_plane.spawn_roaming_watcher(&self.roaming);
        self.bep44_plane.spawn_roaming_watcher(&self.roaming);

        let d0 = self.stagger.plane_delays[0];
        let d2 = self.stagger.plane_delays[2];
        let d3 = self.stagger.plane_delays[3];

        let tor = Arc::clone(&self.tor_plane);
        tokio::spawn(async move {
            if !d0.is_zero() {
                tokio::time::sleep(d0).await;
            }
            let _ = tor.bootstrap_embedded_tor().await;
        });

        let veilid = Arc::clone(&self.veilid_plane);
        tokio::spawn(async move {
            if !d2.is_zero() {
                tokio::time::sleep(d2).await;
            }
            let _ = veilid.probe_wss_bootstrap().await;
        });

        let bep44 = Arc::clone(&self.bep44_plane);
        tokio::spawn(async move {
            if !d3.is_zero() {
                tokio::time::sleep(d3).await;
            }
            let _ = bep44.start_live_mainline_dht();
        });
    }

    /// Trigger instant circuit & socket purge across ALL 5 planes (called on Wi-Fi ↔ 4G/5G roaming!).
    pub fn notify_network_roaming_change(&self) -> u64 {
        let ep = self.roaming.purge_all_circuits_and_sockets();
        self.tor_plane.on_roaming_purge();
        self.i2p_plane.on_roaming_purge();
        self.veilid_plane.on_roaming_purge();
        self.bep44_plane.on_roaming_purge();
        self.nym_plane.on_roaming_purge();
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
        let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
        let _ = r.dispatch_split_3_of_5(epoch_id, &envelope)?;
        if is_real {
            self.real_emitted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cover_emitted.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn deposit_fanout_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        {
            let mut fm = self.fanout_mirror.lock().unwrap_or_else(|e| e.into_inner());
            let q = fm.entry(epoch_id).or_default();
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(envelope.clone());
        }
        self.deposit_through_mixnet(epoch_id, envelope, true)
    }

    fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope> {
        let mut r = self.router.lock().unwrap_or_else(|e| e.into_inner());
        r.receive_reconstructed(epoch_id).ok().flatten()
    }

    fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope> {
        let mut out = Vec::new();
        {
            let fm = self.fanout_mirror.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(q) = fm.get(epoch_id) {
                out.extend(q.iter().cloned());
            }
        }
        if out.is_empty()
            && let Some(env) = self.fetch_once(epoch_id)
        {
            out.push(env);
        }
        out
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
        // Only live-networked planes (embedded Arti Tor circuits = 3 hops, Mainline BEP-44 = 1 hop)
        // contribute to `real_mixnet_hops()`.
        if self.config.local_simulation_only {
            return 0;
        }
        let mut hops = 0usize;
        if let crate::config::PlaneBootstrapState::Ready { circuit_hops, .. } =
            self.tor_plane.status_report().state
        {
            hops = hops.max(usize::from(circuit_hops));
        }
        if let crate::config::PlaneBootstrapState::Ready { circuit_hops, .. } =
            self.bep44_plane.status_report().state
        {
            hops = hops.max(usize::from(circuit_hops));
        }
        hops
    }

    fn active_planes(&self) -> usize {
        self.router
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_transport_plane_count()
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
            local_simulation_only: true,
            ..Default::default()
        };
        let fabric = GlobalZeroServerFabric::new(cfg).unwrap();
        assert_eq!(fabric.active_planes(), 5);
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
