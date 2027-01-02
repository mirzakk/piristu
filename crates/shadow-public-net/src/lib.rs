#![forbid(unsafe_code)]

//! Global Zero-Server Multi-Network Anonymity Fabric (`shadow-public-net` — `SHADOW-Ω APEX` Phase 2).
//!
//! Eliminates single-operator infrastructure dependencies by embedding 4+1 orthogonal, globally
//! reachable public anonymity & decentralized dead-drop planes directly inside the client binary:
//! - **Plane 1 (`tor_plane`):** Embedded Tor (`arti-client` + `pt-client` for `Snowflake` /
//!   `WebTunnel` / `Conjure` / `obfs4` + `vanguards` + `.onion`) carrying `k`-anonymous
//!   (8–12 bit prefix bucket) ephemeral-key Nostr blind dead-drops!
//! - **Plane 2 (`i2p_plane`):** Embedded I2P (`emissary-core` NTCP2 Elligator2 + SSU2 strictly in
//!   **Hidden Mode**) with **Tor-Proxied Hidden Reseed** (routed through Plane 1 so local ISPs
//!   never observe cleartext I2P reseed requests!).
//! - **Plane 3 (`veilid_plane`):** Embedded Veilid-compatible WSS TLS 1.3 Safety/Private Route
//!   encrypted DHT dead-drop slots (`DualPRF`-derived subkeys).
//! - **Plane 4 (`bep44_plane`):** Real BitTorrent Mainline DHT BEP-44 (`mainline` crate) splitting
//!   every `4096 B` cell/share across 5 deterministic signed `<= 960 B` mutable DHT slots!
//! - **Plane 5 (`nym_plane`):** Optional Nym Mainnet zk-nym gateway OR custom `shadow-mixnode` /
//!   `shadow-box` cluster adapter!
//! - **Roaming & Timing Armor (`roaming`, `shadow_mix_chain`):**
//!   - Randomized `8..=45s` staggered activation across planes (defeats ISP startup fingerprinting!).
//!   - Instant `purge_all_circuits_and_sockets()` hook wired to Android `ConnectivityManager` roaming!
//!   - Peer-Assisted **Shadow Mix Chain** (2–3 hop PQ-Sphinx Poisson-delayed peer relays before drop)
//!     + Delayed-Release pre-loading!

pub mod bep44_plane;
pub mod config;
pub mod fabric;
pub mod i2p_plane;
pub mod i2p_runtime;
pub mod nym_plane;
pub mod obfs4_wire;
pub mod pt_bridge;
pub mod roaming;
pub mod shadow_mix_chain;
pub mod snowflake_wire;
pub mod socks5_udp;
pub mod tor_plane;
pub mod veilid_plane;

pub use bep44_plane::Bep44MainlinePlane;
pub use config::{
    BridgeLineSpec, GlobalNetProfile, PlaneBootstrapState, PlaneStatusReport,
    PluggableTransportConfig, PublicNetConfig,
};
pub use fabric::GlobalZeroServerFabric;
pub use i2p_plane::I2pHiddenPlane;
pub use i2p_runtime::extract_router_infos_from_su3;
pub use nym_plane::{NymOrClusterPlane, spawn_nym_ws_gateway_server};
pub use pt_bridge::InProcessPtProxy;
pub use roaming::{RoamingController, StaggerSchedule};
pub use shadow_mix_chain::{DelayedReleaseQueue, PeerRelayDescriptor, ShadowMixChain};
pub use tor_plane::{KAnonBucketTag, TorNostrDeadDropPlane};
pub use veilid_plane::{VeilidDhtWssPlane, spawn_veilid_ws_dht_server};
