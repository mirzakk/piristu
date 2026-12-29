//! Configuration, Bridge Line Parser (obfs4 / WebTunnel / Snowflake / Conjure / XTLS REALITY),
//! and Live Multi-Plane Bootstrap Telemetry (`shadow-public-net`).

use serde::{Deserialize, Serialize};
use shadow_types::ShadowError;

/// High-level connectivity profile selectable in Settings (default = `MaxParanoiaMultiPlane`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GlobalNetProfile {
    /// Default MAX PARANOIA: 3+1 global zero-server planes (Tor + I2P Hidden + Veilid WSS + BEP-44)
    /// carrying `(2, 3)` / `(3, 5)` AONT+Shamir threshold shares!
    #[default]
    MaxParanoiaMultiPlane,
    /// Balanced battery/bandwidth dual-plane: Tor (.onion/Nostr) + BitTorrent Mainline BEP-44.
    BalancedDualPlane,
    /// Single-plane ultra-low-battery mode: Embedded Tor + Pluggable Transports only.
    SinglePlaneTorOnly,
    /// Custom self-hosted `shadow-mixnode` + `shadow-box` cluster only.
    CustomShadowCluster,
    /// Hybrid maximum redundancy: Public global planes + optional Nym / custom cluster plane.
    HybridGlobalPlusCluster,
}

impl GlobalNetProfile {
    pub fn parse_strict(s: &str) -> Result<Self, ShadowError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "max_paranoia" | "multi" | "3plus1" | "max_paranoia_multi_plane" | "stealth_max" => {
                Ok(Self::MaxParanoiaMultiPlane)
            }
            "balanced" | "dual" | "balanced_dual_plane" => Ok(Self::BalancedDualPlane),
            "tor_only" | "single" | "single_plane_tor_only" | "censor_escape" => {
                Ok(Self::SinglePlaneTorOnly)
            }
            "custom" | "cluster" | "custom_shadow_cluster" => Ok(Self::CustomShadowCluster),
            "hybrid" | "hybrid_global_plus_cluster" => Ok(Self::HybridGlobalPlusCluster),
            other => Err(ShadowError::Transport(format!(
                "unrecognized global network profile: '{other}'"
            ))),
        }
    }

    pub fn enabled_plane_target_count(self) -> usize {
        match self {
            Self::MaxParanoiaMultiPlane => 4,
            Self::BalancedDualPlane => 2,
            Self::SinglePlaneTorOnly => 1,
            Self::CustomShadowCluster => 1,
            Self::HybridGlobalPlusCluster => 5,
        }
    }
}

/// Censorship-circumvention Pluggable Transport configuration for Plane 1 (Tor) & Bridge Hubs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PluggableTransportConfig {
    /// Direct Tor Guard connection (works in uncensored regions).
    #[default]
    DirectTor,
    /// Ephemeral WebRTC Snowflake bridge with domain-fronted broker.
    Snowflake {
        broker_url: String,
        fronts: Vec<String>,
        stun_servers: Vec<String>,
    },
    /// HTTPS/TLS 1.3 WebTunnel bridge mimicking standard port-443 web traffic.
    WebTunnel {
        bridge_url: String,
        sni: String,
        secret_path: String,
    },
    /// Refraction Networking / Phantom-IP Conjure bridge.
    Conjure {
        registration_url: String,
        front: String,
    },
    /// obfs4 (`lyrebird`) bridge line with IAT-mode obfuscation.
    Obfs4 {
        endpoint: String,
        fingerprint: String,
        cert: String,
        iat_mode: u8,
    },
    /// XTLS REALITY bridge stealing authentic TLS 1.3 certificates from major CDN destinations.
    XtlsReality {
        endpoint: String,
        sni: String,
        public_key_b64: String,
        short_id_hex: String,
    },
}

/// Parsed user-imported bridge line (e.g., pasted from BridgeDB, Telegram/email, or QR code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeLineSpec {
    pub raw_line: String,
    pub transport: PluggableTransportConfig,
}

impl BridgeLineSpec {
    /// Parse a real Tor/SHADOW bridge line (`obfs4`, `webtunnel`, `snowflake`, `conjure`, `reality`).
    pub fn parse(line: &str) -> Result<Self, ShadowError> {
        let trimmed = line.trim();
        let body = trimmed
            .strip_prefix("Bridge ")
            .or_else(|| trimmed.strip_prefix("bridge "))
            .unwrap_or(trimmed)
            .trim();
        let parts: Vec<&str> = body.split_whitespace().collect();
        if parts.is_empty() {
            return Err(ShadowError::Transport("empty bridge line".into()));
        }
        let kind = parts[0].to_ascii_lowercase();
        let transport = match kind.as_str() {
            "obfs4" => {
                if parts.len() < 4 {
                    return Err(ShadowError::Transport(
                        "obfs4 bridge requires: obfs4 <ip:port> <fingerprint> cert=<cert> [iat-mode=0|1|2]"
                            .into(),
                    ));
                }
                let endpoint = parts[1].to_string();
                let fingerprint = parts[2].to_string();
                let mut cert = String::new();
                let mut iat_mode = 0u8;
                for kv in &parts[3..] {
                    if let Some(c) = kv.strip_prefix("cert=") {
                        cert = c.to_string();
                    } else if let Some(iat) = kv.strip_prefix("iat-mode=") {
                        iat_mode = iat.parse::<u8>().unwrap_or(0).min(2);
                    }
                }
                if cert.is_empty() {
                    return Err(ShadowError::Transport("obfs4 bridge missing cert=".into()));
                }
                PluggableTransportConfig::Obfs4 {
                    endpoint,
                    fingerprint,
                    cert,
                    iat_mode,
                }
            }
            "webtunnel" => {
                let mut url = String::new();
                let mut sni = String::new();
                for token in &parts[1..] {
                    if let Some(u) = token.strip_prefix("url=") {
                        url = u.to_string();
                    } else if let Some(s) = token.strip_prefix("servername=") {
                        sni = s.to_string();
                    } else if token.starts_with("https://") {
                        url = (*token).to_string();
                    }
                }
                if url.is_empty() {
                    return Err(ShadowError::Transport(
                        "webtunnel bridge missing url=https://...".into(),
                    ));
                }
                let without_scheme = url.strip_prefix("https://").unwrap_or(&url);
                let (host_part, path_part) = without_scheme
                    .split_once('/')
                    .map(|(h, p)| (h, format!("/{p}")))
                    .unwrap_or((without_scheme, "/".into()));
                if sni.is_empty() {
                    sni = host_part.split(':').next().unwrap_or(host_part).to_string();
                }
                PluggableTransportConfig::WebTunnel {
                    bridge_url: url,
                    sni,
                    secret_path: path_part,
                }
            }
            "snowflake" => {
                let mut broker = "https://snowflake-broker.torproject.net/".to_string();
                let mut fronts = vec![
                    "cdn.sstatic.net".to_string(),
                    "www.phpmyadmin.net".to_string(),
                ];
                let mut stuns = vec!["stun:stun.l.google.com:19302".to_string()];
                for token in &parts[1..] {
                    if let Some(u) = token.strip_prefix("url=") {
                        broker = u.to_string();
                    } else if let Some(f) = token.strip_prefix("fronts=") {
                        fronts = f
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                            .collect();
                    } else if let Some(s) = token.strip_prefix("ice=") {
                        stuns = s
                            .split(',')
                            .filter(|x| !x.is_empty())
                            .map(ToString::to_string)
                            .collect();
                    }
                }
                PluggableTransportConfig::Snowflake {
                    broker_url: broker,
                    fronts,
                    stun_servers: stuns,
                }
            }
            "conjure" => {
                let mut reg_url = "https://registration.refraction.network/api".to_string();
                let mut front = "cdn.ampproject.org".to_string();
                for token in &parts[1..] {
                    if let Some(u) = token.strip_prefix("url=") {
                        reg_url = u.to_string();
                    } else if let Some(f) = token.strip_prefix("front=") {
                        front = f.to_string();
                    }
                }
                PluggableTransportConfig::Conjure {
                    registration_url: reg_url,
                    front,
                }
            }
            "reality" | "xtls-reality" => {
                if parts.len() < 2 {
                    return Err(ShadowError::Transport(
                        "reality bridge requires endpoint + sni= + pbk=".into(),
                    ));
                }
                let endpoint = parts[1].to_string();
                let mut sni = String::new();
                let mut pbk = String::new();
                let mut sid = String::new();
                for token in &parts[2..] {
                    if let Some(v) = token.strip_prefix("sni=") {
                        sni = v.to_string();
                    } else if let Some(v) = token.strip_prefix("pbk=") {
                        pbk = v.to_string();
                    } else if let Some(v) = token.strip_prefix("sid=") {
                        sid = v.to_string();
                    }
                }
                if sni.is_empty() || pbk.is_empty() {
                    return Err(ShadowError::Transport(
                        "reality bridge missing sni= or pbk=".into(),
                    ));
                }
                PluggableTransportConfig::XtlsReality {
                    endpoint,
                    sni,
                    public_key_b64: pbk,
                    short_id_hex: sid,
                }
            }
            other => {
                return Err(ShadowError::Transport(format!(
                    "unsupported bridge transport type '{other}'"
                )));
            }
        };
        Ok(Self {
            raw_line: trimmed.to_string(),
            transport,
        })
    }
}

/// Honest live bootstrap state of an individual public anonymity plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlaneBootstrapState {
    Disabled,
    StaggerWaiting { remaining_secs: u64 },
    Bootstrapping { percent: u8, summary: String },
    Ready { circuit_hops: u8, rtt_ms: u32 },
    Degraded { reason: String },
}

/// Per-plane live status snapshot surfaced in the Android Network & Bridge Hub UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaneStatusReport {
    pub plane_id: String,
    pub display_name: String,
    pub state: PlaneBootstrapState,
    pub shares_sent: u64,
    pub shares_received: u64,
    pub circuit_purges: u64,
}

/// Full configuration for `GlobalZeroServerFabric`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicNetConfig {
    pub profile: GlobalNetProfile,
    pub pluggable_transport: PluggableTransportConfig,
    pub custom_bridges: Vec<BridgeLineSpec>,
    /// Public Nostr `.onion` / TLS relays used strictly as untrusted encrypted dead-drop buckets.
    pub nostr_dead_drop_relays: Vec<String>,
    /// Optional Veilid WSS bootstrap nodes.
    pub veilid_wss_bootstraps: Vec<String>,
    /// Optional Nym Mainnet gateway URI (`wss://...`) + zk-nym credential token.
    pub nym_gateway_uri: Option<String>,
    /// BitTorrent Mainline DHT bootstrap nodes (used by `mainline` BEP-44 plane).
    pub bep44_bootstrap_nodes: Vec<String>,
    /// Prefix bucket width in bits (`8..=12`, default `10` -> 1024 k-anonymous buckets!).
    pub k_anon_prefix_bits: u8,
    /// Minimum/Maximum staggered startup jitter between planes (seconds, default `8..=45s`).
    pub stagger_min_secs: u64,
    pub stagger_max_secs: u64,
    /// Enable offline/local loopback testing mode (disables external WAN sockets in unit tests).
    pub local_simulation_only: bool,
    /// Optional directory for persistent Tor/I2P consensus cache (strictly zero user identity!).
    pub cache_dir: Option<String>,
    /// Optional I2P Garlic dead-drop relay URLs (`ws://` or `wss://`) paired with Plane 2 `emissary-core`.
    #[serde(default)]
    pub i2p_garlic_relays: Vec<String>,
    /// Optional SOCKS5 UDP proxy endpoint for masking Plane 4 Mainline BEP-44 raw UDP IP.
    #[serde(default)]
    pub socks5_udp_proxy: Option<String>,
    /// Optional Peer-Assisted `ShadowMixChain` relay descriptors (2-3 hop PQ-Sphinx Poisson delay).
    #[serde(default)]
    pub peer_mix_relays: Vec<crate::shadow_mix_chain::PeerRelayDescriptor>,
    /// Optional Delayed-Release Pre-Loading jitter window `(min_ms, max_ms)` (`(0, 0)` = immediate).
    #[serde(default)]
    pub delayed_release_window_ms: (u64, u64),
}

impl Default for PublicNetConfig {
    fn default() -> Self {
        Self {
            profile: GlobalNetProfile::MaxParanoiaMultiPlane,
            pluggable_transport: PluggableTransportConfig::DirectTor,
            custom_bridges: Vec::new(),
            nostr_dead_drop_relays: vec![
                "wss://relay.primal.net".into(),
                "wss://relay.snort.social".into(),
                "wss://relay.nostr.net".into(),
                "wss://nostr.bitcoiner.social".into(),
                "wss://nos.lol".into(),
            ],
            veilid_wss_bootstraps: vec!["wss://bootstrap.veilid.net:5150/ws".into()],
            nym_gateway_uri: None,
            bep44_bootstrap_nodes: vec![
                "router.bittorrent.com:6881".into(),
                "dht.transmissionbt.com:6881".into(),
                "router.utorrent.com:6881".into(),
            ],
            k_anon_prefix_bits: 10,
            stagger_min_secs: 8,
            stagger_max_secs: 45,
            local_simulation_only: false,
            cache_dir: None,
            i2p_garlic_relays: Vec::new(),
            socks5_udp_proxy: None,
            peer_mix_relays: Vec::new(),
            delayed_release_window_ms: (0, 0),
        }
    }
}
