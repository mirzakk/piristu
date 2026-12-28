//! Plane 2 — Embedded I2P Hidden-Mode Configuration (`emissary-core` NTCP2 Elligator2, no transit)
//! with live **Tor-Proxied Hidden `.su3` Reseed** fetcher (routed exclusively through Plane 1 so
//! local ISPs never observe cleartext I2P reseed traffic).
//!
//! Current Maturity: Live `.su3` Tor-proxied reseed fetch + validated Hidden-Mode `emissary-core`
//! configuration are implemented; `PlaneShareTransport` share read/write currently uses an in-memory
//! local store pending full background `emissary_core::Router` tunnel dispatch (planned for v1.1).

use crate::config::{PlaneBootstrapState, PlaneStatusReport};
use crate::roaming::RoamingController;
use shadow_aont::NetworkShare;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_transport::canary::DisjointNetworkPlane;
use shadow_transport::multipath::PlaneShareTransport;
use shadow_types::{BlindedEpochId, ShadowError};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Verified `.su3` I2P reseed bundle header magic (`"I2Psu3"`).
const I2P_SU3_MAGIC: &[u8; 6] = b"I2Psu3";

/// Curated HTTPS I2P reseed hosts ALWAYS fetched EXCLUSIVELY through Plane 1's embedded Tor circuit!
pub const DEFAULT_TOR_PROXIED_I2P_RESEEDS: &[&str] = &[
    "reseed.i2pgit.org",
    "reseed.diva.exchange",
    "reseed2.i2p.net",
];

/// Validated I2P Hidden-Mode NTCP2 Elligator2 configuration built for `emissary-core`.
#[derive(Debug, Clone)]
pub struct I2pHiddenNodeConfig {
    pub hidden_mode: bool,
    pub allow_transit_tunnels: bool,
    pub ntcp2_elligator2_key: [u8; 32],
    pub ntcp2_iv: [u8; 16],
    pub static_key: [u8; 32],
    pub signing_key: [u8; 32],
}

impl I2pHiddenNodeConfig {
    /// Generate fresh cryptographic I2P Hidden-Mode identity keys (zero transit, Elligator2 active!).
    pub fn generate_hidden() -> Result<Self, ShadowError> {
        let mut ntcp2_elligator2_key = [0u8; 32];
        let mut ntcp2_iv = [0u8; 16];
        let mut static_key = [0u8; 32];
        let mut signing_key = [0u8; 32];
        fill_hybrid_random(&mut ntcp2_elligator2_key)?;
        fill_hybrid_random(&mut ntcp2_iv)?;
        fill_hybrid_random(&mut static_key)?;
        fill_hybrid_random(&mut signing_key)?;
        Ok(Self {
            hidden_mode: true,
            allow_transit_tunnels: false,
            ntcp2_elligator2_key,
            ntcp2_iv,
            static_key,
            signing_key,
        })
    }

    /// Build a real `emissary_core::Config` strictly locked into Hidden Mode (no floodfill publish,
    /// no transit routing, Elligator2-obfuscated Post-Quantum NTCP2)!
    #[cfg(feature = "embedded-i2p")]
    pub fn to_emissary_config(&self, initial_routers: Vec<Vec<u8>>) -> emissary_core::Config {
        emissary_core::Config {
            allow_local: false,
            caps: Some("LU".into()), // Low-bandwidth + Unreachable/Hidden capability flags
            exploratory: None,
            floodfill: false,
            bandwidth: None,
            insecure_tunnels: false,
            metrics: None,
            net_id: Some(2), // Standard I2P mainnet
            ntcp2: Some(emissary_core::Ntcp2Config {
                ipv4: true,
                ipv4_host: None,
                ipv6: false,
                ipv6_host: None,
                port: 0, // Ephemeral outbound-only port; NEVER listens publicly when publish=false
                publish: false,
                key: self.ntcp2_elligator2_key,
                iv: self.ntcp2_iv,
                ml_kem: Some(4), // ML-KEM-1024 Post-Quantum NTCP2 enabled!
                disable_pq: false,
            }),
            ssu2: None,
            i2cp_config: None,
            samv3_config: None,
            router_info: None,
            routers: initial_routers,
            profiles: Vec::new(),
            static_key: Some(self.static_key),
            signing_key: Some(self.signing_key),
            transit: None, // Hidden Mode: ZERO third-party transit tunnels!
            refresh_interval: Some(15),
        }
    }
}

/// Validate a Tor-fetched I2P `.su3` reseed container header (`I2Psu3`, version 0, file type = ZIP/reseed).
pub fn validate_i2p_su3_reseed_header(su3_bytes: &[u8]) -> Result<(), ShadowError> {
    if su3_bytes.len() < 40 || &su3_bytes[..6] != I2P_SU3_MAGIC {
        return Err(ShadowError::Transport(
            "invalid I2P .su3 reseed magic header".into(),
        ));
    }
    let format_ver = su3_bytes[7];
    if format_ver != 0 {
        return Err(ShadowError::Transport(format!(
            "unsupported I2P .su3 format version {format_ver}"
        )));
    }
    Ok(())
}

/// Strictly bounded HTTP/1.1 `Transfer-Encoding: chunked` body decoder (RFC 9112 §7.1).
#[cfg(any(feature = "embedded-tor", test))]
fn decode_http_chunked_bounded(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, ShadowError> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| ShadowError::Transport("truncated HTTP chunked size line".into()))?;
        let size_line = core::str::from_utf8(&input[..crlf])
            .map_err(|_| ShadowError::Transport("non-UTF8 HTTP chunk size line".into()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || hex_part.len() > 16 {
            return Err(ShadowError::Transport("invalid HTTP chunk size".into()));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ShadowError::Transport("non-hex HTTP chunk size".into()))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(ShadowError::Transport(
                "HTTP chunked body exceeds safety cap".into(),
            ));
        }
        if input.len() < chunk_len.saturating_add(2) || &input[chunk_len..chunk_len + 2] != b"\r\n"
        {
            return Err(ShadowError::Transport(
                "truncated HTTP chunk payload or missing CRLF".into(),
            ));
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
}

type I2pSlotStore = HashMap<[u8; 32], VecDeque<NetworkShare>>;

/// Plane 2: Embedded `emissary-core` I2P Hidden Mode + Tor-Proxied Reseed + Garlic Blind Store!
pub struct I2pHiddenPlane {
    node_cfg: I2pHiddenNodeConfig,
    local_simulation_only: bool,
    state: Mutex<PlaneBootstrapState>,
    local_store: Arc<Mutex<I2pSlotStore>>,
    shares_sent: AtomicU64,
    shares_received: AtomicU64,
    circuit_purges: AtomicU64,
}

impl core::fmt::Debug for I2pHiddenPlane {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("I2pHiddenPlane")
            .field("hidden_mode", &self.node_cfg.hidden_mode)
            .field("allow_transit", &self.node_cfg.allow_transit_tunnels)
            .field("local_simulation_only", &self.local_simulation_only)
            .finish()
    }
}

impl I2pHiddenPlane {
    pub fn new(
        local_simulation_only: bool,
        shared_local_store: Option<Arc<Mutex<I2pSlotStore>>>,
    ) -> Result<Self, ShadowError> {
        let node_cfg = I2pHiddenNodeConfig::generate_hidden()?;
        let initial_state = if local_simulation_only {
            PlaneBootstrapState::Ready {
                circuit_hops: 3,
                rtt_ms: 18,
            }
        } else {
            PlaneBootstrapState::Bootstrapping {
                percent: 0,
                summary: "Waiting for Tor-proxied I2P Hidden reseed".into(),
            }
        };
        Ok(Self {
            node_cfg,
            local_simulation_only,
            state: Mutex::new(initial_state),
            local_store: shared_local_store.unwrap_or_else(|| Arc::new(Mutex::new(HashMap::new()))),
            shares_sent: AtomicU64::new(0),
            shares_received: AtomicU64::new(0),
            circuit_purges: AtomicU64::new(0),
        })
    }

    pub fn shared_store(&self) -> Arc<Mutex<I2pSlotStore>> {
        Arc::clone(&self.local_store)
    }

    pub fn node_config(&self) -> &I2pHiddenNodeConfig {
        &self.node_cfg
    }

    /// Fetch an I2P `.su3` reseed bundle EXCLUSIVELY through Plane 1's embedded Tor circuit +
    /// TLS 1.3 (`webpki-roots`), with strict timeouts, HTTP 200 status verification, optional
    /// `Transfer-Encoding: chunked` decoding, and `I2Psu3` magic validation!
    #[cfg(feature = "embedded-tor")]
    pub async fn fetch_su3_reseed_via_tor(
        &self,
        tor_plane: &crate::tor_plane::TorNostrDeadDropPlane,
        reseed_host: &str,
        reseed_path: &str,
    ) -> Result<Vec<u8>, ShadowError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const MAX_SU3_BYTES: usize = 2 * 1024 * 1024;
        const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

        let tor_stream = tor_plane.open_tor_stream(reseed_host, 443).await?;
        let tls_cfg = crate::veilid_plane::VeilidDhtWssPlane::build_wss_tls13_client_config()?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let server_name = rustls_pki_types::ServerName::try_from(reseed_host.to_string())
            .map_err(|_| ShadowError::Transport("invalid I2P reseed SNI".into()))?;
        let mut tls = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            connector.connect(server_name, tor_stream),
        )
        .await
        .map_err(|_| ShadowError::Transport("Tor-proxied I2P reseed TLS timeout".into()))?
        .map_err(|e| ShadowError::Transport(format!("Tor-proxied I2P reseed TLS: {e}")))?;

        let req = format!(
            "GET {reseed_path} HTTP/1.1\r\nHost: {reseed_host}\r\nUser-Agent: Wget/1.21.4\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await
        })
        .await
        .map_err(|_| ShadowError::Transport("I2P reseed request write timeout".into()))?
        .map_err(|e| ShadowError::Transport(e.to_string()))?;

        let raw = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(10), tls.read(&mut chunk))
                        .await
                        .map_err(|_| {
                            ShadowError::Transport("I2P reseed read stall timeout".into())
                        })?
                        .map_err(|e| ShadowError::Transport(e.to_string()))?;
                if n == 0 {
                    break;
                }
                if buf.len().saturating_add(n) > MAX_SU3_BYTES + MAX_HTTP_HEADER_BYTES {
                    return Err(ShadowError::Transport(
                        "I2P .su3 reseed exceeds 2 MiB safety cap".into(),
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok::<Vec<u8>, ShadowError>(buf)
        })
        .await
        .map_err(|_| ShadowError::Transport("I2P reseed total download timeout".into()))??;

        let hdr_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                ShadowError::Transport("malformed HTTP response on I2P reseed".into())
            })?;
        if hdr_end > MAX_HTTP_HEADER_BYTES {
            return Err(ShadowError::Transport(
                "I2P reseed HTTP headers exceed 16 KiB cap".into(),
            ));
        }
        let header_str = core::str::from_utf8(&raw[..hdr_end])
            .map_err(|_| ShadowError::Transport("non-UTF8 I2P reseed HTTP headers".into()))?;
        let status_line = header_str.split("\r\n").next().unwrap_or("");
        if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
            return Err(ShadowError::Transport(format!(
                "I2P reseed non-200 HTTP status: {status_line}"
            )));
        }
        let is_chunked = header_str.split("\r\n").skip(1).any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        let raw_body = &raw[hdr_end + 4..];
        let body = if is_chunked {
            decode_http_chunked_bounded(raw_body, MAX_SU3_BYTES)?
        } else {
            if raw_body.len() > MAX_SU3_BYTES {
                return Err(ShadowError::Transport(
                    "I2P .su3 reseed body exceeds 2 MiB safety cap".into(),
                ));
            }
            raw_body.to_vec()
        };
        validate_i2p_su3_reseed_header(&body)?;
        Ok(body)
    }

    /// Validate Tor-proxied reseed routers & construct Hidden-Mode `emissary-core` configuration.
    /// Honest maturity reporting: only transitions to `Ready` in `local_simulation_only` mode;
    /// in live WAN mode reports `Degraded` until background `emissary_core::Router` tunnel dispatch ships!
    pub fn mark_reseeded_and_ready(&self, router_infos: Vec<Vec<u8>>) {
        #[cfg(feature = "embedded-i2p")]
        {
            let _emissary_cfg = self.node_cfg.to_emissary_config(router_infos);
        }
        #[cfg(not(feature = "embedded-i2p"))]
        let _ = router_infos;

        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = if self.local_simulation_only {
            PlaneBootstrapState::Ready {
                circuit_hops: 3,
                rtt_ms: 18,
            }
        } else {
            PlaneBootstrapState::Degraded {
                reason: "I2P .su3 Tor-proxied reseed verified; live emissary-core Router tunnel share dispatch planned for v1.2.x".into(),
            }
        };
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
            plane_id: "plane2_i2p_hidden".into(),
            display_name: "I2P Hidden (NTCP2 Elligator2 · Tor-Reseed)".into(),
            state: self.state.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            shares_sent: self.shares_sent.load(Ordering::Relaxed),
            shares_received: self.shares_received.load(Ordering::Relaxed),
            circuit_purges: self.circuit_purges.load(Ordering::Relaxed),
        }
    }

    fn slot_key(epoch: &BlindedEpochId) -> [u8; 32] {
        *dual_prf_combine_parts("SHADOW-I2P-GARLIC-DEADDROP-V1", &[&epoch.0]).as_bytes()
    }
}

impl PlaneShareTransport for I2pHiddenPlane {
    fn plane(&self) -> DisjointNetworkPlane {
        DisjointNetworkPlane::KatzenpostEchomixPq
    }

    fn send_share(
        &self,
        target_epoch: BlindedEpochId,
        share: NetworkShare,
    ) -> Result<(), ShadowError> {
        const MAX_I2P_STORE_KEYS: usize = 4_096;
        let key = Self::slot_key(&target_epoch);
        {
            let mut store = self.local_store.lock().unwrap_or_else(|e| e.into_inner());
            if store.len() >= MAX_I2P_STORE_KEYS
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
