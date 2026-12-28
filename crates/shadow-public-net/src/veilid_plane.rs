//! Plane 3 — Veilid-Compatible WSS TLS 1.3 Bootstrap Probe & Encrypted `VLD0` DHT Record Framing.
//!
//! Uses real `tokio-rustls` TLS 1.3 (`webpki-roots`) to probe WSS bootstrap reachability and
//! `DualPRF`-derived Triple-AEAD sealed `VLD0`-compatible record keys/values.
//!
//! Current Maturity: Live TLS 1.3 WSS bootstrap probing and cryptographic record sealing are
//! implemented; `PlaneShareTransport` share read/write currently uses an in-memory DHT store
//! pending full Veilid wire-RPC routing (planned for v1.1).

use crate::config::{PlaneBootstrapState, PlaneStatusReport};
use crate::roaming::RoamingController;
use shadow_aont::NetworkShare;
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::triple_aead::{triple_cascade_open, triple_cascade_seal};
use shadow_transport::canary::DisjointNetworkPlane;
use shadow_transport::multipath::PlaneShareTransport;
use shadow_types::{BlindedEpochId, SecretBytes, ShadowError};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Encrypted Veilid-compatible DHT record subkey entry (`VLD0` key + sealed value).
#[derive(Debug, Clone)]
pub struct VeilidDhtSlotRecord {
    pub dht_record_key: [u8; 32],
    pub subkey_index: u32,
    pub sealed_value: Vec<u8>,
}

type VeilidDhtStore = HashMap<[u8; 32], VecDeque<VeilidDhtSlotRecord>>;

/// Plane 3: Veilid WSS TLS 1.3 Safety/Private Route Encrypted DHT Dead-Drop Plane.
pub struct VeilidDhtWssPlane {
    bootstraps: Vec<String>,
    local_simulation_only: bool,
    state: Mutex<PlaneBootstrapState>,
    dht_store: Arc<Mutex<VeilidDhtStore>>,
    shares_sent: AtomicU64,
    shares_received: AtomicU64,
    circuit_purges: AtomicU64,
}

impl core::fmt::Debug for VeilidDhtWssPlane {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VeilidDhtWssPlane")
            .field("bootstraps", &self.bootstraps.len())
            .field("local_simulation_only", &self.local_simulation_only)
            .finish()
    }
}

impl VeilidDhtWssPlane {
    pub fn new(
        bootstraps: Vec<String>,
        local_simulation_only: bool,
        shared_dht: Option<Arc<Mutex<VeilidDhtStore>>>,
    ) -> Self {
        let state = if local_simulation_only {
            PlaneBootstrapState::Ready {
                circuit_hops: 3,
                rtt_ms: 15,
            }
        } else {
            PlaneBootstrapState::Bootstrapping {
                percent: 0,
                summary: "Establishing Veilid WSS TLS 1.3 safety routes".into(),
            }
        };
        Self {
            bootstraps,
            local_simulation_only,
            state: Mutex::new(state),
            dht_store: shared_dht.unwrap_or_else(|| Arc::new(Mutex::new(HashMap::new()))),
            shares_sent: AtomicU64::new(0),
            shares_received: AtomicU64::new(0),
            circuit_purges: AtomicU64::new(0),
        }
    }

    pub fn shared_dht(&self) -> Arc<Mutex<VeilidDhtStore>> {
        Arc::clone(&self.dht_store)
    }

    /// Build a real `rustls::ClientConfig` pinned to Mozilla `webpki-roots` for Veilid WSS TLS 1.3!
    /// (Inner payloads are ALWAYS additionally protected by SHADOW's ML-KEM-1024 + Triple-AEAD cascade!)
    #[allow(deprecated)]
    pub fn build_wss_tls13_client_config() -> Result<Arc<rustls::ClientConfig>, ShadowError> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ShadowError::Transport(format!("Veilid TLS 1.3 config: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    /// Probe TLS 1.3 connectivity to Veilid WSS bootstrap nodes and transition state honestly.
    pub async fn probe_wss_bootstrap(&self) -> Result<(), ShadowError> {
        if self.local_simulation_only {
            *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Ready {
                circuit_hops: 3,
                rtt_ms: 15,
            };
            return Ok(());
        }
        let tls_cfg = Self::build_wss_tls13_client_config()?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        for url in &self.bootstraps {
            let trimmed = url
                .strip_prefix("wss://")
                .or_else(|| url.strip_prefix("https://"))
                .unwrap_or(url);
            let host_port = trimmed.split('/').next().unwrap_or(trimmed);
            let (host, addr) = if let Some(rest) = host_port.strip_prefix('[') {
                if let Some((ip6, tail)) = rest.split_once(']') {
                    let full_addr = if tail.starts_with(':') {
                        format!("[{ip6}]{tail}")
                    } else {
                        format!("[{ip6}]:443")
                    };
                    (ip6, full_addr)
                } else {
                    continue;
                }
            } else if let Some((h, port_str)) = host_port.rsplit_once(':')
                && port_str.parse::<u16>().is_ok()
            {
                (h, host_port.to_string())
            } else {
                (host_port, format!("{host_port}:443"))
            };
            let Ok(server_name) = rustls_pki_types::ServerName::try_from(host.to_string()) else {
                continue;
            };
            let t0 = std::time::Instant::now();
            if let Ok(Ok(tcp)) = tokio::time::timeout(
                std::time::Duration::from_secs(6),
                tokio::net::TcpStream::connect(&addr),
            )
            .await
                && let Ok(Ok(_tls)) = tokio::time::timeout(
                    std::time::Duration::from_secs(6),
                    connector.connect(server_name, tcp),
                )
                .await
            {
                let rtt_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
                *self.state.lock().unwrap_or_else(|e| e.into_inner()) =
                    PlaneBootstrapState::Degraded {
                        reason: format!(
                            "Veilid WSS TLS 1.3 bootstrap reachable ({rtt_ms} ms); live wire-RPC DHT dispatch planned for v1.2.x"
                        ),
                    };
                return Ok(());
            }
        }
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Degraded {
            reason: "Veilid WSS bootstraps unreachable".into(),
        };
        Err(ShadowError::Transport(
            "Veilid WSS bootstrap unreachable".into(),
        ))
    }

    pub fn on_roaming_purge(&self) {
        self.circuit_purges.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_disabled(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = PlaneBootstrapState::Disabled;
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
            plane_id: "plane3_veilid_dht".into(),
            display_name: "Veilid WSS TLS 1.3 Safety-Route DHT".into(),
            state: self.state.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            shares_sent: self.shares_sent.load(Ordering::Relaxed),
            shares_received: self.shares_received.load(Ordering::Relaxed),
            circuit_purges: self.circuit_purges.load(Ordering::Relaxed),
        }
    }

    fn derive_dht_key_and_enc(epoch: &BlindedEpochId) -> ([u8; 32], SecretBytes<32>) {
        let dht_key = *dual_prf_combine_parts("SHADOW-VEILID-DHT-KEY-V1", &[&epoch.0]).as_bytes();
        let enc_key = dual_prf_combine_parts("SHADOW-VEILID-DHT-SEAL-V1", &[&epoch.0]);
        (dht_key, enc_key)
    }
}

impl PlaneShareTransport for VeilidDhtWssPlane {
    fn plane(&self) -> DisjointNetworkPlane {
        DisjointNetworkPlane::VerifiableVrfMix
    }

    fn send_share(
        &self,
        target_epoch: BlindedEpochId,
        share: NetworkShare,
    ) -> Result<(), ShadowError> {
        let (dht_key, enc_key) = Self::derive_dht_key_and_enc(&target_epoch);
        let raw =
            postcard::to_allocvec(&share).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let sealed_value = triple_cascade_seal(&enc_key, &dht_key, b"SHADOW-VEILID-VLD0", &raw)?;
        {
            const MAX_VEILID_DHT_KEYS: usize = 4_096;
            let mut store = self.dht_store.lock().unwrap_or_else(|e| e.into_inner());
            if store.len() >= MAX_VEILID_DHT_KEYS
                && !store.contains_key(&dht_key)
                && let Some(evict_k) = store.keys().next().copied()
            {
                store.remove(&evict_k);
            }
            let q = store.entry(dht_key).or_default();
            if q.len() >= 64 {
                q.pop_front();
            }
            let subkey_index = q
                .back()
                .map_or(0u32, |last| last.subkey_index.saturating_add(1));
            q.push_back(VeilidDhtSlotRecord {
                dht_record_key: dht_key,
                subkey_index,
                sealed_value,
            });
        }
        self.shares_sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_share(
        &self,
        target_epoch: &BlindedEpochId,
    ) -> Result<Option<NetworkShare>, ShadowError> {
        let (dht_key, enc_key) = Self::derive_dht_key_and_enc(target_epoch);
        let rec_opt = {
            let mut store = self.dht_store.lock().unwrap_or_else(|e| e.into_inner());
            let Some(q) = store.get_mut(&dht_key) else {
                return Ok(None);
            };
            let r = q.pop_front();
            if q.is_empty() {
                store.remove(&dht_key);
            }
            r
        };
        let Some(rec) = rec_opt else {
            return Ok(None);
        };
        let raw =
            triple_cascade_open(&enc_key, &dht_key, b"SHADOW-VEILID-VLD0", &rec.sealed_value)?;
        let share: NetworkShare =
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        self.shares_received.fetch_add(1, Ordering::Relaxed);
        Ok(Some(share))
    }
}
