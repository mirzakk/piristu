//! Staggered Multi-Network Activation (`8..=45s` CSPRNG Jitter) & Roaming Circuit Purge Controller.
//!
//! Defeats two subtle ISP-level correlation attacks:
//! 1. **Simultaneous Multi-Network Startup Fingerprinting:** An ISP watching Tor + I2P + Veilid +
//!    BEP-44 bootstrap in the exact same 100 ms window trivially correlates the user's device!
//!    `StaggerSchedule` enforces CSPRNG random `8..=45s` delays between consecutive plane startups!
//! 2. **Wi-Fi ↔ 4G/5G ↔ VPN Roaming Circuit Correlation:** Switching IP addresses while reusing
//!    existing Tor/I2P/TLS circuits allows entry guards / ISPs to link the old IP and new IP!
//!    `RoamingController::purge_all_circuits_and_sockets()` atomically increments the circuit epoch
//!    and broadcasts an instant purge signal to every plane so ALL live sockets & circuits drop
//!    immediately and reconnect with a fresh staggered schedule!

use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::broadcast;

/// CSPRNG-randomized startup offsets across up to 5 orthogonal network planes.
#[derive(Debug, Clone)]
pub struct StaggerSchedule {
    /// Cumulative start delay for each plane index (`0..5`).
    pub plane_delays: [Duration; 5],
}

impl StaggerSchedule {
    /// Generate a fresh randomized activation order & cumulative `min_secs..=max_secs` stagger!
    /// Plane 0 (typically Tor) starts immediately (`0s`) so messaging begins promptly while
    /// secondary planes wake up staggered across randomized intervals (e.g. +14s, +31s, +59s).
    pub fn sample(min_secs: u64, max_secs: u64) -> Result<Self, ShadowError> {
        const MAX_STAGGER_SECS: u64 = 3_600;
        let lo = min_secs.clamp(1, MAX_STAGGER_SECS);
        let hi = max_secs.clamp(lo, MAX_STAGGER_SECS);
        let span = hi.saturating_sub(lo).saturating_add(1);
        let mut delays = [Duration::ZERO; 5];
        let mut cumulative = 0u64;
        // Plane 0 boots immediately; planes 1..5 stagger by CSPRNG uniform [lo, hi] seconds each!
        for slot in delays.iter_mut().skip(1) {
            let mut rnd = [0u8; 8];
            fill_hybrid_random(&mut rnd)?;
            let step = lo.saturating_add(u64::from_le_bytes(rnd) % span);
            cumulative = cumulative.saturating_add(step);
            *slot = Duration::from_secs(cumulative);
        }
        Ok(Self {
            plane_delays: delays,
        })
    }

    /// Zero-delay schedule strictly for fast deterministic unit tests.
    pub fn immediate_for_test() -> Self {
        Self {
            plane_delays: [Duration::ZERO; 5],
        }
    }
}

/// Coordinates network-interface transition detection (Wi-Fi ↔ 4G/5G ↔ VPN) across all planes.
#[derive(Debug)]
pub struct RoamingController {
    circuit_epoch: Arc<AtomicU64>,
    purge_tx: broadcast::Sender<u64>,
}

impl RoamingController {
    pub fn new() -> Self {
        let (purge_tx, _) = broadcast::channel(16);
        Self {
            circuit_epoch: Arc::new(AtomicU64::new(1)),
            purge_tx,
        }
    }

    /// Current monotonic circuit generation epoch (increments on every network roaming transition).
    pub fn current_epoch(&self) -> u64 {
        self.circuit_epoch.load(Ordering::Acquire)
    }

    /// Subscribe to instant roaming purge events (each plane task tears down sockets on receipt!).
    pub fn subscribe_purge(&self) -> broadcast::Receiver<u64> {
        self.purge_tx.subscribe()
    }

    /// Immediately invalidate all open circuits, TLS sessions, and UDP sockets across EVERY plane!
    /// Wired directly to Android `ConnectivityManager.NetworkCallback` (`onAvailable`/`onLost`)!
    pub fn purge_all_circuits_and_sockets(&self) -> u64 {
        let next = self.circuit_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.purge_tx.send(next);
        next
    }
}

impl Default for RoamingController {
    fn default() -> Self {
        Self::new()
    }
}
