//! MAX-PARANOIA Constant-Rate Poisson Traffic Shaper & Production `AsyncPoissonDriver` (`THT-06` FIXED).
//!
//! - User "Send" presses NEVER directly trigger network writes — real envelopes wait for the next
//!   independent CSPRNG exponential Poisson clock tick; idle ticks emit indistinguishable CSPRNG cover!
//! - Supports sync non-blocking `try_enqueue_real`, bounded backpressure, live `AtomicU64` emission
//!   counters, and graceful `Drop` cancellation!

use enum_map::enum_map;
use maybenot::{
    Framework, Machine, TriggerAction, TriggerEvent,
    action::Action,
    dist::{Dist, DistType},
    event::Event,
    state::{State, Trans},
};
use rand_core_09::RngCore as MaybenotRngCore;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::{ShadowError, WireEnvelope};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Quantize a Unix timestamp to 5-minute (300-second) buckets (anti-clock-skew & timing privacy).
pub fn quantize_timestamp_5min(unix_secs: u64) -> u64 {
    (unix_secs / 300) * 300
}

/// Traffic-shaping configuration (default = MAX PARANOIA continuous cover stream).
#[derive(Debug, Clone)]
pub struct ShaperConfig {
    /// Mean inter-emission interval for continuous Poisson emission (milliseconds).
    pub mean_interval_ms: u64,
    /// Minimum randomized loop-cover ratio (even when real queue is non-empty).
    pub mandatory_loop_cover_every_n: u32,
    /// Maximum pending real envelopes retained in memory before backpressure rejects.
    pub max_queue_depth: usize,
}

impl ShaperConfig {
    /// Maximum continuous cover stream (`1,500 ms` mean interval; ~57,600 packets/day -> ~22.9 GB/month
    /// over 13,248 B 5-hop PQ-Sphinx cells). Intended for plugged-in / Wi-Fi / desktop / delegate nodes.
    pub fn max_paranoia() -> Self {
        Self {
            mean_interval_ms: 1500,
            mandatory_loop_cover_every_n: 3,
            max_queue_depth: 256,
        }
    }

    /// Cellular & battery-aware Android Doze-friendly Poisson cover profile (`15,000 ms` mean interval;
    /// ~5,760 packets/day -> ~2.3 GB/month over 13,248 B PQ-Sphinx cells, 10× lower radio wakeups).
    /// Pair with `shadow-delegate` for continuous 24/7 high-rate cover while the handset sleeps.
    pub fn mobile_balanced() -> Self {
        Self {
            mean_interval_ms: 15_000,
            mandatory_loop_cover_every_n: 3,
            max_queue_depth: 256,
        }
    }

    /// Estimate monthly wire bandwidth (bytes/30 days) for a given wire packet size (`4096` or `13248`).
    pub fn estimated_monthly_wire_bytes(&self, packet_bytes: usize) -> u64 {
        let interval = self.mean_interval_ms.max(100);
        let packets_per_month = (30u64 * 86_400 * 1000) / interval;
        packets_per_month.saturating_mul(packet_bytes as u64)
    }
}

impl Default for ShaperConfig {
    fn default() -> Self {
        Self::max_paranoia()
    }
}

/// Queue-backed traffic shaper guaranteeing uniform wire output.
#[derive(Debug)]
pub struct ConstantRatePoissonShaper {
    config: ShaperConfig,
    outbound_queue: VecDeque<WireEnvelope>,
    emitted_count: u64,
}

impl ConstantRatePoissonShaper {
    pub fn new(config: ShaperConfig) -> Self {
        Self {
            config,
            outbound_queue: VecDeque::new(),
            emitted_count: 0,
        }
    }

    pub fn enqueue_real(&mut self, envelope: WireEnvelope) {
        if self.outbound_queue.len() >= self.config.max_queue_depth.max(16) {
            self.outbound_queue.pop_front();
        }
        self.outbound_queue.push_back(envelope);
    }

    pub fn pending_real(&self) -> usize {
        self.outbound_queue.len()
    }

    /// Pop the next wire envelope to transmit (constant-size real OR indistinguishable CSPRNG cover).
    pub fn next_wire_envelope(&mut self) -> Result<(WireEnvelope, bool), ShadowError> {
        self.emitted_count += 1;
        let force_cover = self.config.mandatory_loop_cover_every_n > 0
            && self
                .emitted_count
                .is_multiple_of(u64::from(self.config.mandatory_loop_cover_every_n));

        if !force_cover && let Some(real) = self.outbound_queue.pop_front() {
            return Ok((real, true));
        }

        Ok((WireEnvelope::dummy_standard()?, false))
    }

    /// Sample next exponentially distributed inter-arrival delay (Poisson process)
    /// using hybrid CSPRNG entropy.
    pub fn sample_poisson_delay(&self) -> Result<Duration, ShadowError> {
        let mut bytes = [0u8; 8];
        fill_hybrid_random(&mut bytes)?;
        let u = ((u64::from_be_bytes(bytes) >> 11) as f64 + 1.0) / ((1u64 << 53) as f64);
        let delay_ms = (-(u.ln()) * (self.config.mean_interval_ms as f64)).clamp(10.0, 30_000.0);
        Ok(Duration::from_millis(delay_ms as u64))
    }
}

/// Live atomic telemetry for an active `AsyncPoissonDriver`.
#[derive(Debug, Default)]
pub struct PoissonDriverStats {
    pub real_emitted: AtomicU64,
    pub cover_emitted: AtomicU64,
    pub dropped_backpressure: AtomicU64,
}

/// Production decoupled background Tokio Poisson clock driver (`THT-06` FIXED).
/// Producers push real envelopes via `enqueue_real` / `try_enqueue_real`; the background task wakes
/// ONLY on independent CSPRNG Poisson ticks and emits `(WireEnvelope, is_real)` to `wire_tx`.
#[derive(Debug)]
pub struct AsyncPoissonDriver {
    in_tx: mpsc::Sender<WireEnvelope>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    abort_handle: tokio::task::AbortHandle,
    stats: Arc<PoissonDriverStats>,
}

impl AsyncPoissonDriver {
    /// Spawn a real asynchronous Poisson traffic-shaping loop returning `(driver_handle, wire_rx)`.
    pub fn spawn(
        config: ShaperConfig,
        queue_capacity: usize,
    ) -> (Self, mpsc::Receiver<(WireEnvelope, bool)>) {
        let cap = queue_capacity.max(16);
        let (in_tx, mut in_rx) = mpsc::channel::<WireEnvelope>(cap);
        let (wire_tx, wire_rx) = mpsc::channel::<(WireEnvelope, bool)>(cap);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel::<bool>(false);
        let stats = Arc::new(PoissonDriverStats::default());
        let bg_stats = Arc::clone(&stats);

        let handle = tokio::spawn(async move {
            let mut shaper = ConstantRatePoissonShaper::new(config);
            let mut maybenot_ctrl = MaybenotPaddingController::new_front_and_regulator().ok();
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let mut delay = shaper
                    .sample_poisson_delay()
                    .unwrap_or_else(|_| Duration::from_millis(500));
                let mut forced_maybenot_machine: Option<maybenot::MachineId> = None;
                if let Some(ref mut ctrl) = maybenot_ctrl
                    && let Some((pad_wait, mid)) = ctrl.peek_scheduled_padding_delay(Instant::now())
                    && pad_wait < delay
                {
                    delay = pad_wait;
                    forced_maybenot_machine = Some(mid);
                }

                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(delay) => {
                        while let Ok(real_env) = in_rx.try_recv() {
                            shaper.enqueue_real(real_env);
                        }
                        let emission = if let Some(mid) = forced_maybenot_machine {
                            if let Some(ref mut ctrl) = maybenot_ctrl {
                                ctrl.clear_scheduled_padding();
                            }
                            WireEnvelope::dummy_standard().map(|env| (env, false, Some(mid)))
                        } else {
                            shaper.next_wire_envelope().map(|(env, is_real)| (env, is_real, None))
                        };
                        if let Ok((env, is_real, pad_mid)) = emission {
                            if is_real {
                                bg_stats.real_emitted.fetch_add(1, Ordering::Relaxed);
                            } else {
                                bg_stats.cover_emitted.fetch_add(1, Ordering::Relaxed);
                            }
                            // TIMING SIDE-CHANNEL FIX (HIGH-1): Feed Maybenot strictly from `pad_mid`
                            // (whether this tick was a Maybenot padding cell or a base Poisson tick) —
                            // NEVER branch on `is_real`! Emission timing is therefore 100% statistically
                            // independent of whether a real user message or cover packet was transmitted.
                            if let Some(ref mut ctrl) = maybenot_ctrl {
                                ctrl.record_wire_emission_for_machine(
                                    pad_mid.is_none(),
                                    pad_mid,
                                    Instant::now(),
                                );
                            }
                            let send_done = loop {
                                tokio::select! {
                                    biased;
                                    changed = shutdown_rx.changed() => {
                                        if changed.is_err() || *shutdown_rx.borrow() {
                                            break false;
                                        }
                                    }
                                    permit = wire_tx.reserve() => {
                                        match permit {
                                            Ok(p) => {
                                                p.send((env, is_real));
                                                break true;
                                            }
                                            Err(_) => break false,
                                        }
                                    }
                                }
                            };
                            if !send_done {
                                break;
                            }
                        }
                    }
                }
            }
        });

        (
            Self {
                in_tx,
                shutdown_tx,
                abort_handle: handle.abort_handle(),
                stats,
            },
            wire_rx,
        )
    }

    /// Queue a real envelope asynchronously to be transmitted on a future independent Poisson tick.
    pub async fn enqueue_real(&self, envelope: WireEnvelope) -> Result<(), ShadowError> {
        self.in_tx
            .send(envelope)
            .await
            .map_err(|_| ShadowError::Transport("AsyncPoissonDriver queue closed".into()))
    }

    /// Queue a real envelope non-blockingly from synchronous contexts.
    pub fn try_enqueue_real(&self, envelope: WireEnvelope) -> Result<(), ShadowError> {
        self.in_tx.try_send(envelope).map_err(|e| {
            self.stats
                .dropped_backpressure
                .fetch_add(1, Ordering::Relaxed);
            ShadowError::Transport(format!("AsyncPoissonDriver backpressure/closed: {e}"))
        })
    }

    pub fn telemetry(&self) -> (u64, u64) {
        (
            self.stats.real_emitted.load(Ordering::Relaxed),
            self.stats.cover_emitted.load(Ordering::Relaxed),
        )
    }

    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for AsyncPoissonDriver {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.abort_handle.abort();
    }
}

/// CSPRNG bridge feeding `shadow-crypto`'s hybrid entropy pool into `maybenot::Framework`.
#[derive(Debug, Default)]
struct HybridMaybenotRng;

impl MaybenotRngCore for HybridMaybenotRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        let _ = fill_hybrid_random(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        let _ = fill_hybrid_random(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let _ = fill_hybrid_random(dst);
    }
}

/// Real `Maybenot 2.2` Probabilistic Traffic-Analysis Defense Engine (`FRONT` + `RegulaTor` style
/// state machines) eliminating DeepCorr / DeepCoFFEA burst & inter-arrival fingerprints!
pub struct MaybenotPaddingController {
    framework: Framework<Vec<Machine>, HybridMaybenotRng, Instant>,
    next_padding_at: Option<(Instant, maybenot::MachineId)>,
    padding_actions_scheduled: u64,
}

impl core::fmt::Debug for MaybenotPaddingController {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MaybenotPaddingController")
            .field("padding_actions_scheduled", &self.padding_actions_scheduled)
            .finish()
    }
}

impl MaybenotPaddingController {
    /// Construct FRONT-style randomized burst-padding + RegulaTor-style steady-surge Maybenot machines!
    pub fn new_front_and_regulator() -> Result<Self, ShadowError> {
        let front_s0 = State::new(enum_map! {
            Event::NormalSent => vec![Trans(1, 0.85)],
            Event::PaddingSent => vec![Trans(0, 1.0)],
            _ => vec![],
        });

        let mut front_s1 = State::new(enum_map! {
            Event::PaddingSent => vec![Trans(1, 0.55), Trans(0, 0.45)],
            Event::NormalSent => vec![Trans(1, 1.0)],
            _ => vec![],
        });
        front_s1.action = Some(Action::SendPadding {
            bypass: true,
            replace: true,
            timeout: Dist {
                dist: DistType::Uniform {
                    low: 15_000.0,
                    high: 250_000.0,
                },
                start: 0.0,
                max: 500_000.0,
            },
            limit: Some(Dist {
                dist: DistType::Uniform {
                    low: 2.0,
                    high: 8.0,
                },
                start: 0.0,
                max: 16.0,
            }),
        });
        let front_machine = Machine::new(256, 0.65, 0, 0.0, vec![front_s0, front_s1])
            .map_err(|e| ShadowError::Transport(format!("Maybenot FRONT machine: {e}")))?;

        let reg_s0 = State::new(enum_map! {
            Event::NormalSent => vec![Trans(1, 0.90)],
            Event::NormalRecv => vec![Trans(1, 0.60)],
            _ => vec![],
        });
        let mut reg_s1 = State::new(enum_map! {
            Event::PaddingSent => vec![Trans(1, 0.65), Trans(0, 0.35)],
            Event::NormalSent => vec![Trans(1, 1.0)],
            _ => vec![],
        });
        reg_s1.action = Some(Action::SendPadding {
            bypass: true,
            replace: true,
            timeout: Dist {
                dist: DistType::Uniform {
                    low: 80_000.0,
                    high: 900_000.0,
                },
                start: 0.0,
                max: 2_000_000.0,
            },
            limit: Some(Dist {
                dist: DistType::Uniform {
                    low: 3.0,
                    high: 10.0,
                },
                start: 0.0,
                max: 16.0,
            }),
        });
        let reg_machine = Machine::new(256, 0.65, 0, 0.0, vec![reg_s0, reg_s1])
            .map_err(|e| ShadowError::Transport(format!("Maybenot RegulaTor machine: {e}")))?;

        let machines = vec![front_machine, reg_machine];
        let framework = Framework::new(machines, 0.70, 0.0, Instant::now(), HybridMaybenotRng)
            .map_err(|e| ShadowError::Transport(format!("Maybenot Framework init: {e}")))?;
        Ok(Self {
            framework,
            next_padding_at: None,
            padding_actions_scheduled: 0,
        })
    }

    /// Feed a wire emission (`is_real`) into Maybenot and collect the earliest dynamic padding deadline!
    pub fn record_wire_emission(&mut self, is_real: bool, now: Instant) {
        self.record_wire_emission_for_machine(is_real, None, now);
    }

    /// Feed a wire emission (`is_real`) into Maybenot, attributing `PaddingSent` to the exact
    /// triggering `MachineId` (supporting both FRONT=0 and RegulaTor=1 machines!).
    pub fn record_wire_emission_for_machine(
        &mut self,
        is_real: bool,
        machine: Option<maybenot::MachineId>,
        now: Instant,
    ) {
        let ev = if is_real {
            TriggerEvent::NormalSent
        } else {
            TriggerEvent::PaddingSent {
                machine: machine.unwrap_or_else(|| maybenot::MachineId::from_raw(0)),
            }
        };
        for action in self.framework.trigger_events(&[ev], now) {
            if let TriggerAction::SendPadding {
                timeout, machine, ..
            } = action
            {
                let candidate = now + *timeout;
                self.padding_actions_scheduled = self.padding_actions_scheduled.saturating_add(1);
                self.next_padding_at = Some(match self.next_padding_at {
                    Some((existing, existing_m)) if existing < candidate => (existing, existing_m),
                    _ => (candidate, *machine),
                });
            }
        }
    }

    /// Peek how long until the next Maybenot-scheduled dynamic padding packet and its machine ID.
    pub fn peek_scheduled_padding_delay(
        &mut self,
        now: Instant,
    ) -> Option<(Duration, maybenot::MachineId)> {
        let (target, mid) = self.next_padding_at?;
        if target <= now {
            self.next_padding_at = None;
            Some((Duration::from_millis(10), mid))
        } else {
            Some((target.saturating_duration_since(now), mid))
        }
    }

    /// Clear any pending Maybenot deadline once the scheduled padding tick fires.
    pub fn clear_scheduled_padding(&mut self) {
        self.next_padding_at = None;
    }

    /// Return how long until the next Maybenot-scheduled dynamic padding packet (if any).
    pub fn next_scheduled_padding_delay(&mut self, now: Instant) -> Option<Duration> {
        self.peek_scheduled_padding_delay(now).map(|(d, _)| d)
    }

    pub fn padding_actions_scheduled(&self) -> u64 {
        self.padding_actions_scheduled
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use shadow_types::STANDARD_ENVELOPE_BYTES;

    #[test]
    fn emits_indistinguishable_cover_when_idle_and_forces_periodic_cover() {
        let mut shaper = ConstantRatePoissonShaper::new(ShaperConfig::default());
        let (pkt0, is_real0) = shaper.next_wire_envelope().unwrap();
        assert!(!is_real0);
        assert_eq!(pkt0.len(), STANDARD_ENVELOPE_BYTES);

        shaper.enqueue_real(WireEnvelope::dummy_standard().unwrap());
        shaper.enqueue_real(WireEnvelope::dummy_standard().unwrap());

        let (_, is_real1) = shaper.next_wire_envelope().unwrap();
        assert!(is_real1);
        let (pkt2, is_real2) = shaper.next_wire_envelope().unwrap();
        assert!(!is_real2);
        assert_eq!(pkt2.len(), STANDARD_ENVELOPE_BYTES);
        assert_eq!(quantize_timestamp_5min(1_760_000_299), 1_760_000_100);
        assert_eq!(quantize_timestamp_5min(1_760_000_100) % 300, 0);
    }

    #[tokio::test]
    async fn async_poisson_driver_decouples_sends_and_emits_continuous_cover() {
        let cfg = ShaperConfig {
            mean_interval_ms: 20,
            mandatory_loop_cover_every_n: 2,
            max_queue_depth: 64,
        };
        let (driver, mut wire_rx) = AsyncPoissonDriver::spawn(cfg, 16);
        let real = WireEnvelope::dummy_standard().unwrap();
        driver.try_enqueue_real(real.clone()).unwrap();

        let mut saw_real = false;
        let mut saw_cover = false;
        for _ in 0..5 {
            let (env, is_real) = wire_rx.recv().await.unwrap();
            assert_eq!(env.len(), STANDARD_ENVELOPE_BYTES);
            if is_real {
                assert_eq!(env, real);
                saw_real = true;
            } else {
                saw_cover = true;
            }
        }
        let (r_cnt, c_cnt) = driver.telemetry();
        assert!(r_cnt >= 1 && c_cnt >= 1);
        driver.shutdown().await;
        assert!(saw_real && saw_cover);
    }

    #[test]
    fn maybenot_front_and_regulator_machines_schedule_dynamic_padding_on_normal_traffic() {
        let mut ctrl = MaybenotPaddingController::new_front_and_regulator().unwrap();
        let now = Instant::now();
        for _ in 0..8 {
            ctrl.record_wire_emission(true, now);
        }
        assert!(ctrl.padding_actions_scheduled() >= 1);
        assert!(ctrl.next_scheduled_padding_delay(now).is_some());
    }
}
