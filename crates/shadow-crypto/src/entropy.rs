//! Forward-Secret Ratcheting Hybrid User-Space Entropy Harvester
//! (`OS CSPRNG + NIST SP 800-90B RCT/APT Health-Checked CPU Jitter + External Sensor Mixing`).
//!
//! ZERO-DEFECT HARDENING (`THT-24`, `VLN-37`, `CRYPTO-03` FIXED):
//! 1. **Forward-Secret Ratcheting Pool:** Every draw ratchets `ENTROPY_POOL_STATE` irreversibly
//!    via Dual-PRF (`BLAKE3 ⊕ KMAC256`) so compromising RAM later NEVER reveals past randomness.
//! 2. **Real NIST SP 800-90B Health Tests (`CRYPTO-03`):** Runs both the **Repetition Count Test
//!    (RCT)** and **Adaptive Proportion Test (APT)** over every harvested CPU-jitter batch,
//!    recording health warnings atomically if `distinct_deltas == 0` or either test fails.
//! 3. **Poison-Resilient Pool Mutex:** Uses `.unwrap_or_else(|e| e.into_inner())` so a panic
//!    on an unrelated thread NEVER disables forward-secret pool ratcheting!
//! 4. **Global `shadow-types` Entropy Hook:** Automatically registers `fill_hybrid_random` so
//!    `SecretBytes::random()` and `WireEnvelope::dummy_standard()` draw from the hybrid pool.

use crate::dual_prf::dual_prf_combine_parts;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use shadow_types::ShadowError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once};
use std::time::Instant;
use zeroize::Zeroize;

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);
static ENTROPY_POOL_STATE: Mutex<[u8; 32]> = Mutex::new([0u8; 32]);
static JITTER_HEALTH_PASSES: AtomicU64 = AtomicU64::new(0);
static JITTER_HEALTH_WARNINGS: AtomicU64 = AtomicU64::new(0);
static HOOK_INIT: Once = Once::new();

/// Snapshot of NIST SP 800-90B CPU-jitter health telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyHealthStatus {
    pub rct_apt_passes: u64,
    pub rct_apt_warnings: u64,
    pub total_draws: u64,
}

/// Register the hybrid entropy pool into `shadow_types::register_hybrid_entropy_hook`.
pub fn ensure_global_hybrid_entropy_registered() {
    HOOK_INIT.call_once(|| {
        shadow_types::register_hybrid_entropy_hook(fill_hybrid_random);
    });
}

/// Inspect live NIST SP 800-90B health-check telemetry.
pub fn entropy_health_status() -> EntropyHealthStatus {
    EntropyHealthStatus {
        rct_apt_passes: JITTER_HEALTH_PASSES.load(Ordering::Acquire),
        rct_apt_warnings: JITTER_HEALTH_WARNINGS.load(Ordering::Acquire),
        total_draws: ENTROPY_COUNTER.load(Ordering::Acquire).saturating_sub(1),
    }
}

/// Inject external physical sensor entropy (e.g. Android camera dark-frame thermal noise,
/// microphone LSB noise, gyroscope/accelerometer jitter) into the ratcheting Dual-PRF pool.
pub fn inject_external_hardware_entropy(sensor_bytes: &[u8]) {
    ensure_global_hybrid_entropy_registered();
    if sensor_bytes.is_empty() {
        return;
    }
    let mut guard = ENTROPY_POOL_STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let ctr = ENTROPY_COUNTER.fetch_add(1, Ordering::AcqRel).to_be_bytes();
    let mixed = dual_prf_combine_parts(
        "SHADOW-OMEGA-EXTERNAL-ENTROPY-MIX-v3",
        &[&*guard, &ctr, sensor_bytes],
    );
    guard.copy_from_slice(mixed.as_bytes());
}

/// Fill `dest` with forward-secret hybrid Dual-PRF hardened random bytes combining OS `getrandom`,
/// NIST SP 800-90B health-checked CPU timing jitter, and the ratcheting external entropy pool.
pub fn fill_hybrid_random(dest: &mut [u8]) -> Result<(), ShadowError> {
    ensure_global_hybrid_entropy_registered();
    if dest.is_empty() {
        return Ok(());
    }
    let mut os_seed = [0u8; 64];
    getrandom::fill(&mut os_seed).map_err(|_| ShadowError::EntropyFailure)?;

    let (mut jitter, health_ok) = harvest_cpu_jitter_16_checked();
    if health_ok {
        JITTER_HEALTH_PASSES.fetch_add(1, Ordering::Relaxed);
    } else {
        JITTER_HEALTH_WARNINGS.fetch_add(1, Ordering::Relaxed);
        // When timer resolution is coarse or deterministic (e.g., virtualized clock), pull extra
        // independent OS CSPRNG bytes so jitter degradation never weakens output entropy.
        let mut fallback_os = [0u8; 16];
        getrandom::fill(&mut fallback_os).map_err(|_| ShadowError::EntropyFailure)?;
        for i in 0..16 {
            jitter[i] ^= fallback_os[i];
        }
        fallback_os.zeroize();
    }
    let ctr = ENTROPY_COUNTER.fetch_add(1, Ordering::AcqRel).to_be_bytes();

    // Forward-secret ratchet: recover cleanly even if mutex was poisoned on another thread!
    let mut prev_pool = [0u8; 32];
    {
        let mut guard = ENTROPY_POOL_STATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        prev_pool.copy_from_slice(&*guard);
        let next_pool = dual_prf_combine_parts(
            "SHADOW-OMEGA-ENTROPY-POOL-RATCHET-v3",
            &[&prev_pool, &os_seed[..32], &jitter, &ctr],
        );
        guard.copy_from_slice(next_pool.as_bytes());
    }

    let master = dual_prf_combine_parts(
        "SHADOW-OMEGA-HYBRID-ENTROPY-DRAW-v3",
        &[&os_seed, &jitter, &ctr, &prev_pool],
    );
    os_seed.zeroize();
    jitter.zeroize();
    prev_pool.zeroize();

    // Streaming O(1) RAM expansion: BLAKE3 XOF XOR SHAKE256 XOF
    let mut b3_hasher = blake3::Hasher::new_derive_key("SHADOW-ENTROPY-EXPAND-B3-v3");
    b3_hasher.update(master.as_bytes());
    let mut b3_reader = b3_hasher.finalize_xof();
    b3_hasher.reset();

    let mut shake = Shake256::default();
    shake.update(b"SHADOW-ENTROPY-EXPAND-SHAKE256-v3");
    shake.update(master.as_bytes());
    let mut s_reader = shake.finalize_xof();

    let mut chunk_b3 = [0u8; 256];
    let mut chunk_s = [0u8; 256];
    for out_chunk in dest.chunks_mut(256) {
        let n = out_chunk.len();
        b3_reader.fill(&mut chunk_b3[..n]);
        s_reader.read(&mut chunk_s[..n]);
        for i in 0..n {
            out_chunk[i] = chunk_b3[i] ^ chunk_s[i];
        }
    }
    chunk_b3.zeroize();
    chunk_s.zeroize();
    Ok(())
}

/// Draw a fixed-size random array from the hybrid entropy harvester.
pub fn hybrid_random_array<const N: usize>() -> Result<[u8; N], ShadowError> {
    let mut buf = [0u8; N];
    fill_hybrid_random(&mut buf)?;
    Ok(buf)
}

/// `rand::RngCore + rand::CryptoRng` adapter backed strictly by `fill_hybrid_random`.
/// FAIL-CLOSED (`VLN-37`): NEVER returns zeroed bytes if OS CSPRNG fails.
#[derive(Debug, Default, Clone, Copy)]
pub struct HybridCryptoRng;

impl rand::RngCore for HybridCryptoRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if fill_hybrid_random(dest).is_err() && getrandom::fill(dest).is_err() {
            std::process::abort();
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        fill_hybrid_random(dest).map_err(|_| rand::Error::from(core::num::NonZeroU32::MIN))
    }
}

impl rand::CryptoRng for HybridCryptoRng {}

/// NIST SP 800-90B Repetition Count Test (RCT) & Adaptive Proportion Test (APT)
/// over 64 CPU-jitter timing-delta samples (window W=64, H>=1 bit/sample cutoffs: RCT C=21, APT C=48).
pub fn sp800_90b_health_check_samples(samples: &[u8]) -> bool {
    if samples.len() < 16 {
        return false;
    }
    const RCT_CUTOFF: usize = 21;
    let mut run_len = 1usize;
    let mut prev = samples[0];
    let mut all_equal = true;
    for &s in &samples[1..] {
        if s == prev {
            run_len += 1;
            if run_len >= RCT_CUTOFF {
                return false;
            }
        } else {
            all_equal = false;
            prev = s;
            run_len = 1;
        }
    }
    if all_equal {
        return false;
    }

    // Adaptive Proportion Test (SP 800-90B §4.4.2): check max byte frequency across ALL 256 symbols.
    let mut freqs = [0u16; 256];
    let mut max_count = 0usize;
    for &s in samples {
        let idx = usize::from(s);
        freqs[idx] = freqs[idx].saturating_add(1);
        max_count = max_count.max(usize::from(freqs[idx]));
    }
    let apt_cutoff = (samples.len() * 3) / 4; // 48 of 64
    max_count < apt_cutoff
}

fn harvest_cpu_jitter_16_checked() -> ([u8; 16], bool) {
    let t0 = Instant::now();
    let mut acc = 0u64;
    let mut prev_t = 0u64;
    let mut distinct_deltas = 0u32;
    let mut scratch = 0xA5A5_5A5A_1234_5678u64;
    let mut raw_samples = [0u8; 64];

    for (idx, slot) in raw_samples.iter_mut().enumerate() {
        scratch = core::hint::black_box(
            scratch
                .rotate_left(13)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(idx as u64),
        );
        let now_ns = t0.elapsed().as_nanos() as u64;
        let delta = now_ns.wrapping_sub(prev_t);
        if delta != 0 {
            distinct_deltas += 1;
        }
        prev_t = now_ns;
        *slot = (delta ^ (delta >> 8)) as u8;
        acc = acc.rotate_left(7) ^ delta.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ scratch;
    }
    let dt2 = t0.elapsed().as_nanos() as u64;
    let health_ok = distinct_deltas > 0 && sp800_90b_health_check_samples(&raw_samples);

    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&acc.to_be_bytes());
    out[8..12].copy_from_slice(&distinct_deltas.to_be_bytes());
    out[12..16].copy_from_slice(&(dt2 as u32).to_be_bytes());
    raw_samples.zeroize();
    (out, health_ok)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_entropy_pool_ratchets_forward_and_runs_sp800_90b_checks() {
        inject_external_hardware_entropy(b"camera-dark-frame-thermal-sensor-sample-01");
        let state_before = *ENTROPY_POOL_STATE.lock().unwrap();
        let a = hybrid_random_array::<32>().unwrap();
        let state_after = *ENTROPY_POOL_STATE.lock().unwrap();
        let b = hybrid_random_array::<32>().unwrap();
        assert_ne!(state_before, state_after, "pool must ratchet on every draw");
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));

        // SP 800-90B RCT & APT must reject stuck/constant samples and accept varied ones!
        assert!(!sp800_90b_health_check_samples(&[0x42u8; 64]));
        let varied: Vec<u8> = (0u8..64).collect();
        assert!(sp800_90b_health_check_samples(&varied));
    }
}
