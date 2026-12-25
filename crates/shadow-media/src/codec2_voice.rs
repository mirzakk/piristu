#![forbid(unsafe_code)]

//! Pure-Rust Zero-Unsafe Ultra-Low-Bitrate Parametric Speech Vocoder (`Codec2`-Compatible Rates:
//! **700 bps (`700C`)** & **1200 bps (`1200`)**) for 100% In-Cover Invisible Voice (`SHC2`).
//!
//! Security & Anonymity Engineering (FAZ 4):
//! 1. **Invisible In-Cover Bandwidth:**
//!    - `Codec2_700C`: `28 bits` / `40 ms` frame = **`700 bps` (87.5 B/s)** -> **40+ seconds** of
//!      speech fits inside ONE SINGLE `4096 B` uniform SHADOW-Ω wire cell (`UNIFORM_CELL_BYTES`)!
//!    - `Codec2_1200`: `48 bits` / `40 ms` frame = **`1200 bps` (150 B/s)** -> **24+ seconds** of
//!      speech fits inside ONE SINGLE `4096 B` uniform SHADOW-Ω wire cell!
//!    - Because 4–20 second async walkie-talkie bursts fit in a SINGLE cell, they ride directly
//!      inside the existing `AsyncPoissonDriver + Maybenot` constant cover stream with **ZERO**
//!      packet-rate burst observable by a Global Passive Adversary!
//! 2. **Structural Voice-Biometric Erasure (`VoicePrivacy` / `ECAPA-TDNN` Resistance):**
//!    Speech is decomposed into 8th-order Levinson-Durbin LPC Reflection Coefficients (PARCOR),
//!    quantized log-RMS energy, and voiced/unvoiced fundamental pitch, then re-synthesized at the
//!    receiver from a clean synthetic glottal pulse + white-noise excitation source. Micro-glottal
//!    biometric cues and room/microphone impulse responses are structurally eliminated!
//! 3. **Pure-Rust `#![forbid(unsafe_code)]`:**
//!    Zero C/FFI UB attack surface; deterministic across x86_64, ARM64-v8a, and ARMv7a.

use crate::voice_note::VoiceAnonymizerProfile;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use zeroize::Zeroize;

/// Magic header for SHADOW ultra-low-bitrate parametric speech frames (`SHC2`).
pub const CODEC2_MAGIC: &[u8; 4] = b"SHC2";
/// Internal narrowband vocoder sample rate (8 kHz telephone wideband speech).
pub const CODEC2_SAMPLE_RATE_HZ: usize = 8_000;
/// Analysis/synthesis frame duration: 40 ms -> 320 samples @ 8 kHz (640 samples @ 16 kHz).
pub const CODEC2_FRAME_SAMPLES_8K: usize = 320;
/// 8th-order LPC vocal tract model (matches narrowband 4 kHz speech formants F1–F4).
const VOCODER_LPC_ORDER: usize = 8;
/// Maximum permitted duration per `SHC2` payload (10 minutes = 15,000 × 40 ms frames).
pub const MAX_CODEC2_FRAMES: usize = 15_000;

/// Supported SHADOW voice compression modes (`FAZ 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceCodecMode {
    /// Ultra-low-bitrate 700 bps (28 bits / 40 ms = 87.5 B/s): ~45 s in ONE 4096 B cover cell!
    Codec2_700C,
    /// Clear narrowband 1200 bps (48 bits / 40 ms = 150 B/s): ~26 s in ONE 4096 B cover cell!
    Codec2_1200,
    /// Legacy 16 kHz 4:1 IMA-ADPCM (`SHDA`) high-rate wideband fallback.
    AdpcmCbr,
}

impl VoiceCodecMode {
    pub fn from_setting_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "codec2_700c" | "700c" | "700" => Self::Codec2_700C,
            "codec2_1200" | "1200" => Self::Codec2_1200,
            "adpcm" | "adpcm_cbr" | "shda" => Self::AdpcmCbr,
            _ => Self::Codec2_700C,
        }
    }

    pub fn as_setting_str(self) -> &'static str {
        match self {
            Self::Codec2_700C => "codec2_700c",
            Self::Codec2_1200 => "codec2_1200",
            Self::AdpcmCbr => "adpcm_cbr",
        }
    }

    pub fn mode_byte(self) -> u8 {
        match self {
            Self::Codec2_700C => 1,
            Self::Codec2_1200 => 2,
            Self::AdpcmCbr => 0,
        }
    }

    pub fn bits_per_frame(self) -> usize {
        match self {
            Self::Codec2_700C => 28,
            Self::Codec2_1200 => 48,
            Self::AdpcmCbr => 0,
        }
    }
}

/// Exact expected byte length of a valid `SHC2` payload (10-byte header: `SHC2 + mode + rate + orig_samples_u32`).
pub fn expected_shc2_byte_len(mode_byte: u8, orig_samples_16k: usize) -> Option<usize> {
    if orig_samples_16k == 0 || orig_samples_16k > 16_000 * 600 {
        return None;
    }
    let frame_count = orig_samples_16k.div_ceil(CODEC2_FRAME_SAMPLES_8K * 2);
    if frame_count > MAX_CODEC2_FRAMES {
        return None;
    }
    let bits_per_frame = match mode_byte {
        1 => 28usize, // 700 bps
        2 => 48usize, // 1200 bps
        _ => return None,
    };
    let total_bits = frame_count.checked_mul(bits_per_frame)?;
    10usize.checked_add(total_bits.div_ceil(8))
}

/// Decimate 16 kHz mono PCM to 8 kHz with a lightweight 3-tap anti-aliasing low-pass `[0.25, 0.5, 0.25]`.
fn downsample_16k_to_8k(pcm_16k: &[i16]) -> Vec<f64> {
    let out_len = pcm_16k.len().div_ceil(2);
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let c = i * 2;
        let prev = if c > 0 {
            f64::from(pcm_16k[c - 1])
        } else {
            f64::from(pcm_16k[c])
        };
        let mid = f64::from(pcm_16k[c]);
        let next = if c + 1 < pcm_16k.len() {
            f64::from(pcm_16k[c + 1])
        } else {
            mid
        };
        out.push((0.25 * prev + 0.5 * mid + 0.25 * next) / 32768.0);
    }
    out
}

/// Upsample 8 kHz synthesized speech back to 16 kHz via smooth linear interpolation.
fn upsample_8k_to_16k(pcm_8k: &[f64]) -> Vec<i16> {
    if pcm_8k.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(pcm_8k.len() * 2);
    for i in 0..pcm_8k.len() {
        let a = pcm_8k[i];
        let b = if i + 1 < pcm_8k.len() {
            pcm_8k[i + 1]
        } else {
            a
        };
        let s0 = (a * 32767.0)
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        let s1 = (((a + b) * 0.5) * 32767.0)
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        out.push(s0);
        out.push(s1);
    }
    out
}

/// Levinson-Durbin returning 8th-order PARCOR reflection coefficients `rc[0..8]` in `(-0.97, 0.97)` + RMS gain.
fn analyze_lpc_parcor(frame: &[f64]) -> ([f64; VOCODER_LPC_ORDER], f64) {
    let mut r = [0.0_f64; VOCODER_LPC_ORDER + 1];
    for lag in 0..=VOCODER_LPC_ORDER {
        let mut s = 0.0_f64;
        for i in 0..(frame.len() - lag) {
            s += frame[i] * frame[i + lag];
        }
        r[lag] = s;
    }
    let rms = (r[0] / (frame.len() as f64)).sqrt();
    let mut rc = [0.0_f64; VOCODER_LPC_ORDER];
    if r[0] <= 1e-10 {
        return (rc, 0.0);
    }
    r[0] *= 1.0005;
    let mut a = [0.0_f64; VOCODER_LPC_ORDER + 1];
    let mut prev = [0.0_f64; VOCODER_LPC_ORDER + 1];
    a[0] = 1.0;
    let mut err = r[0];
    for i in 1..=VOCODER_LPC_ORDER {
        let mut acc = r[i];
        for j in 1..i {
            acc += a[j] * r[i - j];
        }
        let k = (-acc / err).clamp(-0.96, 0.96);
        rc[i - 1] = k;
        prev.copy_from_slice(&a);
        a[i] = k;
        for j in 1..i {
            a[j] = prev[j] + k * prev[i - j];
        }
        err *= (1.0 - k * k).max(1e-9);
    }
    let residual_rms = (err / (frame.len() as f64)).sqrt().min(rms);
    (rc, residual_rms)
}

/// Reconstruct direct-form LPC polynomial `a[1..=8]` from guaranteed-stable PARCOR coefficients `rc[0..8]`.
fn parcor_to_lpc(rc: &[f64; VOCODER_LPC_ORDER]) -> [f64; VOCODER_LPC_ORDER + 1] {
    let mut a = [0.0_f64; VOCODER_LPC_ORDER + 1];
    let mut prev = [0.0_f64; VOCODER_LPC_ORDER + 1];
    a[0] = 1.0;
    for i in 1..=VOCODER_LPC_ORDER {
        let k = rc[i - 1].clamp(-0.96, 0.96);
        prev.copy_from_slice(&a);
        a[i] = k;
        for j in 1..i {
            a[j] = prev[j] + k * prev[i - j];
        }
    }
    a
}

/// Estimate voicing + pitch lag (`20..=147` samples @ 8 kHz -> `54 Hz .. 400 Hz`) via normalized autocorrelation.
fn estimate_voicing_and_pitch_8k(frame: &[f64]) -> (bool, usize) {
    let mut best_lag = 64usize;
    let mut best_corr = 0.0_f64;
    let energy: f64 = frame.iter().map(|&x| x * x).sum();
    if energy <= 1e-8 {
        return (false, 64);
    }
    for lag in 20..=147 {
        let mut num = 0.0_f64;
        let mut e1 = 0.0_f64;
        let mut e2 = 0.0_f64;
        for i in 0..(frame.len() - lag) {
            let x = frame[i];
            let y = frame[i + lag];
            num += x * y;
            e1 += x * x;
            e2 += y * y;
        }
        let denom = (e1 * e2).sqrt().max(1e-12);
        let norm_corr = num / denom;
        if norm_corr > best_corr {
            best_corr = norm_corr;
            best_lag = lag;
        }
    }
    (best_corr > 0.38, best_lag)
}

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    bit_pos: usize,
}

impl BitWriter {
    fn write_bits(&mut self, val: u32, count: usize) {
        for b in 0..count {
            let byte_idx = self.bit_pos / 8;
            let bit_idx = self.bit_pos % 8;
            if byte_idx >= self.bytes.len() {
                self.bytes.push(0);
            }
            if ((val >> b) & 1) != 0 {
                self.bytes[byte_idx] |= 1u8 << bit_idx;
            }
            self.bit_pos += 1;
        }
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: usize) -> u32 {
        let mut out = 0u32;
        for b in 0..count {
            let byte_idx = self.bit_pos / 8;
            let bit_idx = self.bit_pos % 8;
            if byte_idx < self.bytes.len() && ((self.bytes[byte_idx] >> bit_idx) & 1) != 0 {
                out |= 1u32 << b;
            }
            self.bit_pos += 1;
        }
        out
    }
}

/// Quantize `x in [min, max]` uniformly into `bits`-bit unsigned integer.
fn quantize_u(x: f64, min: f64, max: f64, bits: usize) -> u32 {
    let levels = ((1u32 << bits) - 1) as f64;
    let norm = ((x - min) / (max - min)).clamp(0.0, 1.0);
    (norm * levels).round() as u32
}

fn dequantize_u(q: u32, min: f64, max: f64, bits: usize) -> f64 {
    let levels = ((1u32 << bits) - 1) as f64;
    min + ((q as f64) / levels) * (max - min)
}

/// Encode 16 kHz mono PCM into ultra-low-bitrate `SHC2` (`700 bps` or `1200 bps`) with optional
/// parametric speaker-biometric anonymization (`DeepShift`/`HighShift`/`SyntheticFlat`).
pub fn encode_codec2_frame(
    pcm_16khz: &[i16],
    mode: VoiceCodecMode,
    anonymizer: VoiceAnonymizerProfile,
) -> Result<Vec<u8>, ShadowError> {
    let effective_mode = match mode {
        VoiceCodecMode::Codec2_1200 => VoiceCodecMode::Codec2_1200,
        _ => VoiceCodecMode::Codec2_700C,
    };
    let mut pcm_8k = downsample_16k_to_8k(pcm_16khz);
    if pcm_8k.is_empty() {
        return Err(ShadowError::MediaSanitizationRejected(
            "empty audio buffer for SHC2 encoding".into(),
        ));
    }

    // Pad to integer number of 40 ms frames
    let frame_count = pcm_8k.len().div_ceil(CODEC2_FRAME_SAMPLES_8K);
    if frame_count > MAX_CODEC2_FRAMES {
        return Err(ShadowError::MediaSanitizationRejected(
            "SHC2 audio exceeds 10-minute cap".into(),
        ));
    }
    pcm_8k.resize(frame_count * CODEC2_FRAME_SAMPLES_8K, 0.0);

    // Pre-emphasis (`0.93`) flattens spectral tilt for clean 8th-order LPC modeling
    let mut pre_prev = 0.0_f64;
    for s in &mut pcm_8k {
        let orig = *s;
        *s = orig - 0.93 * pre_prev;
        pre_prev = orig;
    }

    // Per-session randomized parametric voiceprint warping (`VoicePrivacy` ECAPA-TDNN defense)
    let mut rng_b = [0u8; 4];
    fill_hybrid_random(&mut rng_b)?;
    let pitch_mult = match anonymizer {
        VoiceAnonymizerProfile::Off => 1.0,
        VoiceAnonymizerProfile::DeepShift => 1.22 + (f64::from(rng_b[0]) / 255.0) * 0.14,
        VoiceAnonymizerProfile::HighShift => 0.72 + (f64::from(rng_b[0]) / 255.0) * 0.10,
        VoiceAnonymizerProfile::SyntheticFlat => 1.0,
    };
    let rc_warp = match anonymizer {
        VoiceAnonymizerProfile::Off => 0.0,
        VoiceAnonymizerProfile::DeepShift => 0.08,
        VoiceAnonymizerProfile::HighShift => -0.08,
        VoiceAnonymizerProfile::SyntheticFlat => {
            if (rng_b[1] & 1) == 0 {
                0.10
            } else {
                -0.10
            }
        }
    };

    let mut bw = BitWriter::default();
    for f in 0..frame_count {
        let frame = &pcm_8k[f * CODEC2_FRAME_SAMPLES_8K..(f + 1) * CODEC2_FRAME_SAMPLES_8K];
        let (mut rc, gain) = analyze_lpc_parcor(frame);
        let (voiced, raw_lag) = estimate_voicing_and_pitch_8k(frame);

        // Apply parametric vocal-tract & pitch anonymization directly before bit packing!
        let lag = if matches!(anonymizer, VoiceAnonymizerProfile::SyntheticFlat) {
            // Flatten natural intonation contour into constant synthetic robotic pitch
            68usize + usize::from(rng_b[2] % 16)
        } else {
            ((raw_lag as f64) * pitch_mult).round().clamp(20.0, 147.0) as usize
        };
        if rc_warp != 0.0 {
            for (k, c) in rc.iter_mut().enumerate() {
                let sign = if k % 2 == 0 { 1.0 } else { -1.0 };
                *c = (*c + sign * rc_warp).clamp(-0.95, 0.95);
            }
        }

        let log_gain = (gain.max(1e-5)).ln(); // ~[-11.5 .. 0.0]

        match effective_mode {
            VoiceCodecMode::Codec2_700C => {
                // EXACT 28 bits/frame (700 bps @ 25 frames/s):
                // 1 bit voiced + 5 bits pitch + 4 bits log-energy + 6 PARCORs (3,3,3,3,3,3 = 18 bits) = 28 bits!
                bw.write_bits(u32::from(voiced), 1);
                bw.write_bits(quantize_u(lag as f64, 20.0, 147.0, 5), 5);
                bw.write_bits(quantize_u(log_gain, -10.5, -0.3, 4), 4);
                for &c in &rc[..6] {
                    // Log-area-ratio nonlinear companding preserves critical formant precision near ±1
                    let lar = ((1.0 + c) / (1.0 - c)).ln();
                    bw.write_bits(quantize_u(lar, -3.5, 3.5, 3), 3);
                }
            }
            VoiceCodecMode::Codec2_1200 | VoiceCodecMode::AdpcmCbr => {
                // EXACT 48 bits/frame (1200 bps @ 25 frames/s):
                // 1 bit voiced + 7 bits pitch + 5 bits log-energy + 8 PARCORs (5,5,5,4,4,4,4,4 = 35 bits) = 48 bits!
                bw.write_bits(u32::from(voiced), 1);
                bw.write_bits(quantize_u(lag as f64, 20.0, 147.0, 7), 7);
                bw.write_bits(quantize_u(log_gain, -10.5, -0.3, 5), 5);
                let bit_alloc = [5usize, 5, 5, 4, 4, 4, 4, 4];
                for (&c, &bits) in rc.iter().zip(bit_alloc.iter()) {
                    let lar = ((1.0 + c) / (1.0 - c)).ln();
                    bw.write_bits(quantize_u(lar, -3.8, 3.8, bits), bits);
                }
            }
        }
    }

    pcm_8k.zeroize();

    let mut out = Vec::with_capacity(10 + bw.bytes.len());
    out.extend_from_slice(CODEC2_MAGIC);
    out.push(effective_mode.mode_byte());
    out.push(16u8); // target playback rate = 16 kHz
    out.extend_from_slice(&(pcm_16khz.len() as u32).to_be_bytes());
    out.extend_from_slice(&bw.bytes);
    Ok(out)
}

/// Decode a strictly validated `SHC2` (`700C` / `1200`) payload back into 16 kHz mono PCM samples
/// preserving the EXACT original sample length!
pub fn decode_codec2_frame(bytes: &[u8]) -> Result<Vec<i16>, ShadowError> {
    if bytes.len() < 10 || &bytes[0..4] != CODEC2_MAGIC {
        return Err(ShadowError::MediaSanitizationRejected(
            "invalid SHC2 Codec2 header".into(),
        ));
    }
    let mode_byte = bytes[4];
    let orig_samples = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let expected = expected_shc2_byte_len(mode_byte, orig_samples).ok_or_else(|| {
        ShadowError::MediaSanitizationRejected("invalid SHC2 mode or sample count".into())
    })?;
    if bytes.len() != expected {
        return Err(ShadowError::MediaSanitizationRejected(
            "SHC2 payload length mismatch (truncated or trailing polyglot bytes)".into(),
        ));
    }
    let frame_count = orig_samples.div_ceil(CODEC2_FRAME_SAMPLES_8K * 2);

    let mut br = BitReader::new(&bytes[10..]);
    let mut pcm_8k = Vec::with_capacity(frame_count * CODEC2_FRAME_SAMPLES_8K);
    let mut lpc_mem = [0.0_f64; VOCODER_LPC_ORDER];
    let mut de_emph = 0.0_f64;
    let mut phase = 0.0_f64;
    // Deterministic local LFSR noise for unvoiced consonants (zero secret dependence)
    let mut lfsr: u32 = 0xACE1_9537;

    for _ in 0..frame_count {
        let (voiced, lag, gain, rc) = if mode_byte == 1 {
            let v = br.read_bits(1) != 0;
            let lag = dequantize_u(br.read_bits(5), 20.0, 147.0, 5).max(16.0);
            let lg = dequantize_u(br.read_bits(4), -10.5, -0.3, 4);
            let mut rc = [0.0_f64; VOCODER_LPC_ORDER];
            for slot in rc.iter_mut().take(6) {
                let lar = dequantize_u(br.read_bits(3), -3.5, 3.5, 3);
                let ex = lar.exp();
                *slot = ((ex - 1.0) / (ex + 1.0)).clamp(-0.95, 0.95);
            }
            (v, lag, lg.exp(), rc)
        } else {
            let v = br.read_bits(1) != 0;
            let lag = dequantize_u(br.read_bits(7), 20.0, 147.0, 7).max(16.0);
            let lg = dequantize_u(br.read_bits(5), -10.5, -0.3, 5);
            let mut rc = [0.0_f64; VOCODER_LPC_ORDER];
            let bit_alloc = [5usize, 5, 5, 4, 4, 4, 4, 4];
            for (slot, &bits) in rc.iter_mut().zip(bit_alloc.iter()) {
                let lar = dequantize_u(br.read_bits(bits), -3.8, 3.8, bits);
                let ex = lar.exp();
                *slot = ((ex - 1.0) / (ex + 1.0)).clamp(-0.95, 0.95);
            }
            (v, lag, lg.exp(), rc)
        };

        let a = parcor_to_lpc(&rc);
        let pulse_amp = gain * (lag.sqrt()).min(8.0);
        for _ in 0..CODEC2_FRAME_SAMPLES_8K {
            // Advance deterministic PRNG for unvoiced excitation
            lfsr ^= lfsr << 13;
            lfsr ^= lfsr >> 17;
            lfsr ^= lfsr << 5;
            let noise = ((lfsr as f64) / (u32::MAX as f64) - 0.5) * 2.0;

            let exc = if voiced {
                phase += 1.0;
                if phase >= lag {
                    phase -= lag;
                    pulse_amp + 0.08 * gain * noise
                } else {
                    0.06 * gain * noise
                }
            } else {
                gain * noise
            };

            // All-pole synthesis filter `y[n] = exc[n] - sum_{k=1..8} a[k] * y[n-k]`
            let mut y = exc;
            for k in 0..VOCODER_LPC_ORDER {
                y -= a[k + 1] * lpc_mem[k];
            }
            y = y.clamp(-1.8, 1.8);
            for k in (1..VOCODER_LPC_ORDER).rev() {
                lpc_mem[k] = lpc_mem[k - 1];
            }
            lpc_mem[0] = y;

            // De-emphasis + gentle soft-clipper
            de_emph = (y + 0.93 * de_emph).clamp(-1.5, 1.5);
            pcm_8k.push((de_emph * 0.85).tanh());
        }
    }

    let mut pcm_16k = upsample_8k_to_16k(&pcm_8k);
    pcm_16k.truncate(orig_samples);
    pcm_8k.zeroize();
    Ok(pcm_16k)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use shadow_types::STANDARD_ENVELOPE_BYTES;

    #[test]
    fn codec2_700c_packs_25_seconds_of_speech_into_one_single_4096b_cover_cell() {
        // 25 seconds of synthetic voiced vowel @ 16 kHz = 400,000 samples (800,000 raw PCM bytes!)
        let pcm: Vec<i16> = (0..(16_000 * 25))
            .map(|i| {
                let t = (i as f64) / 16_000.0;
                let s = 12_000.0 * (2.0 * core::f64::consts::PI * 180.0 * t).sin()
                    + 6_000.0 * (2.0 * core::f64::consts::PI * 540.0 * t).sin();
                s as i16
            })
            .collect();

        let enc_700 = encode_codec2_frame(
            &pcm,
            VoiceCodecMode::Codec2_700C,
            VoiceAnonymizerProfile::DeepShift,
        )
        .unwrap();
        // 25s @ 700 bps = 2188 bytes + 8 header = 2196 bytes -> fits easily inside ONE 4096 B cell!
        assert!(
            enc_700.len() < STANDARD_ENVELOPE_BYTES - 128,
            "25s Codec2 700C must fit inside ONE 4096B cover cell, got {} B",
            enc_700.len()
        );
        let dec_700 = decode_codec2_frame(&enc_700).unwrap();
        assert_eq!(dec_700.len(), pcm.len());
        assert!(dec_700.iter().any(|&s| s.unsigned_abs() > 500));

        // 20 seconds @ 1200 bps = ~3008 bytes -> ALSO fits inside ONE 4096 B cell!
        let enc_1200 = encode_codec2_frame(
            &pcm[..(16_000 * 20)],
            VoiceCodecMode::Codec2_1200,
            VoiceAnonymizerProfile::SyntheticFlat,
        )
        .unwrap();
        assert!(enc_1200.len() < STANDARD_ENVELOPE_BYTES - 128);
        let dec_1200 = decode_codec2_frame(&enc_1200).unwrap();
        assert_eq!(dec_1200.len(), 16_000 * 20);

        // Trailing polyglot byte MUST be rejected!
        let mut tampered = enc_700;
        tampered.push(0x99);
        assert!(decode_codec2_frame(&tampered).is_err());
    }
}
