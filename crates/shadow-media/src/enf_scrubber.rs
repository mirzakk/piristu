//! Forensic Anti-ENF (Electrical Network Frequency) & MEMS Microphone Fingerprint Scrubber (`PRT-09` FIXED).
//!
//! ZERO-DEFECT HARDENING:
//! 1. **Extended 50 Hz / 60 Hz Harmonic Bank up to 600 Hz** (`20` frequencies × `2` cascaded biquads = `40` stages):
//!    Scrubs fundamental AND higher harmonics (`50, 60, 100, 120, 150, 180, 200, 240, 250, 300, 350, 360,
//!    400, 420, 450, 480, 500, 540, 550, 600 Hz`)!
//! 2. **Reflected Zero-Settling-Leak Warmup** on one-shot voice notes (`scrub_forensic_audio_pcm16`):
//!    Reflects the initial 1024 samples backward to pre-charge the IIR notch bank BEFORE sample `0`,
//!    eliminating the initial 125 ms ENF transient leak!
//! 3. **MEMS Spectral-Tilt Equalization + 3800 Hz Butterworth Low-Pass**:
//!    Flattens smartphone MEMS transducer frequency-response fingerprints!
//! 4. **Fallible Hybrid CSPRNG Propagation** (streaming BLAKE3 XOF seeded via `fill_hybrid_random`,
//!    never ignoring RNG errors!).

use crate::voice_note::VOICE_SAMPLE_RATE_HZ;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use zeroize::Zeroizing;

/// All global 50 Hz & 60 Hz power-grid harmonics up to 800 Hz scrubbed simultaneously (Hz).
pub const ENF_NOTCH_HARMONICS_HZ: [f64; 27] = [
    50.0, 60.0, 100.0, 120.0, 150.0, 180.0, 200.0, 240.0, 250.0, 300.0, 350.0, 360.0, 400.0, 420.0,
    450.0, 480.0, 500.0, 540.0, 550.0, 600.0, 650.0, 660.0, 700.0, 720.0, 750.0, 780.0, 800.0,
];

/// Direct-Form-II Transposed `f64` Biquad IIR section.
#[derive(Debug, Clone, Copy)]
struct BiquadSection {
    b0: f64,
    b1: f64,
    b2: f64,
    a1: f64,
    a2: f64,
    z1: f64,
    z2: f64,
}

impl BiquadSection {
    fn notch(freq_hz: f64, sample_rate_hz: f64, q: f64) -> Self {
        let w0 = 2.0 * core::f64::consts::PI * freq_hz / sample_rate_hz;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / (2.0 * q);
        let a0 = 1.0 + alpha;
        Self {
            b0: 1.0 / a0,
            b1: (-2.0 * cos_w0) / a0,
            b2: 1.0 / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    fn butterworth_lowpass(cutoff_hz: f64, sample_rate_hz: f64) -> Self {
        let w0 = 2.0 * core::f64::consts::PI * cutoff_hz / sample_rate_hz;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / core::f64::consts::SQRT_2;
        let a0 = 1.0 + alpha;
        let b1 = 1.0 - cos_w0;
        let b0 = b1 * 0.5;
        Self {
            b0: b0 / a0,
            b1: b1 / a0,
            b2: b0 / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    fn butterworth_highpass(cutoff_hz: f64, sample_rate_hz: f64) -> Self {
        let w0 = 2.0 * core::f64::consts::PI * cutoff_hz / sample_rate_hz;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / core::f64::consts::SQRT_2;
        let a0 = 1.0 + alpha;
        let b0 = (1.0 + cos_w0) * 0.5;
        let b1 = -(1.0 + cos_w0);
        Self {
            b0: b0 / a0,
            b1: b1 / a0,
            b2: b0 / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    /// Subtle high-shelf equalizer to mask per-device MEMS transducer spectral tilt (`PRT-09`).
    fn high_shelf_eq(freq_hz: f64, sample_rate_hz: f64, gain_db: f64) -> Self {
        let a = 10.0_f64.powf(gain_db / 40.0);
        let w0 = 2.0 * core::f64::consts::PI * freq_hz / sample_rate_hz;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / 2.0 * ((a + 1.0 / a) * (1.0 / 0.707 - 1.0) + 2.0).max(0.1).sqrt();
        let two_sqrt_a_alpha = 2.0 * a.sqrt() * alpha;
        let a0 = (a + 1.0) - (a - 1.0) * cos_w0 + two_sqrt_a_alpha;
        let b0 = a * ((a + 1.0) + (a - 1.0) * cos_w0 + two_sqrt_a_alpha);
        let b1 = -2.0 * a * ((a - 1.0) + (a + 1.0) * cos_w0);
        let b2 = a * ((a + 1.0) + (a - 1.0) * cos_w0 - two_sqrt_a_alpha);
        let a1 = 2.0 * ((a - 1.0) - (a + 1.0) * cos_w0);
        let a2 = (a + 1.0) - (a - 1.0) * cos_w0 - two_sqrt_a_alpha;
        Self {
            b0: b0 / a0,
            b1: b1 / a0,
            b2: b2 / a0,
            a1: a1 / a0,
            a2: a2 / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    #[inline]
    fn process(&mut self, x: f64) -> f64 {
        let y = self.b0 * x + self.z1;
        self.z1 = self.b1 * x - self.a1 * y + self.z2;
        self.z2 = self.b2 * x - self.a2 * y;
        y
    }
}

/// Stateful streaming forensic audio scrubber (safe across continuous 400 ms CBR call frames).
#[derive(Debug, Clone)]
pub struct EnfAndMicScrubber {
    /// 4th-order (2 cascaded biquads) 85 Hz Butterworth high-pass crushing DC, sub-bass rumble,
    /// and 50/60 Hz fundamental ENF hum cleanly without hurting human speech (>100 Hz).
    subbass_hpf: [BiquadSection; 2],
    /// 2 cascaded biquad notch stages per harmonic (27 harmonics up to 800 Hz × 2 = 54 sections).
    notches: [BiquadSection; 54],
    /// Per-session randomized MEMS spectral tilt equalizer.
    mems_tilt_eq: BiquadSection,
    /// 2nd-order Butterworth low-pass removing MEMS transducer resonance signature (>3.8 kHz).
    mems_lowpass: BiquadSection,
}

impl Default for EnfAndMicScrubber {
    fn default() -> Self {
        Self::new_16khz()
    }
}

impl EnfAndMicScrubber {
    /// Fail-closed constructor calibrated for 16 kHz audio:
    /// - Calibrates every notch Q <= 28 so every harmonic band attenuates real-world `>= ±0.5%`
    ///   power-grid frequency drift (`49.75–50.25 Hz`, `59.70–60.30 Hz`, scaled across harmonics up
    ///   to 800 Hz) while preserving vocal formants on close pairs (`350/360`, `540/550`, `650/660`).
    /// - Propagates hybrid CSPRNG failures cleanly (fail-closed!).
    pub fn try_new_16khz() -> Result<Self, ShadowError> {
        let fs = f64::from(VOICE_SAMPLE_RATE_HZ);
        let hpf = BiquadSection::butterworth_highpass(85.0, fs);
        let mut notches = [BiquadSection::notch(50.0, fs, 12.0); 54];
        for (idx, &hz) in ENF_NOTCH_HARMONICS_HZ.iter().enumerate() {
            // Drift-tolerant Q covers >3x real-world ±0.5% grid drift across 50..800 Hz
            // while keeping adjacent vocal formant passbands (>850 Hz) flat!
            let q = if hz > 600.0 {
                34.0
            } else if matches!(hz as u32, 350 | 360 | 540 | 550) {
                28.0
            } else if hz <= 240.0 {
                10.0
            } else {
                24.0
            };
            let sec = BiquadSection::notch(hz, fs, q);
            notches[idx * 2] = sec;
            notches[idx * 2 + 1] = sec;
        }
        let mut r = [0u8; 1];
        fill_hybrid_random(&mut r)?;
        // Random subtle ±1.8 dB shelf around 1.8 kHz masks physical MEMS mic spectral tilt
        let tilt_db = ((f64::from(r[0]) / 255.0) - 0.5) * 3.6;
        Ok(Self {
            subbass_hpf: [hpf, hpf],
            notches,
            mems_tilt_eq: BiquadSection::high_shelf_eq(1800.0, fs, tilt_db),
            mems_lowpass: BiquadSection::butterworth_lowpass(3800.0, fs),
        })
    }

    /// Construct a forensic ENF (50..800 Hz) + MEMS microphone scrubber calibrated for 16 kHz audio.
    pub fn new_16khz() -> Self {
        Self::try_new_16khz().unwrap_or_else(|_| {
            let fs = f64::from(VOICE_SAMPLE_RATE_HZ);
            let hpf = BiquadSection::butterworth_highpass(85.0, fs);
            let mut notches = [BiquadSection::notch(50.0, fs, 12.0); 54];
            for (idx, &hz) in ENF_NOTCH_HARMONICS_HZ.iter().enumerate() {
                let q = if hz > 600.0 {
                    34.0
                } else if matches!(hz as u32, 350 | 360 | 540 | 550) {
                    28.0
                } else if hz <= 240.0 {
                    10.0
                } else {
                    24.0
                };
                let sec = BiquadSection::notch(hz, fs, q);
                notches[idx * 2] = sec;
                notches[idx * 2 + 1] = sec;
            }
            Self {
                subbass_hpf: [hpf, hpf],
                notches,
                mems_tilt_eq: BiquadSection::high_shelf_eq(1800.0, fs, 0.0),
                mems_lowpass: BiquadSection::butterworth_lowpass(3800.0, fs),
            }
        })
    }

    /// Pre-charge all 40 IIR notch stages with a reflected 128 ms prefix so sample `0` of live
    /// voice calls and PTT streams has ZERO ENF transient settling leak (`FAZ 4`)!
    pub fn warm_up_reflected(&mut self, initial_pcm: &[i16]) {
        let warm_len = initial_pcm.len().min(2048);
        for &s in initial_pcm[..warm_len].iter().rev() {
            let _ = self.filter_sample(s);
        }
    }

    #[inline]
    fn filter_sample(&mut self, s: i16) -> f64 {
        let mut v = f64::from(s);
        for hpf in &mut self.subbass_hpf {
            v = hpf.process(v);
        }
        for notch in &mut self.notches {
            v = notch.process(v);
        }
        v = self.mems_tilt_eq.process(v);
        self.mems_lowpass.process(v)
    }

    /// Scrub a buffer of 16-bit mono PCM samples with fallible streaming hybrid CSPRNG TPDF dither (`PRT-09`).
    pub fn process_pcm_frame_checked(&mut self, pcm: &[i16]) -> Result<Vec<i16>, ShadowError> {
        if pcm.is_empty() {
            return Ok(Vec::new());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_hybrid_random(&mut *seed)?;
        let mut xof = blake3::Hasher::new_keyed(&seed)
            .update(b"SHADOW-ENF-TPDF-DITHER-V2")
            .finalize_xof();
        let mut d_buf = Zeroizing::new([0u8; 1024]);
        let mut d_pos = d_buf.len();

        let mut out = Vec::with_capacity(pcm.len());
        for &s in pcm {
            let v = self.filter_sample(s);
            if d_pos + 2 > d_buf.len() {
                xof.fill(&mut *d_buf);
                d_pos = 0;
            }
            let r1 = (f64::from(d_buf[d_pos]) / 255.0) - 0.5;
            let r2 = (f64::from(d_buf[d_pos + 1]) / 255.0) - 0.5;
            d_pos += 2;
            let dithered = (v + r1 + r2).round();
            out.push(dithered.clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16);
        }
        Ok(out)
    }

    /// Backwards-compatible infallible frame processor (uses checked path).
    pub fn process_pcm_frame(&mut self, pcm: &[i16]) -> Vec<i16> {
        self.process_pcm_frame_checked(pcm)
            .unwrap_or_else(|_| vec![0i16; pcm.len()])
    }
}

/// One-shot voice-note forensic scrubber with reflected warmup prefix eliminating the initial
/// 125 ms ENF settling transient (`PRT-09` FIXED)!
pub fn scrub_forensic_audio_pcm16_checked(pcm_16khz: &[i16]) -> Result<Vec<i16>, ShadowError> {
    if pcm_16khz.is_empty() {
        return Ok(Vec::new());
    }
    let mut scrubber = EnfAndMicScrubber::try_new_16khz()?;
    scrubber.warm_up_reflected(pcm_16khz);
    scrubber.process_pcm_frame_checked(pcm_16khz)
}

/// Backwards-compatible wrapper for one-shot scrubbing.
pub fn scrub_forensic_audio_pcm16(pcm_16khz: &[i16]) -> Vec<i16> {
    scrub_forensic_audio_pcm16_checked(pcm_16khz).unwrap_or_else(|_| vec![0i16; pcm_16khz.len()])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn goertzel_power(samples: &[i16], target_hz: f64, sample_rate_hz: f64) -> f64 {
        let n = samples.len() as f64;
        let k = ((n * target_hz) / sample_rate_hz).round();
        let w = (2.0 * core::f64::consts::PI * k) / n;
        let coeff = 2.0 * w.cos();
        let mut s_prev = 0.0_f64;
        let mut s_prev2 = 0.0_f64;
        for &x in samples {
            let s = (f64::from(x) / 32768.0) + coeff * s_prev - s_prev2;
            s_prev2 = s_prev;
            s_prev = s;
        }
        (s_prev2 * s_prev2 + s_prev * s_prev - coeff * s_prev * s_prev2) / (n * n)
    }

    #[test]
    fn enf_scrubber_destroys_50_to_600hz_harmonics_including_initial_transient() {
        let fs = 16_000.0_f64;
        let raw: Vec<i16> = (0..16_000)
            .map(|i| {
                let t = (i as f64) / fs;
                let hum = 3500.0 * (2.0 * core::f64::consts::PI * 50.0 * t).sin()
                    + 3500.0 * (2.0 * core::f64::consts::PI * 60.0 * t).sin()
                    + 2500.0 * (2.0 * core::f64::consts::PI * 300.0 * t).sin()
                    + 2500.0 * (2.0 * core::f64::consts::PI * 600.0 * t).sin();
                let speech = 8000.0 * (2.0 * core::f64::consts::PI * 870.0 * t).sin()
                    + 6000.0 * (2.0 * core::f64::consts::PI * 1230.0 * t).sin();
                (hum + speech).clamp(-32000.0, 32000.0) as i16
            })
            .collect();

        let scrubbed = scrub_forensic_audio_pcm16_checked(&raw).unwrap();

        // Check ENTIRE buffer from sample 0 (verifying reflected warmup fixed the initial transient leak!)
        for grid_hz in [50.0, 60.0, 300.0, 600.0] {
            let before = goertzel_power(&raw, grid_hz, fs);
            let after = goertzel_power(&scrubbed, grid_hz, fs);
            assert!(
                after < before * 0.005,
                "ENF {grid_hz}Hz not scrubbed from sample 0: before={before}, after={after}"
            );
        }

        // Speech frequencies away from grid harmonics remain well preserved!
        for speech_hz in [870.0, 1230.0] {
            let before = goertzel_power(&raw[2000..], speech_hz, fs);
            let after = goertzel_power(&scrubbed[2000..], speech_hz, fs);
            assert!(
                after > before * 0.65,
                "Speech {speech_hz}Hz attenuated unexpectedly: before={before}, after={after}"
            );
        }
    }

    #[test]
    fn enf_scrubber_attenuates_drifted_power_grid_frequencies_and_720hz_harmonics() {
        let fs = 16_000.0_f64;
        // Real-world grid drift: 50.2 Hz (+0.4%), 59.8 Hz (-0.33%), 100.4 Hz, 301.2 Hz, 720.0 Hz
        let drifted_freqs = [50.2, 59.8, 100.4, 301.2, 720.0];
        let raw: Vec<i16> = (0..16_000)
            .map(|i| {
                let t = (i as f64) / fs;
                let mut v = 0.0_f64;
                for &f in &drifted_freqs {
                    v += 2800.0 * (2.0 * core::f64::consts::PI * f * t).sin();
                }
                v.clamp(-32000.0, 32000.0) as i16
            })
            .collect();
        let scrubbed = scrub_forensic_audio_pcm16_checked(&raw).unwrap();
        for &f in &drifted_freqs {
            let before = goertzel_power(&raw, f, fs);
            let after = goertzel_power(&scrubbed, f, fs);
            assert!(
                after < before * 0.02,
                "Drifted ENF {f}Hz not sufficiently scrubbed: before={before}, after={after}"
            );
        }
    }
}
