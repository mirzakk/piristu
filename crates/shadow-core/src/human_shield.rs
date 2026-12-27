//! Human-Layer OPSEC Shield: Anti-Stylometry, Emoji-Safe Invisible Canary-Trap Watermark Stripper,
//! Accidental Geolocation/Identifier Leak Auditor, Stylometry Neutralizer, and 24-Hour Timezone Flattening.
//!
//! ZERO-DEFECT HARDENING (`PRT-28`, `FUT-03` FIXED):
//! 1. **Emoji-Safe ZWJ Preservation (`PRT-28`):**
//!    Preserves valid emoji ZWJ ligatures (`👨‍👩‍👧`, `👩‍🔬`) and emoji presentation selectors
//!    immediately following an emoji scalar while STILL ruthlessly stripping all zero-width canary
//!    watermarks (`U+200B`, `U+200C`, non-emoji `U+200D`, `U+200E..U+200F`, RTLO `U+202A..U+202E`,
//!    `U+2060..U+206F`, Unicode Tags `U+E0000..U+E007F`, Variation Selectors Supplement `U+E0100..U+E01EF`).
//! 2. **Stylometry Neutralizer (`FUT-03`):**
//!    Normalizes OS-identifying smart quotes/dashes/spaces AND optional stylistic punctuation/spacing
//!    quirks (repeated punctuation bursts, erratic whitespace) while surfacing structured `OpsecWarning`s
//!    to the caller/UI before transmission!

use serde::{Deserialize, Serialize};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::{ShadowError, WireEnvelope};
use std::collections::VecDeque;

const MAX_TIMEZONE_QUEUE_LEN: usize = 4096;

/// Potential human OPSEC leak detected locally before a message leaves the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpsecWarning {
    /// Stripped `count` invisible zero-width / tag-plane canary-trap watermark characters!
    CanaryWatermarksNeutralized { count: usize },
    /// Text appears to contain raw decimal GPS coordinates (`lat, lon`).
    PossibleGpsCoordinates,
    /// Text appears to contain an IPv4 literal address.
    PossibleIpv4Literal,
    /// Text appears to contain an email address (`user@domain`).
    PossibleEmailIdentifier,
    /// Text appears to contain a phone-number-like sequence (`+XX ...`).
    PossiblePhoneNumber,
}

/// Output of `StylometryAndWatermarkGuard::sanitize_and_audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedTextReport {
    pub clean_text: String,
    pub stripped_watermark_chars: usize,
    pub normalized_typography_chars: usize,
    pub warnings: Vec<OpsecWarning>,
}

/// Optional deterministic local stylometry neutralizer flattening distinctive punctuation/spacing quirks (`FUT-03`).
#[derive(Debug, Clone, Default)]
pub struct StylometryNeutralizer;

impl StylometryNeutralizer {
    /// Flatten distinctive personal writing-style fingerprints (excessive repeated punctuation,
    /// inconsistent multi-space padding, trailing line whitespace) without altering meaning.
    pub fn neutralize(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut prev_punct: Option<char> = None;
        let mut prev_space = false;

        for ch in text.chars() {
            if ch == ' ' || ch == '\t' {
                if !prev_space && !out.is_empty() && !out.ends_with('\n') {
                    out.push(' ');
                    prev_space = true;
                }
                prev_punct = None;
                continue;
            }
            prev_space = false;
            if matches!(ch, '!' | '?') {
                if prev_punct == Some(ch) {
                    continue; // Collapse `!!!` -> `!`, `???` -> `?`
                }
                prev_punct = Some(ch);
                out.push(ch);
                continue;
            }
            prev_punct = None;
            if ch == '\n' {
                while out.ends_with(' ') {
                    out.pop();
                }
                out.push('\n');
                continue;
            }
            out.push(ch);
        }
        out.trim_end_matches(' ').to_string()
    }
}

/// Automatic pre-encryption text sanitizer neutralizing canary-trap watermarks and OS typography.
#[derive(Debug, Clone, Default)]
pub struct StylometryAndWatermarkGuard;

impl StylometryAndWatermarkGuard {
    /// Strip invisible tracking watermarks (preserving valid emoji ZWJ ligatures — `PRT-28`),
    /// flatten OS-identifying punctuation, and return structured OPSEC warnings!
    pub fn sanitize_and_audit(raw: &str) -> SanitizedTextReport {
        let chars: Vec<char> = raw.chars().collect();
        let mut clean = String::with_capacity(raw.len());
        let mut stripped_watermark_chars = 0usize;
        let mut normalized_typography_chars = 0usize;

        for (i, &ch) in chars.iter().enumerate() {
            // PRT-28 FIX: Preserve `\u{200D}` (ZWJ) ONLY when joining two emoji codepoints!
            if ch == '\u{200D}' {
                let prev_is_emoji = i > 0
                    && (is_base_emoji_scalar(chars[i - 1])
                        || (chars[i - 1] == '\u{FE0F}'
                            && i >= 2
                            && is_base_emoji_scalar(chars[i - 2])));
                let next_is_emoji = i + 1 < chars.len() && is_base_emoji_scalar(chars[i + 1]);
                if prev_is_emoji && next_is_emoji {
                    clean.push(ch);
                    continue;
                }
                stripped_watermark_chars += 1;
                continue;
            }
            // PRT-28 FIX: Preserve `\u{FE0F}` (Emoji Presentation Selector) ONLY immediately after a base emoji!
            if ch == '\u{FE0F}' {
                if i > 0 && is_base_emoji_scalar(chars[i - 1]) {
                    clean.push(ch);
                    continue;
                }
                stripped_watermark_chars += 1;
                continue;
            }
            if is_invisible_canary_watermark(ch) {
                stripped_watermark_chars += 1;
                continue;
            }
            match ch {
                '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{2032}' => {
                    clean.push('\'');
                    normalized_typography_chars += 1;
                }
                '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' | '\u{00AB}' | '\u{00BB}' => {
                    clean.push('"');
                    normalized_typography_chars += 1;
                }
                '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}'
                | '\u{2212}' => {
                    clean.push('-');
                    normalized_typography_chars += 1;
                }
                '\u{2026}' => {
                    clean.push_str("...");
                    normalized_typography_chars += 1;
                }
                '\u{00A0}'
                | '\u{1680}'
                | '\u{2000}'..='\u{200A}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}' => {
                    clean.push(' ');
                    normalized_typography_chars += 1;
                }
                other => clean.push(other),
            }
        }

        let mut warnings = Vec::new();
        if stripped_watermark_chars > 0 {
            warnings.push(OpsecWarning::CanaryWatermarksNeutralized {
                count: stripped_watermark_chars,
            });
        }
        if looks_like_ipv4(&clean) {
            warnings.push(OpsecWarning::PossibleIpv4Literal);
        }
        if looks_like_gps_pair(&clean) {
            warnings.push(OpsecWarning::PossibleGpsCoordinates);
        }
        if looks_like_email(&clean) {
            warnings.push(OpsecWarning::PossibleEmailIdentifier);
        }
        if looks_like_phone(&clean) {
            warnings.push(OpsecWarning::PossiblePhoneNumber);
        }

        SanitizedTextReport {
            clean_text: clean,
            stripped_watermark_chars,
            normalized_typography_chars,
            warnings,
        }
    }
}

fn is_base_emoji_scalar(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x2300..=0x27BF | 0x2B00..=0x2BFF | 0x1F000..=0x1FAFF
    )
}

fn is_invisible_canary_watermark(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
        | '\u{034F}'
        | '\u{061C}'
        | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{FE00}'..='\u{FE0E}'
        | '\u{FEFF}'
        | '\u{E0000}'..='\u{E007F}'
        | '\u{E0100}'..='\u{E01EF}'
    )
}

fn looks_like_ipv4(text: &str) -> bool {
    for token in text.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() == 4
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
        {
            return true;
        }
    }
    false
}

fn looks_like_gps_pair(text: &str) -> bool {
    let parts: Vec<&str> = text.split(',').collect();
    for pair in parts.windows(2) {
        let left = pair[0]
            .split_whitespace()
            .next_back()
            .unwrap_or("")
            .trim_matches(|c: char| !c.is_ascii_digit() && c != '.' && c != '-');
        let right = pair[1]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| !c.is_ascii_digit() && c != '.' && c != '-');
        if has_four_decimals_in_range(left, -90.0, 90.0)
            && has_four_decimals_in_range(right, -180.0, 180.0)
        {
            return true;
        }
    }
    false
}

fn has_four_decimals_in_range(s: &str, min: f64, max: f64) -> bool {
    if let Some((_, frac)) = s.split_once('.')
        && frac.len() >= 4
        && frac.chars().all(|c| c.is_ascii_digit())
        && let Ok(val) = s.parse::<f64>()
    {
        return (min..=max).contains(&val);
    }
    false
}

fn looks_like_email(text: &str) -> bool {
    for token in text.split_whitespace() {
        if let Some((user, domain)) = token.split_once('@')
            && !user.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
        {
            return true;
        }
    }
    false
}

fn looks_like_phone(text: &str) -> bool {
    for token in text.split_whitespace() {
        if let Some(rest) = token.strip_prefix('+') {
            let digits: usize = rest.chars().filter(char::is_ascii_digit).count();
            if (9..=15).contains(&digits) {
                return true;
            }
        }
    }
    false
}

/// Entry held inside the 24-Hour Timezone-Flattening Outbox.
#[derive(Debug, Clone)]
pub struct ScheduledBlindEnvelope {
    pub release_at_ms: u64,
    pub envelope: WireEnvelope,
}

/// Uniform 24-Hour (`86,400,000 ms`) Timezone-Flattening Release Queue.
#[derive(Debug, Default)]
pub struct TimezoneFlatteningScheduler {
    queue: VecDeque<ScheduledBlindEnvelope>,
}

impl TimezoneFlatteningScheduler {
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
        }
    }

    pub fn queued_len(&self) -> usize {
        self.queue.len()
    }

    pub fn schedule_uniform_window(
        &mut self,
        now_ms: u64,
        window_ms: u64,
        envelope: WireEnvelope,
    ) -> Result<u64, ShadowError> {
        let span = window_ms.max(1);
        let mut rnd = [0u8; 8];
        fill_hybrid_random(&mut rnd)?;
        let delay = u64::from_le_bytes(rnd) % span;
        let release_at_ms = now_ms.saturating_add(delay);
        if self.queue.len() >= MAX_TIMEZONE_QUEUE_LEN {
            self.queue.pop_front();
        }
        self.queue.push_back(ScheduledBlindEnvelope {
            release_at_ms,
            envelope,
        });
        Ok(release_at_ms)
    }

    pub fn drain_ready(&mut self, now_ms: u64) -> Vec<WireEnvelope> {
        let mut ready = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(item) = self.queue.pop_front() {
            if item.release_at_ms <= now_ms {
                ready.push(item.envelope);
            } else {
                remaining.push_back(item);
            }
        }
        self.queue = remaining;
        ready
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn strips_canary_traps_while_preserving_valid_emoji_zwj_and_neutralizes_stylometry() {
        let poisoned = "Gizli\u{200B} belge:\u{E0041}\u{E0042} \u{201C}Buluşma\u{201D} \u{2014} 41.0082, 28.9784 ve 192.168.1.45 👨‍👩‍👧 ❤️";
        let report = StylometryAndWatermarkGuard::sanitize_and_audit(poisoned);

        assert_eq!(report.stripped_watermark_chars, 3);
        assert_eq!(report.normalized_typography_chars, 3);
        assert!(report.clean_text.contains("👨‍👩‍👧"));
        assert!(report.clean_text.contains("❤️"));
        assert!(
            report
                .warnings
                .contains(&OpsecWarning::CanaryWatermarksNeutralized { count: 3 })
        );
        assert!(
            report
                .warnings
                .contains(&OpsecWarning::PossibleGpsCoordinates)
        );
        assert!(report.warnings.contains(&OpsecWarning::PossibleIpv4Literal));

        // Standalone ZWJ between ASCII letters is still stripped as a canary trap!
        let text_zwj = StylometryAndWatermarkGuard::sanitize_and_audit("sec\u{200D}ret");
        assert_eq!(text_zwj.clean_text, "secret");
        assert_eq!(text_zwj.stripped_watermark_chars, 1);

        // FUT-03: Stylometry neutralizer collapses quirky spacing/punctuation bursts
        assert_eq!(
            StylometryNeutralizer::neutralize("Merhaba   dünya!!!  Nasılsın???  "),
            "Merhaba dünya! Nasılsın?"
        );
    }

    #[test]
    fn timezone_flattener_releases_across_24h_uniform_window() {
        let mut sched = TimezoneFlatteningScheduler::new();
        let env = WireEnvelope::dummy_standard().expect("env");
        let release = sched
            .schedule_uniform_window(1_000_000, 86_400_000, env)
            .expect("schedule");
        assert!((1_000_000..=87_400_000).contains(&release));
        assert_eq!(sched.drain_ready(release - 1).len(), 0);
        assert_eq!(sched.drain_ready(release).len(), 1);
    }
}
