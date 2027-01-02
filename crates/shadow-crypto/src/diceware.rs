//! Unbiased CSPRNG EFF 7,776-Word Diceware Passphrase Generator & Offline Entropy Estimator.
//!
//! Uses the official Electronic Frontier Foundation (EFF) Large Wordlist (7,776 unique English words,
//! CC-BY 3.0, `log2(7776) = 12.9248 bits/word`):
//! - 6 words = **77.5 bits** (resists nation-state Argon2id `128 MiB` GPU clusters for millions of years)
//! - 7 words = **90.5 bits**
//! - 8 words = **103.4 bits**
//!
//! Sampling uses `shadow_crypto::entropy::hybrid_random_array` with strict rejection sampling
//! (`threshold = 65536 - (65536 % 7776) = 62208`) for **0.0 bits of modulo bias**.

use crate::entropy::hybrid_random_array;
use serde::{Deserialize, Serialize};
use shadow_types::ShadowError;
use std::collections::HashSet;
use std::sync::OnceLock;
use zeroize::Zeroizing;

const RAW_EFF_WORDS: &str = include_str!("eff_words.txt");

/// Exact number of entries in the EFF Large Wordlist (`6^5 = 7776`).
pub const EFF_WORDLIST_LEN: usize = 7776;

/// Largest multiple of `7776` fitting inside `u16` (`7776 * 8 = 62208`) for zero-bias rejection sampling.
const U16_REJECTION_LIMIT: u16 = 62_208;

/// Bits of entropy per uniformly chosen EFF Large Wordlist word (`log2(7776)`).
pub const BITS_PER_EFF_WORD: f64 = 12.924_812_503_605_78;

static EFF_WORDS_CACHE: OnceLock<Vec<&'static str>> = OnceLock::new();
static EFF_WORD_SET: OnceLock<HashSet<&'static str>> = OnceLock::new();

fn eff_words() -> &'static [&'static str] {
    EFF_WORDS_CACHE
        .get_or_init(|| {
            RAW_EFF_WORDS
                .lines()
                .map(str::trim)
                .filter(|w| !w.is_empty())
                .collect()
        })
        .as_slice()
}

fn eff_word_set() -> &'static HashSet<&'static str> {
    EFF_WORD_SET.get_or_init(|| eff_words().iter().copied().collect())
}

/// Generate a cryptographically random EFF Diceware passphrase (`word_count` in `4..=12`, default `6`).
/// Uses unbiased rejection sampling over `hybrid_random_array` and returns a `Zeroizing<String>`.
pub fn generate_diceware_passphrase(
    word_count: usize,
    separator: char,
) -> Result<Zeroizing<String>, ShadowError> {
    if !(4..=12).contains(&word_count) {
        return Err(ShadowError::Crypto(
            "diceware word_count must be between 4 and 12",
        ));
    }
    let words = eff_words();
    if words.len() != EFF_WORDLIST_LEN {
        return Err(ShadowError::Crypto("embedded EFF wordlist size mismatch"));
    }

    let mut chosen: Vec<&'static str> = Vec::with_capacity(word_count);
    let mut attempts = 0usize;
    while chosen.len() < word_count {
        attempts += 1;
        if attempts > 64 {
            return Err(ShadowError::Crypto("diceware CSPRNG sampling stalled"));
        }
        let rand_buf = Zeroizing::new(hybrid_random_array::<32>()?);
        for &[b0, b1] in rand_buf.as_chunks::<2>().0 {
            if chosen.len() == word_count {
                break;
            }
            let sample = u16::from_le_bytes([b0, b1]);
            if sample < U16_REJECTION_LIMIT {
                let idx = usize::from(sample) % EFF_WORDLIST_LEN;
                if let Some(&w) = words.get(idx) {
                    chosen.push(w);
                }
            }
        }
    }

    let sep = separator.to_string();
    Ok(Zeroizing::new(chosen.join(&sep)))
}

/// Honest offline-cracking strength tier assuming an adversary has BOTH the unlocked device's
/// `hardware_pepper` AND a copy of `blob_cache_0.bin` on a nation-state GPU cluster (Argon2id 128 MiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphraseStrengthTier {
    /// `< 40 bits` (e.g. 6–8 digit numeric PIN): crackable in seconds–minutes on a GPU cluster without FIDO2!
    CriticalOfflineWeak,
    /// `40..64 bits`: resists casual theft, but potentially crackable by a nation-state cluster over days–months.
    Moderate,
    /// `64..76 bits`: strong against most adversaries; borderline against a global state coalition.
    Strong,
    /// `>= 76 bits` (e.g. 6+ EFF Diceware words or 16+ truly random mixed characters): infeasible even for global state clusters.
    StateResistant,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PassphraseEntropyReport {
    pub estimated_bits: f64,
    pub tier: PassphraseStrengthTier,
    pub is_numeric_only: bool,
    pub eff_word_matches: usize,
    pub length_chars: usize,
    pub offline_crack_warning: bool,
}

/// Conservatively estimate offline passphrase entropy (never over-inflates human-typed or repetitive secrets).
pub fn estimate_passphrase_entropy(passphrase: &str) -> PassphraseEntropyReport {
    let trimmed = passphrase.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let length_chars = chars.len();
    if length_chars == 0 {
        return PassphraseEntropyReport {
            estimated_bits: 0.0,
            tier: PassphraseStrengthTier::CriticalOfflineWeak,
            is_numeric_only: false,
            eff_word_matches: 0,
            length_chars: 0,
            offline_crack_warning: true,
        };
    }

    let is_numeric_only = chars.iter().all(|c| c.is_ascii_digit());

    // 1. Check if this looks like an EFF Diceware multi-word passphrase (separated by '-', ' ', '_', or '.')
    let tokens: Vec<String> = trimmed
        .split(['-', ' ', '_', '.'])
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let dict = eff_word_set();
    let unique_tokens: HashSet<&str> = tokens.iter().map(String::as_str).collect();
    let eff_word_matches = unique_tokens.iter().filter(|t| dict.contains(**t)).count();

    let mut bits = if tokens.len() >= 4 && eff_word_matches == unique_tokens.len() {
        // Pure EFF Diceware (penalize duplicate words by counting unique words only)
        (eff_word_matches as f64) * BITS_PER_EFF_WORD
    } else {
        // Character-pool estimate with strict unique-character & sequential-run penalties
        let has_digit = chars.iter().any(|c| c.is_ascii_digit());
        let has_lower = chars.iter().any(|c| c.is_ascii_lowercase());
        let has_upper = chars.iter().any(|c| c.is_ascii_uppercase());
        let has_symbol = chars
            .iter()
            .any(|c| c.is_ascii_punctuation() || c.is_ascii_whitespace());
        let has_non_ascii = chars.iter().any(|c| !c.is_ascii());

        let mut pool: f64 = 0.0;
        if has_digit {
            pool += 10.0;
        }
        if has_lower {
            pool += 26.0;
        }
        if has_upper {
            pool += 26.0;
        }
        if has_symbol {
            pool += 33.0;
        }
        if has_non_ascii {
            pool += 48.0;
        }
        if pool < 2.0 {
            pool = 2.0;
        }

        // Penalize repeated characters and trivial runs (e.g. "111111", "123456", "abcdef")
        let unique_chars: HashSet<char> = chars.iter().copied().collect();
        let mut non_sequential_steps = 1usize;
        for w in chars.windows(2) {
            let a = w[0] as i64;
            let b = w[1] as i64;
            let diff = (b - a).abs();
            if diff != 0 && diff != 1 {
                non_sequential_steps += 1;
            }
        }
        let effective_len = (length_chars as f64)
            .min((unique_chars.len() as f64) * 1.5)
            .min((non_sequential_steps as f64) * 1.25);

        let raw_bits = effective_len * pool.log2();
        // Conservative human-choice discount for short non-diceware strings
        if is_numeric_only {
            raw_bits
        } else {
            raw_bits * 0.85
        }
    };

    if !bits.is_finite() || bits < 0.0 {
        bits = 0.0;
    }

    let tier = if bits < 40.0 {
        PassphraseStrengthTier::CriticalOfflineWeak
    } else if bits < 64.0 {
        PassphraseStrengthTier::Moderate
    } else if bits < 76.0 {
        PassphraseStrengthTier::Strong
    } else {
        PassphraseStrengthTier::StateResistant
    };

    PassphraseEntropyReport {
        estimated_bits: (bits * 10.0).round() / 10.0,
        tier,
        is_numeric_only,
        eff_word_matches,
        length_chars,
        offline_crack_warning: matches!(
            tier,
            PassphraseStrengthTier::CriticalOfflineWeak | PassphraseStrengthTier::Moderate
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn eff_wordlist_has_exact_7776_unique_lowercase_ascii_words() {
        let words = eff_words();
        assert_eq!(words.len(), EFF_WORDLIST_LEN);
        let uniq: HashSet<&str> = words.iter().copied().collect();
        assert_eq!(uniq.len(), EFF_WORDLIST_LEN);
        for w in words {
            assert!(
                w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "unexpected char in EFF word: {w}"
            );
        }
    }

    #[test]
    fn generated_6_word_diceware_achieves_state_resistant_entropy_and_uniqueness() {
        let p1 = generate_diceware_passphrase(6, '-').expect("6-word diceware");
        let p2 = generate_diceware_passphrase(6, '-').expect("6-word diceware 2");
        assert_ne!(p1.as_str(), p2.as_str());
        let rep = estimate_passphrase_entropy(&p1);
        assert!(
            rep.estimated_bits >= 77.0,
            "expected >=77 bits, got {:?}",
            rep
        );
        assert_eq!(rep.tier, PassphraseStrengthTier::StateResistant);
        assert!(!rep.offline_crack_warning);
    }

    #[test]
    fn six_digit_pin_and_trivial_sequences_are_flagged_critical_offline_weak() {
        let pin = estimate_passphrase_entropy("482913");
        assert!(pin.is_numeric_only);
        assert!(pin.estimated_bits < 21.0);
        assert_eq!(pin.tier, PassphraseStrengthTier::CriticalOfflineWeak);
        assert!(pin.offline_crack_warning);

        let seq = estimate_passphrase_entropy("123456789012");
        assert_eq!(seq.tier, PassphraseStrengthTier::CriticalOfflineWeak);
        assert!(seq.offline_crack_warning);

        let rep = estimate_passphrase_entropy("aaaaaaaaaaaa");
        assert_eq!(rep.tier, PassphraseStrengthTier::CriticalOfflineWeak);
    }
}
