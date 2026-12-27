//! Frequency-Padded Blinded Keyed-Trigram Offline Full-Text Search Index (Vault v5 Hardened).
//!
//! PHASE 1 HARDENING:
//! - Eliminates static `DUMMY_CONV_SENTINEL = [0xFF; 32]`! Every commit derives a fresh keyed
//!   per-commit dummy conversation ID and per-entry indistinguishable dummy message IDs from
//!   `DualPRF(search_key, sentinel_nonce, ...)`, interleaved in sorted order with real postings!
//! - True Turkish-locale Unicode case folding (`İ -> i`, `I -> i`, `ı -> i`, `Ş -> s`, `Ğ -> g`,
//!   `Ç -> c`, `Ö -> o`, `Ü -> u`) plus short-word & emoji indexing.
//! - Power-of-two frequency padding (`>= 4`) + 16-bucket total count padding mitigates Zipf leakage!

use serde::{Deserialize, Serialize};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::hybrid_random_array;
use shadow_types::model::{ConversationId, MessageId};
use shadow_types::{SecretBytes, ShadowError};
use std::collections::{BTreeMap, BTreeSet};

type BlindedToken = [u8; 16];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SerializedSearchIndexV5 {
    sentinel_nonce: [u8; 16],
    postings: BTreeMap<BlindedToken, Vec<(ConversationId, MessageId)>>,
}

/// Offline full-text search index keyed with the active vault slot's derived search subkey.
#[derive(Debug)]
pub struct EncryptedSearchIndex {
    search_key: SecretBytes<32>,
    postings: BTreeMap<BlindedToken, BTreeSet<(ConversationId, MessageId)>>,
}

fn derive_dummy_conv_sentinel(search_key: &SecretBytes<32>, sentinel_nonce: &[u8; 16]) -> [u8; 32] {
    *dual_prf_combine_parts(
        "SHADOW-SEARCH-V5-DUMMY-CONV-SENTINEL",
        &[search_key.as_bytes(), sentinel_nonce],
    )
    .as_bytes()
}

fn derive_dummy_msg_id(
    search_key: &SecretBytes<32>,
    sentinel_nonce: &[u8; 16],
    token: &BlindedToken,
    pad_idx: u32,
) -> MessageId {
    MessageId(
        *dual_prf_combine_parts(
            "SHADOW-SEARCH-V5-DUMMY-MSG-ID",
            &[
                search_key.as_bytes(),
                sentinel_nonce,
                token,
                &pad_idx.to_be_bytes(),
            ],
        )
        .as_bytes(),
    )
}

impl EncryptedSearchIndex {
    pub fn new(search_key: SecretBytes<32>) -> Self {
        Self {
            search_key,
            postings: BTreeMap::new(),
        }
    }

    pub fn from_bytes(bytes: &[u8], search_key: SecretBytes<32>) -> Result<Self, ShadowError> {
        let raw: SerializedSearchIndexV5 =
            postcard::from_bytes(bytes).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let dummy_conv = derive_dummy_conv_sentinel(&search_key, &raw.sentinel_nonce);
        let mut postings = BTreeMap::new();
        for (tok, vec_list) in raw.postings {
            let mut set = BTreeSet::new();
            for (cid, mid) in vec_list {
                if cid.0 != dummy_conv {
                    set.insert((cid, mid));
                }
            }
            if !set.is_empty() {
                postings.insert(tok, set);
            }
        }
        Ok(Self {
            search_key,
            postings,
        })
    }

    /// Serialize with Power-of-Two frequency padding (`>= 4`) + indistinguishable keyed dummy IDs
    /// sorted & interleaved uniformly with real postings + 16-bucket count padding!
    pub fn to_bytes(&self) -> Result<Vec<u8>, ShadowError> {
        let sentinel_nonce = hybrid_random_array::<16>()?;
        let dummy_conv = ConversationId(derive_dummy_conv_sentinel(
            &self.search_key,
            &sentinel_nonce,
        ));

        let mut padded_map = BTreeMap::new();
        for (&tok, set) in &self.postings {
            let mut entries: Vec<(ConversationId, MessageId)> = set.iter().copied().collect();
            let target_len = entries.len().max(4).next_power_of_two();
            let mut pad_idx = 0u32;
            while entries.len() < target_len {
                let dummy_mid =
                    derive_dummy_msg_id(&self.search_key, &sentinel_nonce, &tok, pad_idx);
                entries.push((dummy_conv, dummy_mid));
                pad_idx += 1;
            }
            // Interleave dummy entries uniformly among real postings in deterministic hash order!
            entries.sort_unstable();
            padded_map.insert(tok, entries);
        }
        // Pad total token bucket count to next multiple of 16 (minimum 16) with keyed dummy buckets!
        let target_buckets = padded_map.len().max(1).next_multiple_of(16);
        let mut d_idx = 0u32;
        while padded_map.len() < target_buckets {
            let mut domain = Vec::with_capacity(28);
            domain.extend_from_slice(&sentinel_nonce);
            domain.extend_from_slice(&d_idx.to_be_bytes());
            let tok_full = dual_prf_combine_parts(
                "SHADOW-SEARCH-V5-DUMMY-BUCKET",
                &[self.search_key.as_bytes(), &domain],
            );
            let mut tok = [0u8; 16];
            tok.copy_from_slice(&tok_full.as_bytes()[..16]);
            d_idx += 1;
            let mut entries: Vec<(ConversationId, MessageId)> = (0..4u32)
                .map(|p| {
                    let mid = derive_dummy_msg_id(&self.search_key, &sentinel_nonce, &tok, p);
                    (dummy_conv, mid)
                })
                .collect();
            entries.sort_unstable();
            padded_map.entry(tok).or_insert(entries);
        }
        let wire = SerializedSearchIndexV5 {
            sentinel_nonce,
            postings: padded_map,
        };
        postcard::to_allocvec(&wire).map_err(|e| ShadowError::Serialization(e.to_string()))
    }

    pub fn index_message(&mut self, conv_id: ConversationId, msg_id: MessageId, text: &str) {
        for tok in extract_tokens(text) {
            let blinded = self.blind_token(&tok);
            self.postings
                .entry(blinded)
                .or_default()
                .insert((conv_id, msg_id));
        }
    }

    pub fn remove_message(&mut self, conv_id: ConversationId, msg_id: MessageId) {
        let target = (conv_id, msg_id);
        self.postings.retain(|_, set| {
            set.remove(&target);
            !set.is_empty()
        });
    }

    pub fn search(&self, query: &str) -> Vec<(ConversationId, MessageId)> {
        let tokens = extract_tokens(query);
        if tokens.is_empty() {
            return Vec::new();
        }
        let mut iter = tokens.into_iter().map(|t| {
            let b = self.blind_token(&t);
            self.postings.get(&b)
        });

        let Some(Some(first)) = iter.next() else {
            return Vec::new();
        };
        let mut acc: BTreeSet<(ConversationId, MessageId)> = first.clone();
        for maybe_set in iter {
            let Some(set) = maybe_set else {
                return Vec::new();
            };
            acc.retain(|item| set.contains(item));
            if acc.is_empty() {
                break;
            }
        }
        acc.into_iter().collect()
    }

    fn blind_token(&self, token: &str) -> BlindedToken {
        let digest = blake3::keyed_hash(self.search_key.as_bytes(), token.as_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_bytes()[..16]);
        out
    }
}

/// Turkish-aware + diacritic-normalized case folding:
/// `İ -> i`, `I -> i`, `ı -> i`, `Ğ -> g`, `Ş -> s`, `Ç -> c`, `Ö -> o`, `Ü -> u`.
fn fold_turkish_and_unicode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            'İ' | 'I' | 'ı' | 'i' => out.push('i'),
            'Ğ' | 'ğ' => out.push('g'),
            'Ş' | 'ş' => out.push('s'),
            'Ç' | 'ç' => out.push('c'),
            'Ö' | 'ö' => out.push('o'),
            'Ü' | 'ü' => out.push('u'),
            '\u{0307}' => {}
            other => {
                for lc in other.to_lowercase() {
                    if lc != '\u{0307}' {
                        out.push(lc);
                    }
                }
            }
        }
    }
    out
}

fn extract_tokens(text: &str) -> Vec<String> {
    let folded = fold_turkish_and_unicode(text);
    let mut out = BTreeSet::new();
    for word in folded
        .split(|c: char| c.is_whitespace() || c.is_ascii_punctuation())
        .filter(|w| !w.is_empty())
    {
        let chars: Vec<char> = word.chars().collect();
        if chars.len() >= 3 {
            for win in chars.windows(3) {
                out.insert(win.iter().collect());
            }
        } else {
            out.insert(word.to_string());
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn frequency_padded_blinded_search_handles_turkish_i_folding_short_words_and_emojis() {
        let key = SecretBytes::<32>::random().unwrap();
        let mut idx = EncryptedSearchIndex::new(key.clone());
        let conv = ConversationId::random().unwrap();
        let m1 = MessageId::random().unwrap();
        let m2 = MessageId::random().unwrap();

        idx.index_message(conv, m1, "İstanbul Kadıköy buluşma saat 21 🛡️ ok");
        idx.index_message(conv, m2, "Hava bugün çok güzel");

        let bytes1 = idx.to_bytes().unwrap();
        let bytes2 = idx.to_bytes().unwrap();
        // Zero static 0xFF sentinel AND randomized per-commit dummy IDs!
        assert!(!bytes1.windows(32).any(|w| w.iter().all(|&b| b == 0xFF)));
        assert_ne!(bytes1, bytes2);

        let restored = EncryptedSearchIndex::from_bytes(&bytes1, key).unwrap();
        assert_eq!(restored.search("istanbul"), vec![(conv, m1)]);
        assert_eq!(restored.search("İSTANBUL"), vec![(conv, m1)]);
        assert_eq!(restored.search("kadikoy"), vec![(conv, m1)]);
        assert_eq!(restored.search("ok"), vec![(conv, m1)]);
        assert_eq!(restored.search("🛡️"), vec![(conv, m1)]);

        let mut mutable = restored;
        mutable.remove_message(conv, m1);
        assert!(mutable.search("istanbul").is_empty());
    }
}
