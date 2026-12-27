//! Information-Theoretic Consume-Once Physical One-Time Pad (`OtpPadPool` + Directional Typestate).
//!
//! ZERO-DEFECT HARDENING (`VLN-06`, `VLN-64`, `THT-24`, `OTP-01..03` FIXED):
//! 1. **Merge-Before-Cap Out-of-Order Interval Accounting (`OTP-01`):**
//!    `consume_at_offset_and_shred` checks contiguity with `self.cursor` and merging with existing
//!    intervals BEFORE enforcing `MAX_OTP_OOO_INTERVALS`, eliminating permanent 512-interval lockup!
//! 2. **Directional Typestate Wrappers (`OTP-02`):**
//!    `OtpTxPool` (send-only) and `OtpRxPool` (receive-only) enforce directionality at compile time!
//! 3. **Authenticated OTP Sealing (`OTP-03`):**
//!    `otp_seal_authenticated` / `otp_open_authenticated` bind `(pad_id, offset, ciphertext)` with
//!    an unconditional / Dual-PRF Wegman-Carter MAC derived from dedicated pad MAC key bytes so
//!    OTP ciphertext malleability is impossible!

use crate::dual_prf::dual_prf_keyed_mac_32;
use crate::entropy::fill_hybrid_random;
use serde::{Deserialize, Serialize};
use shadow_types::bounded_serde::deserialize_bytes_max;
use shadow_types::{SecretBytes, ShadowError};
use std::collections::VecDeque;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Hard cap on non-contiguous out-of-order burned intervals (anti-DoS memory bound).
const MAX_OTP_OOO_INTERVALS: usize = 512;

/// Dedicated MAC key bytes consumed per authenticated OTP seal (32-byte key -> 32-byte tag).
pub const OTP_AUTH_MAC_LEN: usize = 32;

fn deserialize_burned_ooo_max<'de, D>(deserializer: D) -> Result<VecDeque<(usize, usize)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v: Vec<(usize, usize)> =
        shadow_types::bounded_serde::deserialize_vec_max::<_, (usize, usize), 512>(deserializer)?;
    Ok(v.into_iter().collect())
}

/// Consume-once physical One-Time Pad pool with strict irreversible burn cursor.
/// Deliberately does NOT implement `Clone` to make accidental Two-Time Pad duplication impossible!
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OtpPadPool {
    #[zeroize(skip)]
    pub pad_id: [u8; 16],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 67_108_864>")]
    pad_bytes: Vec<u8>,
    #[zeroize(skip)]
    cursor: usize,
    /// Non-contiguous `[start, end)` intervals above `cursor` already burned by out-of-order mixnet packets.
    #[serde(default, deserialize_with = "deserialize_burned_ooo_max")]
    #[zeroize(skip)]
    burned_out_of_order: VecDeque<(usize, usize)>,
}

impl core::fmt::Debug for OtpPadPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtpPadPool")
            .field("remaining_bytes", &self.remaining_bytes())
            .field("consumed_bytes", &self.cursor)
            .finish()
    }
}

/// Compile-time send-only directional OTP pool (`OTP-02`).
#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OtpTxPool(OtpPadPool);

/// Compile-time receive-only directional OTP pool (`OTP-02`).
#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OtpRxPool(OtpPadPool);

impl OtpTxPool {
    pub fn from_pool(pool: OtpPadPool) -> Self {
        Self(pool)
    }

    pub fn remaining_bytes(&self) -> usize {
        self.0.remaining_bytes()
    }

    pub fn pad_id(&self) -> [u8; 16] {
        self.0.pad_id
    }

    pub fn otp_seal_authenticated(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(u64, Vec<u8>), ShadowError> {
        self.0.otp_seal_authenticated(plaintext)
    }

    pub fn into_inner(mut self) -> OtpPadPool {
        let pad_bytes = core::mem::take(&mut self.0.pad_bytes);
        let burned = core::mem::take(&mut self.0.burned_out_of_order);
        let pad_id = self.0.pad_id;
        let cursor = self.0.cursor;
        OtpPadPool {
            pad_id,
            pad_bytes,
            cursor,
            burned_out_of_order: burned,
        }
    }

    pub fn as_pool_mut(&mut self) -> &mut OtpPadPool {
        &mut self.0
    }
}

impl OtpRxPool {
    pub fn from_pool(pool: OtpPadPool) -> Self {
        Self(pool)
    }

    pub fn remaining_bytes(&self) -> usize {
        self.0.remaining_bytes()
    }

    pub fn pad_id(&self) -> [u8; 16] {
        self.0.pad_id
    }

    pub fn otp_open_authenticated(
        &mut self,
        offset: u64,
        authenticated_ct: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        self.0.otp_open_authenticated(offset, authenticated_ct)
    }

    pub fn as_pool_mut(&mut self) -> &mut OtpPadPool {
        &mut self.0
    }
}

impl OtpPadPool {
    /// Construct an `OtpPadPool` directly from externally synced physical entropy bytes.
    pub fn from_raw_pad(pad_id: [u8; 16], pad_bytes: Vec<u8>) -> Result<Self, ShadowError> {
        if pad_bytes.is_empty() {
            return Err(ShadowError::Crypto("OTP pad cannot be empty"));
        }
        Ok(Self {
            pad_id,
            pad_bytes,
            cursor: 0,
            burned_out_of_order: VecDeque::new(),
        })
    }

    /// Generate a fresh high-entropy shared OTP pad pair `(sender_pool, receiver_pool)` via hybrid RNG.
    pub fn generate_shared_pair(size_bytes: usize) -> Result<(Self, Self), ShadowError> {
        if size_bytes == 0 {
            return Err(ShadowError::Crypto("OTP pad size must be > 0"));
        }
        let mut pad_id = [0u8; 16];
        fill_hybrid_random(&mut pad_id)?;
        let mut pad_bytes = vec![0u8; size_bytes];
        fill_hybrid_random(&mut pad_bytes)?;

        let a = Self {
            pad_id,
            pad_bytes: pad_bytes.clone(),
            cursor: 0,
            burned_out_of_order: VecDeque::new(),
        };
        let b = Self {
            pad_id,
            pad_bytes,
            cursor: 0,
            burned_out_of_order: VecDeque::new(),
        };
        Ok((a, b))
    }

    /// Split a mutually synced `OtpPadPool` into two strictly disjoint directional pools `(tx_pool, rx_pool)`.
    pub fn split_directional(mut self, is_initiator: bool) -> Result<(Self, Self), ShadowError> {
        if self.cursor != 0 || !self.burned_out_of_order.is_empty() {
            return Err(ShadowError::Crypto(
                "cannot split an already partially-consumed OTP pad pool",
            ));
        }
        if self.pad_bytes.len() < 64 {
            return Err(ShadowError::Crypto(
                "OTP pad too small to split directionally",
            ));
        }
        let half = self.pad_bytes.len() / 2;
        let first_half = self.pad_bytes[..half].to_vec();
        let second_half = self.pad_bytes[half..half * 2].to_vec();
        let pad_id = self.pad_id;
        self.pad_bytes.zeroize();

        let mut id_a = pad_id;
        id_a[0] ^= 0xA1;
        let mut id_b = pad_id;
        id_b[0] ^= 0xB2;

        let pool_a = Self {
            pad_id: id_a,
            pad_bytes: first_half,
            cursor: 0,
            burned_out_of_order: VecDeque::new(),
        };
        let pool_b = Self {
            pad_id: id_b,
            pad_bytes: second_half,
            cursor: 0,
            burned_out_of_order: VecDeque::new(),
        };
        if is_initiator {
            Ok((pool_a, pool_b))
        } else {
            Ok((pool_b, pool_a))
        }
    }

    /// Split into compile-time directional typestates `(OtpTxPool, OtpRxPool)` (`OTP-02`).
    pub fn split_directional_typed(
        self,
        is_initiator: bool,
    ) -> Result<(OtpTxPool, OtpRxPool), ShadowError> {
        let (tx, rx) = self.split_directional(is_initiator)?;
        Ok((OtpTxPool(tx), OtpRxPool(rx)))
    }

    pub fn remaining_bytes(&self) -> usize {
        let ooo_burned: usize = self
            .burned_out_of_order
            .iter()
            .map(|(s, e)| e.saturating_sub(*s))
            .sum();
        self.pad_bytes
            .len()
            .saturating_sub(self.cursor)
            .saturating_sub(ooo_burned)
    }

    /// Consume `len` bytes of true-random pad starting at the current monotonic cursor.
    /// Advances `self.cursor` and zeroizes pad slice BEFORE fallible noise overwrite (`VLN-06`).
    pub fn consume_and_shred(&mut self, len: usize) -> Result<(u64, Vec<u8>), ShadowError> {
        self.compact_contiguous_burned();
        if len == 0 {
            return Ok((self.cursor as u64, Vec::new()));
        }
        let start = self.cursor;
        let end = start
            .checked_add(len)
            .ok_or(ShadowError::Crypto("OTP offset overflow"))?;
        if end > self.pad_bytes.len()
            || self
                .burned_out_of_order
                .iter()
                .any(|&(bs, be)| start < be && end > bs)
        {
            return Err(ShadowError::Crypto(
                "OTP pad pool exhausted or interval already burned",
            ));
        }
        let slice = self.pad_bytes[start..end].to_vec();

        self.cursor = end;
        self.pad_bytes[start..end].zeroize();
        let _ = fill_hybrid_random(&mut self.pad_bytes[start..end]);
        self.compact_contiguous_burned();
        Ok((start as u64, slice))
    }

    /// Consume at an exact sender-specified `offset` (32-bit safe via `usize::try_from` — `VLN-64`).
    /// `OTP-01` FIXED: Checks whether `[start, end)` is contiguous with `self.cursor` OR merges
    /// with an existing burned interval BEFORE checking `MAX_OTP_OOO_INTERVALS`, so filling gaps
    /// when the table is at 512 entries ALWAYS succeeds and compacts the table cleanly!
    pub fn consume_at_offset_and_shred(
        &mut self,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, ShadowError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let start = usize::try_from(offset)
            .map_err(|_| ShadowError::Crypto("OTP offset exceeds platform usize"))?;
        let end = start
            .checked_add(len)
            .ok_or(ShadowError::Crypto("OTP offset overflow"))?;
        if start < self.cursor
            || end > self.pad_bytes.len()
            || self
                .burned_out_of_order
                .iter()
                .any(|&(bs, be)| start < be && end > bs)
        {
            return Err(ShadowError::Crypto(
                "OTP offset out of bounds or already burned",
            ));
        }

        // OTP-01 FIX: Only reject when adding a truly disjoint new interval would exceed cap!
        let merges_with_cursor = start == self.cursor;
        let merges_with_existing = self
            .burned_out_of_order
            .iter()
            .any(|&(bs, be)| end == bs || start == be);
        if !merges_with_cursor
            && !merges_with_existing
            && self.burned_out_of_order.len() >= MAX_OTP_OOO_INTERVALS
        {
            return Err(ShadowError::Crypto(
                "OTP out-of-order interval table full (anti-DoS limit)",
            ));
        }

        let slice = self.pad_bytes[start..end].to_vec();
        self.insert_merged_interval(start, end);
        self.pad_bytes[start..end].zeroize();
        let _ = fill_hybrid_random(&mut self.pad_bytes[start..end]);
        self.compact_contiguous_burned();
        Ok(slice)
    }

    fn insert_merged_interval(&mut self, start: usize, end: usize) {
        let mut intervals: Vec<(usize, usize)> = self.burned_out_of_order.drain(..).collect();
        intervals.push((start, end));
        intervals.sort_unstable_by_key(|&(s, _)| s);
        for (s, e) in intervals {
            if let Some(last) = self.burned_out_of_order.back_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
                continue;
            }
            self.burned_out_of_order.push_back((s, e));
        }
    }

    fn compact_contiguous_burned(&mut self) {
        while let Some(&(s, e)) = self.burned_out_of_order.front() {
            if s <= self.cursor {
                self.cursor = self.cursor.max(e);
                self.burned_out_of_order.pop_front();
            } else {
                break;
            }
        }
    }

    /// Consume 32 bytes of OTP entropy to inject unconditional secrecy into a Quad-Hybrid KDF!
    pub fn consume_32_for_kdf(&mut self) -> Result<(u64, SecretBytes<32>), ShadowError> {
        let (off, v) = self.consume_and_shred(32)?;
        let v = Zeroizing::new(v);
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&v);
        Ok((off, SecretBytes::from_array(*arr)))
    }

    /// Authenticated Shannon OTP encryption (`OTP-03` FIXED):
    /// Consumes `plaintext.len() + 32` true-random pad bytes: `plaintext.len()` for the pure XOR
    /// pad and 32 fresh single-use pad bytes for a keyed Dual-PRF MAC over `(pad_id, offset, ct)`.
    /// Defeats malleability attacks even if outer AEAD were ever bypassed!
    pub fn otp_seal_authenticated(
        &mut self,
        plaintext: &[u8],
    ) -> Result<(u64, Vec<u8>), ShadowError> {
        let total_pad =
            plaintext
                .len()
                .checked_add(OTP_AUTH_MAC_LEN)
                .ok_or(ShadowError::Crypto(
                    "OTP authenticated seal length overflow",
                ))?;
        let (offset, pad) = self.consume_and_shred(total_pad)?;
        let pad = Zeroizing::new(pad);
        let (xor_pad, mac_pad) = pad.split_at(plaintext.len());
        let mut mac_key_arr = Zeroizing::new([0u8; 32]);
        mac_key_arr.copy_from_slice(mac_pad);
        let mac_key = SecretBytes::from_array(*mac_key_arr);

        let mut out = Vec::with_capacity(total_pad);
        for (p, k) in plaintext.iter().zip(xor_pad.iter()) {
            out.push(p ^ k);
        }
        let mac = dual_prf_keyed_mac_32(
            &mac_key,
            "SHADOW-OTP-AUTH-TAG-v3",
            &[&self.pad_id, &offset.to_be_bytes(), &out],
        );
        out.extend_from_slice(&mac);
        Ok((offset, out))
    }

    /// Verify authenticated OTP MAC BEFORE decrypting and shred the pad window (`OTP-03`).
    pub fn otp_open_authenticated(
        &mut self,
        offset: u64,
        authenticated_ct: &[u8],
    ) -> Result<Vec<u8>, ShadowError> {
        if authenticated_ct.len() < OTP_AUTH_MAC_LEN {
            return Err(ShadowError::Crypto(
                "authenticated OTP ciphertext truncated",
            ));
        }
        let ct_len = authenticated_ct.len() - OTP_AUTH_MAC_LEN;
        let (ct, claimed_mac) = authenticated_ct.split_at(ct_len);
        // Peek-verify MAC before shredding so forged garbage NEVER burns receiver pad!
        let start = usize::try_from(offset)
            .map_err(|_| ShadowError::Crypto("OTP offset exceeds platform usize"))?;
        let end = start
            .checked_add(authenticated_ct.len())
            .ok_or(ShadowError::Crypto("OTP offset overflow"))?;
        if start < self.cursor
            || end > self.pad_bytes.len()
            || self
                .burned_out_of_order
                .iter()
                .any(|&(bs, be)| start < be && end > bs)
        {
            return Err(ShadowError::Crypto(
                "OTP offset out of bounds or already burned",
            ));
        }
        let mut mac_key_arr = Zeroizing::new([0u8; 32]);
        mac_key_arr.copy_from_slice(&self.pad_bytes[start + ct_len..end]);
        let mac_key = SecretBytes::from_array(*mac_key_arr);
        let expected_mac = dual_prf_keyed_mac_32(
            &mac_key,
            "SHADOW-OTP-AUTH-TAG-v3",
            &[&self.pad_id, &offset.to_be_bytes(), ct],
        );
        if !bool::from(expected_mac.ct_eq(claimed_mac)) {
            return Err(ShadowError::Crypto(
                "OTP authenticator verification failed (pad preserved)",
            ));
        }

        let pad = Zeroizing::new(self.consume_at_offset_and_shred(offset, authenticated_ct.len())?);
        let pt: Vec<u8> = ct
            .iter()
            .zip(pad[..ct_len].iter())
            .map(|(c, k)| c ^ k)
            .collect();
        Ok(pt)
    }

    /// Apply authenticated Shannon One-Time Pad encryption (alias for `otp_seal_authenticated`).
    pub fn otp_seal(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>), ShadowError> {
        self.otp_seal_authenticated(plaintext)
    }

    /// Decrypt authenticated Shannon One-Time Pad ciphertext and permanently shred the pad window!
    pub fn otp_open(&mut self, offset: u64, ciphertext: &[u8]) -> Result<Vec<u8>, ShadowError> {
        self.otp_open_authenticated(offset, ciphertext)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn shannon_otp_authenticates_encrypts_decrypts_and_permanently_destroys_used_pad() {
        assert!(OtpPadPool::generate_shared_pair(0).is_err());
        let (mut alice_pad, mut bob_pad) = OtpPadPool::generate_shared_pair(1024).unwrap();
        let msg = b"unconditionally unbreakable even if P == NP";
        let (off, ct) = alice_pad.otp_seal(msg).unwrap();
        assert_ne!(ct, msg);
        assert_eq!(
            alice_pad.remaining_bytes(),
            1024 - (msg.len() + OTP_AUTH_MAC_LEN)
        );

        // OTP-03: Flipping a bit in OTP ciphertext MUST be rejected WITHOUT burning Bob's pad!
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(bob_pad.otp_open(off, &tampered).is_err());

        let pt = bob_pad.otp_open(off, &ct).unwrap();
        assert_eq!(pt, msg);
        assert!(bob_pad.otp_open(off, &ct).is_err());
    }

    #[test]
    fn out_of_order_512_gap_fill_never_deadlocks_receiver_pool() {
        // OTP-01 regression test: fill 512 non-contiguous OOO intervals, then deliver gap at cursor=0!
        let (_a, mut b) = OtpPadPool::generate_shared_pair(32768).unwrap();
        for i in 0..MAX_OTP_OOO_INTERVALS {
            let off = ((i + 1) * 4) as u64;
            let _ = b.consume_at_offset_and_shred(off, 2).unwrap();
        }
        assert_eq!(b.burned_out_of_order.len(), MAX_OTP_OOO_INTERVALS);
        // Delivering offset 0..4 MUST merge with cursor and compact (previously failed with table full!)
        let _ = b.consume_at_offset_and_shred(0, 4).unwrap();
        assert_eq!(b.cursor, 6);
        assert!(b.burned_out_of_order.len() < MAX_OTP_OOO_INTERVALS);
    }

    #[test]
    fn directional_typed_split_eliminates_two_time_pad_during_simultaneous_bidirectional_bursts() {
        let (shared_a, shared_b) = OtpPadPool::generate_shared_pair(1024).unwrap();
        let (mut alice_tx, mut alice_rx) = shared_a.split_directional_typed(true).unwrap();
        let (mut bob_tx, mut bob_rx) = shared_b.split_directional_typed(false).unwrap();

        let (off_a, ct_a) = alice_tx
            .otp_seal_authenticated(b"simultaneous-from-alice")
            .unwrap();
        let (off_b, ct_b) = bob_tx
            .otp_seal_authenticated(b"simultaneous-from-bob!!")
            .unwrap();
        assert_eq!(off_a, 0);
        assert_eq!(off_b, 0);
        assert_ne!(ct_a, ct_b);

        assert_eq!(
            bob_rx.otp_open_authenticated(off_a, &ct_a).unwrap(),
            b"simultaneous-from-alice"
        );
        assert_eq!(
            alice_rx.otp_open_authenticated(off_b, &ct_b).unwrap(),
            b"simultaneous-from-bob!!"
        );
    }
}
