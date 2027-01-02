#![forbid(unsafe_code)]

//! Real Tor Project **`obfs4` (`obfs4-spec.txt`)** Wire Protocol Engine (`K2` FIX — `#![forbid(unsafe_code)]`).
//!
//! 100% Pure Safe Rust, wire-compatible with Tor Project BridgeDB `obfs4` / `lyrebird` bridges:
//! 1. **`cert=` Parsing:** Unpadded Base64 decoding of `node_id[20] || server_identity_pk[32]`.
//! 2. **Elligator2 over Curve25519 (`yawning/obfs4` & RFC 9380):** Constant-time field arithmetic mod
//!    $2^{255}-19$ mapping uniform 256-bit representatives to Curve25519 Montgomery u-coordinates
//!    (`u = -A / (1 + 2r^2)` with Legendre twist selection) and inverse sampling of representable
//!    ephemeral keypairs!
//! 3. **`obfs4` ntor Handshake:** `M_C` / `M_S` (`HMAC-SHA256-128(B | NODEID, X')`), epoch-hour
//!    `MAC_C` / `MAC_S` (`±1h` skew window), `AUTH` verification, and `HKDF-SHA256` 144-byte key
//!    expansion (`72 B` Client→Server + `72 B` Server→Client).
//! 4. **Framing Layer:** Genuine NaCl **XSalsa20-Poly1305** (`crypto_secretbox`) with implicit
//!    `prefix[16] || counter_be[8]` nonces + **SipHash-2-4 OFB** 16-bit frame-length obfuscation +
//!    `TYPE_PAYLOAD (0x00)` / `TYPE_PRNG_SEED (0x01)` + `iat-mode = 0 | 1 | 2` timing pacing!

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_NOPAD};
use sha2::{Digest, Sha256};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use siphasher::sip::SipHasher24;
use std::hash::Hasher;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

// ── obfs4 Protocol Constants (`obfs4-spec.txt`) ───────────────────────────────────────────────────
const PROTOID: &[u8] = b"ntor-curve25519-sha256-1";
const T_MAC: &[u8] = b"ntor-curve25519-sha256-1:mac";
const T_KEY: &[u8] = b"ntor-curve25519-sha256-1:key_extract";
const T_VERIFY: &[u8] = b"ntor-curve25519-sha256-1:verify";
const M_EXPAND: &[u8] = b"ntor-curve25519-sha256-1:key_expand";

const MARK_LEN: usize = 16;
const MAC_LEN: usize = 16;
const AUTH_LEN: usize = 32;
const REPR_LEN: usize = 32;
const NODE_ID_LEN: usize = 20;
const PUBKEY_LEN: usize = 32;
const CERT_RAW_LEN: usize = NODE_ID_LEN + PUBKEY_LEN;

const MAX_HANDSHAKE_LEN: usize = 8192;
const CLIENT_MIN_PAD_LEN: usize = 85;
const CLIENT_MAX_PAD_LEN: usize = MAX_HANDSHAKE_LEN - (REPR_LEN + MARK_LEN + MAC_LEN);
const SERVER_MAX_PAD_LEN: usize = MAX_HANDSHAKE_LEN - (REPR_LEN + AUTH_LEN + MARK_LEN + MAC_LEN);

const SECRETBOX_OVERHEAD: usize = 16;
const MAX_FRAME_LEN: usize = 1448;
const MAX_FRAME_PAYLOAD: usize = MAX_FRAME_LEN - SECRETBOX_OVERHEAD;
const PACKET_OVERHEAD: usize = 3; // type[1] || payload_len[2]
const MAX_PACKET_PAYLOAD: usize = MAX_FRAME_PAYLOAD - PACKET_OVERHEAD;

pub const PACKET_TYPE_PAYLOAD: u8 = 0x00;
pub const PACKET_TYPE_PRNG_SEED: u8 = 0x01;

// ── Pure-Rust HMAC-SHA256 & HKDF-SHA256 (RFC 2104 / RFC 5869) ─────────────────────────────────────

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    k_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

fn hmac_sha256_128(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let full = hmac_sha256(key, parts);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn hkdf_sha256_144(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 144] {
    let prk = hmac_sha256(salt, &[ikm]);
    let mut okm = [0u8; 144];
    let mut prev = [0u8; 32];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < 144 {
        let t = hmac_sha256(&prk, &[&prev[..prev_len], info, &[counter]]);
        let take = (144 - offset).min(32);
        okm[offset..offset + take].copy_from_slice(&t[..take]);
        prev = t;
        prev_len = 32;
        offset += take;
        counter = counter.wrapping_add(1);
    }
    prev.zeroize();
    okm
}

// ── Constant-Time Field Arithmetic mod p = 2^255 - 19 for Elligator2 ──────────────────────────────

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy, Debug)]
struct Fe25519([u64; 5]);

impl Fe25519 {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    const A: Self = Self([486_662, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Self {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
                b[off + 4],
                b[off + 5],
                b[off + 6],
                b[off + 7],
            ])
        };
        let t0 = load8(0);
        let t1 = load8(6) >> 3;
        let t2 = load8(12) >> 6;
        let t3 = load8(19) >> 1;
        let t4 = (load8(24) >> 12) & ((1u64 << 51) - 1);
        Self([
            t0 & MASK51,
            t1 & MASK51,
            t2 & MASK51,
            t3 & MASK51,
            t4 & MASK51,
        ])
    }

    fn reduce_weak(mut h: [u64; 5]) -> Self {
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c4 * 19;
        }
        Self(h)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce_weak(self.0).0;
        // Canonical reduction mod 2^255 - 19: compute q = (h + 19) >> 255
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let mut acc: u128 = 0;
        let mut bits = 0u32;
        let mut idx = 0usize;
        for limb in h {
            acc |= u128::from(limb) << bits;
            bits += 51;
            while bits >= 8 && idx < 32 {
                out[idx] = (acc & 0xFF) as u8;
                acc >>= 8;
                bits -= 8;
                idx += 1;
            }
        }
        if idx < 32 {
            out[idx] = (acc & 0xFF) as u8;
        }
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self::reduce_weak([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        // Add 2p before subtracting weakly-reduced rhs to stay strictly non-negative!
        const P2_0: u64 = 2 * ((1u64 << 51) - 19);
        const P2_N: u64 = 2 * ((1u64 << 51) - 1);
        let r = Self::reduce_weak(rhs.0).0;
        let a = Self::reduce_weak(self.0).0;
        Self::reduce_weak([
            a[0] + P2_0 - r[0],
            a[1] + P2_N - r[1],
            a[2] + P2_N - r[2],
            a[3] + P2_N - r[3],
            a[4] + P2_N - r[4],
        ])
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = u128::from(b[1]) * 19;
        let b2_19 = u128::from(b[2]) * 19;
        let b3_19 = u128::from(b[3]) * 19;
        let b4_19 = u128::from(b[4]) * 19;

        let mut t = [0u128; 5];
        t[0] = u128::from(a[0]) * u128::from(b[0])
            + u128::from(a[1]) * b4_19
            + u128::from(a[2]) * b3_19
            + u128::from(a[3]) * b2_19
            + u128::from(a[4]) * b1_19;
        t[1] = u128::from(a[0]) * u128::from(b[1])
            + u128::from(a[1]) * u128::from(b[0])
            + u128::from(a[2]) * b4_19
            + u128::from(a[3]) * b3_19
            + u128::from(a[4]) * b2_19;
        t[2] = u128::from(a[0]) * u128::from(b[2])
            + u128::from(a[1]) * u128::from(b[1])
            + u128::from(a[2]) * u128::from(b[0])
            + u128::from(a[3]) * b4_19
            + u128::from(a[4]) * b3_19;
        t[3] = u128::from(a[0]) * u128::from(b[3])
            + u128::from(a[1]) * u128::from(b[2])
            + u128::from(a[2]) * u128::from(b[1])
            + u128::from(a[3]) * u128::from(b[0])
            + u128::from(a[4]) * b4_19;
        t[4] = u128::from(a[0]) * u128::from(b[4])
            + u128::from(a[1]) * u128::from(b[3])
            + u128::from(a[2]) * u128::from(b[2])
            + u128::from(a[3]) * u128::from(b[1])
            + u128::from(a[4]) * u128::from(b[0]);

        let c0 = t[0] >> 51;
        t[0] &= u128::from(MASK51);
        t[1] += c0;
        let c1 = t[1] >> 51;
        t[1] &= u128::from(MASK51);
        t[2] += c1;
        let c2 = t[2] >> 51;
        t[2] &= u128::from(MASK51);
        t[3] += c2;
        let c3 = t[3] >> 51;
        t[3] &= u128::from(MASK51);
        t[4] += c3;
        let c4 = t[4] >> 51;
        t[4] &= u128::from(MASK51);
        t[0] += c4 * 19;
        let c0b = t[0] >> 51;
        t[0] &= u128::from(MASK51);
        t[1] += c0b;

        Self([
            t[0] as u64,
            t[1] as u64,
            t[2] as u64,
            t[3] as u64,
            t[4] as u64,
        ])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow_bytes(self, exp_be: &[u8; 32]) -> Self {
        let mut acc = Self::ONE;
        for &byte in exp_be {
            for bit in (0..8).rev() {
                acc = acc.sq();
                let b = Choice::from((byte >> bit) & 1);
                let prod = acc.mul(self);
                acc = Self::conditional_select(&acc, &prod, b);
            }
        }
        acc
    }

    /// Modular inverse `self^(p - 2) mod p` (returns 0 if `self == 0`).
    fn invert(self) -> Self {
        // p - 2 = 2^255 - 21 = 0x7fff...ffeb
        let mut exp = [0xFFu8; 32];
        exp[0] = 0x7F;
        exp[31] = 0xEB;
        self.pow_bytes(&exp)
    }

    /// Legendre symbol `self^((p - 1) / 2) mod p`: 1 if square, p-1 if non-square, 0 if zero.
    fn legendre(self) -> Self {
        // (p - 1) / 2 = 2^254 - 10 = 0x3fff...fff6
        let mut exp = [0xFFu8; 32];
        exp[0] = 0x3F;
        exp[31] = 0xF6;
        self.pow_bytes(&exp)
    }

    /// Square root in F_p (`p = 5 mod 8`): returns `Some(r)` with `r^2 == self` and canonical LSB == 0!
    fn sqrt_checked(self) -> Option<Self> {
        // Candidate r = self^((p + 3) / 8) where (p + 3)/8 = 2^252 - 2 = 0x0fff...fffe
        let mut exp = [0xFFu8; 32];
        exp[0] = 0x0F;
        exp[31] = 0xFE;
        let r = self.pow_bytes(&exp);
        let sq = r.sq();
        if bool::from(sq.to_bytes().ct_eq(&self.to_bytes())) {
            return Some(r);
        }
        // Try r * sqrt(-1) where sqrt(-1) = 2^((p - 1) / 4)
        let mut sqrt_m1_exp = [0xFFu8; 32];
        sqrt_m1_exp[0] = 0x1F;
        sqrt_m1_exp[31] = 0xFB;
        let sqrt_m1 = Self([2, 0, 0, 0, 0]).pow_bytes(&sqrt_m1_exp);
        let r2 = r.mul(sqrt_m1);
        if bool::from(r2.sq().to_bytes().ct_eq(&self.to_bytes())) {
            return Some(r2);
        }
        None
    }

    fn is_zero_ct(self) -> Choice {
        self.to_bytes().ct_eq(&[0u8; 32])
    }
}

impl ConditionallySelectable for Fe25519 {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self([
            u64::conditional_select(&a.0[0], &b.0[0], choice),
            u64::conditional_select(&a.0[1], &b.0[1], choice),
            u64::conditional_select(&a.0[2], &b.0[2], choice),
            u64::conditional_select(&a.0[3], &b.0[3], choice),
            u64::conditional_select(&a.0[4], &b.0[4], choice),
        ])
    }
}

/// Elligator2 forward map (`representative_to_public_key`, `yawning/obfs4` `extra25519` exact match!):
/// Maps ANY 32-byte uniform random representative `repr` to its Curve25519 Montgomery u-coordinate.
pub fn elligator2_representative_to_public_key(repr: &[u8; 32]) -> [u8; 32] {
    let mut masked = *repr;
    masked[31] &= 0x3F; // Clear top 2 randomized bits (254-bit representative)
    let r = Fe25519::from_bytes(&masked);
    let r2 = r.sq();
    let two_r2 = r2.add(r2);
    let denom = Fe25519::ONE.add(two_r2);
    let v = Fe25519::A.neg().mul(denom.invert());

    // rhs = v * (v^2 + A*v + 1)
    let v2 = v.sq();
    let av = Fe25519::A.mul(v);
    let rhs = v.mul(v2.add(av).add(Fe25519::ONE));
    let leg = rhs.legendre();

    // Non-square iff leg == p - 1 = (-1 mod p)
    let minus_one_bytes = Fe25519::ONE.neg().to_bytes();
    let is_nonsquare = leg.to_bytes().ct_eq(&minus_one_bytes);

    let alt = v.neg().sub(Fe25519::A);
    let u = Fe25519::conditional_select(&v, &alt, is_nonsquare);
    u.to_bytes()
}

/// `(secret_scalar, public_key_bytes, elligator2_representative)` triple.
pub type Elligator2Keypair = ([u8; 32], [u8; 32], [u8; 32]);

/// Generate a fresh Curve25519 ephemeral keypair `(secret_scalar, public_key_bytes, representative)`
/// whose public key is Elligator2-representable, with top 2 representative bits uniformly randomized!
pub fn elligator2_generate_keypair() -> Result<Elligator2Keypair, ShadowError> {
    let two = Fe25519([2, 0, 0, 0, 0]);
    for _ in 0..128 {
        let mut sk_bytes = [0u8; 32];
        fill_hybrid_random(&mut sk_bytes)?;
        // Clamp Curve25519 scalar identically to `x25519-dalek` / `yawning/obfs4`
        sk_bytes[0] &= 248;
        sk_bytes[31] &= 127;
        sk_bytes[31] |= 64;

        let secret = X25519StaticSecret::from(sk_bytes);
        let pk_bytes = X25519PublicKey::from(&secret).to_bytes();
        let u = Fe25519::from_bytes(&pk_bytes);
        let u_plus_a = u.add(Fe25519::A);
        if bool::from(u.is_zero_ct()) || bool::from(u_plus_a.is_zero_ct()) {
            continue;
        }

        // Choose uniformly between Formula 1 (v = u) and Formula 2 (v = -u - A) matching y-sign parity!
        let mut rand_bits = [0u8; 1];
        fill_hybrid_random(&mut rand_bits)?;
        let use_alt = (rand_bits[0] & 1) == 1;
        let ratio = if use_alt {
            // r^2 = -u / (2 * (u + A))
            u.neg().mul(two.mul(u_plus_a).invert())
        } else {
            // r^2 = -(u + A) / (2 * u)
            u_plus_a.neg().mul(two.mul(u).invert())
        };
        let Some(r) = ratio.sqrt_checked() else {
            continue;
        };
        // Pick positive/canonical representative < (p - 1)/2 so top 2 bits are guaranteed 0 before randomizing
        let mut r_bytes = r.to_bytes();
        if (r_bytes[31] & 0xC0) != 0 {
            r_bytes = r.neg().to_bytes();
            if (r_bytes[31] & 0xC0) != 0 {
                continue;
            }
        }
        // Randomize top 2 bits (ignored by `elligator2_representative_to_public_key`) for uniform 256-bit wire noise!
        r_bytes[31] |= rand_bits[0] & 0xC0;
        if elligator2_representative_to_public_key(&r_bytes) == pk_bytes {
            return Ok((sk_bytes, pk_bytes, r_bytes));
        }
    }
    Err(ShadowError::Crypto(
        "Elligator2 keypair generation failed after 128 attempts",
    ))
}

// ── Pure-Rust NaCl XSalsa20-Poly1305 (`crypto_secretbox`) ─────────────────────────────────────────

const SALSA_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn salsa20_quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[b] ^= x[a].wrapping_add(x[d]).rotate_left(7);
    x[c] ^= x[b].wrapping_add(x[a]).rotate_left(9);
    x[d] ^= x[c].wrapping_add(x[b]).rotate_left(13);
    x[a] ^= x[d].wrapping_add(x[c]).rotate_left(18);
}

fn salsa20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column round
        salsa20_quarter_round(x, 0, 4, 8, 12);
        salsa20_quarter_round(x, 5, 9, 13, 1);
        salsa20_quarter_round(x, 10, 14, 2, 6);
        salsa20_quarter_round(x, 15, 3, 7, 11);
        // Row round
        salsa20_quarter_round(x, 0, 1, 2, 3);
        salsa20_quarter_round(x, 5, 6, 7, 4);
        salsa20_quarter_round(x, 10, 11, 8, 9);
        salsa20_quarter_round(x, 15, 12, 13, 14);
    }
}

fn load_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut x = [
        SALSA_SIGMA[0],
        load_u32_le(&key[0..4]),
        load_u32_le(&key[4..8]),
        load_u32_le(&key[8..12]),
        load_u32_le(&key[12..16]),
        SALSA_SIGMA[1],
        load_u32_le(&nonce16[0..4]),
        load_u32_le(&nonce16[4..8]),
        load_u32_le(&nonce16[8..12]),
        load_u32_le(&nonce16[12..16]),
        SALSA_SIGMA[2],
        load_u32_le(&key[16..20]),
        load_u32_le(&key[20..24]),
        load_u32_le(&key[24..28]),
        load_u32_le(&key[28..32]),
        SALSA_SIGMA[3],
    ];
    salsa20_rounds(&mut x);
    let mut out = [0u8; 32];
    let words = [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    x.zeroize();
    out
}

fn salsa20_block(subkey: &[u8; 32], nonce8: &[u8; 8], counter: u64) -> [u8; 64] {
    let init = [
        SALSA_SIGMA[0],
        load_u32_le(&subkey[0..4]),
        load_u32_le(&subkey[4..8]),
        load_u32_le(&subkey[8..12]),
        load_u32_le(&subkey[12..16]),
        SALSA_SIGMA[1],
        load_u32_le(&nonce8[0..4]),
        load_u32_le(&nonce8[4..8]),
        counter as u32,
        (counter >> 32) as u32,
        SALSA_SIGMA[2],
        load_u32_le(&subkey[16..20]),
        load_u32_le(&subkey[20..24]),
        load_u32_le(&subkey[24..28]),
        load_u32_le(&subkey[28..32]),
        SALSA_SIGMA[3],
    ];
    let mut x = init;
    salsa20_rounds(&mut x);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    x.zeroize();
    out
}

/// Pure-Rust RFC 8439 / NaCl Poly1305 authenticator (26-bit limb Donna algorithm, `#![forbid(unsafe_code)]`).
fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r0 = load_u32_le(&key[0..4]) & 0x03ff_ffff;
    let r1 = (load_u32_le(&key[3..7]) >> 2) & 0x03ff_ff03;
    let r2 = (load_u32_le(&key[6..10]) >> 4) & 0x03ff_c0ff;
    let r3 = (load_u32_le(&key[9..13]) >> 6) & 0x03f0_3fff;
    let r4 = (load_u32_le(&key[12..16]) >> 8) & 0x000f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1; // RFC 8439 high bit

        h0 += load_u32_le(&block[0..4]) & 0x03ff_ffff;
        h1 += (load_u32_le(&block[3..7]) >> 2) & 0x03ff_ffff;
        h2 += (load_u32_le(&block[6..10]) >> 4) & 0x03ff_ffff;
        h3 += (load_u32_le(&block[9..13]) >> 6) & 0x03ff_ffff;
        h4 += (load_u32_le(&block[12..16]) >> 8) | (u32::from(block[16]) << 24);

        let d0 = u64::from(h0) * u64::from(r0)
            + u64::from(h1) * u64::from(s4)
            + u64::from(h2) * u64::from(s3)
            + u64::from(h3) * u64::from(s2)
            + u64::from(h4) * u64::from(s1);
        let mut d1 = u64::from(h0) * u64::from(r1)
            + u64::from(h1) * u64::from(r0)
            + u64::from(h2) * u64::from(s4)
            + u64::from(h3) * u64::from(s3)
            + u64::from(h4) * u64::from(s2);
        let mut d2 = u64::from(h0) * u64::from(r2)
            + u64::from(h1) * u64::from(r1)
            + u64::from(h2) * u64::from(r0)
            + u64::from(h3) * u64::from(s4)
            + u64::from(h4) * u64::from(s3);
        let mut d3 = u64::from(h0) * u64::from(r3)
            + u64::from(h1) * u64::from(r2)
            + u64::from(h2) * u64::from(r1)
            + u64::from(h3) * u64::from(r0)
            + u64::from(h4) * u64::from(s4);
        let mut d4 = u64::from(h0) * u64::from(r4)
            + u64::from(h1) * u64::from(r3)
            + u64::from(h2) * u64::from(r2)
            + u64::from(h3) * u64::from(r1)
            + u64::from(h4) * u64::from(r0);

        let mut c = (d0 >> 26) as u32;
        h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += u64::from(c);
        c = (d1 >> 26) as u32;
        h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += u64::from(c);
        c = (d2 >> 26) as u32;
        h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += u64::from(c);
        c = (d3 >> 26) as u32;
        h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += u64::from(c);
        c = (d4 >> 26) as u32;
        h4 = (d4 as u32) & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    // Final carry propagation and conditional subtraction of p = 2^130 - 5
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let g4_m = g4 & mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4_m;

    let f0 = ((h0) | (h1 << 26)) as u64 + u64::from(load_u32_le(&key[16..20]));
    let f1 = ((h1 >> 6) | (h2 << 20)) as u64 + u64::from(load_u32_le(&key[20..24])) + (f0 >> 32);
    let f2 = ((h2 >> 12) | (h3 << 14)) as u64 + u64::from(load_u32_le(&key[24..28])) + (f1 >> 32);
    let f3 = ((h3 >> 18) | (h4 << 8)) as u64 + u64::from(load_u32_le(&key[28..32])) + (f2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

/// Pure-Rust NaCl `crypto_secretbox` (XSalsa20-Poly1305) encryption: returns `tag[16] || ciphertext`.
pub fn xsalsa20_poly1305_seal(key: &[u8; 32], nonce24: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let mut n8 = [0u8; 8];
    n8.copy_from_slice(&nonce24[16..24]);
    let mut subkey = hsalsa20(key, &n16);

    let mut block0 = salsa20_block(&subkey, &n8, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);

    let mut out = vec![0u8; SECRETBOX_OVERHEAD + plaintext.len()];
    let ct = &mut out[SECRETBOX_OVERHEAD..];
    let first_n = plaintext.len().min(32);
    for i in 0..first_n {
        ct[i] = plaintext[i] ^ block0[32 + i];
    }
    let mut offset = first_n;
    let mut counter = 1u64;
    while offset < plaintext.len() {
        let mut blk = salsa20_block(&subkey, &n8, counter);
        let n = (plaintext.len() - offset).min(64);
        for i in 0..n {
            ct[offset + i] = plaintext[offset + i] ^ blk[i];
        }
        blk.zeroize();
        offset += n;
        counter += 1;
    }

    let tag = poly1305_mac(&poly_key, ct);
    out[..SECRETBOX_OVERHEAD].copy_from_slice(&tag);
    subkey.zeroize();
    block0.zeroize();
    poly_key.zeroize();
    out
}

/// Pure-Rust NaCl `crypto_secretbox_open` (XSalsa20-Poly1305) decryption with constant-time MAC verify!
pub fn xsalsa20_poly1305_open(
    key: &[u8; 32],
    nonce24: &[u8; 24],
    sealed: &[u8],
) -> Result<Vec<u8>, ShadowError> {
    if sealed.len() < SECRETBOX_OVERHEAD {
        return Err(ShadowError::Transport("truncated obfs4 secretbox".into()));
    }
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let mut n8 = [0u8; 8];
    n8.copy_from_slice(&nonce24[16..24]);
    let mut subkey = hsalsa20(key, &n16);

    let mut block0 = salsa20_block(&subkey, &n8, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);

    let tag_wire = &sealed[..SECRETBOX_OVERHEAD];
    let ct = &sealed[SECRETBOX_OVERHEAD..];
    let expected_tag = poly1305_mac(&poly_key, ct);
    if !bool::from(expected_tag.ct_eq(tag_wire)) {
        subkey.zeroize();
        block0.zeroize();
        poly_key.zeroize();
        return Err(ShadowError::Transport(
            "obfs4 secretbox Poly1305 MAC mismatch".into(),
        ));
    }

    let mut plain = vec![0u8; ct.len()];
    let first_n = ct.len().min(32);
    for i in 0..first_n {
        plain[i] = ct[i] ^ block0[32 + i];
    }
    let mut offset = first_n;
    let mut counter = 1u64;
    while offset < ct.len() {
        let mut blk = salsa20_block(&subkey, &n8, counter);
        let n = (ct.len() - offset).min(64);
        for i in 0..n {
            plain[offset + i] = ct[offset + i] ^ blk[i];
        }
        blk.zeroize();
        offset += n;
        counter += 1;
    }

    subkey.zeroize();
    block0.zeroize();
    poly_key.zeroize();
    Ok(plain)
}

// ── obfs4 Cert, ntor Handshake & Framing State ────────────────────────────────────────────────────

/// Decoded Tor BridgeDB `obfs4` server identity certificate (`cert=` parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obfs4ServerCert {
    pub node_id: [u8; NODE_ID_LEN],
    pub identity_pk: [u8; PUBKEY_LEN],
}

impl Obfs4ServerCert {
    /// Decode a real BridgeDB `cert=` value (unpadded or standard Base64 -> `node_id[20] || B[32]`).
    pub fn from_cert_b64(cert_b64: &str) -> Result<Self, ShadowError> {
        let trimmed = cert_b64.trim();
        let raw = B64_NOPAD
            .decode(trimmed)
            .or_else(|_| B64_STD.decode(trimmed))
            .map_err(|e| ShadowError::Transport(format!("invalid obfs4 cert= base64: {e}")))?;
        if raw.len() != CERT_RAW_LEN {
            return Err(ShadowError::Transport(format!(
                "invalid obfs4 cert= length {} (expected {CERT_RAW_LEN})",
                raw.len()
            )));
        }
        let mut node_id = [0u8; NODE_ID_LEN];
        let mut identity_pk = [0u8; PUBKEY_LEN];
        node_id.copy_from_slice(&raw[..NODE_ID_LEN]);
        identity_pk.copy_from_slice(&raw[NODE_ID_LEN..CERT_RAW_LEN]);
        Ok(Self {
            node_id,
            identity_pk,
        })
    }

    /// Encode to canonical BridgeDB `cert=` unpadded Base64 string.
    pub fn to_cert_b64(&self) -> String {
        let mut raw = [0u8; CERT_RAW_LEN];
        raw[..NODE_ID_LEN].copy_from_slice(&self.node_id);
        raw[NODE_ID_LEN..].copy_from_slice(&self.identity_pk);
        B64_NOPAD.encode(raw)
    }

    /// `B | NODEID` (52 bytes) — exact HMAC key used for `M_C`, `MAC_C`, `M_S`, `MAC_S` in `obfs4-spec.txt`!
    fn mac_key(&self) -> [u8; CERT_RAW_LEN] {
        let mut key = [0u8; CERT_RAW_LEN];
        key[..PUBKEY_LEN].copy_from_slice(&self.identity_pk);
        key[PUBKEY_LEN..].copy_from_slice(&self.node_id);
        key
    }
}

/// Directional `obfs4` frame cipher (72-byte directional key block from HKDF-SHA256).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Obfs4FrameCipher {
    secretbox_key: [u8; 32],
    nonce_prefix: [u8; 16],
    nonce_counter: u64,
    sip_k0: u64,
    sip_k1: u64,
    sip_ofb: [u8; 8],
}

impl core::fmt::Debug for Obfs4FrameCipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Obfs4FrameCipher")
            .field("nonce_counter", &self.nonce_counter)
            .finish()
    }
}

impl Obfs4FrameCipher {
    fn from_key_material_72(km: &[u8]) -> Result<Self, ShadowError> {
        if km.len() < 72 {
            return Err(ShadowError::Crypto("truncated obfs4 directional key block"));
        }
        let mut secretbox_key = [0u8; 32];
        let mut nonce_prefix = [0u8; 16];
        let mut sip_ofb = [0u8; 8];
        secretbox_key.copy_from_slice(&km[0..32]);
        nonce_prefix.copy_from_slice(&km[32..48]);
        let sip_k0 = u64::from_le_bytes([
            km[48], km[49], km[50], km[51], km[52], km[53], km[54], km[55],
        ]);
        let sip_k1 = u64::from_le_bytes([
            km[56], km[57], km[58], km[59], km[60], km[61], km[62], km[63],
        ]);
        sip_ofb.copy_from_slice(&km[64..72]);
        Ok(Self {
            secretbox_key,
            nonce_prefix,
            nonce_counter: 1, // obfs4-spec.txt §5: counter starts at 1!
            sip_k0,
            sip_k1,
            sip_ofb,
        })
    }

    fn next_length_mask(&mut self) -> u16 {
        let mut sip = SipHasher24::new_with_keys(self.sip_k0, self.sip_k1);
        sip.write(&self.sip_ofb);
        let h = sip.finish();
        self.sip_ofb = h.to_le_bytes();
        u16::from_be_bytes([self.sip_ofb[0], self.sip_ofb[1]])
    }

    fn next_nonce(&mut self) -> Result<[u8; 24], ShadowError> {
        if self.nonce_counter == 0 {
            return Err(ShadowError::Transport(
                "obfs4 frame nonce counter exhausted".into(),
            ));
        }
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&self.nonce_prefix);
        nonce[16..24].copy_from_slice(&self.nonce_counter.to_be_bytes());
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        Ok(nonce)
    }

    /// Encode one obfs4 wire frame: `obfs_len[2 BE] || Secretbox(type[1] || payload_len[2 BE] || payload || pad)`.
    pub fn encode_frame(
        &mut self,
        pkt_type: u8,
        payload: &[u8],
        pad_len: usize,
    ) -> Result<Vec<u8>, ShadowError> {
        if payload.len() > MAX_PACKET_PAYLOAD {
            return Err(ShadowError::Transport(
                "obfs4 payload exceeds 1429 B frame cap".into(),
            ));
        }
        let eff_pad = pad_len.min(MAX_PACKET_PAYLOAD - payload.len());
        let mut plain = Vec::with_capacity(PACKET_OVERHEAD + payload.len() + eff_pad);
        plain.push(pkt_type);
        plain.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        plain.extend_from_slice(payload);
        if eff_pad > 0 {
            plain.resize(plain.len() + eff_pad, 0u8);
        }
        let nonce = self.next_nonce()?;
        let boxed = xsalsa20_poly1305_seal(&self.secretbox_key, &nonce, &plain);
        let mask = self.next_length_mask();
        let obfs_len = (boxed.len() as u16) ^ mask;
        let mut frame = Vec::with_capacity(2 + boxed.len());
        frame.extend_from_slice(&obfs_len.to_be_bytes());
        frame.extend_from_slice(&boxed);
        Ok(frame)
    }

    /// Decode one obfs4 wire frame from an async stream, returning `(pkt_type, payload)`.
    pub async fn read_decode_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<(u8, Vec<u8>)>, ShadowError> {
        let mut len_buf = [0u8; 2];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(ShadowError::Transport(format!("obfs4 frame len read: {e}"))),
        }
        let mask = self.next_length_mask();
        let frame_len = usize::from(u16::from_be_bytes(len_buf) ^ mask);
        if !(SECRETBOX_OVERHEAD + PACKET_OVERHEAD..=MAX_FRAME_LEN).contains(&frame_len) {
            return Err(ShadowError::Transport(format!(
                "obfs4 invalid decoded frame length {frame_len}"
            )));
        }
        let mut boxed = vec![0u8; frame_len];
        reader
            .read_exact(&mut boxed)
            .await
            .map_err(|e| ShadowError::Transport(format!("obfs4 frame body read: {e}")))?;
        let nonce = self.next_nonce()?;
        let plain = xsalsa20_poly1305_open(&self.secretbox_key, &nonce, &boxed)?;
        if plain.len() < PACKET_OVERHEAD {
            return Err(ShadowError::Transport(
                "obfs4 truncated packet header".into(),
            ));
        }
        let pkt_type = plain[0];
        let payload_len = usize::from(u16::from_be_bytes([plain[1], plain[2]]));
        if PACKET_OVERHEAD + payload_len > plain.len() {
            return Err(ShadowError::Transport(
                "obfs4 packet payload length overflow".into(),
            ));
        }
        Ok(Some((
            pkt_type,
            plain[PACKET_OVERHEAD..PACKET_OVERHEAD + payload_len].to_vec(),
        )))
    }
}

fn current_epoch_hour() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 3600)
        .unwrap_or(0)
}

fn ntor_derive_keys(
    dh_xy: &[u8; 32],
    dh_xb: &[u8; 32],
    cert: &Obfs4ServerCert,
    x_pub: &[u8; 32],
    y_pub: &[u8; 32],
) -> Result<([u8; 32], [u8; 144]), ShadowError> {
    // Reject all-zero DH outputs (small-subgroup attack defense per Tor Proposal 216)
    if bool::from(dh_xy.ct_eq(&[0u8; 32])) || bool::from(dh_xb.ct_eq(&[0u8; 32])) {
        return Err(ShadowError::Crypto(
            "obfs4 ntor rejected low-order Curve25519 point",
        ));
    }
    let key_seed = hmac_sha256(
        T_KEY,
        &[
            dh_xy,
            dh_xb,
            &cert.node_id,
            &cert.identity_pk,
            x_pub,
            y_pub,
            PROTOID,
        ],
    );
    let verify = hmac_sha256(
        T_VERIFY,
        &[
            dh_xy,
            dh_xb,
            &cert.node_id,
            &cert.identity_pk,
            x_pub,
            y_pub,
            PROTOID,
        ],
    );
    let auth = hmac_sha256(
        T_MAC,
        &[
            &verify,
            &cert.node_id,
            &cert.identity_pk,
            y_pub,
            x_pub,
            PROTOID,
            b"Server",
        ],
    );
    let okm = hkdf_sha256_144(&key_seed, T_KEY, M_EXPAND);
    Ok((auth, okm))
}

/// Live bidirectional **`obfs4`** transport stream (established after real Elligator2 + ntor handshake).
#[derive(Debug)]
pub struct Obfs4Stream<S> {
    pub stream: S,
    pub encoder: Obfs4FrameCipher,
    pub decoder: Obfs4FrameCipher,
    pub iat_mode: u8,
    pub prng_seed: Option<[u8; 24]>,
    pending_read: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Obfs4Stream<S> {
    /// Perform the full **`obfs4`** client handshake against a bridge identified by `cert_b64`!
    pub async fn client_handshake(
        mut stream: S,
        cert_b64: &str,
        iat_mode: u8,
    ) -> Result<Self, ShadowError> {
        let cert = Obfs4ServerCert::from_cert_b64(cert_b64)?;
        let (x_sk, x_pub, x_repr) = elligator2_generate_keypair()?;
        let mac_key = cert.mac_key();

        // Client handshake: X'[32] || P_C[85..=256] || M_C[16] || MAC_C[16]
        let mut r_pad = [0u8; 2];
        fill_hybrid_random(&mut r_pad)?;
        let pad_len = CLIENT_MIN_PAD_LEN
            + (usize::from(u16::from_le_bytes(r_pad))
                % (256.min(CLIENT_MAX_PAD_LEN - CLIENT_MIN_PAD_LEN)));
        let mut p_c = vec![0u8; pad_len];
        fill_hybrid_random(&mut p_c)?;

        let m_c = hmac_sha256_128(&mac_key, &[&x_repr]);
        let epoch_str = current_epoch_hour().to_string();
        let mac_c = hmac_sha256_128(&mac_key, &[&x_repr, &p_c, &m_c, epoch_str.as_bytes()]);

        let mut req = Vec::with_capacity(REPR_LEN + pad_len + MARK_LEN + MAC_LEN);
        req.extend_from_slice(&x_repr);
        req.extend_from_slice(&p_c);
        req.extend_from_slice(&m_c);
        req.extend_from_slice(&mac_c);

        stream
            .write_all(&req)
            .await
            .map_err(|e| ShadowError::Transport(format!("obfs4 client handshake write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(format!("obfs4 client handshake flush: {e}")))?;

        // Read Server handshake: Y'[32] || AUTH[32] || P_S[0..=SERVER_MAX_PAD_LEN] || M_S[16] || MAC_S[16]
        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let mut y_repr = [0u8; 32];
        let mut auth_wire = [0u8; 32];
        let mut expected_m_s = [0u8; 16];
        let mut have_header = false;
        let mut handshake_end = None;

        while buf.len() < MAX_HANDSHAKE_LEN {
            let n = tokio::time::timeout(Duration::from_secs(12), stream.read(&mut tmp))
                .await
                .map_err(|_| ShadowError::Transport("obfs4 server handshake timeout".into()))?
                .map_err(|e| ShadowError::Transport(format!("obfs4 server handshake read: {e}")))?;
            if n == 0 {
                return Err(ShadowError::Transport(
                    "obfs4 bridge closed connection during handshake".into(),
                ));
            }
            let take = n.min(MAX_HANDSHAKE_LEN - buf.len());
            buf.extend_from_slice(&tmp[..take]);

            if !have_header && buf.len() >= REPR_LEN + AUTH_LEN {
                y_repr.copy_from_slice(&buf[..REPR_LEN]);
                auth_wire.copy_from_slice(&buf[REPR_LEN..REPR_LEN + AUTH_LEN]);
                expected_m_s = hmac_sha256_128(&mac_key, &[&y_repr]);
                have_header = true;
            }
            if have_header && buf.len() >= REPR_LEN + AUTH_LEN + MARK_LEN + MAC_LEN {
                let search_start = REPR_LEN + AUTH_LEN;
                let search_end = buf.len() - (MARK_LEN + MAC_LEN);
                for pos in search_start..=search_end {
                    if bool::from(buf[pos..pos + MARK_LEN].ct_eq(&expected_m_s)) {
                        let wire_mac = &buf[pos + MARK_LEN..pos + MARK_LEN + MAC_LEN];
                        let body_prefix = &buf[..pos + MARK_LEN];
                        let eh = current_epoch_hour();
                        let mac_ok =
                            [eh, eh.saturating_sub(1), eh.saturating_add(1)]
                                .iter()
                                .any(|h| {
                                    let hs = h.to_string();
                                    let calc =
                                        hmac_sha256_128(&mac_key, &[body_prefix, hs.as_bytes()]);
                                    bool::from(calc.ct_eq(wire_mac))
                                });
                        if mac_ok {
                            handshake_end = Some(pos + MARK_LEN + MAC_LEN);
                            break;
                        }
                    }
                }
                if handshake_end.is_some() {
                    break;
                }
            }
        }

        let end_pos = handshake_end.ok_or_else(|| {
            ShadowError::Transport("obfs4 server mark/MAC not found or invalid".into())
        })?;

        let y_pub = elligator2_representative_to_public_key(&y_repr);
        let x_static = X25519StaticSecret::from(x_sk);
        let dh_xy = x_static
            .diffie_hellman(&X25519PublicKey::from(y_pub))
            .to_bytes();
        let dh_xb = x_static
            .diffie_hellman(&X25519PublicKey::from(cert.identity_pk))
            .to_bytes();
        let (expected_auth, okm) = ntor_derive_keys(&dh_xy, &dh_xb, &cert, &x_pub, &y_pub)?;
        if !bool::from(expected_auth.ct_eq(&auth_wire)) {
            return Err(ShadowError::Crypto(
                "obfs4 server ntor AUTH verification failed",
            ));
        }

        let encoder = Obfs4FrameCipher::from_key_material_72(&okm[0..72])?;
        let decoder = Obfs4FrameCipher::from_key_material_72(&okm[72..144])?;
        let leftover = buf[end_pos..].to_vec();

        Ok(Self {
            stream,
            encoder,
            decoder,
            iat_mode: iat_mode.min(2),
            prng_seed: None,
            pending_read: leftover,
        })
    }

    /// Perform the full **`obfs4`** server handshake (used by self-hosted bridges & full protocol tests!).
    pub async fn server_handshake(
        mut stream: S,
        node_id: [u8; NODE_ID_LEN],
        server_sk: [u8; 32],
        iat_mode: u8,
    ) -> Result<Self, ShadowError> {
        let server_static = X25519StaticSecret::from(server_sk);
        let server_pk = X25519PublicKey::from(&server_static).to_bytes();
        let cert = Obfs4ServerCert {
            node_id,
            identity_pk: server_pk,
        };
        let mac_key = cert.mac_key();

        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 1024];
        let mut x_repr = [0u8; 32];
        let mut expected_m_c = [0u8; 16];
        let mut have_x = false;
        let mut handshake_end = None;

        while buf.len() < MAX_HANDSHAKE_LEN {
            let n = tokio::time::timeout(Duration::from_secs(12), stream.read(&mut tmp))
                .await
                .map_err(|_| ShadowError::Transport("obfs4 client handshake timeout".into()))?
                .map_err(|e| ShadowError::Transport(format!("obfs4 client handshake read: {e}")))?;
            if n == 0 {
                return Err(ShadowError::Transport(
                    "obfs4 client disconnected during handshake".into(),
                ));
            }
            let take = n.min(MAX_HANDSHAKE_LEN - buf.len());
            buf.extend_from_slice(&tmp[..take]);
            if !have_x && buf.len() >= REPR_LEN {
                x_repr.copy_from_slice(&buf[..REPR_LEN]);
                expected_m_c = hmac_sha256_128(&mac_key, &[&x_repr]);
                have_x = true;
            }
            if have_x && buf.len() >= REPR_LEN + CLIENT_MIN_PAD_LEN + MARK_LEN + MAC_LEN {
                let start = REPR_LEN + CLIENT_MIN_PAD_LEN;
                let end = buf.len() - (MARK_LEN + MAC_LEN);
                for pos in start..=end {
                    if bool::from(buf[pos..pos + MARK_LEN].ct_eq(&expected_m_c)) {
                        let wire_mac = &buf[pos + MARK_LEN..pos + MARK_LEN + MAC_LEN];
                        let prefix = &buf[..pos + MARK_LEN];
                        let eh = current_epoch_hour();
                        let mac_ok =
                            [eh, eh.saturating_sub(1), eh.saturating_add(1)]
                                .iter()
                                .any(|h| {
                                    let hs = h.to_string();
                                    let calc = hmac_sha256_128(&mac_key, &[prefix, hs.as_bytes()]);
                                    bool::from(calc.ct_eq(wire_mac))
                                });
                        if mac_ok {
                            handshake_end = Some(pos + MARK_LEN + MAC_LEN);
                            break;
                        }
                    }
                }
                if handshake_end.is_some() {
                    break;
                }
            }
        }
        let end_pos = handshake_end.ok_or_else(|| {
            ShadowError::Transport("obfs4 client mark/MAC verification failed".into())
        })?;

        let x_pub = elligator2_representative_to_public_key(&x_repr);
        let (y_sk, y_pub, y_repr) = elligator2_generate_keypair()?;
        let y_static = X25519StaticSecret::from(y_sk);
        let dh_xy = y_static
            .diffie_hellman(&X25519PublicKey::from(x_pub))
            .to_bytes();
        let dh_xb = server_static
            .diffie_hellman(&X25519PublicKey::from(x_pub))
            .to_bytes();
        let (auth, okm) = ntor_derive_keys(&dh_xy, &dh_xb, &cert, &x_pub, &y_pub)?;

        let mut r_pad = [0u8; 1];
        fill_hybrid_random(&mut r_pad)?;
        let pad_len = usize::from(r_pad[0]).min(SERVER_MAX_PAD_LEN);
        let mut p_s = vec![0u8; pad_len];
        fill_hybrid_random(&mut p_s)?;

        let m_s = hmac_sha256_128(&mac_key, &[&y_repr]);
        let epoch_str = current_epoch_hour().to_string();
        let mac_s = hmac_sha256_128(
            &mac_key,
            &[&y_repr, &auth, &p_s, &m_s, epoch_str.as_bytes()],
        );

        let mut resp = Vec::with_capacity(REPR_LEN + AUTH_LEN + pad_len + MARK_LEN + MAC_LEN);
        resp.extend_from_slice(&y_repr);
        resp.extend_from_slice(&auth);
        resp.extend_from_slice(&p_s);
        resp.extend_from_slice(&m_s);
        resp.extend_from_slice(&mac_s);

        let decoder = Obfs4FrameCipher::from_key_material_72(&okm[0..72])?;
        let mut encoder = Obfs4FrameCipher::from_key_material_72(&okm[72..144])?;

        // Per obfs4-spec.txt §5: server emits initial TYPE_PRNG_SEED (24B seed) immediately after handshake!
        let mut prng_seed = [0u8; 24];
        fill_hybrid_random(&mut prng_seed)?;
        let seed_frame = encoder.encode_frame(PACKET_TYPE_PRNG_SEED, &prng_seed, 0)?;
        resp.extend_from_slice(&seed_frame);

        stream
            .write_all(&resp)
            .await
            .map_err(|e| ShadowError::Transport(format!("obfs4 server handshake write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(format!("obfs4 server handshake flush: {e}")))?;

        Ok(Self {
            stream,
            encoder,
            decoder,
            iat_mode: iat_mode.min(2),
            prng_seed: Some(prng_seed),
            pending_read: buf[end_pos..].to_vec(),
        })
    }

    /// Write arbitrary application bytes segmented into compliant `<= 1429 B` obfs4 frames with IAT pacing!
    pub async fn write_payload(&mut self, data: &[u8]) -> Result<(), ShadowError> {
        for chunk in data.chunks(MAX_PACKET_PAYLOAD) {
            if self.iat_mode > 0 {
                let mut r = [0u8; 1];
                let _ = fill_hybrid_random(&mut r);
                let delay_ms = u64::from(r[0]) % if self.iat_mode >= 2 { 14 } else { 5 };
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
            let frame = self.encoder.encode_frame(PACKET_TYPE_PAYLOAD, chunk, 0)?;
            self.stream
                .write_all(&frame)
                .await
                .map_err(|e| ShadowError::Transport(format!("obfs4 write frame: {e}")))?;
        }
        self.stream
            .flush()
            .await
            .map_err(|e| ShadowError::Transport(format!("obfs4 flush: {e}")))
    }

    /// Read the next `TYPE_PAYLOAD` packet from the obfs4 stream (transparently processing `TYPE_PRNG_SEED`).
    pub async fn read_payload(&mut self) -> Result<Option<Vec<u8>>, ShadowError> {
        loop {
            let mut prefix_reader = PrefixAsyncReader {
                prefix: &mut self.pending_read,
                inner: &mut self.stream,
            };
            let Some((pkt_type, payload)) =
                self.decoder.read_decode_frame(&mut prefix_reader).await?
            else {
                return Ok(None);
            };
            match pkt_type {
                PACKET_TYPE_PAYLOAD => {
                    if !payload.is_empty() {
                        return Ok(Some(payload));
                    }
                }
                PACKET_TYPE_PRNG_SEED if payload.len() >= 24 => {
                    let mut seed = [0u8; 24];
                    seed.copy_from_slice(&payload[..24]);
                    self.prng_seed = Some(seed);
                }
                _ => {}
            }
        }
    }
}

/// Async reader draining any bytes received immediately after the handshake before reading `inner`.
struct PrefixAsyncReader<'a, R> {
    prefix: &'a mut Vec<u8>,
    inner: &'a mut R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixAsyncReader<'_, R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.drain(..n);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn official_nacl_xsalsa20_poly1305_test_vector() {
        // Official NaCl `crypto_secretbox` test vector (libsodium / DJB NaCl `secretbox.c`)
        let key: [u8; 32] = [
            0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4, 0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a,
            0x46, 0xc7, 0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2, 0x06, 0xc4, 0xee, 0x08,
            0x44, 0xf6, 0x83, 0x89,
        ];
        let nonce: [u8; 24] = [
            0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc,
            0x73, 0xd6, 0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
        ];
        let msg: [u8; 131] = [
            0xbe, 0x07, 0x5f, 0xc5, 0x3c, 0x81, 0xf2, 0xd5, 0xcf, 0x14, 0x13, 0x16, 0xeb, 0xeb,
            0x0c, 0x7b, 0x52, 0x28, 0xc5, 0x2a, 0x4c, 0x62, 0xcb, 0xd4, 0x4b, 0x66, 0x84, 0x9b,
            0x64, 0x24, 0x4f, 0xfc, 0xe5, 0xec, 0xba, 0xaf, 0x33, 0xbd, 0x75, 0x1a, 0x1a, 0xc7,
            0x28, 0xd4, 0x5e, 0x6c, 0x61, 0x29, 0x6c, 0xdc, 0x3c, 0x01, 0x23, 0x35, 0x61, 0xf4,
            0x1d, 0xb6, 0x6c, 0xce, 0x31, 0x4a, 0xdb, 0x31, 0x0e, 0x3b, 0xe8, 0x25, 0x0c, 0x46,
            0xf0, 0x6d, 0xce, 0xea, 0x3a, 0x7f, 0xa1, 0x34, 0x80, 0x57, 0xe2, 0xf6, 0x55, 0x6a,
            0xd6, 0xb1, 0x31, 0x8a, 0x02, 0x4a, 0x83, 0x8f, 0x21, 0xaf, 0x1f, 0xde, 0x04, 0x89,
            0x77, 0xeb, 0x48, 0xf5, 0x9f, 0xfd, 0x49, 0x24, 0xca, 0x1c, 0x60, 0x90, 0x2e, 0x52,
            0xf0, 0xa0, 0x89, 0xbc, 0x76, 0x89, 0x70, 0x40, 0xe0, 0x82, 0xf9, 0x37, 0x76, 0x38,
            0x48, 0x64, 0x5e, 0x07, 0x05,
        ];
        let expected_prefix: [u8; 32] = [
            0xf3, 0xff, 0xc7, 0x70, 0x3f, 0x94, 0x00, 0xe5, 0x2a, 0x7d, 0xfb, 0x4b, 0x3d, 0x33,
            0x05, 0xd9, 0x8e, 0x99, 0x3b, 0x9f, 0x48, 0x68, 0x12, 0x73, 0xc2, 0x96, 0x50, 0xba,
            0x32, 0xfc, 0x76, 0xce,
        ];
        let sealed = xsalsa20_poly1305_seal(&key, &nonce, &msg);
        assert_eq!(&sealed[..32], &expected_prefix);
        let opened = xsalsa20_poly1305_open(&key, &nonce, &sealed).unwrap();
        assert_eq!(opened, msg);

        // Tampered tag must be rejected!
        let mut bad = sealed.clone();
        bad[0] ^= 0x01;
        assert!(xsalsa20_poly1305_open(&key, &nonce, &bad).is_err());
    }

    #[test]
    fn elligator2_curve25519_generates_invertible_uniform_representatives() {
        for _ in 0..8 {
            let (_sk, pk, repr) = elligator2_generate_keypair().unwrap();
            assert_eq!(elligator2_representative_to_public_key(&repr), pk);
        }
    }

    #[tokio::test]
    async fn live_obfs4_client_and_server_handshake_and_multi_frame_stream() {
        let mut node_id = [0u8; 20];
        let mut server_sk = [0u8; 32];
        fill_hybrid_random(&mut node_id).unwrap();
        fill_hybrid_random(&mut server_sk).unwrap();
        let server_pk = X25519PublicKey::from(&X25519StaticSecret::from(server_sk)).to_bytes();
        let cert = Obfs4ServerCert {
            node_id,
            identity_pk: server_pk,
        };
        let cert_b64 = cert.to_cert_b64();
        assert_eq!(Obfs4ServerCert::from_cert_b64(&cert_b64).unwrap(), cert);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut srv = Obfs4Stream::server_handshake(sock, node_id, server_sk, 0)
                .await
                .unwrap();
            let mut received = Vec::new();
            while received.len() < 4096 {
                let chunk = srv.read_payload().await.unwrap().unwrap();
                received.extend_from_slice(&chunk);
            }
            assert_eq!(received.len(), 4096);
            srv.write_payload(&received).await.unwrap();
        });

        let cli_sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut cli = Obfs4Stream::client_handshake(cli_sock, &cert_b64, 0)
            .await
            .unwrap();
        let test_payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        cli.write_payload(&test_payload).await.unwrap();

        let mut echoed = Vec::new();
        while echoed.len() < test_payload.len() {
            let chunk = cli.read_payload().await.unwrap().unwrap();
            echoed.extend_from_slice(&chunk);
        }
        assert_eq!(echoed, test_payload);
        assert!(
            cli.prng_seed.is_some(),
            "server TYPE_PRNG_SEED must be received"
        );
        srv_task.await.unwrap();
    }
}
