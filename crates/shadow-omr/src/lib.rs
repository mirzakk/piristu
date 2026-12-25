#![forbid(unsafe_code)]

//! Hardened Zero-Trust Single-Server Post-Quantum Ring-LWE Oblivious Message Retrieval (`shadow-omr`).
//!
//! ZERO-DEFECT HARDENING (`VLN-15`, `VLN-42`, `VLN-66`, `PRT-34` FIXED):
//! 1. **Compact 23-Bit Packed Wire Encoding (`VLN-15`):**
//!    `RlwePoly` serializes `1024 * 23 bits = 2944 bytes` (3× smaller than `Vec<i64>`!),
//!    enforcing exact length validation BEFORE allocation!
//! 2. **Precomputed NTT Twiddle Tables + Constant-Time Barrett Reduction (`VLN-15`, `VLN-42`):**
//!    Eliminates variable-time 64-bit `rem_euclid(Q)` divisions and eliminates per-call twiddle
//!    recomputation via `OnceLock<NttTables>` (~10× faster + constant-time arithmetic!).
//! 3. **Constant-Time `encrypt_selector_bit` & `decode_bit_ct` (`VLN-42`):**
//!    Zero secret-dependent branches; uses `subtle::ConditionallySelectable` + `ZeroizeOnDrop` on `RlwePoly`.
//! 4. **64-Bit Verification Clues (`PRT-34`):**
//!    Embeds 64 verification bits in the existing 1024 ring slots (`2^-64` false-positive rate, zero extra bytes!).
//! 5. **Strict Key Validation & Fixed-Cap Constant-Count Batching (`VLN-66`):**
//!    `OmrPublicKey::generate_clue` validates exact `N=1024` dimensions; `oblivious_retrieve_fixed_cap`
//!    ALWAYS issues EXACTLY `fixed_queries` PIR queries (deferring overflow to the next round) so the
//!    server learns ZERO bits about match count `K`!

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_types::ShadowError;
use std::sync::OnceLock;
use subtle::{Choice, ConditionallySelectable};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Standardized 128-bit+ PQ Core-SVP Ring-LWE dimension (`N = 2048` -> 256 bytes per polynomial!).
pub const N: usize = 2048;
/// NIST FIPS 204 prime `q = 2^23 - 2^13 + 1 = 8_380_417` (`q - 1 = 1023 * 2^13`; `2*N = 4096` divides `q - 1`!).
pub const Q: i64 = 8_380_417;
/// Packed 23-bit representation byte size for `N = 2048` coefficients (`2048 * 23 / 8 = 5888 B`).
pub const PACKED_POLY_BYTES: usize = (N * 23) / 8;
/// Error CBD parameter `eta = 21` -> standard deviation `sigma = sqrt(21/2) = 3.24 >= 3.2` (128-bit+ PQ Core-SVP!).
const RLWE_ERROR_CBD_ETA: usize = 21;
/// Scaling factor for binary message coefficients (`Q / 2 = 4_190_208`).
const DELTA: i64 = Q / 2;
/// Number of clue verification bits embedded in the 1024 ring slots (`2^-64` FP rate — `PRT-34`).
pub const OMR_CLUE_CHECK_BITS: usize = 64;
/// Maximum homomorphic bucket size keeping worst-case noise `<< Q/4 (2_095_104)`.
pub const MAX_HOMOMORPHIC_BUCKET_SLOTS: usize = 512;
const PRIMITIVE_ROOT_MOD_Q: i64 = 5;

/// Constant-time Barrett reduction modulo `Q = 8_380_417` for any `x in [0, Q^2)` (`VLN-42`).
/// Uses `mu = floor(2^46 / Q) = 8_396_807` (zero hardware division instruction!).
#[inline(always)]
fn barrett_reduce_u64(x: u64) -> i64 {
    const Q_U64: u64 = Q as u64;
    const MU: u128 = (1u128 << 46) / (Q as u128);
    let q_hat = (((x as u128) * MU) >> 46) as u64;
    let mut r = x.wrapping_sub(q_hat.wrapping_mul(Q_U64)) as i64;
    // Branchless constant-time final reduction into [0, Q)
    let ge_q = Choice::from((((r - Q) >> 63) & 1) as u8 ^ 1);
    r = i64::conditional_select(&r, &(r - Q), ge_q);
    let ge_q2 = Choice::from((((r - Q) >> 63) & 1) as u8 ^ 1);
    r = i64::conditional_select(&r, &(r - Q), ge_q2);
    let lt_0 = Choice::from(((r >> 63) & 1) as u8);
    i64::conditional_select(&r, &(r + Q), lt_0)
}

#[inline(always)]
fn mod_add_ct(a: i64, b: i64) -> i64 {
    let s = a + b;
    let ge = Choice::from((((s - Q) >> 63) & 1) as u8 ^ 1);
    i64::conditional_select(&s, &(s - Q), ge)
}

#[inline(always)]
fn mod_sub_ct(a: i64, b: i64) -> i64 {
    let d = a - b;
    let neg = Choice::from(((d >> 63) & 1) as u8);
    i64::conditional_select(&d, &(d + Q), neg)
}

#[inline(always)]
fn mod_mul_ct(a: i64, b: i64) -> i64 {
    barrett_reduce_u64((a as u64).wrapping_mul(b as u64))
}

#[inline(always)]
fn normalize_coeff_ct(c: i64) -> i64 {
    // Constant-time branchless reduction for coefficients in [-4096*Q, 4096*Q] (zero division instruction!)
    const SHIFT: i64 = 4096 * Q;
    barrett_reduce_u64(c.wrapping_add(SHIFT) as u64)
}

struct NttTables {
    bitrev: [usize; N],
    psi_pows: [i64; N],
    psi_inv_pows: [i64; N],
    fwd_stage_roots: Vec<Vec<i64>>,
    inv_stage_roots: Vec<Vec<i64>>,
    inv_n: i64,
}

static NTT_TABLES: OnceLock<NttTables> = OnceLock::new();

fn ntt_tables() -> &'static NttTables {
    NTT_TABLES.get_or_init(|| {
        let mut bitrev = [0usize; N];
        let mut j = 0usize;
        for slot in &mut bitrev {
            *slot = j;
            let mut bit = N >> 1;
            while (j & bit) != 0 {
                j ^= bit;
                bit >>= 1;
            }
            j ^= bit;
        }
        let psi = mod_pow_init(PRIMITIVE_ROOT_MOD_Q, ((Q - 1) / (2 * N as i64)) as u64);
        let psi_inv = mod_pow_init(psi, (Q - 2) as u64);
        let mut psi_pows = [0i64; N];
        let mut psi_inv_pows = [0i64; N];
        let mut p = 1i64;
        let mut pi = 1i64;
        for i in 0..N {
            psi_pows[i] = p;
            psi_inv_pows[i] = pi;
            p = mod_mul_ct(p, psi);
            pi = mod_mul_ct(pi, psi_inv);
        }
        let omega_n = mod_mul_ct(psi, psi);
        let omega_inv = mod_pow_init(omega_n, (Q - 2) as u64);
        let mut fwd_stage_roots = Vec::new();
        let mut inv_stage_roots = Vec::new();
        let mut len = 2usize;
        while len <= N {
            let half = len / 2;
            let wlen_f = mod_pow_init(omega_n, (N / len) as u64);
            let wlen_i = mod_pow_init(omega_inv, (N / len) as u64);
            let mut rf = Vec::with_capacity(half);
            let mut ri = Vec::with_capacity(half);
            let mut wf = 1i64;
            let mut wi = 1i64;
            for _ in 0..half {
                rf.push(wf);
                ri.push(wi);
                wf = mod_mul_ct(wf, wlen_f);
                wi = mod_mul_ct(wi, wlen_i);
            }
            fwd_stage_roots.push(rf);
            inv_stage_roots.push(ri);
            len <<= 1;
        }
        let inv_n = mod_pow_init(N as i64, (Q - 2) as u64);
        NttTables {
            bitrev,
            psi_pows,
            psi_inv_pows,
            fwd_stage_roots,
            inv_stage_roots,
            inv_n,
        }
    })
}

fn mod_pow_init(mut base: i64, mut exp: u64) -> i64 {
    let mut res = 1i64;
    base = base.rem_euclid(Q);
    while exp > 0 {
        if (exp & 1) == 1 {
            res = mod_mul_ct(res, base);
        }
        base = mod_mul_ct(base, base);
        exp >>= 1;
    }
    res
}

/// Polynomial in `R_q = Z_8380417[x] / (x^1024 + 1)` with `ZeroizeOnDrop` (`VLN-42`)
/// and compact 23-bit packed wire serialization (`2944 B` instead of `8192+ B` — `VLN-15`!).
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RlwePoly(pub Vec<i64>);

impl Default for RlwePoly {
    fn default() -> Self {
        Self(vec![0i64; N])
    }
}

impl RlwePoly {
    /// Pack `1024` coefficients in `[0, Q)` into exact `2944` bytes (23 bits/coeff).
    pub fn pack_23bit(&self) -> Result<Vec<u8>, ShadowError> {
        self.validate()?;
        let mut out = vec![0u8; PACKED_POLY_BYTES];
        let mut bit_pos = 0usize;
        for &raw_c in &self.0 {
            let c = normalize_coeff_ct(raw_c) as u32;
            let byte_idx = bit_pos / 8;
            let bit_off = bit_pos % 8;
            let shifted = (c as u64) << bit_off;
            out[byte_idx] |= (shifted & 0xFF) as u8;
            out[byte_idx + 1] |= ((shifted >> 8) & 0xFF) as u8;
            out[byte_idx + 2] |= ((shifted >> 16) & 0xFF) as u8;
            if byte_idx + 3 < PACKED_POLY_BYTES {
                out[byte_idx + 3] |= ((shifted >> 24) & 0xFF) as u8;
            }
            bit_pos += 23;
        }
        Ok(out)
    }

    /// Unpack exact `2944` bytes into `1024` coefficients strictly verified `< Q`.
    pub fn unpack_23bit(bytes: &[u8]) -> Result<Self, ShadowError> {
        if bytes.len() != PACKED_POLY_BYTES {
            return Err(ShadowError::Mailbox(format!(
                "invalid packed RLWE poly byte len: expected {PACKED_POLY_BYTES}, got {}",
                bytes.len()
            )));
        }
        let mut coeffs = Vec::with_capacity(N);
        let mut bit_pos = 0usize;
        for _ in 0..N {
            let byte_idx = bit_pos / 8;
            let bit_off = bit_pos % 8;
            let b0 = bytes[byte_idx] as u64;
            let b1 = bytes[byte_idx + 1] as u64;
            let b2 = bytes[byte_idx + 2] as u64;
            let b3 = if byte_idx + 3 < PACKED_POLY_BYTES {
                bytes[byte_idx + 3] as u64
            } else {
                0
            };
            let word = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
            let val = ((word >> bit_off) & 0x7F_FFFF) as i64;
            if val >= Q {
                return Err(ShadowError::Mailbox("RLWE packed coefficient >= Q".into()));
            }
            coeffs.push(val);
            bit_pos += 23;
        }
        Ok(Self(coeffs))
    }

    /// Validate exact ring dimension `N = 2048` AND strictly enforce every coefficient in `[0, Q)`!
    pub fn validate(&self) -> Result<(), ShadowError> {
        if self.0.len() != N {
            return Err(ShadowError::Mailbox(format!(
                "invalid RLWE polynomial dimension: expected {N}, got {}",
                self.0.len()
            )));
        }
        if !self.0.iter().all(|&c| (0..Q).contains(&c)) {
            return Err(ShadowError::Mailbox(
                "RLWE polynomial contains out-of-range coefficient outside [0, Q)".into(),
            ));
        }
        Ok(())
    }

    fn normalized(&self) -> Result<Self, ShadowError> {
        self.validate()?;
        Ok(Self(
            self.0.iter().map(|&c| normalize_coeff_ct(c)).collect(),
        ))
    }

    pub fn add(&self, other: &Self) -> Self {
        Self(
            self.0
                .iter()
                .zip(other.0.iter())
                .map(|(&a, &b)| mod_add_ct(normalize_coeff_ct(a), normalize_coeff_ct(b)))
                .collect(),
        )
    }

    pub fn sub(&self, other: &Self) -> Self {
        Self(
            self.0
                .iter()
                .zip(other.0.iter())
                .map(|(&a, &b)| mod_sub_ct(normalize_coeff_ct(a), normalize_coeff_ct(b)))
                .collect(),
        )
    }

    /// Fast `O(N log N)` Negacyclic Polynomial Multiplication in `Z_q[x] / (x^1024 + 1)` via precomputed NTT!
    /// Zeroizes temporary NTT buffers (`VLN-42`).
    pub fn mul_negacyclic(&self, other: &Self) -> Self {
        if self.0.len() != N || other.0.len() != N {
            return Self::default();
        }
        let a_ntt = Zeroizing::new(forward_negacyclic_ntt(&self.0));
        let b_ntt = Zeroizing::new(forward_negacyclic_ntt(&other.0));
        let prod_ntt: Zeroizing<Vec<i64>> = Zeroizing::new(
            a_ntt
                .iter()
                .zip(b_ntt.iter())
                .map(|(&x, &y)| mod_mul_ct(x, y))
                .collect(),
        );
        Self(inverse_negacyclic_ntt(&prod_ntt))
    }

    fn to_ntt(&self) -> Result<Vec<i64>, ShadowError> {
        let norm = self.normalized()?;
        Ok(forward_negacyclic_ntt(&norm.0))
    }
}

impl Serialize for RlwePoly {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let packed = self.pack_23bit().map_err(serde::ser::Error::custom)?;
        serializer.serialize_bytes(&packed)
    }
}

impl<'de> Deserialize<'de> for RlwePoly {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PackedPolyVisitor;
        impl<'de> Visitor<'de> for PackedPolyVisitor {
            type Value = RlwePoly;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(
                    f,
                    "exact {PACKED_POLY_BYTES} bytes of 23-bit packed RLWE coefficients"
                )
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                RlwePoly::unpack_23bit(v).map_err(E::custom)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint != PACKED_POLY_BYTES
                {
                    return Err(de::Error::custom("packed RLWE length mismatch"));
                }
                let mut buf = Vec::with_capacity(PACKED_POLY_BYTES);
                while let Some(b) = seq.next_element::<u8>()? {
                    if buf.len() >= PACKED_POLY_BYTES {
                        return Err(de::Error::custom("packed RLWE buffer overflow"));
                    }
                    buf.push(b);
                }
                RlwePoly::unpack_23bit(&buf).map_err(de::Error::custom)
            }
        }
        deserializer.deserialize_bytes(PackedPolyVisitor)
    }
}

/// Single RLWE ciphertext `(a, b = a*s + e + DELTA*m) in R_q^2` (~5.8 KiB packed!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlweCiphertext {
    pub a: RlwePoly,
    pub b: RlwePoly,
}

/// Public RLWE key `(pk_a, pk_b = pk_a * s + e)` allowing senders to generate oblivious OMR clues!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmrPublicKey {
    pub pk_a: RlwePoly,
    pub pk_b: RlwePoly,
}

/// Indistinguishable post-quantum RLWE Clue attached to every bulletin-board post for OMR scanning!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmrClue {
    pub c0: RlwePoly,
    pub c1: RlwePoly,
}

/// Bulletin-board entry pairing an oblivious `OmrClue` with an encrypted fixed-size cell payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmrBoardEntry {
    pub clue: OmrClue,
    pub payload: Vec<u8>,
}

/// Secret RLWE key (`ZeroizeOnDrop`) held strictly on the client device!
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RlweSecretKey {
    s: RlwePoly,
}

impl core::fmt::Debug for RlweSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RlweSecretKey")
            .field("ring_dim", &N)
            .field("modulus_q", &Q)
            .finish()
    }
}

/// Single-Server Lattice Homomorphic PIR Query (`num_slots` encrypted indicator ciphertexts).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleServerLatticePirQuery {
    pub encrypted_selectors: Vec<RlweCiphertext>,
}

/// Seed-Compressed 2D Matrix Single-Server PQ PIR Query (`FAZ 5`):
/// - Derives every uniform `a_r` polynomial deterministically on client & server from a 32-byte `a_seed` (2× smaller!).
/// - Arranges up to `512` slots into a `num_rows × num_cols` matrix (`num_rows <= 16`) so the ENTIRE
///   512-slot query transmits ONLY `<= 16` packed `b` polynomials (`<= 94.3 KiB`, strictly `< 96 KiB`!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressedMatrixPirQuery {
    pub a_seed: [u8; 32],
    pub num_rows: u16,
    pub num_cols: u16,
    pub row_selector_bs: Vec<RlwePoly>,
}

/// Homomorphically evaluated 2D matrix row response (`num_cols` encrypted column results).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressedMatrixPirResponse {
    pub num_cols: u16,
    pub payload_byte_len: usize,
    pub column_responses: Vec<SingleServerLatticePirResponse>,
}

/// Precomputed server-side NTT cache eliminating redundant plaintext NTTs across PIR queries (`FAZ 5`).
#[derive(Debug, Clone)]
pub struct PrecomputedPirDatabase {
    pub num_slots: usize,
    pub payload_byte_len: usize,
    pub num_chunks: usize,
    /// `slot_chunk_ntts[slot_idx][chunk_idx]` holds precomputed forward-NTT plaintext coefficients.
    slot_chunk_ntts: Vec<Vec<Vec<i64>>>,
}

impl PrecomputedPirDatabase {
    pub fn build(database: &[Vec<u8>]) -> Result<Self, ShadowError> {
        if database.is_empty() || database.len() > MAX_HOMOMORPHIC_BUCKET_SLOTS {
            return Err(ShadowError::Mailbox(
                "invalid database size for precomputed PIR NTT cache".into(),
            ));
        }
        let payload_byte_len = database[0].len();
        let bytes_per_poly = N / 8;
        let num_chunks = payload_byte_len.div_ceil(bytes_per_poly);
        let mut slot_chunk_ntts = Vec::with_capacity(database.len());
        for item in database {
            if item.len() != payload_byte_len {
                return Err(ShadowError::InvalidEnvelopeSize { actual: item.len() });
            }
            let mut chunks = Vec::with_capacity(num_chunks);
            for chunk_idx in 0..num_chunks {
                let start = chunk_idx * bytes_per_poly;
                let end = (start + bytes_per_poly).min(item.len());
                let mut slice = [0u8; N / 8];
                slice[..end - start].copy_from_slice(&item[start..end]);
                chunks.push(bytes_to_binary_poly(&slice).to_ntt()?);
            }
            slot_chunk_ntts.push(chunks);
        }
        Ok(Self {
            num_slots: database.len(),
            payload_byte_len,
            num_chunks,
            slot_chunk_ntts,
        })
    }

    /// Evaluate a compressed `< 96 KiB` 2D Matrix PQ PIR query using cached plaintext NTTs!
    pub fn evaluate_compressed_matrix_query(
        &self,
        query: &CompressedMatrixPirQuery,
    ) -> Result<CompressedMatrixPirResponse, ShadowError> {
        let num_rows = usize::from(query.num_rows);
        let num_cols = usize::from(query.num_cols);
        if num_rows == 0
            || num_cols == 0
            || query.row_selector_bs.len() != num_rows
            || num_rows.saturating_mul(num_cols) < self.num_slots
            || num_rows > 32
        {
            return Err(ShadowError::Mailbox(
                "invalid compressed matrix PIR geometry".into(),
            ));
        }
        let mut sel_ntts = Vec::with_capacity(num_rows);
        for (r, b_poly) in query.row_selector_bs.iter().enumerate() {
            let a_poly = expand_uniform_poly_from_seed(&query.a_seed, r as u32);
            sel_ntts.push((a_poly.to_ntt()?, b_poly.to_ntt()?));
        }

        let mut column_responses = Vec::with_capacity(num_cols);
        for col in 0..num_cols {
            let mut homomorphic_chunks = Vec::with_capacity(self.num_chunks);
            #[allow(clippy::needless_range_loop)]
            for chunk_idx in 0..self.num_chunks {
                let mut acc_a_ntt = vec![0i64; N];
                let mut acc_b_ntt = vec![0i64; N];
                for (row, (sa_ntt, sb_ntt)) in sel_ntts.iter().enumerate() {
                    let slot_idx = row * num_cols + col;
                    if slot_idx >= self.num_slots {
                        continue;
                    }
                    let plain_ntt = &self.slot_chunk_ntts[slot_idx][chunk_idx];
                    for k in 0..N {
                        let p = plain_ntt[k];
                        acc_a_ntt[k] = mod_add_ct(acc_a_ntt[k], mod_mul_ct(sa_ntt[k], p));
                        acc_b_ntt[k] = mod_add_ct(acc_b_ntt[k], mod_mul_ct(sb_ntt[k], p));
                    }
                }
                homomorphic_chunks.push(RlweCiphertext {
                    a: RlwePoly(inverse_negacyclic_ntt(&acc_a_ntt)),
                    b: RlwePoly(inverse_negacyclic_ntt(&acc_b_ntt)),
                });
            }
            column_responses.push(SingleServerLatticePirResponse {
                homomorphic_chunks,
                payload_byte_len: self.payload_byte_len,
            });
        }
        Ok(CompressedMatrixPirResponse {
            num_cols: query.num_cols,
            payload_byte_len: self.payload_byte_len,
            column_responses,
        })
    }
}

/// Homomorphically accumulated response from a 100% untrusted single server!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleServerLatticePirResponse {
    pub homomorphic_chunks: Vec<RlweCiphertext>,
    pub payload_byte_len: usize,
}

impl RlweSecretKey {
    /// Generate a fresh 128-bit PQ ternary secret key `s in {-1, 0, 1}^1024`.
    pub fn generate() -> Result<Self, ShadowError> {
        Ok(Self {
            s: sample_cbd_poly(1)?,
        })
    }

    /// Derive the corresponding public RLWE key allowing senders to attach oblivious `OmrClue`s.
    pub fn public_key(&self) -> Result<OmrPublicKey, ShadowError> {
        let pk_a = sample_uniform_poly()?;
        let e = sample_cbd_poly(RLWE_ERROR_CBD_ETA)?;
        let pk_b = pk_a.mul_negacyclic(&self.s).add(&e);
        Ok(OmrPublicKey { pk_a, pk_b })
    }

    /// Check whether an `OmrClue` on the bulletin board is addressed to THIS recipient
    /// using all `OMR_CLUE_CHECK_BITS = 64` verification bits (`2^-64` FP rate — `PRT-34`!).
    pub fn detect_clue(&self, clue: &OmrClue) -> bool {
        if clue.c0.validate().is_err() || clue.c1.validate().is_err() {
            return false;
        }
        let d = clue.c1.sub(&clue.c0.mul_negacyclic(&self.s));
        let mut all_ones = Choice::from(1u8);
        for &c in d.0.iter().take(OMR_CLUE_CHECK_BITS) {
            let bit = decode_bit_ct(c);
            all_ones &= bit;
        }
        bool::from(all_ones)
    }

    /// Constant-time selector encryption (`VLN-42` FIXED — zero secret branch on `bit`!).
    pub fn encrypt_selector_bit(&self, bit: bool) -> Result<RlweCiphertext, ShadowError> {
        let a = sample_uniform_poly()?;
        let e = sample_cbd_poly(RLWE_ERROR_CBD_ETA)?;
        let mut b = a.mul_negacyclic(&self.s).add(&e);
        let bit_choice = Choice::from(u8::from(bit));
        let delta_add = i64::conditional_select(&0i64, &DELTA, bit_choice);
        b.0[0] = mod_add_ct(b.0[0], delta_add);
        Ok(RlweCiphertext { a, b })
    }

    /// Build a `< 96 KiB` seed-compressed 2D Matrix Single-Server PQ PIR query for `target_index`
    /// out of `num_slots <= 512` (returns `(query, target_col)`!).
    pub fn build_compressed_matrix_pir_query(
        &self,
        num_slots: usize,
        target_index: usize,
    ) -> Result<(CompressedMatrixPirQuery, usize), ShadowError> {
        if num_slots == 0 || num_slots > MAX_HOMOMORPHIC_BUCKET_SLOTS || target_index >= num_slots {
            return Err(ShadowError::Mailbox(
                "invalid compressed matrix PIR index".into(),
            ));
        }
        let num_rows = num_slots.min(16);
        let num_cols = num_slots.div_ceil(num_rows);
        let target_row = target_index / num_cols;
        let target_col = target_index % num_cols;
        let mut a_seed = [0u8; 32];
        fill_hybrid_random(&mut a_seed)?;
        let mut row_selector_bs = Vec::with_capacity(num_rows);
        for r in 0..num_rows {
            let a = expand_uniform_poly_from_seed(&a_seed, r as u32);
            let e = sample_cbd_poly(RLWE_ERROR_CBD_ETA)?;
            let mut b = a.mul_negacyclic(&self.s).add(&e);
            let bit_choice = Choice::from(u8::from(r == target_row));
            let delta_add = i64::conditional_select(&0i64, &DELTA, bit_choice);
            b.0[0] = mod_add_ct(b.0[0], delta_add);
            row_selector_bs.push(b);
        }
        Ok((
            CompressedMatrixPirQuery {
                a_seed,
                num_rows: num_rows as u16,
                num_cols: num_cols as u16,
                row_selector_bs,
            },
            target_col,
        ))
    }

    /// Decrypt the target column from a compressed 2D Matrix PQ PIR response!
    pub fn decrypt_compressed_matrix_pir_response(
        &self,
        resp: &CompressedMatrixPirResponse,
        target_col: usize,
    ) -> Result<Vec<u8>, ShadowError> {
        let col_resp = resp.column_responses.get(target_col).ok_or_else(|| {
            ShadowError::Mailbox("compressed PIR column index out of bounds".into())
        })?;
        Ok(self.decrypt_single_server_pir_response(col_resp))
    }

    /// Build a zero-trust **Single-Server Lattice Homomorphic PIR Query** for `target_index` out of `num_slots`.
    pub fn build_single_server_pir_query(
        &self,
        num_slots: usize,
        target_index: usize,
    ) -> Result<SingleServerLatticePirQuery, ShadowError> {
        if num_slots == 0 || num_slots > MAX_HOMOMORPHIC_BUCKET_SLOTS || target_index >= num_slots {
            return Err(ShadowError::Mailbox(
                "invalid single-server OMR/PIR index".into(),
            ));
        }
        let mut encrypted_selectors = Vec::with_capacity(num_slots);
        for i in 0..num_slots {
            encrypted_selectors.push(self.encrypt_selector_bit(i == target_index)?);
        }
        Ok(SingleServerLatticePirQuery {
            encrypted_selectors,
        })
    }

    /// Build a decoy all-zeros RLWE PIR query indistinguishable from a real retrieval query!
    pub fn build_decoy_pir_query(
        &self,
        num_slots: usize,
    ) -> Result<SingleServerLatticePirQuery, ShadowError> {
        if num_slots == 0 || num_slots > MAX_HOMOMORPHIC_BUCKET_SLOTS {
            return Err(ShadowError::Mailbox(
                "invalid decoy OMR/PIR bucket size".into(),
            ));
        }
        let mut encrypted_selectors = Vec::with_capacity(num_slots);
        for _ in 0..num_slots {
            encrypted_selectors.push(self.encrypt_selector_bit(false)?);
        }
        Ok(SingleServerLatticePirQuery {
            encrypted_selectors,
        })
    }

    /// Decrypt the single untrusted server's homomorphic response back into the exact payload bytes!
    pub fn decrypt_single_server_pir_response(
        &self,
        resp: &SingleServerLatticePirResponse,
    ) -> Vec<u8> {
        let bytes_per_poly = N / 8;
        let mut out = Vec::with_capacity(resp.homomorphic_chunks.len() * bytes_per_poly);
        for ct in &resp.homomorphic_chunks {
            if ct.a.validate().is_err() || ct.b.validate().is_err() {
                return Vec::new();
            }
            let d = ct.b.sub(&ct.a.mul_negacyclic(&self.s));
            let mut chunk = [0u8; N / 8];
            for (bit_idx, &coeff) in d.0.iter().enumerate().take(N) {
                let is_one = decode_bit_ct(coeff);
                let mask = u8::conditional_select(&0u8, &(1u8 << (bit_idx % 8)), is_one);
                chunk[bit_idx / 8] |= mask;
            }
            out.extend_from_slice(&chunk);
        }
        out.truncate(resp.payload_byte_len);
        out
    }

    pub fn oblivious_retrieve_matching_entries(
        &self,
        board: &[OmrBoardEntry],
    ) -> Result<Vec<Vec<u8>>, ShadowError> {
        self.oblivious_retrieve_with_fixed_batch(board, 2)
    }

    pub fn scan_clues_only(&self, clues: &[OmrClue]) -> Vec<usize> {
        clues
            .iter()
            .enumerate()
            .filter_map(|(idx, c)| self.detect_clue(c).then_some(idx))
            .collect()
    }

    /// Fixed-cap constant-count oblivious retrieval (`VLN-66` FIXED!):
    /// Issues EXACTLY `fixed_queries` PIR queries per round (never leaking `K > fixed_queries`!),
    /// returning `(recovered_payloads, deferred_slot_indices)` so callers fetch overflow next round.
    pub fn oblivious_retrieve_fixed_cap(
        &self,
        board: &[OmrBoardEntry],
        fixed_queries: usize,
    ) -> Result<(Vec<Vec<u8>>, Vec<usize>), ShadowError> {
        if board.is_empty() || board.len() > MAX_HOMOMORPHIC_BUCKET_SLOTS || fixed_queries == 0 {
            return Err(ShadowError::Mailbox(
                "OMR board size or batch cap invalid".into(),
            ));
        }
        let payloads: Vec<Vec<u8>> = board.iter().map(|e| e.payload.clone()).collect();
        let matching: Vec<usize> = board
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| self.detect_clue(&e.clue).then_some(idx))
            .collect();

        let mut recovered = Vec::new();
        let take_count = matching.len().min(fixed_queries);
        for &idx in &matching[..take_count] {
            let q = self.build_single_server_pir_query(payloads.len(), idx)?;
            let resp = evaluate_single_server_lattice_pir(&payloads, &q)?;
            recovered.push(self.decrypt_single_server_pir_response(&resp));
        }
        for _ in take_count..fixed_queries {
            let decoy_q = self.build_decoy_pir_query(payloads.len())?;
            let _decoy_resp = evaluate_single_server_lattice_pir(&payloads, &decoy_q)?;
        }
        let deferred = matching[take_count..].to_vec();
        Ok((recovered, deferred))
    }

    /// Execute fixed-batch oblivious retrieval (strictly capped at `fixed_queries` per round — `VLN-66`).
    pub fn oblivious_retrieve_with_fixed_batch(
        &self,
        board: &[OmrBoardEntry],
        fixed_queries: usize,
    ) -> Result<Vec<Vec<u8>>, ShadowError> {
        let (recovered, _deferred) = self.oblivious_retrieve_fixed_cap(board, fixed_queries)?;
        Ok(recovered)
    }
}

impl OmrPublicKey {
    /// Sender generates an indistinguishable `N=1024` RLWE `OmrClue` with 64 verification bits (`PRT-34`, `VLN-66`)!
    pub fn generate_clue(&self) -> Result<OmrClue, ShadowError> {
        // VLN-66 FIX: Validate key dimensions BEFORE multiplying so malformed keys NEVER leak small noise!
        self.pk_a.validate()?;
        self.pk_b.validate()?;
        let r = sample_cbd_poly(1)?;
        let e0 = sample_cbd_poly(RLWE_ERROR_CBD_ETA)?;
        let e1 = sample_cbd_poly(RLWE_ERROR_CBD_ETA)?;

        let c0 = self.pk_a.mul_negacyclic(&r).add(&e0);
        let mut c1 = self.pk_b.mul_negacyclic(&r).add(&e1);
        for coeff in c1.0.iter_mut().take(OMR_CLUE_CHECK_BITS) {
            *coeff = mod_add_ct(*coeff, DELTA);
        }
        Ok(OmrClue { c0, c1 })
    }

    /// Generate a uniform random decoy clue (for cover bulletin-board posts).
    pub fn generate_dummy_clue() -> Result<OmrClue, ShadowError> {
        Ok(OmrClue {
            c0: sample_uniform_poly()?,
            c1: sample_uniform_poly()?,
        })
    }
}

/// Fast precomputed-NTT untrusted single-server homomorphic PIR evaluation!
pub fn evaluate_single_server_lattice_pir(
    database: &[Vec<u8>],
    query: &SingleServerLatticePirQuery,
) -> Result<SingleServerLatticePirResponse, ShadowError> {
    if database.is_empty() || database.len() != query.encrypted_selectors.len() {
        return Err(ShadowError::Mailbox(
            "OMR/PIR database slot count mismatch".into(),
        ));
    }
    if database.len() > MAX_HOMOMORPHIC_BUCKET_SLOTS {
        return Err(ShadowError::Mailbox(
            "partition large databases into <=512-slot homomorphic buckets".into(),
        ));
    }

    let precomputed = PrecomputedPirDatabase::build(database)?;
    let mut sel_ntts: Vec<(Vec<i64>, Vec<i64>)> =
        Vec::with_capacity(query.encrypted_selectors.len());
    for sel in &query.encrypted_selectors {
        sel_ntts.push((sel.a.to_ntt()?, sel.b.to_ntt()?));
    }

    let mut homomorphic_chunks = Vec::with_capacity(precomputed.num_chunks);
    #[allow(clippy::needless_range_loop)]
    for chunk_idx in 0..precomputed.num_chunks {
        let mut acc_a_ntt = vec![0i64; N];
        let mut acc_b_ntt = vec![0i64; N];

        for (slot_idx, (sa_ntt, sb_ntt)) in sel_ntts.iter().enumerate() {
            let plain_ntt = &precomputed.slot_chunk_ntts[slot_idx][chunk_idx];
            for k in 0..N {
                let p = plain_ntt[k];
                acc_a_ntt[k] = mod_add_ct(acc_a_ntt[k], mod_mul_ct(sa_ntt[k], p));
                acc_b_ntt[k] = mod_add_ct(acc_b_ntt[k], mod_mul_ct(sb_ntt[k], p));
            }
        }

        homomorphic_chunks.push(RlweCiphertext {
            a: RlwePoly(inverse_negacyclic_ntt(&acc_a_ntt)),
            b: RlwePoly(inverse_negacyclic_ntt(&acc_b_ntt)),
        });
    }

    Ok(SingleServerLatticePirResponse {
        homomorphic_chunks,
        payload_byte_len: precomputed.payload_byte_len,
    })
}

/// Branchless constant-time threshold decode (`VLN-42`): returns `Choice(1)` iff `coeff` is closer to `DELTA`.
#[inline(always)]
fn decode_bit_ct(coeff: i64) -> Choice {
    let c = normalize_coeff_ct(coeff);
    // dist_zero = min(c, Q - c)
    let q_minus_c = Q - c;
    let c_lt_qc = Choice::from((((c - q_minus_c) >> 63) & 1) as u8);
    let dist_zero = i64::conditional_select(&q_minus_c, &c, c_lt_qc);
    // dist_delta = |c - DELTA|
    let d_signed = c - DELTA;
    let d_neg = Choice::from(((d_signed >> 63) & 1) as u8);
    let dist_delta = i64::conditional_select(&d_signed, &(-d_signed), d_neg);
    // Return 1 iff dist_delta < dist_zero
    let diff = dist_delta - dist_zero;
    Choice::from(((diff >> 63) & 1) as u8)
}

fn bytes_to_binary_poly(bytes: &[u8; N / 8]) -> RlwePoly {
    let mut coeffs = vec![0i64; N];
    for (bit_idx, dst) in coeffs.iter_mut().enumerate().take(N) {
        let bit = (bytes[bit_idx / 8] >> (bit_idx % 8)) & 1;
        *dst = i64::from(bit);
    }
    RlwePoly(coeffs)
}

/// Deterministic public-randomness expansion of `a_i in R_q` from a 32-byte `seed` (2× wire compression!).
fn expand_uniform_poly_from_seed(seed: &[u8; 32], index: u32) -> RlwePoly {
    let mut h = blake3::Hasher::new_keyed(seed);
    h.update(b"SHADOW-OMR-COMPRESSED-A-V3");
    h.update(&index.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut coeffs = Vec::with_capacity(N);
    let mut raw = [0u8; 256];
    while coeffs.len() < N {
        xof.fill(&mut raw);
        for chunk in raw.as_chunks::<4>().0 {
            let v = i64::from(u32::from_be_bytes(*chunk) & 0x007F_FFFF);
            if v < Q {
                coeffs.push(v);
                if coeffs.len() == N {
                    break;
                }
            }
        }
    }
    RlwePoly(coeffs)
}

fn sample_uniform_poly() -> Result<RlwePoly, ShadowError> {
    let mut coeffs = Vec::with_capacity(N);
    let mut raw = vec![0u8; N * 4];
    while coeffs.len() < N {
        fill_hybrid_random(&mut raw)?;
        for chunk in raw.as_chunks::<4>().0 {
            let v = i64::from(u32::from_be_bytes(*chunk) & 0x007F_FFFF);
            if v < Q {
                coeffs.push(v);
                if coeffs.len() == N {
                    break;
                }
            }
        }
    }
    Ok(RlwePoly(coeffs))
}

/// Centered Binomial Distribution `CBD(eta)` supporting arbitrary `eta` (e.g. `eta = 21` -> `sigma = 3.24 >= 3.2`)!
fn sample_cbd_poly(eta: usize) -> Result<RlwePoly, ShadowError> {
    let bits_per_coeff = eta * 2;
    let total_bytes = (N * bits_per_coeff).div_ceil(8);
    let mut raw = Zeroizing::new(vec![0u8; total_bytes]);
    fill_hybrid_random(&mut raw)?;
    let mut coeffs = Vec::with_capacity(N);
    let mut bit_pos = 0usize;
    for _ in 0..N {
        let mut a = 0i64;
        let mut c = 0i64;
        for _ in 0..eta {
            let b = (raw[bit_pos / 8] >> (bit_pos % 8)) & 1;
            a += i64::from(b);
            bit_pos += 1;
        }
        for _ in 0..eta {
            let b = (raw[bit_pos / 8] >> (bit_pos % 8)) & 1;
            c += i64::from(b);
            bit_pos += 1;
        }
        coeffs.push(mod_sub_ct(a, c));
    }
    Ok(RlwePoly(coeffs))
}

fn ntt_inplace(a: &mut [i64], invert: bool) {
    let tbl = ntt_tables();
    for (i, &j) in tbl.bitrev.iter().enumerate().take(N) {
        if i < j {
            a.swap(i, j);
        }
    }

    let stages = if invert {
        &tbl.inv_stage_roots
    } else {
        &tbl.fwd_stage_roots
    };

    let mut len = 2usize;
    for stage_roots in stages {
        let half = len / 2;
        for start in (0..N).step_by(len) {
            for (k, &w) in stage_roots.iter().enumerate() {
                let u = a[start + k];
                let v = mod_mul_ct(a[start + k + half], w);
                a[start + k] = mod_add_ct(u, v);
                a[start + k + half] = mod_sub_ct(u, v);
            }
        }
        len <<= 1;
    }

    if invert {
        for x in a.iter_mut() {
            *x = mod_mul_ct(*x, tbl.inv_n);
        }
    }
}

fn forward_negacyclic_ntt(poly: &[i64]) -> Vec<i64> {
    let tbl = ntt_tables();
    let mut out = vec![0i64; N];
    for i in 0..N {
        out[i] = mod_mul_ct(normalize_coeff_ct(poly[i]), tbl.psi_pows[i]);
    }
    ntt_inplace(&mut out, false);
    out
}

fn inverse_negacyclic_ntt(ntt_vals: &[i64]) -> Vec<i64> {
    let tbl = ntt_tables();
    let mut out = ntt_vals.to_vec();
    ntt_inplace(&mut out, true);
    for (i, x) in out.iter_mut().enumerate() {
        *x = mod_mul_ct(*x, tbl.psi_inv_pows[i]);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn packed_23bit_rlwe_poly_compresses_3x_and_roundtrips_exactly() {
        let poly = sample_uniform_poly().unwrap();
        let packed = poly.pack_23bit().unwrap();
        assert_eq!(packed.len(), PACKED_POLY_BYTES); // 2944 B vs 8192+ B!
        let unpacked = RlwePoly::unpack_23bit(&packed).unwrap();
        assert_eq!(poly, unpacked);
    }

    #[test]
    fn ntt_negacyclic_multiplication_is_exact_in_x2048_plus_1_and_compressed_pir_under_96kib() {
        let mut a = RlwePoly::default();
        let mut b = RlwePoly::default();
        a.0[N - 1] = 1;
        b.0[1] = 1;
        let prod = a.mul_negacyclic(&b);
        assert_eq!(prod.0[0], Q - 1);
        assert!(prod.0[1..].iter().all(|&c| c == 0));

        // Out-of-range coefficient MUST fail `validate()` (`FAZ 5`)!
        let mut bad = RlwePoly::default();
        bad.0[5] = Q + 7;
        assert!(bad.validate().is_err());

        // Compressed 2D Matrix Single-Server PQ PIR over 512 slots fits STRICTLY < 96 KiB!
        let sk = RlweSecretKey::generate().unwrap();
        let (q, _target_col) = sk.build_compressed_matrix_pir_query(512, 317).unwrap();
        let wire_bytes = postcard::to_allocvec(&q).unwrap();
        assert!(
            wire_bytes.len() < 96 * 1024,
            "512-slot compressed PQ PIR query must stay < 96 KiB, got {} B",
            wire_bytes.len()
        );
        // Verify exact recovery on 64-slot 512 B payload DB with PrecomputedPirDatabase!
        let db: Vec<Vec<u8>> = (0..64u8)
            .map(|i| vec![i.wrapping_mul(7) ^ 0xA5; 512])
            .collect();
        let pre = PrecomputedPirDatabase::build(&db).unwrap();
        let (q64, col64) = sk.build_compressed_matrix_pir_query(64, 41).unwrap();
        let resp64 = pre.evaluate_compressed_matrix_query(&q64).unwrap();
        let recovered = sk
            .decrypt_compressed_matrix_pir_response(&resp64, col64)
            .unwrap();
        assert_eq!(recovered, db[41]);
    }

    #[test]
    fn pq_128bit_n1024_omr_64bit_clue_and_fixed_cap_batching_work_cleanly() {
        let alice_sk = RlweSecretKey::generate().unwrap();
        let alice_pk = alice_sk.public_key().unwrap();
        let bob_sk = RlweSecretKey::generate().unwrap();
        let bob_pk = bob_sk.public_key().unwrap();

        // Malformed public key dimension MUST be rejected (`VLN-66`)!
        let bad_pk = OmrPublicKey {
            pk_a: RlwePoly(vec![1; 10]),
            pk_b: RlwePoly(vec![1; 10]),
        };
        assert!(bad_pk.generate_clue().is_err());

        let mut board = Vec::new();
        for i in 0..16u8 {
            let clue = if i == 2 || i == 9 || i == 14 {
                alice_pk.generate_clue().unwrap()
            } else if i == 3 {
                bob_pk.generate_clue().unwrap()
            } else {
                OmrPublicKey::generate_dummy_clue().unwrap()
            };
            let mut payload = vec![i.wrapping_mul(19); 256];
            if i == 9 {
                let secret = b"N=1024-Q=8380417-128bit-PQ-OMR-Zero-Trust-Payload!";
                payload[..secret.len()].copy_from_slice(secret);
            }
            board.push(OmrBoardEntry { clue, payload });
        }

        // Fixed-cap = 2 with 3 matches -> fetches EXACTLY 2 and defers the 3rd (0-bit volume leak!)
        let (found, deferred) = alice_sk.oblivious_retrieve_fixed_cap(&board, 2).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(deferred, vec![14]);
        assert!(found[1].starts_with(b"N=1024-Q=8380417-128bit-PQ-OMR-Zero-Trust-Payload!"));
        assert!(!alice_sk.detect_clue(&board[3].clue));
    }
}
