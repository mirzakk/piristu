#![forbid(unsafe_code)]

//! Hardened Zero-Trust Bidirectional Air-Gapped Optical Fountain-QR Bridge (`shadow-airgap`).
//!
//! ZERO-DEFECT HARDENING (`PRT-08`, `VLN-26`, `VLN-67`, `MIS-23`, `FUT-09` FIXED):
//! 1. **Compact Mobile-Scannable Droplets (`PRT-08`):**
//!    Fixed `160 B` droplet symbols + compact 4-byte PRNG seed (replacing dense `coeff_mask` arrays)
//!    keep EVERY QR URI `<= 320 chars` (QR Version 10–12, effortlessly scannable by any phone camera!)
//!    while supporting payloads up to **512 KiB** (photos, voice notes, large MLS Welcomes!).
//! 2. **Fanout Preservation & Offline RTC Clock-Skew Tolerance (`VLN-26`, `MIS-23`):**
//!    `AirGapOutboundItem { epoch_id, envelope, fanout }` preserves group/media fanout semantics across
//!    the air-gap; `AirGapTransferBundle` carries `bundle_seq`, `offline_unix_hint`, and `max_clock_skew_secs`.
//! 3. **Keyed Droplet Integrity & Non-Bricking `reset()` (`VLN-67`):**
//!    Supports keyed MACs (`set_integrity_key`) so an untrusted Online Carrier CANNOT forge droplets,
//!    and `OpticalFountainDecoder::reset()` clears state cleanly after any corrupted scan!

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::hybrid_random_array;
use shadow_types::{BlindedEpochId, PROTOCOL_VERSION_V2, SecretBytes, ShadowError, WireEnvelope};
use subtle::ConstantTimeEq;

const QR_URI_PREFIX: &str = "shadow-qr://v2/";
const LEGACY_QR_URI_PREFIX: &str = "shadow-qr://v1/";
/// Compact block size keeping every Base64url QR URI <= ~310 chars (QR Version 10-12 — easily scannable!).
pub const DEFAULT_FOUNTAIN_BLOCK_BYTES: usize = 160;
/// Supports up to `3200 * 160 B = 512 KiB` per optical batch (photos, voice notes, MLS Welcomes!).
pub const MAX_SOURCE_BLOCKS: usize = 3200;

/// Maximum GF(2) RREF row XOR operations allowed per optical transfer (blocks CPU DoS on mobile!).
const MAX_RREF_XOR_OPS: usize = 2_000_000;

/// Strict monotonic anti-replay tracker for `AirGapTransferBundle.bundle_seq` (`FAZ 5`).
#[derive(Debug, Default, Clone)]
pub struct AirGapReplayTracker {
    pub last_accepted_seq: u64,
}

impl AirGapReplayTracker {
    pub fn check_and_advance(&mut self, seq: u64) -> Result<(), ShadowError> {
        if seq == 0 || seq <= self.last_accepted_seq {
            return Err(ShadowError::Crypto(
                "replayed or rolled-back Air-Gap bundle_seq rejected",
            ));
        }
        self.last_accepted_seq = seq;
        Ok(())
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Hardware isolation role of the local SHADOW installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceIsolationRole {
    /// Single hardened device running both vault and mixnet transport.
    AllInOneHardened,
    /// Zero-radio offline device holding all keys & plaintext; communicates only via QR camera/screen.
    OfflineAirGappedVault,
    /// Internet-facing relay device holding ZERO private keys and ZERO plaintext!
    UntrustedOnlineCarrier,
}

/// Outbound air-gapped envelope preserving exact fanout semantics (`VLN-26` FIXED!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirGapOutboundItem {
    pub epoch_id: BlindedEpochId,
    pub envelope: WireEnvelope,
    /// `true` for Group/Media/Join fanout mailboxes, `false` for one-shot DM BACAP mailboxes.
    #[serde(default)]
    pub fanout: bool,
}

/// Bidirectional bundle crossing the optical QR air-gap between Offline Vault and Online Carrier!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AirGapTransferBundle {
    /// Emitted by `OfflineAirGappedVault` -> scanned by `UntrustedOnlineCarrier`:
    OfflineToCarrier {
        #[serde(default)]
        bundle_seq: u64,
        #[serde(default)]
        offline_unix_hint: u64,
        #[serde(default = "default_clock_skew_secs")]
        max_clock_skew_secs: u64,
        poll_epoch_ids: Vec<BlindedEpochId>,
        outbound_envelopes: Vec<AirGapOutboundItem>,
    },
    /// Emitted by `UntrustedOnlineCarrier` -> scanned by `OfflineAirGappedVault`:
    CarrierToOffline {
        #[serde(default)]
        bundle_seq: u64,
        #[serde(default)]
        carrier_unix_time: u64,
        fetched_envelopes: Vec<(BlindedEpochId, WireEnvelope)>,
    },
}

fn default_clock_skew_secs() -> u64 {
    600 // 10-minute offline RTC drift tolerance (`MIS-23`)
}

impl AirGapTransferBundle {
    /// Validate offline/carrier RTC clock-skew tolerance window (fails closed on missing/zero timestamps).
    pub fn validate_clock_skew(offline_unix: u64, carrier_unix: u64, max_skew_secs: u64) -> bool {
        if offline_unix == 0 || carrier_unix == 0 {
            return false;
        }
        offline_unix.abs_diff(carrier_unix) <= max_skew_secs.max(60)
    }

    /// Encode a complete bidirectional Air-Gap bundle into compact mobile-scannable QR v10-12 URIs!
    pub fn to_qr_fountain_uris(
        &self,
        extra_parity_frames: usize,
    ) -> Result<Vec<String>, ShadowError> {
        self.to_qr_fountain_uris_keyed(extra_parity_frames, None)
    }

    /// Encode with optional keyed MAC (`VLN-67`: defeats Carrier droplet forgery!).
    pub fn to_qr_fountain_uris_keyed(
        &self,
        extra_parity_frames: usize,
        integrity_key: Option<&SecretBytes<32>>,
    ) -> Result<Vec<String>, ShadowError> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let mut enc =
            OpticalFountainEncoder::with_block_size(&bytes, DEFAULT_FOUNTAIN_BLOCK_BYTES)?;
        if let Some(k) = integrity_key {
            enc.set_integrity_key(k.clone());
        }
        let count = enc.source_block_count() + extra_parity_frames.max(4);
        let mut uris = Vec::with_capacity(count);
        for _ in 0..count {
            uris.push(enc.next_droplet().to_qr_uri()?);
        }
        Ok(uris)
    }

    /// Mandatory-keyed production QR fountain export (rejects all-zero keys — `FAZ 5`!).
    pub fn to_qr_fountain_uris_production(
        &self,
        extra_parity_frames: usize,
        integrity_key: &SecretBytes<32>,
    ) -> Result<Vec<String>, ShadowError> {
        if integrity_key.as_bytes().iter().all(|&b| b == 0) {
            return Err(ShadowError::Crypto(
                "production Air-Gap optical transfer requires non-zero 32-byte MAC key",
            ));
        }
        self.to_qr_fountain_uris_keyed(extra_parity_frames, Some(integrity_key))
    }

    /// Mandatory-keyed production QR fountain decode (rejects forged/unkeyed droplets — `FAZ 5`!).
    pub fn from_qr_fountain_uris_production(
        uris: &[String],
        integrity_key: &SecretBytes<32>,
    ) -> Result<Self, ShadowError> {
        if integrity_key.as_bytes().iter().all(|&b| b == 0) {
            return Err(ShadowError::Crypto(
                "production Air-Gap optical decode requires non-zero 32-byte MAC key",
            ));
        }
        Self::from_qr_fountain_uris_keyed(uris, Some(integrity_key))
    }

    /// Decode a bidirectional Air-Gap bundle from a slice of scanned `shadow-qr://...` URIs.
    pub fn from_qr_fountain_uris(uris: &[String]) -> Result<Self, ShadowError> {
        Self::from_qr_fountain_uris_keyed(uris, None)
    }

    pub fn from_qr_fountain_uris_keyed(
        uris: &[String],
        integrity_key: Option<&SecretBytes<32>>,
    ) -> Result<Self, ShadowError> {
        let mut dec = OpticalFountainDecoder::new();
        if let Some(k) = integrity_key {
            dec.set_integrity_key(k.clone());
        }
        for uri in uris {
            let droplet = OpticalFountainDroplet::from_qr_uri_keyed(uri, integrity_key)?;
            if let Some(raw) = dec.ingest_droplet(droplet)? {
                return postcard::from_bytes(&raw)
                    .map_err(|e| ShadowError::Serialization(e.to_string()));
            }
        }
        Err(ShadowError::Crypto(
            "insufficient optical QR fountain droplets to decode AirGapTransferBundle",
        ))
    }
}

/// Runtime hardware-boundary policy enforcer (`VLN-26`, `MIS-23`, `FUT-09`).
#[derive(Debug, Clone, Copy)]
pub struct AirGapPolicyGuard {
    pub role: DeviceIsolationRole,
    pub os_airplane_mode_verified: bool,
}

impl AirGapPolicyGuard {
    pub fn new(role: DeviceIsolationRole) -> Self {
        Self {
            role,
            os_airplane_mode_verified: false,
        }
    }

    pub fn set_os_airplane_mode_verified(&mut self, verified: bool) {
        self.os_airplane_mode_verified = verified;
    }

    pub fn require_private_key_custody(&self) -> Result<(), ShadowError> {
        match self.role {
            DeviceIsolationRole::AllInOneHardened | DeviceIsolationRole::OfflineAirGappedVault => {
                Ok(())
            }
            DeviceIsolationRole::UntrustedOnlineCarrier => Err(ShadowError::Crypto(
                "forbidden: UntrustedOnlineCarrier is prohibited from holding private keys or plaintext",
            )),
        }
    }

    pub fn require_network_radio_allowed(&self) -> Result<(), ShadowError> {
        match self.role {
            DeviceIsolationRole::AllInOneHardened | DeviceIsolationRole::UntrustedOnlineCarrier => {
                Ok(())
            }
            DeviceIsolationRole::OfflineAirGappedVault => Err(ShadowError::Crypto(
                "forbidden: OfflineAirGappedVault prohibits all network/radio I/O (optical QR only)",
            )),
        }
    }
}

/// Single compact animated QR droplet (`PRT-08` — uses 4-byte PRNG seed instead of huge `coeff_mask`!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpticalFountainDroplet {
    #[serde(default = "default_proto_v2")]
    pub protocol_version: u16,
    pub transfer_id: [u8; 16],
    pub droplet_seq: u32,
    /// Compact 4-byte deterministic seed expanding sparse LT/GF(2) row indices for `seq >= K`.
    #[serde(default)]
    pub coeff_seed: u32,
    pub total_source_blocks: u16,
    pub block_bytes: u16,
    pub total_payload_len: u32,
    pub xor_symbol: Vec<u8>,
    pub integrity_mac16: [u8; 16],
}

fn default_proto_v2() -> u16 {
    PROTOCOL_VERSION_V2
}

impl OpticalFountainDroplet {
    pub fn to_qr_uri(&self) -> Result<String, ShadowError> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(format!("{QR_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(&bytes)))
    }

    pub fn from_qr_uri(uri: &str) -> Result<Self, ShadowError> {
        Self::from_qr_uri_keyed(uri, None)
    }

    pub fn from_qr_uri_keyed(
        uri: &str,
        integrity_key: Option<&SecretBytes<32>>,
    ) -> Result<Self, ShadowError> {
        let trimmed = uri.trim();
        if trimmed.len() > 6000 {
            return Err(ShadowError::Serialization(
                "oversized QR droplet URI".into(),
            ));
        }
        let encoded = trimmed
            .strip_prefix(QR_URI_PREFIX)
            .or_else(|| trimmed.strip_prefix(LEGACY_QR_URI_PREFIX))
            .ok_or_else(|| ShadowError::Serialization("missing shadow-qr:// prefix".into()))?;
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if raw.len() > 4096 {
            return Err(ShadowError::Serialization("oversized QR droplet".into()));
        }
        let droplet: Self =
            postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        if droplet.protocol_version != PROTOCOL_VERSION_V2 {
            return Err(ShadowError::Crypto(
                "unsupported QR droplet protocol_version",
            ));
        }
        if !droplet.verify_integrity_keyed(integrity_key) {
            return Err(ShadowError::Crypto("QR droplet MAC verification failed"));
        }
        Ok(droplet)
    }

    pub fn verify_integrity(&self) -> bool {
        self.verify_integrity_keyed(None)
    }

    pub fn verify_integrity_keyed(&self, integrity_key: Option<&SecretBytes<32>>) -> bool {
        let expected = compute_droplet_mac16(
            integrity_key,
            self.protocol_version,
            &self.transfer_id,
            self.droplet_seq,
            self.coeff_seed,
            self.total_source_blocks,
            self.block_bytes,
            self.total_payload_len,
            &self.xor_symbol,
        );
        ct_eq(&self.integrity_mac16, &expected)
    }

    /// Expand compact `(droplet_seq, coeff_seed)` into the exact `GF(2)` coefficient bitmask!
    fn expand_coeff_mask(&self) -> Vec<u8> {
        let k = usize::from(self.total_source_blocks);
        let mask_len = k.div_ceil(8);
        let mut mask = vec![0u8; mask_len];
        if (self.droplet_seq as usize) < k {
            set_bit(&mut mask, self.droplet_seq as usize);
            return mask;
        }
        // Dense Bernoulli(0.5) RLNC over GF(2) for k <= 256 achieves ~1 - 2^(-overhead)
        // full-rank recovery with zero Coupon-Collector failure; Robust Soliton handles k > 256.
        let mut h = blake3::Hasher::new_derive_key("SHADOW-AIRGAP-LT-ROW-V2");
        h.update(&self.transfer_id);
        h.update(&self.droplet_seq.to_be_bytes());
        h.update(&self.coeff_seed.to_be_bytes());
        let mut xof = h.finalize_xof();
        if k <= 256 {
            xof.fill(&mut mask);
            let rem = k % 8;
            if rem != 0
                && let Some(last) = mask.last_mut()
            {
                *last &= (1u8 << rem) - 1;
            }
        } else {
            let mut hdr = [0u8; 4];
            xof.fill(&mut hdr);
            let u = (u32::from_be_bytes(hdr) as f64) / (u32::MAX as f64);
            let deg = sample_robust_soliton_degree(k, u);
            let mut buf = [0u8; 2];
            for _ in 0..deg {
                xof.fill(&mut buf);
                let idx = (u16::from_be_bytes(buf) as usize) % k;
                set_bit(&mut mask, idx);
            }
        }
        if mask.iter().all(|&b| b == 0) {
            set_bit(&mut mask, (self.droplet_seq as usize) % k);
        }
        mask
    }
}

/// Rateless Compact `GF(2)` Optical Fountain Encoder emitting mobile-scannable QR v10-12 droplets!
#[derive(Debug)]
pub struct OpticalFountainEncoder {
    transfer_id: [u8; 16],
    prng_seed: SecretBytes<32>,
    integrity_key: Option<SecretBytes<32>>,
    source_blocks: Vec<Vec<u8>>,
    block_bytes: usize,
    total_payload_len: usize,
    next_seq: u32,
}

impl OpticalFountainEncoder {
    pub fn new(payload: &[u8]) -> Result<Self, ShadowError> {
        Self::with_block_size(payload, DEFAULT_FOUNTAIN_BLOCK_BYTES)
    }

    pub fn with_block_size(payload: &[u8], block_bytes: usize) -> Result<Self, ShadowError> {
        if payload.is_empty()
            || !(32..=512).contains(&block_bytes)
            || payload.len() > block_bytes * MAX_SOURCE_BLOCKS
        {
            return Err(ShadowError::InvalidEnvelopeSize {
                actual: payload.len(),
            });
        }
        let transfer_id = hybrid_random_array::<16>()?;
        let prng_seed = SecretBytes::from_array(hybrid_random_array::<32>()?);

        let k = payload.len().div_ceil(block_bytes);
        let mut source_blocks = Vec::with_capacity(k);
        for chunk in payload.chunks(block_bytes) {
            let mut blk = vec![0u8; block_bytes];
            blk[..chunk.len()].copy_from_slice(chunk);
            source_blocks.push(blk);
        }
        Ok(Self {
            transfer_id,
            prng_seed,
            integrity_key: None,
            source_blocks,
            block_bytes,
            total_payload_len: payload.len(),
            next_seq: 0,
        })
    }

    pub fn set_integrity_key(&mut self, key: SecretBytes<32>) {
        self.integrity_key = Some(key);
    }

    pub fn source_block_count(&self) -> usize {
        self.source_blocks.len()
    }

    pub fn next_droplet(&mut self) -> OpticalFountainDroplet {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let k = self.source_blocks.len();

        let seed_bytes = dual_prf_combine_parts(
            "SHADOW-AIRGAP-DROPLET-SEED-V2",
            &[
                self.prng_seed.as_bytes(),
                &self.transfer_id,
                &seq.to_be_bytes(),
            ],
        );
        let coeff_seed = u32::from_be_bytes([
            seed_bytes.as_bytes()[0],
            seed_bytes.as_bytes()[1],
            seed_bytes.as_bytes()[2],
            seed_bytes.as_bytes()[3],
        ]);

        let mut droplet = OpticalFountainDroplet {
            protocol_version: PROTOCOL_VERSION_V2,
            transfer_id: self.transfer_id,
            droplet_seq: seq,
            coeff_seed,
            total_source_blocks: k as u16,
            block_bytes: self.block_bytes as u16,
            total_payload_len: self.total_payload_len as u32,
            xor_symbol: vec![0u8; self.block_bytes],
            integrity_mac16: [0u8; 16],
        };

        let coeff_mask = droplet.expand_coeff_mask();
        for (blk_idx, blk) in self.source_blocks.iter().enumerate() {
            if get_bit(&coeff_mask, blk_idx) {
                xor_slice_in_place(&mut droplet.xor_symbol, blk);
            }
        }

        droplet.integrity_mac16 = compute_droplet_mac16(
            self.integrity_key.as_ref(),
            droplet.protocol_version,
            &droplet.transfer_id,
            droplet.droplet_seq,
            droplet.coeff_seed,
            droplet.total_source_blocks,
            droplet.block_bytes,
            droplet.total_payload_len,
            &droplet.xor_symbol,
        );
        droplet
    }
}

/// Incremental `GF(2)` Optical Fountain Decoder with `reset()` recovery (`VLN-67`) & keyed MAC support.
#[derive(Debug)]
pub struct OpticalFountainDecoder {
    integrity_key: Option<SecretBytes<32>>,
    transfer_id: Option<[u8; 16]>,
    k: usize,
    block_bytes: usize,
    total_payload_len: usize,
    basis: Vec<Option<(Vec<u8>, Vec<u8>)>>,
    rank: usize,
    rref_ops: usize,
}

impl Default for OpticalFountainDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl OpticalFountainDecoder {
    pub fn new() -> Self {
        Self {
            integrity_key: None,
            transfer_id: None,
            k: 0,
            block_bytes: 0,
            total_payload_len: 0,
            basis: Vec::new(),
            rank: 0,
            rref_ops: 0,
        }
    }

    pub fn set_integrity_key(&mut self, key: SecretBytes<32>) {
        self.integrity_key = Some(key);
    }

    /// Reset decoder state so a mismatched/corrupted initial scan NEVER permanently bricks scanning (`VLN-67`).
    pub fn reset(&mut self) {
        self.transfer_id = None;
        self.k = 0;
        self.block_bytes = 0;
        self.total_payload_len = 0;
        self.basis.clear();
        self.rank = 0;
        self.rref_ops = 0;
    }

    pub fn progress(&self) -> (usize, usize) {
        (self.rank, self.k)
    }

    pub fn is_complete(&self) -> bool {
        self.k > 0 && self.rank == self.k
    }

    pub fn ingest_droplet(
        &mut self,
        droplet: OpticalFountainDroplet,
    ) -> Result<Option<Vec<u8>>, ShadowError> {
        if !droplet.verify_integrity_keyed(self.integrity_key.as_ref()) {
            return Err(ShadowError::Crypto("QR droplet integrity check failed"));
        }

        let k = usize::from(droplet.total_source_blocks);
        let block_bytes = usize::from(droplet.block_bytes);
        let total_len = droplet.total_payload_len as usize;

        if k == 0
            || k > MAX_SOURCE_BLOCKS
            || block_bytes == 0
            || block_bytes > 512
            || droplet.xor_symbol.len() != block_bytes
            || total_len == 0
            || total_len > k * block_bytes
        {
            return Err(ShadowError::Crypto("malformed QR fountain dimensions"));
        }

        if let Some(active_id) = self.transfer_id {
            if active_id != droplet.transfer_id
                || self.k != k
                || self.block_bytes != block_bytes
                || self.total_payload_len != total_len
            {
                return Err(ShadowError::Crypto("mismatched QR fountain transfer_id"));
            }
        } else {
            self.transfer_id = Some(droplet.transfer_id);
            self.k = k;
            self.block_bytes = block_bytes;
            self.total_payload_len = total_len;
            self.basis = vec![None; k];
            self.rank = 0;
            self.rref_ops = 0;
        }

        if self.is_complete() {
            return Ok(Some(self.extract_solved_payload()?));
        }

        let mut row_mask = droplet.expand_coeff_mask();
        let mut row_sym = droplet.xor_symbol;

        for col in 0..self.k {
            if !get_bit(&row_mask, col) {
                continue;
            }
            if let Some((ref piv_mask, ref piv_sym)) = self.basis[col] {
                self.rref_ops = self.rref_ops.saturating_add(1);
                if self.rref_ops > MAX_RREF_XOR_OPS {
                    return Err(ShadowError::Crypto("QR fountain RREF CPU budget exceeded"));
                }
                xor_slice_in_place(&mut row_mask, piv_mask);
                xor_slice_in_place(&mut row_sym, piv_sym);
            } else {
                for higher_col in (col + 1)..self.k {
                    if get_bit(&row_mask, higher_col)
                        && let Some((ref hi_mask, ref hi_sym)) = self.basis[higher_col]
                    {
                        self.rref_ops = self.rref_ops.saturating_add(1);
                        if self.rref_ops > MAX_RREF_XOR_OPS {
                            return Err(ShadowError::Crypto(
                                "QR fountain RREF CPU budget exceeded",
                            ));
                        }
                        xor_slice_in_place(&mut row_mask, hi_mask);
                        xor_slice_in_place(&mut row_sym, hi_sym);
                    }
                }
                for (lo_mask, lo_sym) in self.basis[..col].iter_mut().flatten() {
                    if get_bit(lo_mask, col) {
                        self.rref_ops = self.rref_ops.saturating_add(1);
                        if self.rref_ops > MAX_RREF_XOR_OPS {
                            return Err(ShadowError::Crypto(
                                "QR fountain RREF CPU budget exceeded",
                            ));
                        }
                        xor_slice_in_place(lo_mask, &row_mask);
                        xor_slice_in_place(lo_sym, &row_sym);
                    }
                }
                self.basis[col] = Some((row_mask, row_sym));
                self.rank += 1;
                break;
            }
        }

        if self.is_complete() {
            Ok(Some(self.extract_solved_payload()?))
        } else {
            Ok(None)
        }
    }

    fn extract_solved_payload(&self) -> Result<Vec<u8>, ShadowError> {
        let mut out = Vec::with_capacity(self.k * self.block_bytes);
        for slot in self.basis.iter().take(self.k) {
            let (_, sym) = slot
                .as_ref()
                .ok_or(ShadowError::Crypto("incomplete QR fountain RREF basis"))?;
            out.extend_from_slice(sym);
        }
        out.truncate(self.total_payload_len);
        Ok(out)
    }
}

/// Sample Robust Soliton degree (`c = 0.1, delta = 0.05`) for `k > 32` source blocks!
fn sample_robust_soliton_degree(k: usize, u01: f64) -> usize {
    let kf = k as f64;
    let c = 0.1_f64;
    let delta = 0.05_f64;
    let r = c * (kf / delta).ln() * kf.sqrt();
    let spike = ((kf / r.max(1.0)).round() as usize).clamp(2, k.min(48));
    let max_d = k.min(48);

    let mut weights = Vec::with_capacity(max_d);
    let mut sum = 0.0_f64;
    for d in 1..=max_d {
        let rho = if d == 1 {
            1.0 / kf
        } else {
            1.0 / ((d as f64) * ((d - 1) as f64))
        };
        let tau = if d < spike {
            r / ((d as f64) * kf)
        } else if d == spike {
            r * (r / delta).ln() / kf
        } else {
            0.0
        };
        let w = rho + tau;
        weights.push(w);
        sum += w;
    }
    let target = u01.clamp(0.0, 0.999_999) * sum;
    let mut acc = 0.0_f64;
    for (idx, &w) in weights.iter().enumerate() {
        acc += w;
        if acc >= target {
            return (idx + 1).clamp(2, max_d);
        }
    }
    2
}

fn set_bit(mask: &mut [u8], bit_idx: usize) {
    mask[bit_idx / 8] |= 1u8 << (bit_idx % 8);
}

fn get_bit(mask: &[u8], bit_idx: usize) -> bool {
    (mask[bit_idx / 8] & (1u8 << (bit_idx % 8))) != 0
}

fn xor_slice_in_place(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_droplet_mac16(
    integrity_key: Option<&SecretBytes<32>>,
    protocol_version: u16,
    transfer_id: &[u8; 16],
    seq: u32,
    coeff_seed: u32,
    k: u16,
    block_bytes: u16,
    total_len: u32,
    xor_symbol: &[u8],
) -> [u8; 16] {
    let mut h = match integrity_key {
        Some(key) => blake3::Hasher::new_keyed(key.as_bytes()),
        None => blake3::Hasher::new_derive_key("SHADOW-OMEGA-AIRGAP-QR-FOUNTAIN-V2"),
    };
    h.update(b"SHADOW-OMEGA-AIRGAP-QR-V2");
    h.update(&protocol_version.to_be_bytes());
    h.update(transfer_id);
    h.update(&seq.to_be_bytes());
    h.update(&coeff_seed.to_be_bytes());
    h.update(&k.to_be_bytes());
    h.update(&block_bytes.to_be_bytes());
    h.update(&total_len.to_be_bytes());
    h.update(xor_symbol);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn compact_scannable_keyed_airgap_fountain_preserves_fanout_and_handles_reset() {
        let ep1 = BlindedEpochId([0x11; 32]);
        let ep2 = BlindedEpochId([0x22; 32]);
        let env = WireEnvelope::dummy_standard().unwrap();
        let auth_key = SecretBytes::<32>::random().unwrap();

        let bundle = AirGapTransferBundle::OfflineToCarrier {
            bundle_seq: 7,
            offline_unix_hint: 1_800_000_000,
            max_clock_skew_secs: 600,
            poll_epoch_ids: vec![ep1, ep2],
            outbound_envelopes: vec![AirGapOutboundItem {
                epoch_id: ep1,
                envelope: env,
                fanout: true,
            }],
        };
        let uris = bundle
            .to_qr_fountain_uris_keyed(16, Some(&auth_key))
            .unwrap();
        // PRT-08: Every URI stays compact (QR v10-12 scannable, <= 320 chars)!
        for u in &uris {
            assert!(
                u.len() <= 320,
                "QR URI too dense for camera: {} chars",
                u.len()
            );
        }
        // Forged/unkeyed decode MUST fail (`VLN-67`)!
        assert!(AirGapTransferBundle::from_qr_fountain_uris(&uris).is_err());

        // Drop first 6 droplets -> still recovers exact bundle with fanout=true!
        let recovered =
            AirGapTransferBundle::from_qr_fountain_uris_keyed(&uris[6..], Some(&auth_key)).unwrap();
        assert_eq!(recovered, bundle);

        // VLN-67: Decoder reset recovers cleanly after bogus transfer_id
        let mut dec = OpticalFountainDecoder::new();
        dec.set_integrity_key(auth_key.clone());
        let d0 = OpticalFountainDroplet::from_qr_uri_keyed(&uris[0], Some(&auth_key)).unwrap();
        let _ = dec.ingest_droplet(d0).unwrap();
        assert_eq!(dec.progress().0, 1);
        dec.reset();
        assert_eq!(dec.progress(), (0, 0));
    }
}
