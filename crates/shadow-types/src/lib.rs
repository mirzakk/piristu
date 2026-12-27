#![forbid(unsafe_code)]

//! Core wire types, rich messenger domain models, constant-time zeroizing secret wrappers,
//! bounded deserialization helpers, protocol-version / cipher-suite negotiation,
//! and strict single-size `4096 B` uniform wire envelope invariants.
//!
//! MAX-PARANOIA INVARIANT:
//! Every packet leaving a SHADOW-Ω device on the wire MUST conform to the exact constant byte size
//! (`UNIFORM_CELL_BYTES == STANDARD_ENVELOPE_BYTES == 4096`) so no network observer or mailbox
//! server can distinguish text messages, receipts, ratchet updates, files, voice frames, or cover
//! traffic by length — and no oversized packet can ever poison PIR buckets.

pub mod model;

use core::fmt;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type EntropyFillFn = fn(&mut [u8]) -> Result<(), ShadowError>;
static HYBRID_ENTROPY_HOOK: OnceLock<EntropyFillFn> = OnceLock::new();

/// Register the hybrid OS + CPU-jitter + external-sensor entropy harvester (`shadow-crypto`)
/// so every `SecretBytes::random()` and `WireEnvelope::dummy_standard()` automatically draws
/// from the forward-secret ratcheting hybrid pool without circular crate dependencies.
pub fn register_hybrid_entropy_hook(f: EntropyFillFn) {
    let _ = HYBRID_ENTROPY_HOOK.set(f);
}

/// Fill `dest` using the registered hybrid entropy pool if installed, else OS CSPRNG (`getrandom`).
pub fn fill_random_bytes(dest: &mut [u8]) -> Result<(), ShadowError> {
    if let Some(hook) = HYBRID_ENTROPY_HOOK.get() {
        hook(dest)
    } else {
        getrandom::fill(dest).map_err(|_| ShadowError::EntropyFailure)
    }
}

/// Current wire protocol version (AAD-bound and signed across all protocol frames).
pub const PROTOCOL_VERSION_V2: u16 = 2;

/// Negotiable post-quantum cipher suite identifier for crypto-agility (FIPS 203/205/207/SP 800-232).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[repr(u16)]
pub enum CipherSuiteId {
    /// Default SHADOW-Ω Suite:
    /// `X25519 + ML-KEM-1024 + FIPS 207 HQC-256` | `Ed25519 + FIPS 205 SLH-DSA-SHAKE-256f` |
    /// `XChaCha20-Poly1305 -> AES-256-GCM (subkeyed 192b nonce) -> NIST SP 800-232 Ascon-AEAD128 + 256b Key-Committing Dual-PRF MAC`.
    #[default]
    OmegaQuadHybridV2 = 0x0201,
    /// Ultra-Paranoia Suite adding Category-5 `Classic McEliece (mceliece6688128f)` + Mandatory Shannon OTP.
    OmegaUltraMcElieceOtpV2 = 0x0202,
    /// Post-Quantum Hybrid PAKE / Compact Signature future transition slot (FIPS 204 ML-DSA + FIPS 207 final).
    OmegaCryptoAgileV3 = 0x0301,
}

impl CipherSuiteId {
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0201 => Some(Self::OmegaQuadHybridV2),
            0x0202 => Some(Self::OmegaUltraMcElieceOtpV2),
            0x0301 => Some(Self::OmegaCryptoAgileV3),
            _ => None,
        }
    }
}

/// Fixed single-cell wire size (`4096 B`) — EVERY packet leaving a SHADOW-Ω device on the wire
/// is strictly `4096 B` so observers can NEVER distinguish text, files, voice calls, group Welcomes,
/// or cover traffic by packet length!
pub const UNIFORM_CELL_BYTES: usize = 4096;

/// Fixed wire size for ALL envelopes (text, control, ratchet, file chunks, voice, cover).
pub const STANDARD_ENVELOPE_BYTES: usize = UNIFORM_CELL_BYTES;

/// Logical chunking constant (`4096 B` — strictly single-size on wire to prevent PIR poisoning).
pub const BULK_ENVELOPE_BYTES: usize = UNIFORM_CELL_BYTES;

/// Number of independent blinded storage replicas every message is written to by default.
pub const DEFAULT_REPLICA_SHARDS: usize = 3;

/// Bounded `serde` deserialization visitors defeating untrusted `postcard` varint OOM attacks (`VLN-38`).
pub mod bounded_serde {
    use core::fmt;
    use core::marker::PhantomData;
    use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};

    /// Deserialize a `Vec<u8>` rejecting any claimed length above `MAX` BEFORE allocating!
    pub fn deserialize_bytes_max<'de, D, const MAX: usize>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedBytesVisitor<const MAX: usize>;

        impl<'de, const MAX: usize> Visitor<'de> for BoundedBytesVisitor<MAX> {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "byte sequence of at most {MAX} bytes")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() > MAX {
                    return Err(E::custom(format!(
                        "byte buffer length {} exceeds limit {MAX}",
                        v.len()
                    )));
                }
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                if v.len() > MAX {
                    return Err(E::custom(format!(
                        "byte buffer length {} exceeds limit {MAX}",
                        v.len()
                    )));
                }
                Ok(v)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > MAX
                {
                    return Err(de::Error::custom(format!(
                        "byte sequence length hint {hint} exceeds limit {MAX}"
                    )));
                }
                let cap = seq.size_hint().unwrap_or(0).min(MAX).min(4096);
                let mut out = Vec::with_capacity(cap);
                while let Some(b) = seq.next_element::<u8>()? {
                    if out.len() >= MAX {
                        return Err(de::Error::custom(format!(
                            "byte sequence exceeded maximum length {MAX}"
                        )));
                    }
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(BoundedBytesVisitor::<MAX>)
    }

    /// Deserialize a `String` rejecting any length above `MAX` bytes BEFORE allocating!
    pub fn deserialize_string_max<'de, D, const MAX: usize>(
        deserializer: D,
    ) -> Result<String, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedStringVisitor<const MAX: usize>;

        impl<'de, const MAX: usize> Visitor<'de> for BoundedStringVisitor<MAX> {
            type Value = String;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "UTF-8 string of at most {MAX} bytes")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > MAX {
                    return Err(E::custom(format!(
                        "string length {} exceeds limit {MAX}",
                        v.len()
                    )));
                }
                Ok(v.to_owned())
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                if v.len() > MAX {
                    return Err(E::custom(format!(
                        "string length {} exceeds limit {MAX}",
                        v.len()
                    )));
                }
                Ok(v)
            }
        }

        deserializer.deserialize_str(BoundedStringVisitor::<MAX>)
    }

    /// Deserialize a `Vec<T>` rejecting any length above `MAX` items BEFORE allocating!
    pub fn deserialize_vec_max<'de, D, T, const MAX: usize>(
        deserializer: D,
    ) -> Result<Vec<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        struct BoundedVecVisitor<T, const MAX: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for BoundedVecVisitor<T, MAX> {
            type Value = Vec<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "sequence of at most {MAX} elements")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > MAX
                {
                    return Err(de::Error::custom(format!(
                        "sequence length hint {hint} exceeds limit {MAX}"
                    )));
                }
                let cap = seq.size_hint().unwrap_or(0).min(MAX).min(256);
                let mut out = Vec::with_capacity(cap);
                while let Some(item) = seq.next_element::<T>()? {
                    if out.len() >= MAX {
                        return Err(de::Error::custom(format!(
                            "sequence exceeded maximum length {MAX}"
                        )));
                    }
                    out.push(item);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX>(PhantomData))
    }
}

/// Uniform fixed-size cryptographic envelope (`EXACTLY 4096 B`) ready for mixnet emission.
/// Custom `Deserialize` strictly enforces `UNIFORM_CELL_BYTES` BEFORE allocation so untrusted
/// network frames can NEVER trigger varint OOM or poison PIR buckets.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct WireEnvelope {
    bytes: Vec<u8>,
}

impl<'de> Deserialize<'de> for WireEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireEnvelopeRaw {
            #[serde(deserialize_with = "bounded_serde::deserialize_bytes_max::<_, 4096>")]
            bytes: Vec<u8>,
        }
        let raw = WireEnvelopeRaw::deserialize(deserializer)?;
        WireEnvelope::new_checked(raw.bytes).map_err(serde::de::Error::custom)
    }
}

impl WireEnvelope {
    /// Construct a wire envelope, strictly enforcing exact single-size `4096 B` compliance!
    pub fn new_checked(bytes: Vec<u8>) -> Result<Self, ShadowError> {
        if bytes.len() != UNIFORM_CELL_BYTES {
            return Err(ShadowError::InvalidEnvelopeSize {
                actual: bytes.len(),
            });
        }
        Ok(Self { bytes })
    }

    /// Construct a strictly single-size `4096 B` uniform wire cell envelope.
    pub fn new_uniform_cell(bytes: Vec<u8>) -> Result<Self, ShadowError> {
        Self::new_checked(bytes)
    }

    /// Generate an indistinguishable CSPRNG dummy cover envelope of exact `4096 B` standard size.
    pub fn dummy_standard() -> Result<Self, ShadowError> {
        let mut buf = vec![0u8; UNIFORM_CELL_BYTES];
        fill_random_bytes(&mut buf)?;
        Ok(Self { bytes: buf })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for WireEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireEnvelope")
            .field("len", &self.bytes.len())
            .field("bytes", &"<REDACTED>")
            .finish()
    }
}

/// Fixed-size secret byte array that automatically zeroes memory on drop, never prints in logs,
/// and compares strictly in constant time (`subtle::ConstantTimeEq`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

impl<const N: usize> Serialize for SecretBytes<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de, const N: usize> Deserialize<'de> for SecretBytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut raw = bounded_serde::deserialize_bytes_max::<D, N>(deserializer)?;
        if raw.len() != N {
            raw.zeroize();
            return Err(serde::de::Error::custom(format!(
                "expected exact {N} secret bytes, got {}",
                raw.len()
            )));
        }
        let mut arr = [0u8; N];
        arr.copy_from_slice(&raw);
        raw.zeroize();
        Ok(Self(arr))
    }
}

impl<const N: usize> SecretBytes<N> {
    pub fn from_array(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    pub fn random() -> Result<Self, ShadowError> {
        let mut buf = [0u8; N];
        fill_random_bytes(&mut buf)?;
        Ok(Self(buf))
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>(<REDACTED>)")
    }
}

/// Unlinkable single-epoch blinded mailbox identifier (rotated on every fetch/write).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BlindedEpochId(pub [u8; 32]);

impl fmt::Debug for BlindedEpochId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BlindedEpochId({:02x}{:02x}..{:02x}{:02x})",
            self.0[0], self.0[1], self.0[30], self.0[31]
        )
    }
}

/// Internal plaintext frame kind (strictly encrypted inside outer mailbox AEAD before leaving device).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EnvelopeKind {
    CoverDummy = 0,
    DirectMessage = 1,
    GroupMlsMessage = 2,
    SpqrRatchetChunk = 3,
    SmpVerification = 4,
    MediaChunk = 5,
    MailboxRotation = 6,
    GroupMlsCommit = 7,
    GroupMlsWelcome = 8,
    GroupJoinRequest = 9,
    ContactHandshake = 10,
    VoiceCallSignal = 11,
    VoiceCallCbrFrame = 12,
    GroupMlsProposal = 13,
    RemoteKillPill = 14,
    ContactInviteCard = 15,
    GroupInviteCard = 16,
}

impl EnvelopeKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::CoverDummy),
            1 => Some(Self::DirectMessage),
            2 => Some(Self::GroupMlsMessage),
            3 => Some(Self::SpqrRatchetChunk),
            4 => Some(Self::SmpVerification),
            5 => Some(Self::MediaChunk),
            6 => Some(Self::MailboxRotation),
            7 => Some(Self::GroupMlsCommit),
            8 => Some(Self::GroupMlsWelcome),
            9 => Some(Self::GroupJoinRequest),
            10 => Some(Self::ContactHandshake),
            11 => Some(Self::VoiceCallSignal),
            12 => Some(Self::VoiceCallCbrFrame),
            13 => Some(Self::GroupMlsProposal),
            14 => Some(Self::RemoteKillPill),
            15 => Some(Self::ContactInviteCard),
            16 => Some(Self::GroupInviteCard),
            _ => None,
        }
    }
}

/// Domain-wide security and protocol error taxonomy.
#[derive(Debug, Error)]
pub enum ShadowError {
    #[error("OS CSPRNG entropy failure")]
    EntropyFailure,
    #[error("invalid uniform wire envelope size: {actual} bytes (expected 4096)")]
    InvalidEnvelopeSize { actual: usize },
    #[error("plaintext exceeds fixed envelope capacity (max {max}, got {actual})")]
    PayloadTooLarge { max: usize, actual: usize },
    #[error("cryptographic operation failed: {0}")]
    Crypto(&'static str),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("route diversity violation: {0}")]
    RouteDiversityViolation(String),
    #[error("active framing / drop anomaly detected on node: {0}")]
    NodeQuarantined(String),
    #[error("vault authentication failed or container corrupted")]
    VaultAuthFailed,
    #[error("vault was cryptographically wiped via panic PIN or dead-man switch")]
    VaultPanicWiped,
    #[error("vault storage error: {0}")]
    Storage(String),
    #[error("media rejected by zero-click CDR sanitizer: {0}")]
    MediaSanitizationRejected(String),
    #[error("transport failure: {0}")]
    Transport(String),
    #[error("mailbox operation failed: {0}")]
    Mailbox(String),
    #[error("group authorization or MLS state error: {0}")]
    Group(String),
    #[error("voice call state error: {0}")]
    VoiceCall(String),
    #[error("entity not found: {0}")]
    NotFound(String),
}
