//! FIDO2 CTAP 2.0 / 2.1 PIN/UV Auth Protocol v1 & v2 (`ring` ECDH-P256 + HKDF-SHA256 + AES-256-CBC + HMAC-SHA256).

use crate::cbor::CborValue;
use aes::Aes256;
use cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use ring::{agreement, digest, hkdf, hmac, rand::SystemRandom};
use shadow_crypto::entropy::hybrid_random_array;
use shadow_types::ShadowError;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Supported FIDO2 PIN/UV Auth Protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinProtocolVersion {
    V1 = 1,
    V2 = 2,
}

impl PinProtocolVersion {
    pub fn as_u64(self) -> u64 {
        self as u64
    }
}

/// Uncompressed P-256 COSE_Key (`kty=2 EC2, alg=-25 ECDH-ES+HKDF-256, crv=1 P-256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseEc2P256Key {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl CoseEc2P256Key {
    pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, ShadowError> {
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(ShadowError::Crypto(
                "invalid SEC1 uncompressed P-256 public key",
            ));
        }
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&bytes[1..33]);
        y.copy_from_slice(&bytes[33..65]);
        Ok(Self { x, y })
    }

    pub fn to_sec1_uncompressed(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&self.x);
        out[33..65].copy_from_slice(&self.y);
        out
    }

    pub fn to_cbor(&self) -> CborValue {
        CborValue::Map(vec![
            (CborValue::Unsigned(1), CborValue::Unsigned(2)), // kty: EC2
            (CborValue::Unsigned(3), CborValue::Negative(-25)), // alg: ECDH-ES+HKDF-256
            (CborValue::Negative(-1), CborValue::Unsigned(1)), // crv: P-256
            (CborValue::Negative(-2), CborValue::Bytes(self.x.to_vec())),
            (CborValue::Negative(-3), CborValue::Bytes(self.y.to_vec())),
        ])
    }

    pub fn from_cbor(val: &CborValue) -> Result<Self, ShadowError> {
        let kty = val
            .map_get_int(1)
            .and_then(CborValue::as_i64)
            .ok_or(ShadowError::Crypto("COSE key missing kty"))?;
        let crv = val
            .map_get_int(-1)
            .and_then(CborValue::as_i64)
            .ok_or(ShadowError::Crypto("COSE key missing crv"))?;
        if kty != 2 || crv != 1 {
            return Err(ShadowError::Crypto("COSE key is not EC2 P-256"));
        }
        let xb = val
            .map_get_int(-2)
            .and_then(CborValue::as_bytes)
            .ok_or(ShadowError::Crypto("COSE key missing x"))?;
        let yb = val
            .map_get_int(-3)
            .and_then(CborValue::as_bytes)
            .ok_or(ShadowError::Crypto("COSE key missing y"))?;
        if xb.len() != 32 || yb.len() != 32 {
            return Err(ShadowError::Crypto("COSE P-256 coordinate length != 32"));
        }
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(xb);
        y.copy_from_slice(yb);
        Ok(Self { x, y })
    }
}

/// CTAP2 ECDH-derived shared secret (auto-zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Ctap2SharedSecret {
    #[zeroize(skip)]
    version: PinProtocolVersion,
    hmac_key: [u8; 32],
    aes_key: [u8; 32],
}

impl core::fmt::Debug for Ctap2SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ctap2SharedSecret")
            .field("version", &self.version)
            .field("keys", &"<redacted>")
            .finish()
    }
}

struct Key32Len;
impl hkdf::KeyType for Key32Len {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_sha256_zero_salt_32(ikm: &[u8], info: &[u8]) -> Result<[u8; 32], ShadowError> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[0u8; 32]);
    let prk = salt.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Key32Len)
        .map_err(|_| ShadowError::Crypto("CTAP2 HKDF-SHA256 expand failed"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| ShadowError::Crypto("CTAP2 HKDF-SHA256 fill failed"))?;
    Ok(out)
}

fn aes256_cbc_encrypt_no_pad(
    key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, ShadowError> {
    if plaintext.is_empty() || !plaintext.len().is_multiple_of(16) {
        return Err(ShadowError::Crypto(
            "CTAP2 AES-256-CBC plaintext must be non-empty multiple of 16 bytes",
        ));
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.as_chunks::<16>().0 {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        let mut ga = GenericArray::from(blk);
        cipher.encrypt_block(&mut ga);
        prev.copy_from_slice(&ga);
        out.extend_from_slice(&ga);
    }
    prev.zeroize();
    Ok(out)
}

fn aes256_cbc_decrypt_no_pad(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ShadowError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(ShadowError::Crypto(
            "CTAP2 AES-256-CBC ciphertext must be non-empty multiple of 16 bytes",
        ));
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    for chunk in ciphertext.as_chunks::<16>().0 {
        let mut ga = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut ga);
        let mut plain = [0u8; 16];
        for i in 0..16 {
            plain[i] = ga[i] ^ prev[i];
        }
        out.extend_from_slice(&plain);
        plain.zeroize();
        prev.copy_from_slice(chunk);
    }
    prev.zeroize();
    Ok(out)
}

impl Ctap2SharedSecret {
    /// Perform CTAP 2.0/2.1 ECDH P-256 key agreement (`encapsulate`) against an authenticator public key.
    /// Returns `(platform_ephemeral_cose_key, shared_secret)`.
    pub fn encapsulate(
        version: PinProtocolVersion,
        peer_public_key: &CoseEc2P256Key,
    ) -> Result<(CoseEc2P256Key, Self), ShadowError> {
        let rng = SystemRandom::new();
        let priv_key = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
            .map_err(|_| ShadowError::Crypto("P-256 ephemeral keygen failed"))?;
        let pub_bytes = priv_key
            .compute_public_key()
            .map_err(|_| ShadowError::Crypto("P-256 public key compute failed"))?;
        let platform_cose = CoseEc2P256Key::from_sec1_uncompressed(pub_bytes.as_ref())?;
        let peer_sec1 = peer_public_key.to_sec1_uncompressed();
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &peer_sec1);
        let shared = agreement::agree_ephemeral(priv_key, &peer, |z| Self::kdf(version, z))
            .map_err(|_| ShadowError::Crypto("CTAP2 ECDH-P256 agreement failed"))??;
        Ok((platform_cose, shared))
    }

    /// Derive shared secret from raw ECDH shared X-coordinate `z` per CTAP2 PIN Protocol v1 or v2.
    pub fn kdf(version: PinProtocolVersion, z: &[u8]) -> Result<Self, ShadowError> {
        if z.len() != 32 {
            return Err(ShadowError::Crypto("invalid P-256 ECDH Z length"));
        }
        match version {
            PinProtocolVersion::V1 => {
                let d = digest::digest(&digest::SHA256, z);
                let mut k = [0u8; 32];
                k.copy_from_slice(d.as_ref());
                Ok(Self {
                    version,
                    hmac_key: k,
                    aes_key: k,
                })
            }
            PinProtocolVersion::V2 => {
                let hmac_key = hkdf_sha256_zero_salt_32(z, b"CTAP2 HMAC key")?;
                let aes_key = hkdf_sha256_zero_salt_32(z, b"CTAP2 AES key")?;
                Ok(Self {
                    version,
                    hmac_key,
                    aes_key,
                })
            }
        }
    }

    pub fn version(&self) -> PinProtocolVersion {
        self.version
    }

    /// CTAP2 `encrypt(sharedSecret, demPlaintext)`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, ShadowError> {
        match self.version {
            PinProtocolVersion::V1 => {
                let iv = [0u8; 16];
                aes256_cbc_encrypt_no_pad(&self.aes_key, &iv, plaintext)
            }
            PinProtocolVersion::V2 => {
                let iv = hybrid_random_array::<16>()?;
                let ct = aes256_cbc_encrypt_no_pad(&self.aes_key, &iv, plaintext)?;
                let mut out = Vec::with_capacity(16 + ct.len());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&ct);
                Ok(out)
            }
        }
    }

    /// CTAP2 `decrypt(sharedSecret, demCiphertext)`.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, ShadowError> {
        match self.version {
            PinProtocolVersion::V1 => {
                let iv = [0u8; 16];
                aes256_cbc_decrypt_no_pad(&self.aes_key, &iv, ciphertext)
            }
            PinProtocolVersion::V2 => {
                if ciphertext.len() < 32 {
                    return Err(ShadowError::Crypto("CTAP2 v2 ciphertext too short for IV"));
                }
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&ciphertext[..16]);
                aes256_cbc_decrypt_no_pad(&self.aes_key, &iv, &ciphertext[16..])
            }
        }
    }

    /// CTAP2 `authenticate(key, message)` using `self.hmac_key`.
    pub fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        authenticate_with_key(self.version, &self.hmac_key, message)
    }

    /// Constant-time verification of `authenticate(self.hmac_key, message)`.
    pub fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        let expected = self.authenticate(message);
        expected.len() == tag.len() && bool::from(expected.as_slice().ct_eq(tag))
    }
}

/// CTAP2 `authenticate(key, message)` for an arbitrary PIN/UV auth token or shared HMAC key.
pub fn authenticate_with_key(version: PinProtocolVersion, key: &[u8], message: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, message);
    match version {
        PinProtocolVersion::V1 => tag.as_ref()[..16].to_vec(),
        PinProtocolVersion::V2 => tag.as_ref().to_vec(),
    }
}

/// Left 16 bytes of `SHA-256(pin_utf8)` as specified in CTAP2 `getPinToken`.
pub fn pin_hash_16(pin: &[u8]) -> Zeroizing<[u8; 16]> {
    let d = digest::digest(&digest::SHA256, pin);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&d.as_ref()[..16]);
    out
}

/// Standard 32-byte SHA-256 digest helper for `rpIdHash` / `clientDataHash`.
pub fn sha256_32(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}
