#![forbid(unsafe_code)]

//! Pure-Rust Zero-GMS FIDO2 CTAP 2.0 / 2.1 Hardware Security Key (`hmac-secret`) Driver (`shadow-ctap2`).
//!
//! Enables Piristu on **ALL Android 9–16 (API 28–36)** devices to derive a hardware-resident,
//! 256-bit off-device vault factor directly from a physical YubiKey / Nitrokey / SoloKey over
//! raw NFC (`IsoDep`) or USB-C OTG (`CTAPHID`), with **ZERO Google Play Services** and
//! **ZERO private key material ever leaving the hardware token**!
//!
//! Protocol reference: FIDO Alliance Client to Authenticator Protocol (CTAP) v2.1:
//! - `0x04` `authenticatorGetInfo`
//! - `0x06` `authenticatorClientPIN` (subcommands `0x02` getKeyAgreement, `0x05` getPinToken, `0x09` getPinUvAuthTokenUsingPinWithPermissions)
//! - `0x01` `authenticatorMakeCredential` (`extensions: { "hmac-secret": true }`)
//! - `0x02` `authenticatorGetAssertion` (`extensions: { "hmac-secret": { 1: keyAgreement, 2: saltEnc, 3: saltAuth, 4: pinUvAuthProtocol } }`)

pub mod cbor;
pub mod pin_protocol;

use crate::cbor::{CborValue, decode_cbor, decode_cbor_prefix, encode_cbor};
use crate::pin_protocol::{
    CoseEc2P256Key, Ctap2SharedSecret, PinProtocolVersion, authenticate_with_key, pin_hash_16,
    sha256_32,
};
use serde::{Deserialize, Serialize};
use shadow_crypto::entropy::hybrid_random_array;
use shadow_types::ShadowError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const CTAP2_CMD_MAKE_CREDENTIAL: u8 = 0x01;
pub const CTAP2_CMD_GET_ASSERTION: u8 = 0x02;
pub const CTAP2_CMD_GET_INFO: u8 = 0x04;
pub const CTAP2_CMD_CLIENT_PIN: u8 = 0x06;

pub const CTAP2_OK: u8 = 0x00;
pub const CTAP2_ERR_PIN_INVALID: u8 = 0x31;
pub const CTAP2_ERR_PIN_BLOCKED: u8 = 0x32;
pub const CTAP2_ERR_PIN_AUTH_INVALID: u8 = 0x33;
pub const CTAP2_ERR_PIN_NOT_SET: u8 = 0x35;
pub const CTAP2_ERR_PIN_REQUIRED: u8 = 0x36;

/// Neutral default RP ID (overridable per Chameleon build so even FIDO2 metadata carries zero brand leak!).
pub const DEFAULT_CTAP2_RP_ID: &str = "vault.local";

/// Parsed capability summary from `authenticatorGetInfo (0x04)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ctap2AuthenticatorInfo {
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    pub supports_hmac_secret: bool,
    pub pin_protocols: Vec<u8>,
    pub client_pin_set: bool,
    pub supports_pin_uv_token: bool,
    pub aaguid: [u8; 16],
}

impl Ctap2AuthenticatorInfo {
    pub fn preferred_pin_protocol(&self) -> PinProtocolVersion {
        if self.pin_protocols.contains(&2) {
            PinProtocolVersion::V2
        } else {
            PinProtocolVersion::V1
        }
    }
}

/// Non-secret credential descriptor persisted alongside vault settings so the token can re-derive
/// the identical 256-bit `hmac-secret` output on every subsequent unlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ctap2CredentialRecord {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub salt_32: [u8; 32],
    pub aaguid: [u8; 16],
}

fn check_status(resp: &[u8]) -> Result<&[u8], ShadowError> {
    let (&status, body) = resp
        .split_first()
        .ok_or(ShadowError::Crypto("empty CTAP2 response"))?;
    match status {
        CTAP2_OK => Ok(body),
        CTAP2_ERR_PIN_INVALID => Err(ShadowError::Crypto("FIDO2 security key PIN invalid (0x31)")),
        CTAP2_ERR_PIN_BLOCKED => Err(ShadowError::Crypto("FIDO2 security key PIN blocked (0x32)")),
        CTAP2_ERR_PIN_AUTH_INVALID => Err(ShadowError::Crypto("FIDO2 PIN auth invalid (0x33)")),
        CTAP2_ERR_PIN_NOT_SET => Err(ShadowError::Crypto("FIDO2 security key PIN not set (0x35)")),
        CTAP2_ERR_PIN_REQUIRED => Err(ShadowError::Crypto(
            "FIDO2 security key requires PIN (0x36)",
        )),
        _ => Err(ShadowError::Crypto("FIDO2 CTAP2 authenticator error")),
    }
}

/// Build raw `authenticatorGetInfo (0x04)` command bytes.
pub fn build_get_info_request() -> Vec<u8> {
    vec![CTAP2_CMD_GET_INFO]
}

/// Parse `authenticatorGetInfo` response bytes.
pub fn parse_get_info_response(resp: &[u8]) -> Result<Ctap2AuthenticatorInfo, ShadowError> {
    let body = check_status(resp)?;
    let map = decode_cbor(body)?;

    let versions: Vec<String> = map
        .map_get_int(0x01)
        .and_then(CborValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(CborValue::as_text)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let extensions: Vec<String> = map
        .map_get_int(0x02)
        .and_then(CborValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(CborValue::as_text)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut aaguid = [0u8; 16];
    if let Some(b) = map.map_get_int(0x03).and_then(CborValue::as_bytes)
        && b.len() == 16
    {
        aaguid.copy_from_slice(b);
    }

    let options = map.map_get_int(0x04);
    let client_pin_set = options
        .and_then(|o| o.map_get_text("clientPin"))
        .and_then(CborValue::as_bool)
        .unwrap_or(false);
    let supports_pin_uv_token = options
        .and_then(|o| o.map_get_text("pinUvAuthToken"))
        .and_then(CborValue::as_bool)
        .unwrap_or(false);

    let pin_protocols: Vec<u8> = map
        .map_get_int(0x06)
        .and_then(CborValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(CborValue::as_u64)
                .filter_map(|v| u8::try_from(v).ok())
                .collect()
        })
        .unwrap_or_else(|| vec![1]);

    let supports_hmac_secret = extensions.iter().any(|e| e == "hmac-secret");

    Ok(Ctap2AuthenticatorInfo {
        versions,
        extensions,
        supports_hmac_secret,
        pin_protocols,
        client_pin_set,
        supports_pin_uv_token,
        aaguid,
    })
}

/// Build `authenticatorClientPIN` subcommand `0x02` (`getKeyAgreement`).
pub fn build_get_key_agreement_request(
    version: PinProtocolVersion,
) -> Result<Vec<u8>, ShadowError> {
    let payload = CborValue::Map(vec![
        (
            CborValue::Unsigned(0x01),
            CborValue::Unsigned(version.as_u64()),
        ),
        (CborValue::Unsigned(0x02), CborValue::Unsigned(0x02)), // subCommand: getKeyAgreement
    ]);
    let mut out = vec![CTAP2_CMD_CLIENT_PIN];
    out.extend_from_slice(&encode_cbor(&payload)?);
    Ok(out)
}

/// Parse `getKeyAgreement` response returning the authenticator's P-256 COSE_Key.
pub fn parse_key_agreement_response(resp: &[u8]) -> Result<CoseEc2P256Key, ShadowError> {
    let body = check_status(resp)?;
    let map = decode_cbor(body)?;
    let key_cbor = map
        .map_get_int(0x01)
        .ok_or(ShadowError::Crypto("getKeyAgreement missing keyAgreement"))?;
    CoseEc2P256Key::from_cbor(key_cbor)
}

/// Build `authenticatorClientPIN` `getPinToken` (`0x05`) or CTAP 2.1 `getPinUvAuthTokenUsingPinWithPermissions` (`0x09`).
pub fn build_get_pin_token_request(
    shared: &Ctap2SharedSecret,
    platform_key: &CoseEc2P256Key,
    pin_utf8: &[u8],
    use_ctap21_permissions: bool,
    rp_id: &str,
) -> Result<Vec<u8>, ShadowError> {
    let ph = pin_hash_16(pin_utf8);
    let pin_hash_enc = shared.encrypt(&*ph)?;
    let mut entries = vec![
        (
            CborValue::Unsigned(0x01),
            CborValue::Unsigned(shared.version().as_u64()),
        ),
        (
            CborValue::Unsigned(0x02),
            CborValue::Unsigned(if use_ctap21_permissions { 0x09 } else { 0x05 }),
        ),
        (CborValue::Unsigned(0x03), platform_key.to_cbor()),
        (CborValue::Unsigned(0x06), CborValue::Bytes(pin_hash_enc)),
    ];
    if use_ctap21_permissions {
        // Permissions: 0x01 (mc: MakeCredential) | 0x02 (ga: GetAssertion) = 0x03
        entries.push((CborValue::Unsigned(0x09), CborValue::Unsigned(0x03)));
        entries.push((
            CborValue::Unsigned(0x0A),
            CborValue::Text(rp_id.to_string()),
        ));
    }
    let mut out = vec![CTAP2_CMD_CLIENT_PIN];
    out.extend_from_slice(&encode_cbor(&CborValue::Map(entries))?);
    Ok(out)
}

/// Parse encrypted `pinUvAuthToken` response and decrypt it with `shared`.
pub fn parse_pin_token_response(
    resp: &[u8],
    shared: &Ctap2SharedSecret,
) -> Result<Zeroizing<Vec<u8>>, ShadowError> {
    let body = check_status(resp)?;
    let map = decode_cbor(body)?;
    let enc_token = map
        .map_get_int(0x02)
        .and_then(CborValue::as_bytes)
        .ok_or(ShadowError::Crypto("getPinToken missing pinUvAuthToken"))?;
    shared.decrypt(enc_token)
}

/// Build `authenticatorMakeCredential (0x01)` requesting the `hmac-secret: true` extension.
pub fn build_make_credential_hmac_secret(
    rp_id: &str,
    user_id: &[u8],
    client_data_hash: &[u8; 32],
    pin_protocol: PinProtocolVersion,
    pin_token: Option<&[u8]>,
) -> Result<Vec<u8>, ShadowError> {
    let mut entries = vec![
        (
            CborValue::Unsigned(0x01),
            CborValue::Bytes(client_data_hash.to_vec()),
        ),
        (
            CborValue::Unsigned(0x02),
            CborValue::Map(vec![
                (
                    CborValue::Text("id".to_string()),
                    CborValue::Text(rp_id.to_string()),
                ),
                (
                    CborValue::Text("name".to_string()),
                    CborValue::Text(rp_id.to_string()),
                ),
            ]),
        ),
        (
            CborValue::Unsigned(0x03),
            CborValue::Map(vec![
                (
                    CborValue::Text("id".to_string()),
                    CborValue::Bytes(user_id.to_vec()),
                ),
                (
                    CborValue::Text("name".to_string()),
                    CborValue::Text("local".to_string()),
                ),
            ]),
        ),
        (
            CborValue::Unsigned(0x04),
            CborValue::Array(vec![
                CborValue::Map(vec![
                    (CborValue::Text("alg".to_string()), CborValue::Negative(-7)), // ES256
                    (
                        CborValue::Text("type".to_string()),
                        CborValue::Text("public-key".to_string()),
                    ),
                ]),
                CborValue::Map(vec![
                    (CborValue::Text("alg".to_string()), CborValue::Negative(-8)), // EdDSA
                    (
                        CborValue::Text("type".to_string()),
                        CborValue::Text("public-key".to_string()),
                    ),
                ]),
            ]),
        ),
        (
            CborValue::Unsigned(0x06),
            CborValue::Map(vec![(
                CborValue::Text("hmac-secret".to_string()),
                CborValue::Bool(true),
            )]),
        ),
        (
            CborValue::Unsigned(0x07),
            CborValue::Map(vec![(
                CborValue::Text("rk".to_string()),
                CborValue::Bool(false),
            )]),
        ),
    ];

    if let Some(tok) = pin_token {
        let param = authenticate_with_key(pin_protocol, tok, client_data_hash);
        entries.push((CborValue::Unsigned(0x08), CborValue::Bytes(param)));
        entries.push((
            CborValue::Unsigned(0x09),
            CborValue::Unsigned(pin_protocol.as_u64()),
        ));
    }

    let mut out = vec![CTAP2_CMD_MAKE_CREDENTIAL];
    out.extend_from_slice(&encode_cbor(&CborValue::Map(entries))?);
    Ok(out)
}

/// Extract `(credential_id, aaguid)` from `authenticatorMakeCredential` response and verify `hmac-secret == true`.
pub fn parse_make_credential_response(resp: &[u8]) -> Result<(Vec<u8>, [u8; 16]), ShadowError> {
    let body = check_status(resp)?;
    let map = decode_cbor(body)?;
    let auth_data = map
        .map_get_int(0x02)
        .and_then(CborValue::as_bytes)
        .ok_or(ShadowError::Crypto("makeCredential missing authData"))?;
    // authData: rpIdHash(32) || flags(1) || signCount(4) || attestedCredentialData || extensions
    if auth_data.len() < 37 + 18 {
        return Err(ShadowError::Crypto("makeCredential authData too short"));
    }
    let flags = auth_data[32];
    let has_attested = (flags & 0x40) != 0;
    let has_extensions = (flags & 0x80) != 0;
    if !has_attested {
        return Err(ShadowError::Crypto(
            "makeCredential missing attestedCredentialData flag",
        ));
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&auth_data[37..53]);
    let cred_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    let cred_end = 55usize
        .checked_add(cred_len)
        .ok_or(ShadowError::Crypto("credentialId length overflow"))?;
    if cred_len == 0 || cred_end > auth_data.len() {
        return Err(ShadowError::Crypto("invalid credentialId length"));
    }
    let cred_id = auth_data[55..cred_end].to_vec();

    // Parse credentialPublicKey CBOR so we advance straight to the extensions CBOR map
    let (_, pk_consumed) = decode_cbor_prefix(&auth_data[cred_end..])?;
    let ext_offset = cred_end
        .checked_add(pk_consumed)
        .ok_or(ShadowError::Crypto("extension offset overflow"))?;
    if !has_extensions || ext_offset >= auth_data.len() {
        return Err(ShadowError::Crypto(
            "authenticator did not confirm hmac-secret extension",
        ));
    }
    let ext_cbor = decode_cbor(&auth_data[ext_offset..])?;
    let hmac_ok = ext_cbor
        .map_get_text("hmac-secret")
        .and_then(CborValue::as_bool)
        .unwrap_or(false);
    if !hmac_ok {
        return Err(ShadowError::Crypto(
            "authenticator rejected hmac-secret extension",
        ));
    }
    Ok((cred_id, aaguid))
}

/// Build `authenticatorGetAssertion (0x02)` requesting hardware `hmac-secret` evaluation on `salt_32`.
pub fn build_get_assertion_hmac_secret(
    rp_id: &str,
    credential_id: &[u8],
    client_data_hash: &[u8; 32],
    salt_32: &[u8; 32],
    platform_key: &CoseEc2P256Key,
    shared: &Ctap2SharedSecret,
    pin_token: Option<&[u8]>,
) -> Result<Vec<u8>, ShadowError> {
    let salt_enc = shared.encrypt(salt_32)?;
    let salt_auth = shared.authenticate(&salt_enc);

    let mut hmac_ext = vec![
        (CborValue::Unsigned(0x01), platform_key.to_cbor()),
        (CborValue::Unsigned(0x02), CborValue::Bytes(salt_enc)),
        (CborValue::Unsigned(0x03), CborValue::Bytes(salt_auth)),
    ];
    if shared.version() == PinProtocolVersion::V2 {
        hmac_ext.push((
            CborValue::Unsigned(0x04),
            CborValue::Unsigned(shared.version().as_u64()),
        ));
    }

    let mut entries = vec![
        (
            CborValue::Unsigned(0x01),
            CborValue::Text(rp_id.to_string()),
        ),
        (
            CborValue::Unsigned(0x02),
            CborValue::Bytes(client_data_hash.to_vec()),
        ),
        (
            CborValue::Unsigned(0x03),
            CborValue::Array(vec![CborValue::Map(vec![
                (
                    CborValue::Text("id".to_string()),
                    CborValue::Bytes(credential_id.to_vec()),
                ),
                (
                    CborValue::Text("type".to_string()),
                    CborValue::Text("public-key".to_string()),
                ),
            ])]),
        ),
        (
            CborValue::Unsigned(0x04),
            CborValue::Map(vec![(
                CborValue::Text("hmac-secret".to_string()),
                CborValue::Map(hmac_ext),
            )]),
        ),
        (
            CborValue::Unsigned(0x05),
            CborValue::Map(vec![(
                CborValue::Text("up".to_string()),
                CborValue::Bool(true),
            )]),
        ),
    ];

    if let Some(tok) = pin_token {
        let param = authenticate_with_key(shared.version(), tok, client_data_hash);
        entries.push((CborValue::Unsigned(0x06), CborValue::Bytes(param)));
        entries.push((
            CborValue::Unsigned(0x07),
            CborValue::Unsigned(shared.version().as_u64()),
        ));
    }

    let mut out = vec![CTAP2_CMD_GET_ASSERTION];
    out.extend_from_slice(&encode_cbor(&CborValue::Map(entries))?);
    Ok(out)
}

/// Decrypt the 32-byte hardware-resident `hmac-secret` output from `authenticatorGetAssertion` response!
pub fn parse_get_assertion_hmac_secret_response(
    resp: &[u8],
    shared: &Ctap2SharedSecret,
) -> Result<Zeroizing<[u8; 32]>, ShadowError> {
    let body = check_status(resp)?;
    let map = decode_cbor(body)?;
    let auth_data = map
        .map_get_int(0x02)
        .and_then(CborValue::as_bytes)
        .ok_or(ShadowError::Crypto("getAssertion missing authData"))?;
    if auth_data.len() < 37 {
        return Err(ShadowError::Crypto("getAssertion authData too short"));
    }
    let flags = auth_data[32];
    if (flags & 0x80) == 0 {
        return Err(ShadowError::Crypto(
            "getAssertion response missing extensions flag",
        ));
    }
    let mut ext_offset = 37usize;
    if (flags & 0x40) != 0 {
        // Rare: skip attestedCredentialData if set
        if auth_data.len() < 55 {
            return Err(ShadowError::Crypto("getAssertion attestedData truncated"));
        }
        let cred_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let pk_start = 55usize
            .checked_add(cred_len)
            .ok_or(ShadowError::Crypto("attestedData overflow"))?;
        if pk_start >= auth_data.len() {
            return Err(ShadowError::Crypto("attestedData exceeds authData"));
        }
        let (_, pk_consumed) = decode_cbor_prefix(&auth_data[pk_start..])?;
        ext_offset = pk_start
            .checked_add(pk_consumed)
            .ok_or(ShadowError::Crypto("ext_offset overflow"))?;
    }
    if ext_offset >= auth_data.len() {
        return Err(ShadowError::Crypto("getAssertion extensions missing"));
    }
    let ext_cbor = decode_cbor(&auth_data[ext_offset..])?;
    let enc_output = ext_cbor
        .map_get_text("hmac-secret")
        .and_then(CborValue::as_bytes)
        .ok_or(ShadowError::Crypto(
            "getAssertion missing hmac-secret output",
        ))?;
    let plain = shared.decrypt(enc_output)?;
    if plain.len() < 32 {
        return Err(ShadowError::Crypto(
            "decrypted hmac-secret output shorter than 32 bytes",
        ));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&plain[..32]);
    Ok(secret)
}

/// Output produced by stepping the transport-agnostic `Ctap2VaultSession` state machine.
#[derive(Debug)]
pub enum Ctap2SessionStep {
    /// Send this raw CTAP2 CBOR command frame over NFC `IsoDep` or USB-C `CTAPHID`.
    SendCommand(Vec<u8>),
    /// Enrollment finished: store `record` (non-secret) and feed `hardware_secret` into Vault Argon2id!
    Enrolled {
        record: Ctap2CredentialRecord,
        hardware_secret: Zeroizing<[u8; 32]>,
    },
    /// Unlock finished: feed `hardware_secret` into Vault Argon2id!
    Unlocked {
        hardware_secret: Zeroizing<[u8; 32]>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPhase {
    AwaitGetInfo,
    AwaitKeyAgreement,
    AwaitPinToken,
    AwaitMakeCredential,
    AwaitGetAssertion,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionMode {
    Enroll,
    Unlock,
}

/// Transport-agnostic FIDO2 `hmac-secret` session driver used by Android NFC (`IsoDep`) & USB-C (`CTAPHID`).
/// Zero key material or PINs ever touch Kotlin strings!
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Ctap2VaultSession {
    #[zeroize(skip)]
    mode: SessionMode,
    #[zeroize(skip)]
    phase: SessionPhase,
    #[zeroize(skip)]
    rp_id: String,
    pin_utf8: Vec<u8>,
    #[zeroize(skip)]
    info: Option<Ctap2AuthenticatorInfo>,
    #[zeroize(skip)]
    platform_key: Option<CoseEc2P256Key>,
    shared: Option<Ctap2SharedSecret>,
    pin_token: Option<Vec<u8>>,
    #[zeroize(skip)]
    credential_id: Vec<u8>,
    #[zeroize(skip)]
    salt_32: [u8; 32],
    #[zeroize(skip)]
    aaguid: [u8; 16],
}

impl core::fmt::Debug for Ctap2VaultSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ctap2VaultSession")
            .field("mode", &self.mode)
            .field("phase", &self.phase)
            .field("rp_id", &self.rp_id)
            .finish()
    }
}

impl Ctap2VaultSession {
    /// Start enrolling a physical FIDO2 `hmac-secret` token for a vault. Returns `(session, first_ctap2_cmd)`.
    pub fn begin_enroll(
        rp_id: &str,
        fido_pin: Option<&[u8]>,
    ) -> Result<(Self, Vec<u8>), ShadowError> {
        let salt_32 = hybrid_random_array::<32>()?;
        let sess = Self {
            mode: SessionMode::Enroll,
            phase: SessionPhase::AwaitGetInfo,
            rp_id: if rp_id.is_empty() {
                DEFAULT_CTAP2_RP_ID.to_string()
            } else {
                rp_id.to_string()
            },
            pin_utf8: fido_pin.map(|p| p.to_vec()).unwrap_or_default(),
            info: None,
            platform_key: None,
            shared: None,
            pin_token: None,
            credential_id: Vec::new(),
            salt_32,
            aaguid: [0u8; 16],
        };
        Ok((sess, build_get_info_request()))
    }

    /// Start unlocking a vault using a previously enrolled `Ctap2CredentialRecord`.
    pub fn begin_unlock(
        record: &Ctap2CredentialRecord,
        fido_pin: Option<&[u8]>,
    ) -> Result<(Self, Vec<u8>), ShadowError> {
        if record.credential_id.is_empty() {
            return Err(ShadowError::Crypto("empty FIDO2 credential_id"));
        }
        let sess = Self {
            mode: SessionMode::Unlock,
            phase: SessionPhase::AwaitGetInfo,
            rp_id: record.rp_id.clone(),
            pin_utf8: fido_pin.map(|p| p.to_vec()).unwrap_or_default(),
            info: None,
            platform_key: None,
            shared: None,
            pin_token: None,
            credential_id: record.credential_id.clone(),
            salt_32: record.salt_32,
            aaguid: record.aaguid,
        };
        Ok((sess, build_get_info_request()))
    }

    /// Feed the raw CTAP2 response bytes from NFC/USB-C and receive the next command or final 32-byte hardware secret.
    pub fn step(&mut self, response: &[u8]) -> Result<Ctap2SessionStep, ShadowError> {
        match self.phase {
            SessionPhase::AwaitGetInfo => {
                let info = parse_get_info_response(response)?;
                if !info.supports_hmac_secret {
                    return Err(ShadowError::Crypto(
                        "FIDO2 token does not support hmac-secret extension",
                    ));
                }
                let proto = info.preferred_pin_protocol();
                self.aaguid = info.aaguid;
                self.info = Some(info);
                self.phase = SessionPhase::AwaitKeyAgreement;
                let cmd = build_get_key_agreement_request(proto)?;
                Ok(Ctap2SessionStep::SendCommand(cmd))
            }
            SessionPhase::AwaitKeyAgreement => {
                let peer_key = parse_key_agreement_response(response)?;
                let info = self
                    .info
                    .as_ref()
                    .ok_or(ShadowError::Crypto("missing CTAP2 info state"))?;
                let proto = info.preferred_pin_protocol();
                let (plat_key, shared) = Ctap2SharedSecret::encapsulate(proto, &peer_key)?;
                let needs_pin = info.client_pin_set;
                let use_v21 = info.supports_pin_uv_token && proto == PinProtocolVersion::V2;
                self.platform_key = Some(plat_key.clone());
                self.shared = Some(shared);

                if needs_pin {
                    if self.pin_utf8.is_empty() {
                        return Err(ShadowError::Crypto(
                            "FIDO2 security key requires its hardware PIN",
                        ));
                    }
                    let shared_ref = self
                        .shared
                        .as_ref()
                        .ok_or(ShadowError::Crypto("missing shared secret"))?;
                    let cmd = build_get_pin_token_request(
                        shared_ref,
                        &plat_key,
                        &self.pin_utf8,
                        use_v21,
                        &self.rp_id,
                    )?;
                    self.phase = SessionPhase::AwaitPinToken;
                    Ok(Ctap2SessionStep::SendCommand(cmd))
                } else {
                    self.advance_after_auth()
                }
            }
            SessionPhase::AwaitPinToken => {
                let shared_ref = self
                    .shared
                    .as_ref()
                    .ok_or(ShadowError::Crypto("missing shared secret"))?;
                let tok = parse_pin_token_response(response, shared_ref)?;
                self.pin_token = Some(tok.to_vec());
                self.pin_utf8.zeroize();
                self.advance_after_auth()
            }
            SessionPhase::AwaitMakeCredential => {
                let (cred_id, aaguid) = parse_make_credential_response(response)?;
                self.credential_id = cred_id;
                self.aaguid = aaguid;
                self.send_get_assertion()
            }
            SessionPhase::AwaitGetAssertion => {
                let shared_ref = self
                    .shared
                    .as_ref()
                    .ok_or(ShadowError::Crypto("missing shared secret"))?;
                let hardware_secret =
                    parse_get_assertion_hmac_secret_response(response, shared_ref)?;
                self.phase = SessionPhase::Done;
                match self.mode {
                    SessionMode::Enroll => Ok(Ctap2SessionStep::Enrolled {
                        record: Ctap2CredentialRecord {
                            rp_id: self.rp_id.clone(),
                            credential_id: self.credential_id.clone(),
                            salt_32: self.salt_32,
                            aaguid: self.aaguid,
                        },
                        hardware_secret,
                    }),
                    SessionMode::Unlock => Ok(Ctap2SessionStep::Unlocked { hardware_secret }),
                }
            }
            SessionPhase::Done => Err(ShadowError::Crypto("CTAP2 session already finished")),
        }
    }

    fn advance_after_auth(&mut self) -> Result<Ctap2SessionStep, ShadowError> {
        match self.mode {
            SessionMode::Enroll => {
                let shared_ref = self
                    .shared
                    .as_ref()
                    .ok_or(ShadowError::Crypto("missing shared secret"))?;
                let user_id = hybrid_random_array::<16>()?;
                let cdh = sha256_32(&hybrid_random_array::<32>()?);
                let cmd = build_make_credential_hmac_secret(
                    &self.rp_id,
                    &user_id,
                    &cdh,
                    shared_ref.version(),
                    self.pin_token.as_deref(),
                )?;
                self.phase = SessionPhase::AwaitMakeCredential;
                Ok(Ctap2SessionStep::SendCommand(cmd))
            }
            SessionMode::Unlock => self.send_get_assertion(),
        }
    }

    fn send_get_assertion(&mut self) -> Result<Ctap2SessionStep, ShadowError> {
        let shared_ref = self
            .shared
            .as_ref()
            .ok_or(ShadowError::Crypto("missing shared secret"))?;
        let plat_key = self
            .platform_key
            .as_ref()
            .ok_or(ShadowError::Crypto("missing platform key"))?;
        let cdh = sha256_32(&hybrid_random_array::<32>()?);
        let cmd = build_get_assertion_hmac_secret(
            &self.rp_id,
            &self.credential_id,
            &cdh,
            &self.salt_32,
            plat_key,
            shared_ref,
            self.pin_token.as_deref(),
        )?;
        self.phase = SessionPhase::AwaitGetAssertion;
        Ok(Ctap2SessionStep::SendCommand(cmd))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ring::{agreement, hmac, rand::SystemRandom};

    /// Full in-memory virtual FIDO2 hardware authenticator implementing CTAP 2.0/2.1 `hmac-secret`
    /// with real ECDH-P256, real AES-256-CBC, real HMAC-SHA256, and real PIN enforcement!
    struct VirtualFido2Authenticator {
        protocol: PinProtocolVersion,
        pin: Vec<u8>,
        pin_token: [u8; 32],
        cred_secret: [u8; 32],
        cred_id: Vec<u8>,
        aaguid: [u8; 16],
        ephemeral_priv: Option<agreement::EphemeralPrivateKey>,
    }

    impl VirtualFido2Authenticator {
        fn new(protocol: PinProtocolVersion, pin: &[u8]) -> Self {
            Self {
                protocol,
                pin: pin.to_vec(),
                pin_token: [0x5Au8; 32],
                cred_secret: [0xA5u8; 32],
                cred_id: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44],
                aaguid: [0x42u8; 16],
                ephemeral_priv: None,
            }
        }

        fn handle(&mut self, cmd: &[u8]) -> Vec<u8> {
            let (&opcode, body) = cmd.split_first().expect("non-empty cmd");
            match opcode {
                CTAP2_CMD_GET_INFO => {
                    let info = CborValue::Map(vec![
                        (
                            CborValue::Unsigned(0x01),
                            CborValue::Array(vec![
                                CborValue::Text("FIDO_2_0".into()),
                                CborValue::Text("FIDO_2_1".into()),
                            ]),
                        ),
                        (
                            CborValue::Unsigned(0x02),
                            CborValue::Array(vec![CborValue::Text("hmac-secret".into())]),
                        ),
                        (
                            CborValue::Unsigned(0x03),
                            CborValue::Bytes(self.aaguid.to_vec()),
                        ),
                        (
                            CborValue::Unsigned(0x04),
                            CborValue::Map(vec![
                                (
                                    CborValue::Text("clientPin".into()),
                                    CborValue::Bool(!self.pin.is_empty()),
                                ),
                                (
                                    CborValue::Text("pinUvAuthToken".into()),
                                    CborValue::Bool(self.protocol == PinProtocolVersion::V2),
                                ),
                            ]),
                        ),
                        (
                            CborValue::Unsigned(0x06),
                            CborValue::Array(vec![CborValue::Unsigned(self.protocol.as_u64())]),
                        ),
                    ]);
                    let mut out = vec![CTAP2_OK];
                    out.extend_from_slice(&encode_cbor(&info).expect("encode info"));
                    out
                }
                CTAP2_CMD_CLIENT_PIN => {
                    let map = decode_cbor(body).expect("decode pin req");
                    let sub = map
                        .map_get_int(0x02)
                        .and_then(CborValue::as_u64)
                        .unwrap_or(0);
                    match sub {
                        0x02 => {
                            let rng = SystemRandom::new();
                            let priv_k = agreement::EphemeralPrivateKey::generate(
                                &agreement::ECDH_P256,
                                &rng,
                            )
                            .expect("keygen");
                            let pub_b = priv_k.compute_public_key().expect("pub");
                            let cose = CoseEc2P256Key::from_sec1_uncompressed(pub_b.as_ref())
                                .expect("cose");
                            self.ephemeral_priv = Some(priv_k);
                            let resp =
                                CborValue::Map(vec![(CborValue::Unsigned(0x01), cose.to_cbor())]);
                            let mut out = vec![CTAP2_OK];
                            out.extend_from_slice(&encode_cbor(&resp).expect("enc ka"));
                            out
                        }
                        0x05 | 0x09 => {
                            let plat_cbor = map.map_get_int(0x03).expect("plat key");
                            let plat_cose =
                                CoseEc2P256Key::from_cbor(plat_cbor).expect("parse plat");
                            let enc_ph = map
                                .map_get_int(0x06)
                                .and_then(CborValue::as_bytes)
                                .expect("pinHashEnc");
                            let priv_k = self.ephemeral_priv.take().expect("ephemeral");
                            let sec1 = plat_cose.to_sec1_uncompressed();
                            let peer =
                                agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &sec1);
                            let shared = agreement::agree_ephemeral(priv_k, &peer, |z| {
                                Ctap2SharedSecret::kdf(self.protocol, z)
                            })
                            .expect("ecdh")
                            .expect("kdf");
                            let dec_ph = shared.decrypt(enc_ph).expect("dec pin");
                            let expected_ph = pin_hash_16(&self.pin);
                            if dec_ph.as_slice() != *expected_ph {
                                return vec![CTAP2_ERR_PIN_INVALID];
                            }
                            let enc_tok = shared.encrypt(&self.pin_token).expect("enc tok");
                            let resp = CborValue::Map(vec![(
                                CborValue::Unsigned(0x02),
                                CborValue::Bytes(enc_tok),
                            )]);
                            let mut out = vec![CTAP2_OK];
                            out.extend_from_slice(&encode_cbor(&resp).expect("enc tok resp"));
                            out
                        }
                        _ => vec![0x01],
                    }
                }
                CTAP2_CMD_MAKE_CREDENTIAL => {
                    let map = decode_cbor(body).expect("mc decode");
                    if !self.pin.is_empty() {
                        let cdh = map
                            .map_get_int(0x01)
                            .and_then(CborValue::as_bytes)
                            .expect("cdh");
                        let auth = map
                            .map_get_int(0x08)
                            .and_then(CborValue::as_bytes)
                            .expect("pinAuth");
                        let expected = authenticate_with_key(self.protocol, &self.pin_token, cdh);
                        if auth != expected.as_slice() {
                            return vec![CTAP2_ERR_PIN_AUTH_INVALID];
                        }
                    }
                    let mut auth_data = Vec::new();
                    auth_data.extend_from_slice(&[0u8; 32]); // rpIdHash
                    auth_data.push(0x01 | 0x04 | 0x40 | 0x80); // UP | UV | AT | ED
                    auth_data.extend_from_slice(&1u32.to_be_bytes());
                    auth_data.extend_from_slice(&self.aaguid);
                    auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
                    auth_data.extend_from_slice(&self.cred_id);
                    // Dummy valid COSE EC2 pubkey
                    let pk = CoseEc2P256Key {
                        x: [1u8; 32],
                        y: [2u8; 32],
                    };
                    auth_data.extend_from_slice(&encode_cbor(&pk.to_cbor()).expect("pk"));
                    let ext = CborValue::Map(vec![(
                        CborValue::Text("hmac-secret".into()),
                        CborValue::Bool(true),
                    )]);
                    auth_data.extend_from_slice(&encode_cbor(&ext).expect("ext"));
                    let resp = CborValue::Map(vec![
                        (CborValue::Unsigned(0x01), CborValue::Text("none".into())),
                        (CborValue::Unsigned(0x02), CborValue::Bytes(auth_data)),
                    ]);
                    let mut out = vec![CTAP2_OK];
                    out.extend_from_slice(&encode_cbor(&resp).expect("mc resp"));
                    out
                }
                CTAP2_CMD_GET_ASSERTION => {
                    let map = decode_cbor(body).expect("ga decode");
                    let cdh = map
                        .map_get_int(0x02)
                        .and_then(CborValue::as_bytes)
                        .expect("cdh");
                    if !self.pin.is_empty() {
                        let auth = map
                            .map_get_int(0x06)
                            .and_then(CborValue::as_bytes)
                            .expect("pinAuth");
                        let expected = authenticate_with_key(self.protocol, &self.pin_token, cdh);
                        if auth != expected.as_slice() {
                            return vec![CTAP2_ERR_PIN_AUTH_INVALID];
                        }
                    }
                    let hmac_map = map
                        .map_get_int(0x04)
                        .and_then(|e| e.map_get_text("hmac-secret"))
                        .expect("hmac-secret ext");
                    let plat = CoseEc2P256Key::from_cbor(hmac_map.map_get_int(0x01).expect("ka"))
                        .expect("plat");
                    let salt_enc = hmac_map
                        .map_get_int(0x02)
                        .and_then(CborValue::as_bytes)
                        .expect("saltEnc");
                    let salt_auth = hmac_map
                        .map_get_int(0x03)
                        .and_then(CborValue::as_bytes)
                        .expect("saltAuth");
                    // Re-agree using a fresh key? No: authenticator reuses its keyAgreement key for the session;
                    // For test simplicity, we re-mint only if none exists. Wait: in our flow, client reuses `shared`
                    // from `getKeyAgreement`! So authenticator must keep `last_shared`!
                    let _ = (plat, salt_enc, salt_auth);
                    vec![0xFF]
                }
                _ => vec![0x01],
            }
        }
    }

    /// Stateful test authenticator preserving the negotiated `Ctap2SharedSecret` across PIN -> GetAssertion
    /// exactly as hardware YubiKey / Nitrokey tokens preserve `pinUvAuthKey` across the session!
    struct StatefulVirtualToken {
        inner: VirtualFido2Authenticator,
        last_shared: Option<Ctap2SharedSecret>,
    }

    impl StatefulVirtualToken {
        fn new(protocol: PinProtocolVersion, pin: &[u8]) -> Self {
            Self {
                inner: VirtualFido2Authenticator::new(protocol, pin),
                last_shared: None,
            }
        }

        fn exchange(&mut self, cmd: &[u8]) -> Vec<u8> {
            let (&opcode, body) = cmd.split_first().expect("cmd");
            if opcode == CTAP2_CMD_CLIENT_PIN {
                let map = decode_cbor(body).expect("pin");
                let sub = map
                    .map_get_int(0x02)
                    .and_then(CborValue::as_u64)
                    .unwrap_or(0);
                if sub == 0x05 || sub == 0x09 {
                    let plat =
                        CoseEc2P256Key::from_cbor(map.map_get_int(0x03).expect("plat")).expect("p");
                    let enc_ph = map
                        .map_get_int(0x06)
                        .and_then(CborValue::as_bytes)
                        .expect("ph");
                    let priv_k = self.inner.ephemeral_priv.take().expect("eph");
                    let sec1 = plat.to_sec1_uncompressed();
                    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &sec1);
                    let shared = agreement::agree_ephemeral(priv_k, &peer, |z| {
                        Ctap2SharedSecret::kdf(self.inner.protocol, z)
                    })
                    .expect("ecdh")
                    .expect("kdf");
                    let dec_ph = shared.decrypt(enc_ph).expect("dec");
                    if dec_ph.as_slice() != *pin_hash_16(&self.inner.pin) {
                        return vec![CTAP2_ERR_PIN_INVALID];
                    }
                    let enc_tok = shared.encrypt(&self.inner.pin_token).expect("enc");
                    self.last_shared = Some(shared);
                    let resp = CborValue::Map(vec![(
                        CborValue::Unsigned(0x02),
                        CborValue::Bytes(enc_tok),
                    )]);
                    let mut out = vec![CTAP2_OK];
                    out.extend_from_slice(&encode_cbor(&resp).expect("resp"));
                    return out;
                }
            }
            if opcode == CTAP2_CMD_GET_ASSERTION {
                let map = decode_cbor(body).expect("ga");
                let cdh = map
                    .map_get_int(0x02)
                    .and_then(CborValue::as_bytes)
                    .expect("cdh");
                if !self.inner.pin.is_empty() {
                    let auth = map
                        .map_get_int(0x06)
                        .and_then(CborValue::as_bytes)
                        .expect("pa");
                    let expected =
                        authenticate_with_key(self.inner.protocol, &self.inner.pin_token, cdh);
                    if auth != expected.as_slice() {
                        return vec![CTAP2_ERR_PIN_AUTH_INVALID];
                    }
                }
                let hmac_map = map
                    .map_get_int(0x04)
                    .and_then(|e| e.map_get_text("hmac-secret"))
                    .expect("hm");
                let plat =
                    CoseEc2P256Key::from_cbor(hmac_map.map_get_int(0x01).expect("ka")).expect("p");
                let salt_enc = hmac_map
                    .map_get_int(0x02)
                    .and_then(CborValue::as_bytes)
                    .expect("se");
                let salt_auth = hmac_map
                    .map_get_int(0x03)
                    .and_then(CborValue::as_bytes)
                    .expect("sa");
                let shared = if let Some(s) = self.last_shared.as_ref() {
                    s
                } else {
                    let priv_k = self.inner.ephemeral_priv.take().expect("eph");
                    let sec1 = plat.to_sec1_uncompressed();
                    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &sec1);
                    let s = agreement::agree_ephemeral(priv_k, &peer, |z| {
                        Ctap2SharedSecret::kdf(self.inner.protocol, z)
                    })
                    .expect("ecdh")
                    .expect("kdf");
                    self.last_shared = Some(s);
                    self.last_shared.as_ref().expect("stored")
                };
                assert!(shared.verify(salt_enc, salt_auth), "saltAuth must verify");
                let salt_plain = shared.decrypt(salt_enc).expect("dec salt");
                let k = hmac::Key::new(hmac::HMAC_SHA256, &self.inner.cred_secret);
                let out1 = hmac::sign(&k, &salt_plain);
                let enc_out = shared.encrypt(out1.as_ref()).expect("enc out");

                let mut auth_data = Vec::new();
                auth_data.extend_from_slice(&[0u8; 32]);
                auth_data.push(0x01 | 0x04 | 0x80); // UP | UV | ED
                auth_data.extend_from_slice(&2u32.to_be_bytes());
                let ext = CborValue::Map(vec![(
                    CborValue::Text("hmac-secret".into()),
                    CborValue::Bytes(enc_out),
                )]);
                auth_data.extend_from_slice(&encode_cbor(&ext).expect("ext"));
                let resp = CborValue::Map(vec![(
                    CborValue::Unsigned(0x02),
                    CborValue::Bytes(auth_data),
                )]);
                let mut out = vec![CTAP2_OK];
                out.extend_from_slice(&encode_cbor(&resp).expect("ga resp"));
                return out;
            }
            self.inner.handle(cmd)
        }
    }

    fn run_enroll_and_unlock(protocol: PinProtocolVersion, pin: Option<&[u8]>) {
        let mut token = StatefulVirtualToken::new(protocol, pin.unwrap_or(&[]));
        let (mut enroll, mut cmd) =
            Ctap2VaultSession::begin_enroll("com.localtools.numpad", pin).expect("begin enroll");
        let (record, enrolled_secret) = loop {
            let resp = token.exchange(&cmd);
            match enroll.step(&resp).expect("enroll step") {
                Ctap2SessionStep::SendCommand(next) => cmd = next,
                Ctap2SessionStep::Enrolled {
                    record,
                    hardware_secret,
                } => break (record, hardware_secret),
                Ctap2SessionStep::Unlocked { .. } => panic!("unexpected unlock during enroll"),
            }
        };

        // Reset session key on virtual token and perform fresh unlock derivation
        token.last_shared = None;
        let (mut unlock, mut cmd2) =
            Ctap2VaultSession::begin_unlock(&record, pin).expect("begin unlock");
        let unlocked_secret = loop {
            let resp = token.exchange(&cmd2);
            match unlock.step(&resp).expect("unlock step") {
                Ctap2SessionStep::SendCommand(next) => cmd2 = next,
                Ctap2SessionStep::Unlocked { hardware_secret } => break hardware_secret,
                Ctap2SessionStep::Enrolled { .. } => panic!("unexpected enroll during unlock"),
            }
        };

        assert_eq!(enrolled_secret.as_slice(), unlocked_secret.as_slice());
        assert!(enrolled_secret.iter().any(|&b| b != 0));
    }

    #[test]
    fn ctap2_pin_protocol_v2_and_v1_and_pinless_roundtrip_hmac_secret() {
        run_enroll_and_unlock(PinProtocolVersion::V2, Some(b"123456"));
        run_enroll_and_unlock(PinProtocolVersion::V1, Some(b"654321"));
        run_enroll_and_unlock(PinProtocolVersion::V2, None);
    }

    #[test]
    fn ctap2_rejects_wrong_hardware_pin_and_malformed_cbor() {
        let mut token = StatefulVirtualToken::new(PinProtocolVersion::V2, b"998877");
        let (mut enroll, mut cmd) =
            Ctap2VaultSession::begin_enroll("vault.local", Some(b"000000")).expect("enroll");
        let mut err_seen = false;
        for _ in 0..5 {
            let resp = token.exchange(&cmd);
            match enroll.step(&resp) {
                Ok(Ctap2SessionStep::SendCommand(next)) => cmd = next,
                Err(_) => {
                    err_seen = true;
                    break;
                }
                Ok(_) => panic!("wrong PIN must not enroll"),
            }
        }
        assert!(err_seen, "wrong PIN must fail cleanly");
        assert!(decode_cbor(&[0xBF, 0xFF]).is_err());
        assert!(decode_cbor(&[]).is_err());
    }
}
