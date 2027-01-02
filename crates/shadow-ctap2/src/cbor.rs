//! Strict, recursion-bounded Canonical CTAP2 CBOR Encoder & Decoder (RFC 8949 / FIDO2 CTAP 2.1 §6).
//!
//! Zero external CBOR parser dependencies, `#![forbid(unsafe_code)]`, bounded depth & item count
//! to protect against malformed or malicious USB-C / NFC authenticators.

use shadow_types::ShadowError;

const MAX_CBOR_DEPTH: usize = 8;
const MAX_CBOR_ITEMS: usize = 256;
const MAX_CBOR_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Bool(bool),
    Null,
}

impl CborValue {
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Unsigned(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Unsigned(v) => i64::try_from(v).ok(),
            Self::Negative(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            Self::Map(m) => Some(m.as_slice()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    pub fn map_get_int(&self, key: i64) -> Option<&CborValue> {
        let entries = self.as_map()?;
        entries.iter().find_map(|(k, v)| {
            if k.as_i64() == Some(key) {
                Some(v)
            } else {
                None
            }
        })
    }

    pub fn map_get_text(&self, key: &str) -> Option<&CborValue> {
        let entries = self.as_map()?;
        entries.iter().find_map(|(k, v)| {
            if k.as_text() == Some(key) {
                Some(v)
            } else {
                None
            }
        })
    }
}

fn encode_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let maj = (major & 0x07) << 5;
    if val < 24 {
        out.push(maj | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(maj | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(maj | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(maj | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(maj | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Encode `CborValue` into CTAP2 canonical CBOR (keys in maps are sorted by canonical encoded key bytes:
/// shorter key bytes first, then lexicographical per FIDO2 CTAP2 Canonical CBOR §6!).
pub fn encode_cbor(val: &CborValue) -> Result<Vec<u8>, ShadowError> {
    let mut out = Vec::with_capacity(128);
    encode_cbor_into(val, &mut out, 0)?;
    if out.len() > MAX_CBOR_BYTES {
        return Err(ShadowError::Serialization(
            "CBOR output exceeds size cap".into(),
        ));
    }
    Ok(out)
}

fn encode_cbor_into(val: &CborValue, out: &mut Vec<u8>, depth: usize) -> Result<(), ShadowError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(ShadowError::Serialization(
            "CBOR nesting depth exceeded".into(),
        ));
    }
    match val {
        CborValue::Unsigned(n) => encode_head(out, 0, *n),
        CborValue::Negative(n) => {
            if *n >= 0 {
                encode_head(out, 0, *n as u64);
            } else {
                // CBOR negative int encodes (-1 - n) as major type 1
                let mag = (-1i128 - i128::from(*n)) as u64;
                encode_head(out, 1, mag);
            }
        }
        CborValue::Bytes(b) => {
            encode_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            let b = s.as_bytes();
            encode_head(out, 3, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Array(items) => {
            encode_head(out, 4, items.len() as u64);
            for item in items {
                encode_cbor_into(item, out, depth + 1)?;
            }
        }
        CborValue::Map(entries) => {
            let mut encoded_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::new();
                let mut vb = Vec::new();
                encode_cbor_into(k, &mut kb, depth + 1)?;
                encode_cbor_into(v, &mut vb, depth + 1)?;
                encoded_pairs.push((kb, vb));
            }
            // CTAP2 Canonical CBOR Map Key Ordering:
            // 1. Lower major type first (major type is high 3 bits of first byte)
            // 2. Shorter encoded byte length first
            // 3. Lexicographic byte comparison
            encoded_pairs.sort_by(|(ka, _), (kb, _)| {
                let ma = ka.first().copied().unwrap_or(0) >> 5;
                let mb = kb.first().copied().unwrap_or(0) >> 5;
                ma.cmp(&mb)
                    .then_with(|| ka.len().cmp(&kb.len()))
                    .then_with(|| ka.cmp(kb))
            });
            encode_head(out, 5, encoded_pairs.len() as u64);
            for (kb, vb) in encoded_pairs {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        CborValue::Bool(false) => out.push(0xF4),
        CborValue::Bool(true) => out.push(0xF5),
        CborValue::Null => out.push(0xF6),
    }
    Ok(())
}

/// Decode a single CTAP2 CBOR item from `input`, returning `(value, bytes_consumed)`.
pub fn decode_cbor_prefix(input: &[u8]) -> Result<(CborValue, usize), ShadowError> {
    if input.is_empty() || input.len() > MAX_CBOR_BYTES {
        return Err(ShadowError::Serialization(
            "CBOR input empty or oversized".into(),
        ));
    }
    let mut pos = 0usize;
    let mut items_seen = 0usize;
    let val = decode_item(input, &mut pos, 0, &mut items_seen)?;
    Ok((val, pos))
}

/// Decode a complete CBOR buffer requiring zero trailing garbage.
pub fn decode_cbor(input: &[u8]) -> Result<CborValue, ShadowError> {
    let (val, consumed) = decode_cbor_prefix(input)?;
    if consumed != input.len() {
        return Err(ShadowError::Serialization(
            "trailing bytes after CBOR item".into(),
        ));
    }
    Ok(val)
}

fn read_bytes<'a>(input: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], ShadowError> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| ShadowError::Serialization("CBOR length overflow".into()))?;
    if end > input.len() {
        return Err(ShadowError::Serialization("CBOR truncated".into()));
    }
    let slice = &input[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_arg(input: &[u8], pos: &mut usize, addl: u8) -> Result<u64, ShadowError> {
    match addl {
        0..=23 => Ok(u64::from(addl)),
        24 => {
            let b = read_bytes(input, pos, 1)?;
            Ok(u64::from(b[0]))
        }
        25 => {
            let b = read_bytes(input, pos, 2)?;
            Ok(u64::from(u16::from_be_bytes([b[0], b[1]])))
        }
        26 => {
            let b = read_bytes(input, pos, 4)?;
            Ok(u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
        }
        27 => {
            let b = read_bytes(input, pos, 8)?;
            Ok(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        _ => Err(ShadowError::Serialization(
            "unsupported CBOR indefinite/reserved additional info".into(),
        )),
    }
}

fn decode_item(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    items_seen: &mut usize,
) -> Result<CborValue, ShadowError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(ShadowError::Serialization(
            "CBOR nesting depth exceeded".into(),
        ));
    }
    *items_seen = items_seen
        .checked_add(1)
        .ok_or_else(|| ShadowError::Serialization("CBOR item count overflow".into()))?;
    if *items_seen > MAX_CBOR_ITEMS {
        return Err(ShadowError::Serialization(
            "CBOR item limit exceeded".into(),
        ));
    }
    let first = read_bytes(input, pos, 1)?[0];
    let major = first >> 5;
    let addl = first & 0x1F;
    match major {
        0 => {
            let v = read_arg(input, pos, addl)?;
            Ok(CborValue::Unsigned(v))
        }
        1 => {
            let v = read_arg(input, pos, addl)?;
            let neg = -1i128 - i128::from(v);
            let n = i64::try_from(neg).map_err(|_| {
                ShadowError::Serialization("CBOR negative int out of i64 range".into())
            })?;
            Ok(CborValue::Negative(n))
        }
        2 => {
            let len = usize::try_from(read_arg(input, pos, addl)?)
                .map_err(|_| ShadowError::Serialization("CBOR bytes length overflow".into()))?;
            if len > MAX_CBOR_BYTES {
                return Err(ShadowError::Serialization(
                    "CBOR byte string too large".into(),
                ));
            }
            let b = read_bytes(input, pos, len)?;
            Ok(CborValue::Bytes(b.to_vec()))
        }
        3 => {
            let len = usize::try_from(read_arg(input, pos, addl)?)
                .map_err(|_| ShadowError::Serialization("CBOR text length overflow".into()))?;
            if len > MAX_CBOR_BYTES {
                return Err(ShadowError::Serialization(
                    "CBOR text string too large".into(),
                ));
            }
            let b = read_bytes(input, pos, len)?;
            let s = core::str::from_utf8(b)
                .map_err(|_| ShadowError::Serialization("CBOR text not valid UTF-8".into()))?;
            Ok(CborValue::Text(s.to_string()))
        }
        4 => {
            let len = usize::try_from(read_arg(input, pos, addl)?)
                .map_err(|_| ShadowError::Serialization("CBOR array length overflow".into()))?;
            if len > MAX_CBOR_ITEMS {
                return Err(ShadowError::Serialization("CBOR array too large".into()));
            }
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                out.push(decode_item(input, pos, depth + 1, items_seen)?);
            }
            Ok(CborValue::Array(out))
        }
        5 => {
            let len = usize::try_from(read_arg(input, pos, addl)?)
                .map_err(|_| ShadowError::Serialization("CBOR map length overflow".into()))?;
            if len > MAX_CBOR_ITEMS {
                return Err(ShadowError::Serialization("CBOR map too large".into()));
            }
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                let k = decode_item(input, pos, depth + 1, items_seen)?;
                let v = decode_item(input, pos, depth + 1, items_seen)?;
                out.push((k, v));
            }
            Ok(CborValue::Map(out))
        }
        7 => match addl {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 | 23 => Ok(CborValue::Null),
            _ => Err(ShadowError::Serialization(
                "unsupported CBOR simple/float value".into(),
            )),
        },
        _ => Err(ShadowError::Serialization(
            "unsupported CBOR major type".into(),
        )),
    }
}
