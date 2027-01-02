#![no_main]

use libfuzzer_sys::fuzz_target;
use shadow_ctap2::{
    cbor::decode_cbor_prefix, parse_get_info_response, parse_key_agreement_response,
    parse_make_credential_response,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_cbor_prefix(data);
    let _ = parse_get_info_response(data);
    let _ = parse_key_agreement_response(data);
    let _ = parse_make_credential_response(data);
});
