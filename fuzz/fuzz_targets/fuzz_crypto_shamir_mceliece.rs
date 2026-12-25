#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_aont::{NetworkShare, combine_verified_subsets};
use shadow_crypto::code_kem::QcCodeCiphertext;

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let _ = postcard::from_bytes::<QcCodeCiphertext>(data);
    if let Ok(shares) = postcard::from_bytes::<Vec<NetworkShare>>(data) {
        let _ = combine_verified_subsets(&shares);
    }
});
