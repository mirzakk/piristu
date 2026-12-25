#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_aont::{NetworkShare, aont_decode, combine_verified_subsets};

fuzz_target!(|data: &[u8]| {
    let _ = aont_decode(data);
    if let Ok(shares) = postcard::from_bytes::<Vec<NetworkShare>>(data) {
        if shares.len() <= 10 && shares.iter().all(|s| s.y_bytes.len() <= 65_536) {
            let _ = combine_verified_subsets(&shares);
        }
    }
});
