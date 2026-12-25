#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_airgap::{AirGapTransferBundle, OpticalFountainDroplet};

fuzz_target!(|data: &[u8]| {
    if data.len() > 32_768 {
        return;
    }
    let _ = postcard::from_bytes::<AirGapTransferBundle>(data);
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = OpticalFountainDroplet::from_qr_uri(s);
    }
});
