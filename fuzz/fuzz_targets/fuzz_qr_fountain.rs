#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_airgap::{OpticalFountainDecoder, OpticalFountainDroplet};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let mut dec = OpticalFountainDecoder::new();
        for line in text.lines().take(64) {
            if let Ok(droplet) = OpticalFountainDroplet::from_qr_uri(line.trim()) {
                let _ = dec.ingest_droplet(droplet);
            }
        }
    }
});
