#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_core::human_shield::{StylometryAndWatermarkGuard, StylometryNeutralizer};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = StylometryAndWatermarkGuard::sanitize_and_audit(text);
        let _ = StylometryNeutralizer::neutralize(text);
    }
});
