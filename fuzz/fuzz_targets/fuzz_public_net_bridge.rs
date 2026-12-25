#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_public_net::BridgeLineSpec;

fuzz_target!(|data: &[u8]| {
    if data.len() > 4096 {
        return;
    }
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = BridgeLineSpec::parse(s);
    }
});
