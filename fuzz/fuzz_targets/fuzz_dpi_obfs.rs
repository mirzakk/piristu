#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_transport::obfuscation::{
    DpiObfuscationMode, build_obfuscator_for_mode, parse_dpi_mode_strict,
};

fuzz_target!(|data: &[u8]| {
    let key = [0xA5u8; 32];
    for mode in [
        DpiObfuscationMode::AmneziaWg,
        DpiObfuscationMode::QuicMasque,
        DpiObfuscationMode::WebTunnel,
        DpiObfuscationMode::SnowflakeBridge,
        DpiObfuscationMode::XtlsReality,
    ] {
        let obfs = build_obfuscator_for_mode(mode, key);
        let _ = obfs.unwrap_frame(data);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_dpi_mode_strict(s);
    }
});
