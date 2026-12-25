#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_transport::obfuscation::{
    AmneziaWgObfuscator, ObfuscatedLink, QuicMasqueObfuscator, SnowflakeBridgeObfuscator,
    WebTunnelTlsObfuscator, XtlsRealityObfuscator,
};
use shadow_types::SecretBytes;

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let key = SecretBytes::from_array([0x42u8; 32]);
    let _ = AmneziaWgObfuscator::new(key.clone(), *b"SHWG", 8, 32).unwrap_frame(data);
    let _ = QuicMasqueObfuscator::new(key.clone()).unwrap_frame(data);
    let _ = WebTunnelTlsObfuscator::new("cdn.example.com".into(), "/ws".into())
        .unwrap_frame(data);
    let _ = SnowflakeBridgeObfuscator::new(key.clone()).unwrap_frame(data);
    let _ = XtlsRealityObfuscator::new(key, "cdn.example.com".into(), [0x11u8; 8])
        .unwrap_frame(data);
});
