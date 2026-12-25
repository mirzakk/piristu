#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::kem::HybridKemKeypair;
use shadow_transport::adapters::{PqSphinxPacket, SphinxReplayCache};
use std::sync::OnceLock;

fn hop_kp() -> &'static HybridKemKeypair {
    static KP: OnceLock<HybridKemKeypair> = OnceLock::new();
    KP.get_or_init(|| HybridKemKeypair::generate().unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(pkt) = postcard::from_bytes::<PqSphinxPacket>(data) {
        let _ = pkt.peel_hop("fuzz-hop-0", hop_kp());
    }
    let mut cache = SphinxReplayCache::new(64);
    for chunk in data.chunks_exact(32).take(16) {
        let mut tag = [0u8; 32];
        tag.copy_from_slice(chunk);
        let _ = cache.check_and_insert(tag);
    }
});
