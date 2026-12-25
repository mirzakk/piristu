#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::padding::{UniformCellReassembler, unpad_fixed};
use shadow_types::{BlindedEpochId, SecretBytes, WireEnvelope};

fuzz_target!(|data: &[u8]| {
    let _ = WireEnvelope::new_checked(data.to_vec());
    let _ = postcard::from_bytes::<WireEnvelope>(data);
    let _ = unpad_fixed(data);
    let key = SecretBytes::from_array([0x22u8; 32]);
    let epoch = BlindedEpochId([0x44u8; 32]);
    let mut reassembler = UniformCellReassembler::new();
    for chunk in data.chunks(4096).take(8) {
        if let Ok(env) = WireEnvelope::new_checked(chunk.to_vec()) {
            let _ = reassembler.ingest_sealed_envelope(&key, &epoch, &env);
        }
    }
});
