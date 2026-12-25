#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_omr::{
    OmrClue, RlwePoly, RlweSecretKey, SingleServerLatticePirQuery,
    evaluate_single_server_lattice_pir,
};
use std::sync::OnceLock;

fn cached_sk() -> &'static RlweSecretKey {
    static SK: OnceLock<RlweSecretKey> = OnceLock::new();
    SK.get_or_init(|| RlweSecretKey::generate().unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(query) = postcard::from_bytes::<SingleServerLatticePirQuery>(data) {
        let bucket = vec![vec![0xAAu8; 64]; 4];
        let _ = evaluate_single_server_lattice_pir(&bucket, &query);
    }
    if let Ok(poly) = postcard::from_bytes::<RlwePoly>(data) {
        let _ = poly.validate();
    }
    if let Ok(clue) = postcard::from_bytes::<OmrClue>(data) {
        let _ = cached_sk().detect_clue(&clue);
    }
});
