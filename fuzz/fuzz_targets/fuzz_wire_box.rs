#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_box::{BlindedSlotStore, BoxRequest, ProofOfWorkStamp};
use shadow_types::BlindedEpochId;
use std::sync::{Arc, OnceLock};

fn rt_and_store() -> (&'static tokio::runtime::Runtime, &'static Arc<BlindedSlotStore>) {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    static STORE: OnceLock<Arc<BlindedSlotStore>> = OnceLock::new();
    let rt = RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    });
    let st = STORE.get_or_init(|| BlindedSlotStore::with_limits(64, 4));
    (rt, st)
}

fuzz_target!(|data: &[u8]| {
    let (rt, store) = rt_and_store();
    if let Ok(req) = postcard::from_bytes::<BoxRequest>(data) {
        let _ = rt.block_on(store.handle_request(req));
    }
    if let Ok(stamp) = postcard::from_bytes::<ProofOfWorkStamp>(data) {
        let _ = stamp.verify(&BlindedEpochId([0x42u8; 32]), 12);
    }
});
