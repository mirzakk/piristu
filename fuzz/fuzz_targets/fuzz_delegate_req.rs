#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_delegate::{DelegateRequest, ObliviousDelegateEngine};
use shadow_transport::shaper::ShaperConfig;
use std::sync::{Arc, OnceLock};

fn rt_and_delegate() -> (
    &'static tokio::runtime::Runtime,
    &'static Arc<ObliviousDelegateEngine>,
) {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    static ENG: OnceLock<Arc<ObliviousDelegateEngine>> = OnceLock::new();
    let rt = RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    });
    let eng = ENG.get_or_init(|| {
        ObliviousDelegateEngine::new_threshold_shard(ShaperConfig::default(), 1, 2, 3)
    });
    (rt, eng)
}

fuzz_target!(|data: &[u8]| {
    let (rt, eng) = rt_and_delegate();
    if let Ok(req) = postcard::from_bytes::<DelegateRequest>(data) {
        let _ = rt.block_on(eng.handle_request(req));
    }
});
