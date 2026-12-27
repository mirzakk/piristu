#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_mixnode::{MixNodeEngine, MixNodeRequest};
use shadow_transport::adapters::PqNoiseEndpointIdentity;
use std::sync::{Arc, OnceLock};

fn rt_and_engine() -> (&'static tokio::runtime::Runtime, &'static Arc<MixNodeEngine>) {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    static ENG: OnceLock<Arc<MixNodeEngine>> = OnceLock::new();
    let rt = RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    });
    let eng = ENG.get_or_init(|| {
        let id = Arc::new(PqNoiseEndpointIdentity::generate().unwrap());
        MixNodeEngine::new("fuzz-mix-0".into(), id, 0)
    });
    (rt, eng)
}

fuzz_target!(|data: &[u8]| {
    let (rt, eng) = rt_and_engine();
    if let Ok(req) = postcard::from_bytes::<MixNodeRequest>(data) {
        let _ = rt.block_on(eng.handle_request(req));
    }
});
