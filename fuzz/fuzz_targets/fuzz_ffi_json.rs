#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_ffi::ShadowFfiController;
use std::sync::OnceLock;

fn cached_ctrl() -> &'static ShadowFfiController {
    static CTRL: OnceLock<ShadowFfiController> = OnceLock::new();
    CTRL.get_or_init(|| ShadowFfiController::new().unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(cmd_json) = std::str::from_utf8(data) {
        let _ = cached_ctrl().dispatch_json(cmd_json);
    }
});
