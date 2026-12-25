#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::smp::{SmpFrame, SmpSession};

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = postcard::from_bytes::<SmpFrame>(data) {
        if let Ok(mut initiator) = SmpSession::new([0x11u8; 32], "secret") {
            let _ = initiator.initiate("verify?".into());
            let _ = initiator.process_step2(&frame);
            let _ = initiator.finalize(&frame);
        }
        if let Ok(mut responder) = SmpSession::new([0x11u8; 32], "secret") {
            let _ = responder.respond(&frame);
            let _ = responder.process_step3_and_verify(&frame);
        }
    }
});
