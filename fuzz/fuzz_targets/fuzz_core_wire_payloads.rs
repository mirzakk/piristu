#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_types::model::{ChatMessage, MessageBody};

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let _ = postcard::from_bytes::<MessageBody>(data);
    let _ = postcard::from_bytes::<ChatMessage>(data);
});
