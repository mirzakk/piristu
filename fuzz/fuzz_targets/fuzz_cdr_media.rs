#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_cdr::{MediaSanitizer, StrictCdrGuard};

fuzz_target!(|data: &[u8]| {
    let guard = StrictCdrGuard::default();
    for name in [
        "fuzz.png",
        "fuzz.jpg",
        "fuzz.webp",
        "fuzz.gif",
        "fuzz.mp4",
        "fuzz.svg",
        "fuzz.pdf",
        "fuzz.rtf",
        "fuzz.zip",
        "fuzz.ogg",
        "fuzz.bin",
    ] {
        let _ = guard.disarm_and_reconstruct(data, name);
    }
});
