#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_cdr::mp4_scrubber::scrub_mp4_metadata;

fuzz_target!(|data: &[u8]| {
    let _ = scrub_mp4_metadata(data);
});
