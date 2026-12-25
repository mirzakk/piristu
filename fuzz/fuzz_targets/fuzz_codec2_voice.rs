#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_media::codec2_voice::decode_codec2_frame;
use shadow_media::voice_note::decode_shadow_voice_frame;

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let _ = decode_codec2_frame(data);
    let _ = decode_shadow_voice_frame(data);
});
