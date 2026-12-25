#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_omr::{CompressedMatrixPirQuery, RlwePoly};

fuzz_target!(|data: &[u8]| {
    if data.len() > 131_072 {
        return;
    }
    let _ = RlwePoly::unpack_23bit(data);
    let _ = postcard::from_bytes::<CompressedMatrixPirQuery>(data);
});
