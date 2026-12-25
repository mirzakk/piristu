#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_vault::{AirGappedBackup, VaultKdfParams};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = AirGappedBackup::import_streaming(
        &mut cursor,
        b"fuzz-passphrase",
        VaultKdfParams::fast_test(),
    );
});
