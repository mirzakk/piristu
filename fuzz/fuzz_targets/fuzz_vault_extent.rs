#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_vault::{ForensicVaultSession, PoolConfig, VaultCredentials};

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    let dir = std::env::temp_dir().join(format!("shadow_fuzz_extent_dir_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("blob_cache_0.bin");
    if std::fs::write(&path, data).is_ok() {
        let _ = ForensicVaultSession::open_directory(
            &dir,
            PoolConfig::fast_test(),
            &VaultCredentials::pin_only(b"fuzz-pin"),
        );
        let _ = std::fs::remove_file(&path);
    }
});
