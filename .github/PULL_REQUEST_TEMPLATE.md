## Summary
Describe the changes and why they are needed.

## Security & Verification Checklist
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes (zero production `unwrap`/`expect`)
- [ ] `#![forbid(unsafe_code)]` preserved across all non-exempt crates/servers
- [ ] `cargo test --workspace --all-targets --locked` and `--release` pass
- [ ] `cargo check --manifest-path fuzz/Cargo.toml` passes (30 fuzz targets)
- [ ] Android changes verified with `:app:testDebugUnitTest`, `:app:lintDebug` (0 errors), and Zero-GMS check
- [ ] No personal paths, credentials, keys, `.so`, or `.apk` binaries staged
