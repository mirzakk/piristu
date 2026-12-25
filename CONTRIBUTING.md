# Contributing to Piristu

Thank you for your interest in contributing to **Piristu** (`SHADOW-Ω`). Because Piristu is engineered for high-risk, nation-state threat models, every pull request must uphold our strict security, memory-safety, and reproducibility invariants.

## Non-Negotiable Engineering Invariants

1. **Zero Unsafe Rust Outside FFI/Memlock:** Every crate and server binary except `crates/shadow-memlock` and `crates/shadow-ffi/src/jni_bridge.rs` **must** carry `#![forbid(unsafe_code)]`.
2. **Zero Production `unwrap()` / `expect()`:** Workspace Clippy lints deny `unwrap_used` and `expect_used`. All runtime errors must be handled explicitly with bounded fallback or typed `Result`.
3. **Zero GMS / Zero Firebase:** Never add `com.google.android.gms`, `com.google.firebase`, Crashlytics, Play Integrity, or proprietary telemetry SDKs to `android/`.
4. **Zero Plaintext Wire Headers & Uniform Cells:** Network payloads must remain outer-AEAD sealed with constant-size wire framing.
5. **Reproducible Builds:** Do not introduce host timestamps, absolute filesystem paths, or nondeterministic packaging into native JNI libraries or APKs.

## Local Pre-PR Checklist

Before opening a pull request, run all local verification gates:

```bash
# 1. Format & lint
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

# 2. Full Debug + Release tests (including constant-time dudect checks)
cargo test --workspace --all-targets --locked
cargo test --workspace --release --locked

# 3. Verify all 30 libFuzzer targets compile
cargo check --manifest-path fuzz/Cargo.toml

# 4. Supply-chain audit (if cargo-deny is installed)
cargo deny check advisories licenses bans sources
```

For Android changes:
```bash
cd android
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease --no-daemon
```

## Reporting Security Issues

**Never** open a public issue or PR for a security vulnerability. Use [GitHub Private Security Advisories](https://github.com/mirzakk/piristu/security/advisories/new) as described in [SECURITY.md](SECURITY.md).

## License

By contributing to Piristu, you agree that your contributions are submitted under the [Piristu Non-Commercial Personal Use License v1.0 (PNPL-1.0)](LICENSE) and grant the Licensor perpetual rights to maintain, distribute, and license those contributions as part of Piristu. Commercial use of Piristu remains strictly prohibited without separate written permission from the Licensor.
