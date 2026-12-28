# Piristu (`SHADOW-Ω`) Verification & Evidence Report

This report separates **automated CI-verified gates** (reproducible on every push/PR in GitHub Actions) from **local emulator and forensic test suites** (reproducible by any researcher with Android SDK/QEMU), and explicitly documents formal-model boundaries and supply-chain policy exemptions.

> [!CAUTION]
> **Independent Audit Status:** All checks below are **author-run automated engineering and formal-model verification gates**. Piristu has **not yet been audited by an independent third-party cryptography or mobile security firm**.

---

## 1. Automated CI Gates (`.github/workflows/ci.yml`)

Every commit to `main` and every pull request must pass all 6 independent GitHub Actions jobs:

| CI Job | Exact Command / Tool | What It Verifies |
|---|---|---|
| **Rust Security, Lint, Tests & 30 Fuzz Targets** | `cargo fmt --all -- --check`, `clippy --workspace --all-targets --locked -- -D warnings`, `^#![forbid(unsafe_code)]` scan (19/21 crates), `cargo test --workspace --all-targets --locked`, `cargo test --workspace --release --locked`, `cargo check --manifest-path fuzz/Cargo.toml --locked` | Zero warnings, zero production `unwrap`/`expect`, memory-safety boundaries, unit/integration/proptest suites, release-mode `dudect` Welch's *t*-test (`\|t\| < 4.5`) constant-time assertions, and locked compilation of all 30 `libFuzzer` targets |
| **Live LibFuzzer Execution Smoke (ASan)** | `cargo +nightly fuzz run {fuzz_pqxdh_ratchet,fuzz_rlwe_omr,fuzz_wire_envelope,fuzz_cdr_media,fuzz_aont_combine,fuzz_vault_extent} -- -max_total_time=8 -max_len=4096` | Real coverage-guided AddressSanitizer fuzz mutations on every push/PR, including the multi-step stateful Alice ↔ Bob Triple Ratchet + SPQR invariant driver |
| **ProVerif Formal Verification (3 Models)** | `proverif specs/formal/protocol_model.pv`, `proverif specs/formal/pake_weaksecret_model.pv`, `proverif specs/formal/anonymity_diff_model.pv` (built from pinned ProVerif 2.05 SHA-256 tarball) | Fails CI on **any** `is false`, `cannot be proved`, or missing `RESULT .* is true` proof across all 3 models |
| **Supply-Chain Audit (`cargo-deny`)** | `cargo deny check` against `deny.toml` | RustSec advisory DB, allowed permissive SPDX licenses, wildcard/git bans, and `crates.io` registry enforcement |
| **Android 3-ABI JNI, Zero-GMS, Lint & Reproducible R8 APK** | `./scripts/build-android-jni.sh`, `llvm-readelf` ELF hardening audit, `releaseRuntimeClasspath` Zero-GMS/Zero-FCM check, `./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleRelease --no-daemon` | Reproducible stripped 16 KB aligned `libshadow_ffi.so` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) with `GNU_RELRO + BIND_NOW` and zero `.debug_info`/`.note.gnu.build-id`/`.comment`, zero transitive GMS/Firebase artifacts, physical-world QR degradation tests, 0 Lint errors |
| **Hardened Distroless Server Docker Images** | `docker build -f deploy/Dockerfile.{shadow-mixnode,shadow-box,shadow-delegate}` | Non-root `UID 65532` Distroless images compile cleanly with `--locked` |

### Local Reproduction Commands

- **Linux / macOS:** `./scripts/verify-formal.sh`
- **Windows PowerShell:** `.\scripts\verify-formal.ps1`

---

## 2. Formal Verification Scope & Honest Limitations (ProVerif 2.05)

Symbolic Dolev-Yao proofs catch logic, replay, downgrade, and key-separation flaws, but **never replace computational cryptography proofs or implementation side-channel audits**:

| Model File | Verified Symbolic Properties | Explicit Limitations (Out of Scope for ProVerif) |
|---|---|---|
| [`specs/formal/protocol_model.pv`](../specs/formal/protocol_model.pv) | Quad-Hybrid PQXDH secrecy even when **both** `X25519` and `ML-KEM-1024` secret keys are leaked; `phase 1` Forward Secrecy after seizure of **both** Alice & Bob long-term `Ed25519 + SLH-DSA` keys; SPQR Post-Compromise Security (`inj-event` nonce-bound correspondence after `root0` leak); complete `C(5,3) = 10` `(3, 5)` VSS subset recovery & 0-bit leakage from any 2 planes; TreeKEM PQ-MLS post-kick secrecy; active 4-step `Ristretto255` ZK-SMP passphrase secrecy & `SmpBobVerified ==> SmpAliceVerified`; DC-Net blame correspondence | Symbolic ideal cryptography only; does not prove concrete IND-CCA2/EUF-CMA reductions, constant-time assembly execution, memory safety, or timing/power side channels |
| [`specs/formal/pake_weaksecret_model.pv`](../specs/formal/pake_weaksecret_model.pv) | `weaksecret` offline dictionary resistance for a passive eavesdropper observing an honest 4-step ZK-SMP transcript and authentic 2-party `PqHybridPakeSession` exchange (both Alice and Bob genuinely bind `(ma, mb, ct_kem)` into `k_pake`) | Does not bound online active guessing rate (1 guess per session is an inherent PAKE lower bound, mitigated in implementation via Argon2id / PoW / lockout limits) |
| [`specs/formal/anonymity_diff_model.pv`](../specs/formal/anonymity_diff_model.pv) | Biprocess observational equivalence (`choice[...]`) of outer-AEAD sealed `4096 B` real vs. cover wire cells and 3-member DC-Net sender anonymity with explicit pairwise XOR-pad cancellation (`dc_aggregate3`) and corrupt 3rd member Carol | Proves symbolic ciphertext/bit-pattern indistinguishability only; does **not** prove resistance against statistical intersection, packet timing correlation, or compromised-ISP flow fingerprinting (addressed empirically via Poisson delays, Maybenot padding, and multi-plane splitting) |

---

## 3. Supply-Chain Exemptions (`deny.toml`)

`cargo deny check` passes with **0 errors** and exactly **2 documented transitive advisory ignores**:

1. **`RUSTSEC-2023-0071`** (`rsa 0.9.10` Marvin Attack): Pulled transitively via `arti-client 0.49.0 → tor-key-forge → ssh-key-fork-arti`. Completely unused — Piristu never uses RSA keys or signatures.
2. **`RUSTSEC-2026-0387`** (`crypto-bigint 0.5.5`): Pulled transitively via `emissary-core 0.4.0 → p256 0.13.2` and `shadow-public-net → k256 0.13.4`. Piristu never uses P-256, and `k256` is invoked strictly for single-use throwaway ephemeral BIP-340 Nostr relay signatures over Tor (never for long-term identity keys, E2EE handshakes, or vault encryption).

Multiple transitive crate versions (`multiple-versions = "warn"`) arise because `arti-client` and `emissary-core` pin distinct upstream sub-versions of RustCrypto/Tor helper crates; all workspace crates share a single pinned `Cargo.lock` compiled with `--locked`.

---

## 4. Local Emulator & Forensic Test Methodology (Non-CI)

In addition to CI gates, the following end-to-end tests are executed locally on Android x86_64 QEMU emulators (`Alice`, `Bob`, `Charlie`) against a live local 9-node cluster (`5× shadow-mixnode`, `3× shadow-box`, `1× shadow-delegate`):

1. **Headerless Forensic Vault Entropy (`blob_cache_0.bin`):**
   - Verified single-file A/B superblock container exhibits zero plaintext SQLite/JSON/magic headers and Shannon entropy `~7.995 bits/byte` (uniform random noise).
   - Verified T1/T2 multi-snapshot Evil-Maid write-pattern indistinguishability across Real vs. Duress sessions.
2. **3-Slot Coercion & Simulated AFU Forensic Scan:**
   - Verified Real PIN/12+ Passphrase, Duress Decoy PIN, Hidden Secondary Slot, and Panic Wipe (`shadow-vault` + synchronous Android StrongBox `HardwareKeyDestructor`).
   - Verified `adb shell` extraction of `/data/data/org.piristu.app` post-lock and post-wipe yields zero plaintext chat strings, contacts, media files, or key material.
3. **Android Window & Process Hardening:**
   - Verified `FLAG_SECURE` blocks OS `screencap` (returns 0 bytes on release/default builds), `IsolatedCdrService` executes media scrubbing in `android:isolatedProcess="true"`, and default-locked Zero-Export blocks plaintext `/Downloads` writes.
4. **Live 3-Hop Tor + Nostr NIP-42 Pairing & Physical-World Zero-Flicker PQ-QR E2E (`v1.2.2`):**
   - Verified across 2 live AOSP Android QEMU emulators over real 3-hop `arti-client` Tor + Nostr `kind: 30078` + ephemeral NIP-42 `AUTH`:
     - **Zero-flicker pixel-hash proof:** 5 timed captures over 5 seconds of Contact QR & Group QR dialogs yield identical SHA-256 pixel digests (zero unintended rotation or flickering).
     - **Physical-world QR degradation simulation:** Real on-device QR captures degraded with compound 3D perspective tilt (`18° yaw + 8° pitch + 11° roll`), specular screen glare hotspots on dim screens, defocus blur, OLED RGB moiré striping, close-up large modules, high-ISO sensor noise, and zero-margin tight screenshot crops are pushed to Emulator 2 and decoded cleanly by the 8-stage `SecureMediaAndNfcManager` scanner.
     - **Full E2E session verification:** Android OS Deep-Link cryptographic preview, live 3-hop Tor pairing, bidirectional PQ-E2EE DMs, per-sender reaction toggle, poll voting, PQ-MLS group creation + static Group QR + group join & messaging, and zero crashes/ANRs/JNI errors.

To reproduce the Android emulator suite locally, boot an API 34/35/36 AVD (`x86_64`), build the 3-ABI JNI libraries (`./scripts/build-android-jni.sh` or `.\android\build-rust-android.ps1`), sign the Release APK with `./scripts/sign-apk.sh` / `.\scripts\sign-apk.ps1`, install it via `adb install -r`, and run the live cluster tests via `cargo test --workspace --test live_network_e2e -- --nocapture`.
