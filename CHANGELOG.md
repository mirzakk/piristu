# Changelog

All notable changes to **Piristu** (`SHADOW-Ω`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-28

### Added & Fixed (Full Codebase Audit, Professional QR, Live 3-Hop Tor Nostr & Hardening)
- **Zero-Flicker Static Compact PQ-QR, NFC HCE/Reader & 8-Stage Physical-World Scanner (`shadow-core`, `shadow-mailbox`, `SecureMediaAndNfcManager.kt`, `CameraAndQrOverlays.kt`, `MessengerComponents.kt`, `OmegaDefenseScreen.kt`, `ContactsScreen.kt`, `ChatInfoScreen.kt`, `GroupsScreen.kt`):**
  - Replaced multi-frame animated invite QR loops with compact, static, signed cryptographic pointers (`piristu://i/...` ~286 chars for 1:1 contacts, `piristu://g/...` ~342 chars for PQ-MLS groups) backed by uniform `4,096 B` non-destructive fanout cells, with `reuseExisting = true` and explicit manual regeneration.
  - Upgraded `SecureMediaAndNfcManager` to an **8-stage physical-world scanner** (2× box-downsampled moiré/close-up 86% ROI, native 72% ROI, 2× & native full-frame + inverted, distant 50% ROI, glare-immune `p5..p95` percentile contrast stretch, 3×3 unsharp mask, `±15°` roll de-rotation + `1.20×` oblique perspective foreshortening recovery, plus 24px white quiet-zone padding & vertical crops for gallery screenshots).
  - Replaced CameraX's disruptive 3.5 s AF hunting loop with single center AF lock, tap-to-focus, and an `EV -2` Glare/Screen exposure toggle; fixed Turkish `'İ'` UTF-16 index-shift & multipart `:` URI extraction bugs; fixed Android NFC HCE vs. ReaderMode hardware deadlock with explicit Send/Receive mode switching; rebuilt Air-Gap Optical QR Fountain with async off-main-thread rendering, pure-white card, and Pause / Prev / Next / Slow-Standard-Fast cadence controls.
- **Live 3-Hop Tor (`arti-client`) + Nostr `kind: 30078` + Fail-Closed Pluggable Transports (`shadow-public-net`, `shadow-transport`, `shadow-core`):**
  - Fixed missing `stream.flush().await`, added zero-identity ephemeral NIP-42 `AUTH` (`kind: 22242`), made WS reads cancel-safe, parallelized 5-relay publish/poll via `JoinSet`, fixed WS ACK timeout false-acceptance, deduplicated pending publishes, and enforced **fail-closed** behavior when non-Direct pluggable transports or bridges are requested.
  - Stopped faking `Ready` status on unimplemented `I2P`/`Veilid`/`Nym` planes in live WAN mode (now honestly report `Degraded`), disabled raw-UDP `BEP-44` in live `MaxParanoiaMultiPlane`, wired `mainline` bootstrap nodes + non-blocking `spawn_blocking` + content-hash-stable slot mapping, and eliminated the `Maybenot` `NormalSent` cover-vs-real timing side-channel.
- **Vault, Crypto, Media & Server Hardening (`shadow-vault`, `shadow-core`, `shadow-media`, `shadow-ffi`, `shadow-box`, `shadow-delegate`):**
  - Wired `HardwareKeyDestructor` BEFORE vault `authenticate()` (`open_directory_with_destructor`) so Panic PIN & Dead-Man auto-shred immediately destroy the Android StrongBox key; capped reactions/join-links/bans to prevent vault bricking; fixed `update_group_info` permission check, Group MLS snapshot persistence before multi-cell emit, `SHC2` live call codec dispatch, PLC tail crossfade, `shadow-delegate` share eviction compaction, and canonicalized 2-server `shadow-box` XOR-PIR snapshots.
- **Full Android Consumer UX & Security Fixes (`ShadowAppRoot.kt`, `ConversationScreen.kt`, `ProfileAndSettingsScreen.kt`, `VaultScreens.kt`, `CallsScreen.kt`, `StoriesScreen.kt`, `ParanoiaSettingsScreen.kt`, `HomeScreen.kt`, `DecoyCamouflageScreens.kt`):**
  - Fixed per-sender emoji reaction toggles (`selfReactions`), dynamic 2–6 option Poll Builder, 60 s voice note auto-stop & PCM zeroization, 6,400-sample Group PTT chunking, real `Vibrator`/`RingtoneManager` incoming call alerts, full **Shamir (2/3)** `.shdw-recovery` export + restore flow (in Settings & Onboarding), Snatch-Lock toggle, Turkish uppercase `'İ'` on zero-log keyboard, SAF backup export/import, unused Bluetooth permission removal, and Kotlin `2.5.0` / AGP `8.13.2` / Gradle `8.14.9` + Android 15/16 **16 KB page alignment**.
- **Formal Models, CI/Release, Bespoke Architecture Visual & Live Multi-Emulator Verification:**
  - Bound `ct_kem` into `pake_kdf` (`pake_weaksecret_model.pv`), added Alice+Bob Phase-1 FS & `SmpBobVerified ==> SmpAliceVerified` (`protocol_model.pv`), added `llvm-readelf` ELF hardening & strict `^#![forbid(unsafe_code)]` checks in CI, made Linux daemon release tarballs deterministic, replaced the Mermaid diagram in `README.md` with a bespoke vector/retina architecture blueprint (`assets/brand/architecture_overview.{svg,png}`), and verified zero-flicker QR + physical-world camera degradation + live 3-hop Tor E2E across 2 Android QEMU emulators.

## [1.1.0] - 2026-12-26

### Fixed & Hardened (Deep Audit Remediation)
- **Solved Ring-LWE OMR Clue Bandwidth Paradox (`shadow-omr`):** Split OMR clues onto a dedicated NewHope-1024 ring (`CLUE_N = 1024, CLUE_Q = 12_289`, >200-bit PQ Core-SVP) with Kyber-style `10-bit`/`4-bit` compression, shrinking each `OmrClue` from `11,776 B` down to **`1,312 B`** (`3.12×` smaller than a `4,096 B` cell — `656 KiB` vs. `2,048 KiB` for 512 slots!) while keeping Phase-2 Homomorphic PIR at full `N = 2048, Q = 8_380_417` (`< 96 KiB` queries).
- **Extract-then-Expand `KMAC256` Keying (`shadow-crypto::dual_prf`):** Fixed `dual_prf_combine_parts` so `NIST SP 800-185 KMAC256` is always keyed by a secret 256-bit Keccak PRK extracted from all input parts, with `domain_context` placed in KMAC's customization slot.
- **MDS `GF(256)` Cauchy Erasure Coding for SPQR (`shadow-crypto::ratchet`):** Appended `+3` Cauchy erasure parity shards to every Hybrid `ML-KEM-1024 + HQC-256` SPQR key/ciphertext transfer so dropping up to 3 mixnet packets never stalls Post-Quantum PCS healing.
- **Formal ProVerif Model Completeness (`specs/formal/*.pv`):**
  - `pake_weaksecret_model.pv`: Replaced dead `mb` input with an authentic 2-party `PqPakeAlice ↔ PqPakeBob` hybrid DH + ML-KEM exchange where both sides bind `(ma, mb, ct_kem)` into `k_pake`.
  - `anonymity_diff_model.pv`: Modeled explicit 3-party DC-Net pairwise XOR-pad cancellation (`dc_aggregate3`) with combined broadcast output and corrupt 3rd member Carol.
  - `protocol_model.pv`: Expanded `(3, 5)` VSS reduction to all `C(5, 3) = 10` subset triples.
- **Android Security Shield & JNI Hardening (`DeviceSecurityShield.kt`, `jni_bridge.rs`):**
  - Restricted emulator bypass strictly to `BuildConfig.DEBUG` (Release builds always enforce Root & SELinux checks against `resetprop` spoofing).
  - Added port-agnostic Frida thread (`/proc/self/task/*/status`) and Unix socket (`/proc/net/unix`) scanning.
  - Hardened Accessibility allowlist to require `ApplicationInfo.FLAG_SYSTEM` alongside exact `android` / `com.android.` prefixes.
  - Replaced raw `prctl` integers (`38`/`4`) with `libc::PR_SET_NO_NEW_PRIVS` / `libc::PR_SET_DUMPABLE` and converted `GLOBAL_CONTROLLER` poisoned-mutex handling to fail-closed (`POISONED_STATE`) for normal commands while preserving emergency `panic_wipe_now` / `lock_and_zeroize` recovery.
- **Live Android 14 Emulator & Release Signing Fixes:**
  - **Fixed P0 Android `SIGSEGV` Stack Overflow in Classic McEliece (`shadow-crypto::code_kem`, `VaultSessionManager.kt`):** Executed `mceliece6688128f` keygen/encap/decap on a dedicated 8 MiB stack worker thread (plus 4 MiB stack on `ShadowDispatchers.CryptoIo`), eliminating `SEGV_ACCERR` crashes on Android's 1 MiB default JVM thread stack.
  - **Added 1-Command APK Signing Helpers & CI Signing Support (`scripts/sign-apk.ps1`, `scripts/sign-apk.sh`, `.github/workflows/release.yml`):** Added automated `zipalign` + `apksigner` v2/v3 signing (`--min-sdk-version 28`) and optional CI release signing secrets (`SHADOW_KEYSTORE_BASE64`) alongside bit-for-bit reproducible unsigned APKs, preventing `INSTALL_PARSE_FAILED_NO_CERTIFICATES` failures on physical phones.
  - **Fixed Onboarding Device-Locale & 3-Slot Localization (`shadow-vault`, `shadow-core`, `shadow-ffi`, `ShadowAppRoot.kt`):** Localized Real, DuressDecoy, and HiddenSecondary compartments to the device locale (`en`/`tr`) instead of flipping English devices to Turkish after unlock.
  - **Fixed Panic Wipe Post-Shred UI Race Condition (`VaultSessionManager.kt`, `AppCamouflageManager.kt`):** Re-emits lock state AFTER background disk/StrongBox/camouflage destruction completes and restores the default launcher alias without recreating preference files, so Panic Wipe transitions immediately to fresh Onboarding (`Step 1 / 3`) instead of latching stale lock/camouflage UI state.
  - **Fixed System Photo/File Picker Auto-Lock & UX Polish (`ShadowAppRoot.kt`, `OmegaDefenseScreen.kt`, `ProfileAndSettingsScreen.kt`, `ContactsScreen.kt`, `VaultScreens.kt`):** Prevented the 60s inactivity watchdog from locking the vault while a system picker is open, fixed misleading PQ-Noise HUD labels when Zero-Server Global Fabric is active, normalized `piristu://` / `piristu-qr://` URIs in QR/clipboard flows, made Settings switch rows full-row clickable, removed duplicate `Clear` button on PIN Lock Screen, and updated Anti-ENF telemetry label to `27-Harmonic, Q≤28`.
- **Delegate DP Exhaustion Timing Fix (`shadow-delegate`):** Exhausted DP privacy windows now fall back to a zero-sensitivity data-independent memoryless Poisson draw instead of collapsing to a flat unjittered constant interval.
- **Live LibFuzzer CI Execution & Stateful Ratchet Fuzzer (`.github/workflows/ci.yml`, `fuzz_pqxdh_ratchet.rs`):** Upgraded `fuzz_pqxdh_ratchet` to a multi-step stateful Alice ↔ Bob invariant driver and added a 6th CI job executing real AddressSanitizer `cargo fuzz run` coverage-guided mutations on every push/PR.
- **Live Tor Nostr `REQ` Polling (`shadow-public-net::tor_plane`):** Wired `TorNostrDeadDropPlane::poll_share` to spawn live Tor-routed Nostr `REQ` bucket polling alongside `send_share` publishing.
- **Drift-Tolerant Anti-ENF & Mobile Cover Profiles (`shadow-media`, `shadow-transport`):** Expanded Anti-ENF to 27 drift-tolerant harmonics (50–800 Hz, `Q <= 28`) and added `ShaperConfig::mobile_balanced()` (`15 s`, ~`2.3 GB/mo`) alongside `ShaperConfig::max_paranoia()`.
- **100% Documentation & Comment Hygiene:** Eliminated stale `N=1024`, `348864f`, `KeccakSponge256`, `220 B` airgap, and `3×256-bit` AEAD drift across code comments and Markdown docs; clarified Triple-Hybrid default vs. opt-in Ultra McEliece/OTP, BEP-44 UDP public IP exposure warning, full-stack vs. custom Anti-DPI framing wrappers, MP4 container-only scrubbing, and `StylometryNeutralizer` scope.

## [1.0.1] - 2026-12-26

### Added
- **100% Bilingual Android UI (English & Turkish):** Localized all 460+ remaining UI strings, theme/accent names, camouflage mode labels, and dialogs via `trEnNow(...)` so English mode has zero untranslated Turkish strings.
- **Documentation & Operator Guides:**
  - Added transparent **Network Transport Maturity Matrix**, independent audit status banner, honest 2026 competitor trade-off comparison, EXIF-stripped Android UI screenshot gallery (`assets/screenshots/`), and **License & Audit FAQ (`PNPL-1.0`)** in `README.md`.
  - Added [docs/INSTALL_ANDROID.md](docs/INSTALL_ANDROID.md) (SHA-256 verification & local `apksigner` workflow), [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md) (CI vs. local evidence & ProVerif boundaries), [deploy/docker-compose.yml](deploy/docker-compose.yml), [deploy/README.md](deploy/README.md), and Linux/macOS [scripts/verify-formal.sh](scripts/verify-formal.sh).

### Changed
- **Honest Multi-Plane Telemetry & Tor Relay Hook (`shadow-public-net`):** Wired `TorNostrDeadDropPlane::send_share` to background live `arti-client` Tor relay publishing when bootstrapped, fixed `GlobalZeroServerFabric::real_mixnet_hops()` to report `0` in simulation / before live readiness and count only live-ready hops, and clarified `I2P`/`Veilid`/`Nym` plane maturity comments.
- **Workspace & Android Version Alignment:** Aligned `Cargo.toml` workspace, `fuzz/Cargo.toml`, and `android/app/build.gradle.kts` (`versionCode = 2`, `versionName = "1.0.1-piristu"`) to `1.0.1`.
- **Hygiene & Spec Precision:** Updated HQC wording to `HQC-256 (NIST draft FIPS 207)` and vocoder description to `SHC2` pure-Rust LPC-PARCOR parametric vocoder (`700`/`1200` bps), documented `deny.toml`'s 2 unused transitive exemptions in `SECURITY.md`, and cleaned internal tracking IDs from `.dockerignore`, `deploy/*`, and `specs/formal/*.pv`.

## [1.0.0] - 2026-12-26

### Added
- **21-Crate Post-Quantum Rust Workspace (`crates/` + `servers/`):**
  - Quad-hybrid key agreement (`X25519 + NIST FIPS 203 ML-KEM-1024 + NIST FIPS 207 HQC-256 + Category-5 Classic McEliece 6688128f + Mutual Commit-Reveal Directional Shannon OTP`), dual signatures (`Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f + FIPS 204 ML-DSA-87`), `3×256-bit` AEAD cascade (`XChaCha20-Poly1305 → AES-256-GCM → Ascon-AEAD128`), continuous SPQR triple ratchet, RFC 9420 `O(log N)` TreeKEM PQ-MLS groups, 4-step `Ristretto255` ZK-SMP, and `DAKE` deniability.
  - Embedded 5-network zero-server public anonymity fabric (`shadow-public-net`) combining **Tor (`arti-client`)**, **I2P (`emissary-core`)**, **Veilid**, **BitTorrent Mainline BEP-44 DHT**, and a live **5-hop constant-size (`13,248 B`) PQ-Sphinx mixnet** (`servers/shadow-mixnode`) with `(3, 5)` verifiable AONT + Shamir secret sharing.
  - Compressed `N = 2048` Ring-LWE single-server homomorphic PIR & two-phase zero-leak OMR (`< 96 KiB`), deterministic 2-Server XOR-PIR, sliding-window `BACAP` mailboxes (`servers/shadow-box`), and 24/7 DP-jittered cover traffic delegates (`servers/shadow-delegate`).
  - Anti-DPI & traffic-analysis defenses: `Maybenot` (`FRONT + RegulaTor`), `XTLS REALITY`, `AmneziaWG`, TLS 1.3 `WebTunnel`, `QUIC-MASQUE`, `SnowflakeBridge`, `Conjure`, `Stegozoa` WebRTC, and Sub-GHz `LoRa` RS-FEC.
  - Headerless crash-safe A/B Forensic Vault v5 (`blob_cache_0.bin`, `~7.995` bit/B entropy) with 3 Plausible Deniability Slots (`Real`, `DuressDecoy`, `HiddenSecondary`), 6-digit PIN or 12+ character strong passphrase, CTAP2 NFC FIDO2 binding, Panic Wipe, Dead-Man TTL, `k-of-n` PQ Remote Kill-Pill, `.shdw` v4 encrypted backup, and 2-of-3 Shamir recovery.
  - Isolated pure-Rust `#![forbid(unsafe_code)]` media CDR (`PNG`/`JPEG`/`WebP`/`GIF` + allowlist MP4 + Non-Rigid Anti-PRNU), Pure-Rust **Codec2 700C/1200** + Anti-ENF 50/60 Hz + LPC-pole McAdams voice anonymizer, Bidirectional `GF(2)` Optical QR Air-Gap, and live pre-send OPSEC / stylometry guard.
- **Hardened Zero-GMS Android Application (`org.piristu.app`):**
  - 3-ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`) bit-for-bit reproducible stripped native builds (`libshadow_ffi.so`), `IsolatedCdrService`, functional Calculator/Notes camouflage, default-on zero-log in-app QWERTY keyboard & reshuffling PIN pad, default-locked Zero-Export `/Downloads`, Android 12/14/15 overlay/capture/recording defenses, and adaptive + Material You monochrome Logo A2 brand icons.
- **Verification & CI/CD:**
  - **30 `libFuzzer` targets**, **3 ProVerif formal security models**, `cargo-deny` supply-chain audit, Distroless Dockerfiles, and end-to-end 3-VM QEMU + simulated Cellebrite AFU forensic verification.
