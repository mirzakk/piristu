# Changelog

All notable changes to **Piristu** (`SHADOW-Ω`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
