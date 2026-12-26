<p align="center">
  <img src="assets/brand/piristu_social_banner.png" alt="Piristu — Post-Quantum, Zero-Server, Forensically Deniable Messenger" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mirzakk/piristu/actions/workflows/ci.yml"><img src="https://github.com/mirzakk/piristu/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/mirzakk/piristu/releases/latest"><img src="https://img.shields.io/github/v/release/mirzakk/piristu?label=release&color=00b4d8" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Non--Commercial%20Personal%20Only%20(PNPL--1.0)-crimson.svg" alt="License: Piristu Non-Commercial Personal Use Only (PNPL-1.0)" /></a>
  <img src="https://img.shields.io/badge/rust-2024%20edition-orange.svg" alt="Rust 2024 Edition" />
  <img src="https://img.shields.io/badge/unsafe__code-forbid%20(19%2F21)-brightgreen.svg" alt="Forbid Unsafe Code" />
  <img src="https://img.shields.io/badge/android-API%2028%2B%20%7C%20Zero--GMS-3DDC84.svg" alt="Android API 28+ Zero-GMS" />
  <img src="https://img.shields.io/badge/formal%20verification-ProVerif%20(3%20models)-8A2BE2.svg" alt="ProVerif Formal Verification" />
  <img src="https://img.shields.io/badge/fuzzing-30%20libFuzzer%20targets-informational.svg" alt="30 libFuzzer Targets" />
  <img src="https://img.shields.io/badge/builds-bit--for--bit%20reproducible-success.svg" alt="Reproducible Builds" />
</p>

<p align="center">
  <strong>Post-quantum, zero-server, multi-network encrypted messenger engineered against Global Passive Adversaries, zero-click spyware, and physical forensic seizure.</strong>
</p>

<p align="center">
  <a href="#why-piristu">Why Piristu</a> ·
  <a href="#architecture-overview">Architecture</a> ·
  <a href="#four-security-pillars">Security Pillars</a> ·
  <a href="#comparison">Comparison</a> ·
  <a href="#verified-releases">Downloads</a> ·
  <a href="#build-from-source">Build from Source</a> ·
  <a href="#verification--audits">Verification</a> ·
  <a href="SECURITY.md">Security Policy</a>
</p>

> [!IMPORTANT]
> **Source-Available · Personal Non-Commercial Use Only (`PNPL-1.0`):** Piristu is published for individual privacy protection and independent security auditing. All commercial, corporate, SaaS/hosted-relay, enterprise, government/defense, relicensing, and commercial AI/ML training uses are **strictly prohibited** without prior written authorization from the author. See [LICENSE](LICENSE), [IP_AND_PATENTS.md](IP_AND_PATENTS.md), and [NOTICE](NOTICE).

---

## Why Piristu?

> **Etymology:** **Piristu** combines the ancient Akkadian ***pirištu*** (*"a secret safeguarded by splitting it across witnesses"*) with the classical Turkish/Persian ***pîristû*** (*"swallow"* — swift, borderless, impossible to cage). Protocol codename: **`SHADOW-Ω`**.

Conventional encrypted messengers protect message *contents* while leaking *who talks to whom, when, how often, and from where* to centralized servers, telecom DPI, and physical device forensics. **Piristu** eliminates those structural failure modes across a **21-crate Rust workspace** paired with a hardened, **3-ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`) Zero-GMS / Zero-FCM Android app (`org.piristu.app`)**:

- **Zero Central Servers Required:** Embedded multi-network transport splits traffic across **Tor (`arti-client`)**, **I2P (`emissary-core`)**, a **Veilid-compatible WSS TLS 1.3 private-route plane**, **BitTorrent Mainline BEP-44 DHT**, and an optional self-hosted **5-hop constant-size (`13,248 B`) PQ-Sphinx mixnet** using verifiable `(3, 5)` AONT + Shamir secret sharing.
- **Post-Quantum Defense-in-Depth:** Quad-hybrid key agreement (**X25519 + NIST FIPS 203 ML-KEM-1024 + NIST FIPS 207 HQC-256 + Category-5 Classic McEliece 6688128f + Directional Mutual Commit-Reveal Shannon OTP**), dual signatures (**Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f**), and a **3×256-bit independent AEAD cascade** (`XChaCha20-Poly1305 → AES-256-GCM → Ascon-AEAD128`).
- **Forensic & Coercion Resilience:** Single-file headerless A/B crash-safe container (`blob_cache_0.bin`, ~`7.995` bits/byte Shannon entropy), **3 plausible deniability slots** (`Real`, `DuressDecoy`, `HiddenSecondary`), 6-digit PIN or 12+ character strong passphrase + **CTAP2 NFC FIDO2**, functional **Calculator / Notes** OS camouflage, **Panic Wipe**, Dead-Man TTL, and synchronous Android StrongBox key destruction.
- **Zero-Click & Biometric Anonymization:** Pure-Rust `#![forbid(unsafe_code)]` media CDR running inside `android:isolatedProcess="true"`, Non-Rigid Anti-PRNU CMOS sensor scrubbing, allowlist MP4 scrubber, Pure-Rust **`Codec2`-compatible (`700C`/`1200`)** parametric vocoder + Anti-ENF 50/60 Hz + LPC-pole McAdams voice anonymizer, default-on in-app zero-log QWERTY keyboard, and default-locked Zero-Export `/Downloads` protection.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Device["Hardened Zero-GMS Android Client (org.piristu.app)"]
        UI["Jetpack Compose UI\nZero-Log In-App Keyboard · FLAG_SECURE\nCalculator / Notes Camouflage · Zero-Export"]
        CDR["IsolatedCdrService\n(isolatedProcess=true · PFD Streaming)\nPure-Rust Image/MP4 CDR · Anti-PRNU"]
        VAULT["Headerless Forensic Vault v5\n(blob_cache_0.bin · ~7.995 bit/B entropy)\n3 Plausible Deniability Slots · FIDO2 · StrongBox"]
        CORE["Piristu Rust Core (shadow-core + shadow-ffi)\nQuad-PQXDH · SPQR Triple Ratchet · O(log N) PQ-MLS\n3x256b AEAD Cascade · Codec2 + McAdams Voice · ZK-SMP"]
    end

    subgraph Split["Correlation-Free (3, 5) Verifiable AONT + Shamir Split"]
        AONT["Per-Plane Blinded Tags · Byzantine Poisoned-Share Elimination\nAsyncPoissonDriver + Maybenot (FRONT + RegulaTor) Padding\nOuter-AEAD Uniform 4096 B Wire Cells"]
    end

    subgraph Networks["5-Network Zero-Server & Anti-DPI Fabric (shadow-public-net + shadow-transport)"]
        TOR["Plane 1: Embedded Tor\n(arti-client + Vanguards)"]
        I2P["Plane 2: Embedded I2P\n(emissary-core)"]
        VEILID["Plane 3: Veilid-Compatible\n(WSS TLS 1.3 Private Routes)"]
        DHT["Plane 4: Mainline BEP-44\n(Signed Mutable DHT)"]
        MIX["Plane 5: Live 5-Hop PQ-Sphinx Mixnet\n(13,248 B cells · XTLS REALITY / WebTunnel / QUIC-MASQUE / AmneziaWG)"]
    end

    subgraph Storage["Zero-Trust Unlinkable Mailboxes & Cover"]
        BOX["shadow-box Replicas\nSliding-Window BACAP · 2-Server XOR-PIR\nCompressed N=2048 Ring-LWE PIR & OMR (<96 KiB)"]
        DEL["shadow-delegate\n24/7 DP-Jittered Groove Cover Traffic"]
        AIRGAP["Optional Hardware Air-Gap\nBidirectional GF(2) Optical QR Fountain · Sub-GHz LoRa"]
    end

    UI --> CORE
    UI --> CDR
    CDR --> CORE
    CORE <--> VAULT
    CORE --> AONT
    AONT --> TOR & I2P & VEILID & DHT & MIX
    MIX --> BOX
    TOR & I2P & VEILID & DHT --> BOX
    DEL -. "Continuous Cover" .-> MIX
    CORE <-. "Offline Signing" .-> AIRGAP
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete 21-crate dependency map and [specs/THREAT_MODEL.md](specs/THREAT_MODEL.md) for the formal adversary-to-mitigation matrix.

---

## Four Security Pillars

### 1. Unbreakable Post-Quantum Cryptography (`shadow-crypto`)
- **Quad-Hybrid Handshake (`Quad-PQXDH`):** Combines `X25519` + `NIST FIPS 203 ML-KEM-1024` + `NIST FIPS 207 HQC-256` (code-based) + `Category-5 Classic McEliece 6688128f` (Goppa-code) + optional directional mutual commit-reveal **Shannon OTP** via `Dual-PRF (BLAKE3 ⊕ SHA3-256)`. Even a simultaneous catastrophic break of elliptic curves *and* lattices cannot decrypt recorded traffic.
- **Dual Signatures & Grover-Resistant AEAD:** Every long-term identity and group commit uses `Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f` (plus `FIPS 204 ML-DSA-87` support). Payloads traverse a **3×256-bit independent AEAD cascade**: `XChaCha20-Poly1305 → AES-256-GCM → Ascon-AEAD128`.
- **Continuous SPQR Triple Ratchet & `O(log N)` PQ-MLS Groups:** Forward secrecy and post-compromise security (PCS) for 1:1 chats and RFC 9420 `TreeKEM` groups (with blind SURB encrypted Welcomes, voluntary `LeaveProposal`, split-brain rollback tie-breaking, and per-sender within-epoch ratchets).
- **4-Step `Ristretto255` ZK-SMP & `DAKE` Deniability:** Zero-knowledge contact authentication immune to offline dictionary attacks, paired with cryptographic repudiability.

### 2. Zero Metadata & Global Passive Adversary Defense (`shadow-transport`, `shadow-public-net`, `shadow-omr`, `shadow-aont`)
- **Live 5-Hop Constant-Size PQ-Sphinx Mixnet (`13,248 B`):** `servers/shadow-mixnode` implements Danezis–Goldberg PRG tail restoration, full-packet Dual-PRF MACs, persistent replay protection, Poisson mixing delays, and honest `real_mixnet_hops` telemetry.
- **5-Network Embedded Zero-Server Routing (`shadow-public-net`):** Runs native embedded `Tor (arti-client)`, `I2P (emissary-core)`, a `Veilid`-compatible WSS TLS 1.3 private-route plane, `Mainline BEP-44 DHT`, and 5-hop PQ-Sphinx across disjoint AS/jurisdiction planes with `(3, 5)` verifiable AONT + Shamir splitting, Byzantine poisoned-share elimination, and `CanaryMonitor` auto-quarantine.
- **Compressed `N = 2048` Ring-LWE PIR & Zero-Leak OMR (`shadow-omr`):** Single-server 128-bit post-quantum homomorphic Private Information Retrieval & two-phase Oblivious Message Retrieval (`< 96 KiB` compressed queries), alongside deterministic 2-Server IT XOR-PIR and sliding-window `BACAP` mailboxes (`LOOKAHEAD = 64`, `MAX_GAP = 12`).
- **Continuous Cover & Active Traffic Defense:** `AsyncPoissonDriver` + `Maybenot` (`FRONT + RegulaTor`) active defense machines, outer-AEAD sealed uniform `4096 B` wire cells (zero plaintext wire headers), 24/7 `shadow-delegate` DP-jittered cover traffic, 5-minute timestamp quantization, and Dual-Signed `DC-Net` ring (`shadow-dcnet`).

### 3. Undetectable Transport & Forensic Plausible Deniability (`shadow-vault`, `shadow-stego`, `android/`)
- **Zero-Magic Anti-DPI Transports:** `XTLS REALITY`, native RFC 6455 TLS 1.3 `WebTunnel`, `quinn` RFC 9000 `QUIC-MASQUE`, `AmneziaWG`, RFC 6347 `SnowflakeBridge`, asymmetric `Conjure` decoy routing, `Stegozoa` WebRTC RTP/VP8, and Sub-GHz `LoRa` (`≤ 220 B` Reed-Solomon FEC + KISS TNC + Bloom Relay).
- **Headerless Forensic Vault v5 (`blob_cache_0.bin`):** Dual-superblock (A/B crash-safe) single encrypted container with zero file magic bytes and uniform random entropy (`~7.995 bits/byte`), protected with `mlockall`, `MADV_DONTDUMP`, and `PR_SET_DUMPABLE(0)`.
- **3-Slot Coercion & Border Defense:** Independent **Real**, **Duress Decoy**, and **Hidden Secondary** vaults inside the exact same container, unlockable with either a **6-digit PIN** or a **12+ character strong passphrase** + optional **CTAP2 NFC FIDO2** hardware key, plus **Panic Wipe**, Dead-Man Inactivity TTL, `k-of-n` PQ Remote Kill-Pill, functional **Calculator / Notes** OS camouflage, `.shdw` v4 encrypted backup, and **2-of-3 Shamir** key recovery.

### 4. Zero-Click, Biometric & Supply-Chain Hardening (`shadow-cdr`, `shadow-media`, `shadow-airgap`, `shadow-tuf`)
- **Isolated Pure-Rust CDR:** Decodes untrusted `PNG`, `JPEG`, `WebP`, and `GIF` files strictly inside `android:isolatedProcess="true"` (streamed via `ParcelFileDescriptor` up to 64 MiB — zero 1 MB Binder cap) into clean RGBA8 pixels, scrubs camera sensor fingerprints via **Non-Rigid Anti-PRNU**, and rewrites MP4 files through a strict ISO-BMFF allowlist (`stco`/`co64` offset rewrite + H.264/HEVC SEI strip).
- **Invisible Voice & Live OPSEC Guard:** Pure-Rust **`Codec2`-compatible (`700C`/`1200`)** ultra-low-bitrate CBR voice & live 5-hop CBR calls with 8-harmonic **Anti-ENF** 50/60 Hz hum stripping, true **LPC-pole McAdams formant warping**, and pre-send OPSEC leak detection (emails, phone numbers, zero-width/Tag-Plane watermarks, stylometry normalization).
- **Hardware Air-Gap & Platform Lock:** Bidirectional keyed `GF(2)` Optical QR Fountain (`OfflineAirGappedVault ↔ UntrustedOnlineCarrier`), default-on in-app zero-log QWERTY keyboard & reshuffling PIN pad, default-locked **Zero-Export** `/Downloads` guard, `FLAG_SECURE` + Android 12/14/15 `HIDE_OVERLAY_WINDOWS` / `DETECT_SCREEN_CAPTURE` / `DETECT_SCREEN_RECORDING`, and `m-of-n` dual-signed **TUF + RFC 6962 Binary Transparency** release verification.

---

## Comparison

| Capability | Piristu (`SHADOW-Ω`) | Signal | SimpleX | Briar | Session |
|---|:---:|:---:|:---:|:---:|:---:|
| **Zero Central Server Required** | **Yes (5-network split)** | No | Optional self-host | Yes (Tor P2P) | Service nodes |
| **Post-Quantum Key Agreement** | **Quad-Hybrid (ML-KEM + HQC + McEliece + X25519)** | PQXDH (ML-KEM + X25519) | ML-KEM + X25519 | Classical | Classical |
| **Post-Quantum Signatures** | **Ed25519 + SLH-DSA-SHAKE-256f** | Classical | Classical | Classical | Classical |
| **Global Passive Adversary (Mixnet + Cover)** | **5-Hop PQ-Sphinx + Poisson + Maybenot** | No | No | Tor only | Onion routing |
| **Zero-Trust PIR / OMR Mailboxes** | **Compressed `N=2048` RLWE PIR/OMR + 2-Server XOR-PIR** | No | Queue servers | Direct P2P | Swarm storage |
| **3-Slot Plausible Deniability & Camouflage** | **Headerless 3-Slot Vault + Calc/Notes + Panic Wipe** | No | No | No | No |
| **Isolated Zero-Click Media CDR + Anti-PRNU** | **Yes (`isolatedProcess` Pure-Rust)** | No | No | No | No |
| **Voice Biometric & ENF Anonymization** | **Codec2 + Anti-ENF + McAdams Formant Warp** | No | No | No | No |
| **Zero-GMS / Zero-FCM & Reproducible APK** | **Yes (Verified in CI)** | Reproducible (optional FCM) | Yes | Yes | Yes |

---

## Verified Releases

Prebuilt reproducible CI artifacts (3-ABI Android APKs + Linux `x86_64` hardened daemon binaries + `SHA256SUMS.txt`) are published on **[GitHub Releases](https://github.com/mirzakk/piristu/releases/latest)**:

```bash
# Download release assets and verify exact SHA-256 checksums
sha256sum -c SHA256SUMS.txt
```

- `piristu-v1.0.0-android-release-unsigned.apk` — R8-hardened, 3-ABI stripped, bit-for-bit reproducible Release APK (sign with your own Android keystore via `apksigner` or verify against your own local build)
- `piristu-v1.0.0-android-debug.apk` — Directly installable Android Debug build for testing & evaluation
- `piristu-v1.0.0-daemons-linux-x86_64.tar.gz` — Prebuilt `shadow-mixnode`, `shadow-box`, and `shadow-delegate` Linux `x86_64` binaries

---

## Build from Source

### Prerequisites
- **Rust:** `stable` (Edition 2024, `rustfmt`, `clippy`) — configured automatically via [rust-toolchain.toml](rust-toolchain.toml)
- **Android Builds:** JDK 21 (Eclipse Temurin), Android SDK (API 35), Android NDK `28.2.13676358`, Rust targets:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  ```

### 1. Build & Test the 21-Crate Rust Workspace
```bash
# Format, lint (-D warnings, zero production unwrap/expect), and run all Debug + Release tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
cargo test --workspace --release --locked
cargo check --manifest-path fuzz/Cargo.toml
```

On Windows PowerShell, run the full automated audit gate:
```powershell
.\scripts\verify-formal.ps1
```

### 2. Reproducible 3-ABI Stripped Android APK (`arm64-v8a`, `armeabi-v7a`, `x86_64`)

**Linux / macOS:**
```bash
export ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/28.2.13676358"
export SOURCE_DATE_EPOCH=1735689600
./scripts/build-android-jni.sh
cd android
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease --no-daemon
```

**Windows PowerShell:**
```powershell
.\android\build-rust-android.ps1
Set-Location android
.\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease --no-daemon
```

Every `libshadow_ffi.so` is compiled with `--locked`, host path remapping (`--remap-path-prefix`), `-Wl,--build-id=none`, full `GNU_RELRO + BIND_NOW`, `llvm-strip --strip-unneeded`, and `.comment` removal. Independent clean builds produce **bit-for-bit identical Release APKs**.

### 3. Self-Hosted Hardened Distroless Daemons (Optional Private Cluster)
Piristu works zero-server over public anonymity networks out of the box, and also ships hardened non-root Distroless Dockerfiles and `systemd` / `nftables` / `Caddy` / `Nginx` templates in [deploy/](deploy/):

```bash
docker build -f deploy/Dockerfile.shadow-mixnode  -t piristu-mixnode:latest .
docker build -f deploy/Dockerfile.shadow-box      -t piristu-box:latest .
docker build -f deploy/Dockerfile.shadow-delegate -t piristu-delegate:latest .
```

---

## Verification & Audits

Every push and pull request is verified automatically by [.github/workflows/ci.yml](.github/workflows/ci.yml):

| Gate | Scope | Guarantee |
|---|---|---|
| **Rust Security & Tests** | All 21 workspace crates & daemons | `cargo fmt --check`, `clippy -D warnings`, zero production `unwrap`/`expect`, `#![forbid(unsafe_code)]` on 19/21 crates, full Debug + Release tests (incl. `dudect` `|t| < 4.5` constant-time checks) |
| **Fuzzing Surface** | [fuzz/Cargo.toml](fuzz/Cargo.toml) | **30 `libFuzzer` targets** covering wire parsers, PQ-Sphinx, PQ-Noise, PQXDH ratchet, PQ-MLS, RLWE-OMR, ZK-SMP, AONT, DC-Net, CDR image/MP4, Codec2 voice, QR fountain, vault extents, `.shdw` backups, and JNI JSON |
| **Formal Verification** | [specs/formal/](specs/formal/) | **3 ProVerif models** (`protocol_model.pv`, `pake_weaksecret_model.pv`, `anonymity_diff_model.pv`) — fails CI on any `is false` OR `cannot be proved` |
| **Supply-Chain Audit** | [deny.toml](deny.toml) | `cargo-deny` check over RustSec advisories, SPDX licenses, dependency bans, and registry sources |
| **Android Hardening** | [android/](android/) | Zero-GMS / Zero-FCM transitive dependency audit on `releaseRuntimeClasspath`, unit tests, `:app:lintDebug` (0 errors), 3-ABI stripped ELF verification, and R8 reproducible Release APK |
| **Live 3-VM Forensic Exam** | Alice · Bob · Charlie QEMU VMs | End-to-end 9-node 5-hop PQ-Sphinx cluster + 6-digit PIN & 12+ strong passphrase + 3-slot coercion + Panic Wipe + simulated Cellebrite AFU forensic scan |

---

## Repository Structure

```text
├── crates/               # 18 modular Rust library crates (shadow-crypto, shadow-public-net, shadow-vault, ...)
├── servers/              # 3 hardened network daemons (shadow-mixnode, shadow-box, shadow-delegate)
├── android/              # Zero-GMS Jetpack Compose Android client (org.piristu.app)
├── fuzz/                 # 30 libFuzzer targets covering every untrusted parser & state machine
├── specs/                # Formal Threat Model + 3 ProVerif verification models (.pv)
├── deploy/               # Distroless Dockerfiles, systemd units, nftables, Caddy & Nginx WebTunnel configs
├── scripts/              # Reproducible cross-platform JNI & formal verification scripts
└── assets/brand/         # Official Piristu brand marks, vector SVG, and social preview banner
```

---

## Contributing, Security & Licensing

- **Security Vulnerabilities:** Please **never** open public issues for security bugs. Report privately via [GitHub Security Advisories](https://github.com/mirzakk/piristu/security/advisories/new) following [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).
- **Changelog:** Release history is tracked in [CHANGELOG.md](CHANGELOG.md).
- **Citation:** Academic and security-audit citation metadata are provided in [CITATION.cff](CITATION.cff).
- **License & IP Protection:** Licensed under the **[Piristu Proprietary Non-Commercial Personal Use & Full IP Reservation License v1.0 (PNPL-1.0)](LICENSE)** (see also [IP_AND_PATENTS.md](IP_AND_PATENTS.md) and [NOTICE](NOTICE)) — **strictly for individual personal non-commercial use; all copyrights, moral rights, trade secrets, trademarks, and patent rights are strictly reserved**, and all commercial, corporate, SaaS, enterprise, government, and commercial AI training uses are prohibited without prior written authorization from the author. Third-party dependencies retain their own open-source licenses.
