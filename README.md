<p align="center">
  <img src="assets/brand/piristu_social_banner.png" alt="Piristu — Post-Quantum, Zero-Server, Forensically Deniable Messenger" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mirzakk/piristu/actions/workflows/ci.yml"><img src="https://github.com/mirzakk/piristu/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/mirzakk/piristu/releases/latest"><img src="https://img.shields.io/github/v/release/mirzakk/piristu?label=release&color=00b4d8" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-PNPL--1.0%20(Personal%20Non--Commercial)-crimson.svg" alt="License: PNPL-1.0 Personal Non-Commercial Use Only" /></a>
  <img src="https://img.shields.io/badge/rust-2024%20edition-orange.svg" alt="Rust 2024 Edition" />
  <img src="https://img.shields.io/badge/unsafe__code-forbid%20(20%2F22)-brightgreen.svg" alt="Forbid Unsafe Code" />
  <img src="https://img.shields.io/badge/android-API%2028%2B%20%7C%2016KB%20%7C%20Zero--GMS-3DDC84.svg" alt="Android API 28+ 16KB Zero-GMS" />
  <img src="https://img.shields.io/badge/formal%20verification-ProVerif%20(3%20models)-8A2BE2.svg" alt="ProVerif Formal Verification" />
  <img src="https://img.shields.io/badge/fuzzing-32%20libFuzzer%20targets-informational.svg" alt="32 libFuzzer Targets" />
  <img src="https://img.shields.io/badge/builds-bit--for--bit%20reproducible-success.svg" alt="Reproducible Builds" />
</p>

<p align="center">
  <strong>Post-quantum, multi-network encrypted messenger engineered against Global Passive Adversaries, zero-click spyware, and physical forensic seizure.</strong>
</p>

<p align="center">
  <a href="#why-piristu">Why Piristu</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#architecture-overview">Architecture</a> ·
  <a href="#network-transport-maturity-matrix">Network Maturity</a> ·
  <a href="#four-security-pillars">Security Pillars</a> ·
  <a href="#comparison">Comparison</a> ·
  <a href="#verified-releases">Downloads</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#verification--audits">Verification</a> ·
  <a href="#license--audit-faq">FAQ</a>
</p>

> [!CAUTION]
> **Independent Security Audit Status:** Piristu is an active security engineering project that has **not yet undergone an independent third-party cryptography or mobile security audit**. While verified continuously with 3 ProVerif symbolic models, 32 `libFuzzer` targets (live ASan in CI), `cargo-deny`, and reproducible builds (see [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md)), **do not rely on Piristu alone for life-or-death operational security** until independent audits are published.

> [!IMPORTANT]
> **Source-Available · Personal Non-Commercial Use Only (`PNPL-1.0`):** Free for individuals to inspect, compile, audit, and self-host for private personal use. All commercial, corporate, SaaS/hosted-relay, enterprise, government/defense, relicensing, and commercial AI/ML training uses are **strictly prohibited** without prior written authorization. See [LICENSE](LICENSE), [IP_AND_PATENTS.md](IP_AND_PATENTS.md), [NOTICE](NOTICE), and the [License & Audit FAQ](#license--audit-faq).

---

## Why Piristu?

> **Etymology & Naming:** **Piristu** unites the ancient Akkadian ***pirištu*** (*"a secret safeguarded by splitting it across witnesses"*) with the classical Turkish/Persian ***pîristû*** (*"swallow"* — swift, borderless, impossible to cage).
> **Brand vs. Protocol:** **Piristu** is the user-facing application brand (`org.piristu.app`, URI scheme `piristu://`), while **`SHADOW-Ω`** is the wire protocol codename preserved across internal Rust crates (`crates/shadow-*`), daemons (`servers/shadow-*`), and Kotlin package paths (`org.shadow.app`).

Conventional encrypted messengers encrypt message *contents* while leaking *social graphs, timing, packet sizes, IP addresses, and device artifacts* to centralized servers, telecom DPI, and physical extraction tools. **Piristu** eliminates those failure modes across a **22-crate Rust workspace** and a hardened, **3-flavor (`standard`, `chameleonCalc`, `chameleonNotes`) × 3-ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`, Android 15/16 16 KB page-aligned) Zero-GMS / Zero-FCM Android app**:

| Security Layer | Core Engineering Guarantee |
|---|---|
| **Zero-Server & Mixnet Routing** | Works out-of-the-box over embedded **3-hop Tor (`arti-client`) + Tor-routed Nostr relays** (zero IP leak) and supports self-hosted **5-hop constant-size (`13,248 B`) PQ-Sphinx mixnet** clusters + `(3, 5)` verifiable AONT/Shamir splitting. |
| **Post-Quantum Defense-in-Depth** | Default **Triple-Hybrid** (`X25519 + NIST FIPS 203 ML-KEM-1024 + HQC-256 (draft FIPS 207)`), opt-in **Ultra Quad-Hybrid** (`+ Classic McEliece 6688128f + Directional Shannon OTP`), dual signatures (`Ed25519 + FIPS 205 SLH-DSA-SHAKE-256f + FIPS 204 ML-DSA-87`), and a **3-Family Key-Committing AEAD Cascade**. |
| **Zero-Flicker Compact PQ-QR & Pairing** | Static, single-frame signed pointers (`piristu://i/...` ~286 chars, `piristu://g/...` ~342 chars) backed by uniform `4,096 B` anonymous cells, paired with an **8-stage glare/blur/moiré/tilt-hardened CameraX scanner**, Gallery QR decoding, and bidirectional **NFC HCE / ReaderMode**. |
| **Forensic, Chameleon Stealth & Hardware Root** | Headerless crash-safe A/B single-file vault (configurable `16` / `64` / `256` MiB slabs, `~7.995` bits/byte entropy), **3 plausible deniability slots**, default **6-Word EFF Diceware (`~77.5` bits)** via built-in Zero-IME randomized keyboard + real **CTAP2 NFC/USB-C OTG FIDO2 `hmac-secret`** (`shadow-ctap2`) + **StrongBox Auth-Bound Biometric Pepper**, **Polymorphic Chameleon Zero-Brand APKs** (`ZERO_BRAND_LEAKS=0`, `JNI_OnLoad`-only `.so`), **Hard-Kill Lock** (kernel ART heap & GPU reclamation), **StrongBox Panic Wipe**, and **Shamir (2/3)** recovery. |
| **Zero-Click Spyware, `seccomp-bpf` CDR & 2-Device Air-Gap** | Pure-Rust `#![forbid(unsafe_code)]` image pixel CDR + Non-Rigid Anti-PRNU inside `android:isolatedProcess="true"` jailed with kernel **`seccomp-bpf`** (`SECCOMP_RET_KILL_PROCESS`), direct-syscall (`svc #0` / `syscall`) + ELF `.text` anti-tamper & 10-probe local **MVT Self-Audit HUD**, `PrivateSpaceShield` OS profile isolation, **2-Device Air-Gapped Optical Fountain-QR** (permanently offline Airplane-Mode Vault ↔ Vaultless Online Blind Courier holding 0 keys / 0 plaintext), `SHC2` vocoder + Anti-ENF + McAdams voice anonymizer, and default-locked Zero-Export `/Downloads`. |

---

## Screenshots

Captured from the live Android client (`org.piristu.app`) in English dark mode using synthetic demo accounts (EXIF/metadata stripped; production builds enforce `FLAG_SECURE` to block OS screenshots):

| 3-Slot Lock Screen (PIN / 12+ Passphrase) | Dark-Mode Chat & Zero-Log In-App Keyboard | Piristu Defense Shield (`Ω`) | Working Calculator Camouflage |
| :---: | :---: | :---: | :---: |
| <img src="assets/screenshots/lock_screen.png" alt="Piristu 3-Slot Lock Screen" width="205" /> | <img src="assets/screenshots/chat_keyboard.png" alt="Piristu Dark-Mode Chat and Built-in Zero-Log Keyboard" width="205" /> | <img src="assets/screenshots/omega_shield.png" alt="Piristu Defense Shield and Multi-Network Hub" width="205" /> | <img src="assets/screenshots/camouflage_calc.png" alt="Piristu Functional Calculator Camouflage Mode" width="205" /> |

---

## Architecture Overview

<p align="center">
  <a href="assets/brand/architecture_overview.svg" title="Open full-resolution vector SVG diagram">
    <img src="assets/brand/architecture_overview.png" alt="Piristu SHADOW-OMEGA End-to-End Architecture Blueprint" width="100%" />
  </a>
</p>

<p align="center">
  <sub>Click the blueprint above to inspect the full vector <a href="assets/brand/architecture_overview.svg">architecture_overview.svg</a> · Full 22-crate map in <a href="ARCHITECTURE.md">ARCHITECTURE.md</a> · Adversary matrix in <a href="specs/THREAT_MODEL.md">specs/THREAT_MODEL.md</a></sub>
</p>

---

## Network Transport Maturity Matrix

Piristu ships **zero plane scaffolds and zero placeholder stubs** — every transport plane, censorship bridge, radio driver, and mixnet daemon runs live on the wire and reports honest runtime telemetry via `real_mixnet_hops` and `active_planes`:

| Transport / Plane | Implementation Status | What Runs Live on the Wire |
|---|---|---|
| **5-Hop PQ-Sphinx Mixnet** (`LiveNetworkMixnetFabric` + `servers/shadow-{mixnode,box,delegate}`) | **Production Live Wired** | Constant-size (`13,248 B`) 5-hop PQ-Sphinx TCP/UDP routing, Poisson delays, persistent replay cache, concurrent non-blocking PQ-Noise pooled framing, server-side batch RPCs (`TakeOnceBatch` / `ReadFanoutBatch`), challenge-bound PoW, compact `1,312 B` OMR + `<96 KiB` `N=2048` RLWE PIR, 24/7 DP-jittered cover |
| **Plane 1 — Embedded Tor + Nostr + Pluggable Transports** (`shadow-public-net::tor_plane`, `arti-client`) | **Production Live Wired (Default)** | Live 3-hop `arti-client` Tor bootstrap, persistent multiplexed Tor+Nostr WS pool with combined multi-bucket `REQ` + quorum `OK` retries + automatic NIP-13 PoW, and wire-compliant pure-Rust `obfs4` (Elligator2 + `ntor` + Secretbox + SipHash-2-4), `Snowflake` (WebRTC ICE/DTLS/SCTP + KCP/SMUX), `WebTunnel`, `XTLS-REALITY`, and `Conjure` transports |
| **Plane 2 — Embedded I2P** (`shadow-public-net::i2p_plane`, `emissary-core`) | **Production Live Wired** | Live Tor-proxied `.su3` reseed fetching, live background `emissary_core::Router` Hidden-Mode NTCP2 Elligator2 engine, live SAMv3 `STREAM` (`.b32.i2p`) & Garlic/WebSocket share publish & fetch with honest `Degraded` reporting when no remote relay responds |
| **Plane 3 — Veilid-Compatible WSS** (`shadow-public-net::veilid_plane`) | **Production Live Wired** | Live `tokio-rustls` TLS 1.3 WSS/WS connection with `VLD0_HELLO`/`VLD0_READY` capability handshake, BLAKE3 PoW anti-spam, `DualPRF` Triple-AEAD `VLD0` record framing, and bidirectional live share publish & fetch |
| **Plane 4 — BitTorrent Mainline DHT** (`shadow-public-net::bep44_plane`, `mainline`) | **Live Wired (Opt-In Raw UDP / Fail-Closed RFC 1928 SOCKS5 UDP Proxy)** | Non-blocking client-only `mainline::Dht` bootstrap + content-hash-stable Ed25519-signed `put_mutable` / `get_mutable_most_recent` across `6 × ≤920 B` sub-slots + fail-closed RFC 1928 `SOCKS5 UDP ASSOCIATE` relay (`socks5_udp_proxy`). **Privacy Notice:** direct raw UDP DHT reveals your public IP to DHT peers/crawlers; disabled by default in `TorOnly` unless explicitly opted in or proxied |
| **Plane 5 — External Nym Gateway / Cluster Mixnet** (`shadow-public-net::nym_plane`) | **Production Live Wired** | Live RFC 6455 WS/WSS + BLAKE3 PoW Nym Sphinx gateway client adapter (`NymOrClusterPlane`) supporting live share deposit & fetch alongside Piristu's own 5-hop PQ-Sphinx `LiveNetworkMixnetFabric` and adaptive zero-blackhole `(k, m)` splitting |
| **Native RFC 6455 / RFC 9000 Transports, Off-Grid DTN & RNode LoRa** (`shadow-transport`, `shadow-stego`, `android/hardware`) | **Production Live Wired** | Native RFC 6455 TLS 1.3 `tokio-rustls` WebTunnel (`RealTlsWebTunnel` + PEM TLS cert support), native RFC 9000 UDP `quinn` QUIC-MASQUE (`RealQuicMasqueEndpoint`), routerless `Wi-Fi Direct` (`WifiP2pManager`) + `MulticastLock` LAN Off-Grid DTN Mesh (`OfflineDtnMeshManager`), and live Android `UsbManager` USB-OTG / TCP-KISS RNode Sub-GHz LoRa RS-FEC TNC (`RNodeLoraTransport`) |

---

## Four Security Pillars

### 1. Defense-in-Depth Post-Quantum Cryptography (`shadow-crypto`)
- **Triple-Hybrid Default + Opt-In Ultra Quad-Hybrid (`PQXDH` / `quad_hybrid`):** Standard 1:1 sessions combine `X25519` + `NIST FIPS 203 ML-KEM-1024` + `HQC-256 (NIST draft FIPS 207)` via Extract-then-Expand `Dual-PRF (BLAKE3 ⊕ NIST SP 800-185 KMAC256)`. High-security sessions can opt into `OmegaUltraMcElieceOtpV2`, adding `Category-5 Classic McEliece 6688128f` + directional mutual commit-reveal **Shannon OTP**.
- **Dual Signatures & 3-Family Key-Committing AEAD Cascade:** Long-term identities and group commits use `Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f` (plus `FIPS 204 ML-DSA-87`). Payloads traverse `256-bit XChaCha20-Poly1305 → 256-bit Subkeyed AES-256-GCM → 128-bit NIST SP 800-232 Ascon-AEAD128` + a **256-bit Key-Committing Dual-PRF MAC**.
- **Erasure-Coded SPQR Triple Ratchet & `O(log N)` PQ-MLS Groups:** Continuous PCS for 1:1 chats (`ML-KEM-1024 + HQC-256` with **MDS `GF(256)` Cauchy erasure coding (`+3` parity shards)**) and RFC 9420 `TreeKEM` groups (blind SURB encrypted Welcomes, voluntary `LeaveProposal`, split-brain rollback tie-breaking, per-sender within-epoch ratchets).
- **4-Step `Ristretto255` ZK-SMP & `DAKE` Deniability:** Zero-knowledge out-of-band contact authentication immune to offline dictionary attacks, paired with cryptographic repudiability.

### 2. Zero Metadata & Global Passive Adversary Defense (`shadow-transport`, `shadow-public-net`, `shadow-omr`, `shadow-aont`)
- **Live 5-Hop Constant-Size PQ-Sphinx Mixnet (`13,248 B`):** `servers/shadow-mixnode` implements Danezis–Goldberg PRG tail restoration, full-packet Dual-PRF MACs, persistent replay protection, Poisson mixing delays, and live `DiversityGuard` route validation.
- **Multi-Plane Splitting & Byzantine Resilience (`shadow-aont`, `shadow-public-net`):** Splits envelopes via `(3, 5)` verifiable AONT + Shamir sharing across disjoint planes with per-plane blinded tags, Byzantine poisoned-share elimination, and `CanaryMonitor` auto-quarantine.
- **Dual-Ring Post-Quantum OMR (`1,312 B` Clues) & `< 96 KiB` `N = 2048` RLWE PIR (`shadow-omr`):** Phase-1 OMR clues use compact NewHope-1024 ring parameters (`CLUE_N = 1024, CLUE_Q = 12_289`, >200-bit PQ) at **`1,312 B` per clue (`3.12×` smaller than `4,096 B` raw cells)**, paired with Phase-2 `< 96 KiB` compressed `N = 2048` 128-bit+ PQ Single-Server Homomorphic PIR, canonicalized 2-Server IT XOR-PIR, and sliding-window `BACAP` mailboxes (`LOOKAHEAD = 64`, `MAX_GAP = 12`).
- **Continuous Cover & Active Traffic Defense:** `AsyncPoissonDriver` (`mobile_balanced` at `15 s` / ~`2.3 GB/mo` or `max_paranoia` at `1.5 s` / ~`22.9 GB/mo`) + data-independent `Maybenot` (`FRONT + RegulaTor`) active padding, outer-AEAD uniform `4,096 B` wire cells, 24/7 `shadow-delegate` DP-jittered cover traffic (with zero-sensitivity Poisson fallback), 5-minute timestamp quantization, and Dual-Signed `DC-Net` ring (`shadow-dcnet`).

### 3. Forensic Plausible Deniability & Coercion Defense (`shadow-vault`, `shadow-memlock`, `android/`)
- **Headerless Forensic Vault v5 (`blob_cache_0.bin`):** Dual-superblock (A/B crash-safe) single encrypted container with zero file magic bytes and uniform random entropy (`~7.995 bits/byte`), protected with per-secret `mlock` + guard pages, `MADV_DONTDUMP`, and `PR_SET_DUMPABLE(0)` (and `mlockall` on dedicated Linux daemons). *(Note: the 3-slot layout hides the existence of hidden/real slots under coercion, not the existence of `blob_cache_0.bin` itself.)*
- **3-Slot Coercion & Border Defense:** Independent **Real**, **Duress Decoy**, and **Hidden Secondary** vaults inside the same container, unlockable with either a **6–16 digit PIN** or a **12+ character strong passphrase** + optional **CTAP2 NFC FIDO2** hardware key, plus synchronous StrongBox-backed **Panic Wipe** (executed before auth failure on Dead-Man / Panic triggers), Locked-USB wipe, Accelerometer **Snatch-Lock**, `k-of-n` PQ Remote Kill-Pill, functional **Calculator / Notes** OS camouflage, `.shdw` v4 encrypted backup, and full **2-of-3 Shamir** export + restore recovery.

### 4. Zero-Click, Biometric & Supply-Chain Hardening (`shadow-cdr`, `shadow-media`, `shadow-airgap`, `shadow-tuf`)
- **Isolated Pure-Rust Universal All-Files Deep CDR:** Scrubs **every file type (`<= 64 MiB`)** with format preservation strictly inside `android:isolatedProcess="true"` + kernel `seccomp-bpf` (`ParcelFileDescriptor` streaming): pure-Rust pixel reconstruction + Non-Rigid Anti-PRNU for images (`PNG`, `JPEG`, `WebP`, `GIF`, `HEIC`/`AVIF`), `PdfRenderer` flatten + pure-Rust clean PDF 1.4 rebuild, `OOXML`/`ODF` + legacy `OLE2` (`.doc`/`.xls`/`.ppt`) author/RSID/macro/tracker/embedded-image scrubbing, recursive deterministic `ZIP`/`TAR`/`GZIP`, `MP4`/`MOV`/`MKV`/`WebM` metadata + H.264/H.265 SEI scrubbing, `SVG`/`HTML`/`RTF`/Audio/Text/PE-ELF scrubbing + filename anonymization + quarantine badges for raw binaries.
- **Invisible Voice & Live OPSEC Guard:** Pure-Rust **700/1200 bps LPC-PARCOR parametric vocoder (`SHC2`)** for ultra-low-bitrate CBR voice notes & live 5-hop CBR calls with drift-tolerant 27-harmonic **Anti-ENF** (50–800 Hz) hum stripping, **LPC-pole McAdams formant warping**, and pre-send OPSEC leak detection (emails, phone numbers, GPS literals, zero-width/Tag-Plane watermarks, plus deterministic punctuation/whitespace normalization via `StylometryNeutralizer`).
- **Hardware Air-Gap & Platform Lock:** Bidirectional keyed `GF(2)` Optical QR Fountain (`160 B` blocks, pause/step/speed controls), default-on in-app zero-log QWERTY keyboard & reshuffling PIN pad, default-locked **Zero-Export** `/Downloads` guard, `FLAG_SECURE` + Android 12/14/15 `HIDE_OVERLAY_WINDOWS` / `DETECT_SCREEN_CAPTURE` / `DETECT_SCREEN_RECORDING`, release-enforced Root/SELinux/Frida/system-Accessibility shield, and `m-of-n` dual-signed **TUF + RFC 6962 Binary Transparency** verification libraries (`shadow-tuf` / `shadow-directory`).

---

## Comparison

Updated for 2026 protocol capabilities — including **honest trade-offs** (independent audits, bandwidth/latency cost, platform coverage, and anonymity-set size):

| Capability / Trade-Off | Piristu (`SHADOW-Ω`) | Signal | SimpleX | Briar | Session |
|---|:---:|:---:|:---:|:---:|:---:|
| **Zero Central Server Required** | **Yes (embedded 3-hop Tor / self-host cluster)** | No | Optional self-host | Yes (Tor P2P) | Service nodes |
| **Post-Quantum Key Agreement** | **Triple-Hybrid default (`X25519 + ML-KEM-1024 + HQC-256`) + Opt-In McEliece/OTP** | PQXDH + SPQR Triple Ratchet (ML-KEM + X25519) | ML-KEM Quantum-Resistant Double Ratchet | Classical | Classical |
| **Post-Quantum Signatures** | **Ed25519 + SLH-DSA-SHAKE-256f** | Classical | Classical | Classical | Classical |
| **Global Passive Adversary (Mixnet + Cover)** | **5-Hop PQ-Sphinx + Poisson + Maybenot** | No | No | Tor only | Onion routing |
| **Zero-Trust PIR / OMR Mailboxes** | **Compact `1,312 B` PQ OMR Clues + `<96 KiB` `N=2048` RLWE PIR + 2-Server XOR-PIR** | No | Queue servers | Direct P2P | Swarm storage |
| **3-Slot Plausible Deniability & Camouflage** | **Headerless 3-Slot Vault + Calc/Notes + Panic Wipe** | No | No | No | No |
| **Isolated Zero-Click Media CDR + Anti-PRNU** | **Universal All-Files Deep CDR (`isolatedProcess` + `seccomp-bpf`)** | No | No | No | No |
| **Voice Biometric & ENF Anonymization** | **SHC2 Vocoder + Anti-ENF + McAdams Warp** | No | No | No | No |
| **Zero-GMS / Zero-FCM & Reproducible APK** | **Yes (3-Flavor, 16 KB Aligned, Verified in CI)** | Reproducible (optional FCM) | Yes | Yes | Yes (Zero-GMS / F-Droid) |
| **Independent 3rd-Party Security Audit** | **Not yet** *(CI + ProVerif + 32 fuzz targets only)* | **Multiple** | **Yes** *(Trail of Bits)* | **Yes** *(Cure53)* | **Yes** *(Quarkslab)* |
| **Bandwidth & Latency Overhead** | **High** *(constant 4,096 B / 13,248 B cells + Poisson delays)* | Low | Low–Medium | Medium (Tor) | Low–Medium |
| **Platform Coverage** | **Android (API 28+) + Linux daemons** | Android, iOS, Desktop | Android, iOS, Desktop | Android, Linux | Android, iOS, Desktop |
| **Public Anonymity Set Size** | **Public Tor network / early-stage self-hosted clusters** | Very large *(centralized)* | Growing | Tor network | ~2,000+ service nodes |

---

## Verified Releases

Prebuilt reproducible CI artifacts (3-ABI Android APKs + Linux `x86_64` hardened daemon binaries + `SHA256SUMS.txt`) are published on **[GitHub Releases](https://github.com/mirzakk/piristu/releases/latest)**. See **[docs/INSTALL_ANDROID.md](docs/INSTALL_ANDROID.md)** for full checksum verification and 1-command local `apksigner` signing.

```bash
# Download release assets and verify exact SHA-256 checksums
sha256sum -c SHA256SUMS.txt
```

- `piristu-<tag>-android-release.apk` *(when CI signing secrets are configured)* — Directly phone-installable R8-hardened, 3-ABI stripped, 16 KB aligned Release APK signed with APK Signature Scheme v2 + v3
- `piristu-<tag>-android-release-unsigned.apk` — Bit-for-bit reproducible unsigned Release APK (**Android rejects unsigned APKs directly with `INSTALL_PARSE_FAILED_NO_CERTIFICATES`**; sign in 1 command with `./scripts/sign-apk.sh` or `.\scripts\sign-apk.ps1`)
- `piristu-<tag>-android-debug.apk` — **Testing & evaluation only** *(directly installable debug-signed APK; never use for sensitive communications)*
- `piristu-<tag>-daemons-linux-x86_64.tar.gz` — Reproducible stripped `shadow-mixnode`, `shadow-box`, and `shadow-delegate` Linux `x86_64` binaries

---

## Build from Source

### Prerequisites
- **Rust:** `stable` (Edition 2024, `rustfmt`, `clippy`) — pinned via [rust-toolchain.toml](rust-toolchain.toml)
- **Android Builds:** JDK 21 (Eclipse Temurin), Android SDK (API 36), Android NDK `28.2.13676358`, Rust Android targets:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  ```

### 1. Build & Verify the 22-Crate Rust Workspace
```bash
# Linux / macOS
./scripts/verify-formal.sh
```
```powershell
# Windows PowerShell
.\scripts\verify-formal.ps1
```

### 2. Reproducible 3-ABI Stripped Android APK & Polymorphic Chameleon Zero-Brand Builds (`arm64-v8a`, `armeabi-v7a`, `x86_64`)

**Standard Flavor (`org.piristu.app`, `libshadow_ffi.so`):**
```bash
# Linux / macOS
export ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/28.2.13676358"
export SOURCE_DATE_EPOCH=1735689600
./scripts/build-android-jni.sh
cd android
./gradlew :app:testStandardDebugUnitTest :app:lintStandardDebug :app:assembleStandardDebug :app:assembleStandardRelease --no-daemon
```

```powershell
# Windows PowerShell
.\android\build-rust-android.ps1
Set-Location android
.\gradlew.bat :app:testStandardDebugUnitTest :app:lintStandardDebug :app:assembleStandardDebug :app:assembleStandardRelease --no-daemon
```

**Polymorphic Chameleon Zero-Brand Flavor (`ZERO_BRAND_LEAKS=0`, `JNI_OnLoad`/`JNI_OnUnload`-only `.so`, R8 repackaged):**
```bash
# Linux / macOS (custom ApplicationId, Display Label, Native Lib Name, Vault Container & Slab Size)
./scripts/build-chameleon-apk.sh --base-flavor chameleonCalc --app-id com.localtools.numpad --label Calculator --lib-name numpad_math --slab-mib 16
./scripts/audit-chameleon-stealth.sh android/app/build/outputs/apk/chameleonCalc/release/app-chameleonCalc-release-unsigned.apk
```

```powershell
# Windows PowerShell
.\scripts\build-chameleon-apk.ps1 -BaseFlavor chameleonCalc -AppId com.localtools.numpad -AppLabel Calculator -NativeLibName numpad_math -SlabMib 16
.\scripts\audit-chameleon-stealth.ps1 -ApkPath android\app\build\outputs\apk\chameleonCalc\release\app-chameleonCalc-release-unsigned.apk
```

Every native library is compiled with `--locked`, host path remapping (`--remap-path-prefix`), `-Wl,--build-id=none`, `-Wl,-z,max-page-size=16384` (on 64-bit ABIs), full `GNU_RELRO + BIND_NOW`, `llvm-strip --strip-unneeded`, and `.comment` removal.

### 3. Self-Hosted Hardened Distroless Daemons (Optional Private Cluster)
Hardened non-root Distroless Dockerfiles, `docker-compose.yml`, and `systemd` / `nftables` / `Caddy` / `Nginx` templates live in [deploy/](deploy/) (see [deploy/README.md](deploy/README.md)):

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

---

## Verification & Audits

Full reproducible evidence, ProVerif formal-model scope & limitations, `cargo-deny` policy explanations, and live multi-emulator physical QR + 3-hop Tor test methodology are documented in **[docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md)**.

Every push and pull request is verified automatically by [.github/workflows/ci.yml](.github/workflows/ci.yml):

| Gate | Scope | Guarantee |
|---|---|---|
| **Rust Security & Tests** | All 22 workspace crates & daemons | `cargo fmt --check`, `clippy -D warnings` (incl. `--features chameleon_symbols`), zero production `unwrap`/`expect`, strict `^#![forbid(unsafe_code)]` on 20/22 crates, full Debug + Release tests (incl. `dudect` `\|t\| < 4.5` constant-time checks) |
| **Fuzzing Surface** | [fuzz/Cargo.toml](fuzz/Cargo.toml) | **32 `libFuzzer` targets** compiled (`--locked`) + **live AddressSanitizer coverage-guided `cargo fuzz run` smoke execution** on every push/PR including stateful Alice ↔ Bob `fuzz_pqxdh_ratchet`, `fuzz_ctap2_cbor`, and `fuzz_airgap_courier` |
| **Formal Verification** | [specs/formal/](specs/formal/) | **3 ProVerif 2.05 models** (`protocol_model.pv`, `pake_weaksecret_model.pv`, `anonymity_diff_model.pv`) — fails CI on any `is false`, `cannot be proved`, or missing `is true` proof |
| **Supply-Chain Audit** | [deny.toml](deny.toml) | `cargo-deny` check over RustSec advisories (2 documented transitive exemptions), SPDX licenses, dependency bans, and registry sources |
| **Android Hardening** | [android/](android/) | Zero-GMS / Zero-FCM dependency audit on `releaseRuntimeClasspath`, `llvm-readelf` ELF hardening audit (`GNU_RELRO`, `BIND_NOW`, stripped, zero build-id/comment), JVM unit tests (incl. physical camera degradation QR tests), `:app:lintDebug` (0 errors), and R8 reproducible Release APK |
| **Local Multi-Emulator E2E** | Live Android QEMU Emulators | Real-world physical QR degradation scan simulation (tilt, glare, blur, moiré, crop) + zero-flicker pixel-hash proof + live 3-hop Tor + Nostr pairing, PQ-E2EE chat, PQ-MLS groups, and forensic vault/coercion verification |

---

## Repository Structure

```text
├── crates/               # 19 modular Rust library crates (shadow-crypto, shadow-ctap2, shadow-memlock, shadow-public-net, ...)
├── servers/              # 3 hardened network daemons (shadow-mixnode, shadow-box, shadow-delegate)
├── android/              # Zero-GMS 3-flavor Jetpack Compose Android client (standard, chameleonCalc, chameleonNotes)
├── fuzz/                 # 32 libFuzzer targets covering every untrusted parser & state machine
├── specs/                # Formal Threat Model + 3 ProVerif verification models (.pv)
├── docs/                 # Android install/signing guide & detailed verification/evidence report
├── deploy/               # Distroless Dockerfiles, docker-compose, systemd, nftables, Caddy & Nginx configs
├── scripts/              # Reproducible cross-platform JNI, Chameleon builder, stealth audit, signing & formal verification scripts
└── assets/               # Brand marks, architecture blueprint (.svg/.png), social banner & UI screenshots
```

---

## License & Audit FAQ

- **Can individuals use, compile, and self-host Piristu for free?**
  **Yes.** Under [`PNPL-1.0`](LICENSE), any natural person may inspect, build from source, audit, and run Piristu (including personal non-commercial self-hosted clusters) for private personal communications.
- **Can independent security researchers audit and report vulnerabilities?**
  **Yes — strongly encouraged!** Inspecting the source, running ProVerif/fuzzers, and privately reporting issues via [GitHub Security Advisories](https://github.com/mirzakk/piristu/security/advisories/new) is explicitly welcomed.
- **Why isn't Piristu MIT / Apache-2.0 / GPL-3.0?**
  `PNPL-1.0` ensures the codebase remains source-available for individual privacy and verification while strictly prohibiting commercial repackaging, corporate SaaS/hosted-relay monetization, government/defense exploitation, and commercial AI/ML training without explicit written authorization. See [IP_AND_PATENTS.md](IP_AND_PATENTS.md) and [NOTICE](NOTICE).
- **What about third-party dependencies?**
  All third-party Rust and Android libraries retain their own respective open-source licenses as verified in [deny.toml](deny.toml) and [NOTICE](NOTICE).

---

## Contributing & Security

- **Security Vulnerabilities:** Never open public issues for security bugs. Report privately via [GitHub Security Advisories](https://github.com/mirzakk/piristu/security/advisories/new) following [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Changelog & Citation:** See [CHANGELOG.md](CHANGELOG.md) and [CITATION.cff](CITATION.cff).
