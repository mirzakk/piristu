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
  <a href="#build-from-source">Build from Source</a> ·
  <a href="#verification--audits">Verification</a> ·
  <a href="#license--audit-faq">License FAQ</a>
</p>

> [!CAUTION]
> **Independent Security Audit Status:** Piristu is an active security engineering project that has **not yet undergone an independent third-party cryptography or mobile security audit**. While the codebase is verified continuously with ProVerif symbolic models, 30 `libFuzzer` targets, `cargo-deny`, and reproducible CI builds (see [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md)), **do not rely on Piristu alone for life-or-death or high-risk operational security** until independent audits are completed.

> [!IMPORTANT]
> **Source-Available · Personal Non-Commercial Use Only (`PNPL-1.0`):** Piristu is published for individual privacy protection and independent security review. All commercial, corporate, SaaS/hosted-relay, enterprise, government/defense, relicensing, and commercial AI/ML training uses are **strictly prohibited** without prior written authorization from the author. See [LICENSE](LICENSE), [IP_AND_PATENTS.md](IP_AND_PATENTS.md), [NOTICE](NOTICE), and the [License & Audit FAQ](#license--audit-faq).

---

## Why Piristu?

> **Etymology & Naming:** **Piristu** combines the ancient Akkadian ***pirištu*** (*"a secret safeguarded by splitting it across witnesses"*) with the classical Turkish/Persian ***pîristû*** (*"swallow"* — swift, borderless, impossible to cage).
> **Brand vs. Code Identifiers:** **Piristu** is the user-facing application brand (`org.piristu.app`), while **`SHADOW-Ω`** is the underlying wire protocol codename preserved across internal Rust crates (`crates/shadow-*`), server binaries (`servers/shadow-*`), and Kotlin package paths (`org.shadow.app`) for clean backwards compatibility.

Conventional encrypted messengers protect message *contents* while leaking *who talks to whom, when, how often, and from where* to centralized servers, telecom DPI, and physical device forensics. **Piristu** addresses those failure modes across a **21-crate Rust workspace** paired with a hardened, **3-ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`) Zero-GMS / Zero-FCM Android app (`org.piristu.app`)**:

- **Zero Central Servers Required (with Transparent Transport Maturity):** Supports self-hosted **5-hop constant-size (`13,248 B`) PQ-Sphinx mixnet** clusters alongside embedded **Tor (`arti-client`)**, **BitTorrent Mainline BEP-44 DHT**, and `(3, 5)` verifiable AONT + Shamir secret sharing (see the exact [Network Transport Maturity Matrix](#network-transport-maturity-matrix) below).
- **Post-Quantum Defense-in-Depth:** Default **Triple-Hybrid** 1:1 key agreement (**X25519 + NIST FIPS 203 ML-KEM-1024 + HQC-256 (NIST draft FIPS 207)**), plus an opt-in **Ultra Quad-Hybrid Profile (`OmegaUltraMcElieceOtpV2`)** adding **Category-5 Classic McEliece 6688128f + Directional Mutual Commit-Reveal Shannon OTP**; dual signatures (**Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f** & **FIPS 204 ML-DSA-87**); and a **3-Family Key-Committing AEAD Cascade** (`256-bit XChaCha20-Poly1305 → 256-bit Subkeyed AES-256-GCM → 128-bit NIST SP 800-232 Ascon-AEAD128 + 256-bit Key-Committing Dual-PRF MAC`).
- **Forensic & Coercion Resilience:** Single-file headerless A/B crash-safe container (`blob_cache_0.bin`, ~`7.995` bits/byte Shannon entropy), **3 plausible deniability slots** (`Real`, `DuressDecoy`, `HiddenSecondary`), 6-digit PIN or 12+ character strong passphrase + **CTAP2 NFC FIDO2**, functional **Calculator / Notes** OS camouflage, **Panic Wipe**, Dead-Man TTL, and synchronous Android StrongBox key destruction.
- **Zero-Click & Biometric Anonymization:** Pure-Rust `#![forbid(unsafe_code)]` full-pixel image CDR (`PNG`/`JPEG`/`WebP`/`GIF` → clean RGBA8, `cdr_reconstructed: true`) + Non-Rigid Anti-PRNU running inside `android:isolatedProcess="true"`, allowlist ISO-BMFF MP4 metadata/SEI scrubber (`cdr_reconstructed: false` — elementary H.264/HEVC & AAC bitstreams preserved), custom pure-Rust **700/1200 bps LPC-PARCOR parametric vocoder (`SHC2`, Codec2-class bitrates)** + drift-tolerant 27-harmonic Anti-ENF (50–800 Hz) + LPC-pole McAdams voice anonymizer, default-on in-app zero-log QWERTY keyboard, and default-locked Zero-Export `/Downloads` protection.

---

## Screenshots

Captured from the live Android client (`org.piristu.app`) in English dark mode using synthetic demo accounts (EXIF/metadata stripped; production builds enforce `FLAG_SECURE` to block OS screenshots):

| 3-Slot Lock Screen (PIN / 12+ Passphrase) | Dark-Mode Chat & Zero-Log In-App Keyboard | Piristu Defense Shield (`Ω`) | Working Calculator Camouflage |
| :---: | :---: | :---: | :---: |
| <img src="assets/screenshots/lock_screen.png" alt="Piristu 3-Slot Lock Screen" width="200" /> | <img src="assets/screenshots/chat_keyboard.png" alt="Piristu Dark-Mode Chat and Built-in Zero-Log Keyboard" width="200" /> | <img src="assets/screenshots/omega_shield.png" alt="Piristu Defense Shield and Multi-Network Hub" width="200" /> | <img src="assets/screenshots/camouflage_calc.png" alt="Piristu Functional Calculator Camouflage Mode" width="200" /> |

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Device["Hardened Zero-GMS Android Client (org.piristu.app)"]
        UI["Jetpack Compose UI\nZero-Log In-App Keyboard · FLAG_SECURE\nCalculator / Notes Camouflage · Zero-Export"]
        CDR["IsolatedCdrService\n(isolatedProcess=true · PFD Streaming)\nPure-Rust Image/MP4 CDR · Anti-PRNU"]
        VAULT["Headerless Forensic Vault v5\n(blob_cache_0.bin · ~7.995 bit/B entropy)\n3 Plausible Deniability Slots · FIDO2 · StrongBox"]
        CORE["Piristu Rust Core (shadow-core + shadow-ffi)\nTriple-Hybrid PQXDH + Opt-In McEliece/OTP · Erasure-Coded SPQR\nO(log N) PQ-MLS · 3-Family Key-Committing AEAD · SHC2 Vocoder · ZK-SMP"]
    end

    subgraph Split["Correlation-Free (3, 5) Verifiable AONT + Shamir Split"]
        AONT["Per-Plane Blinded Tags · Byzantine Poisoned-Share Elimination\nAsyncPoissonDriver + Maybenot (FRONT + RegulaTor) Padding\nOuter-AEAD Uniform 4096 B Wire Cells"]
    end

    subgraph Networks["Multi-Network & Anti-DPI Fabric (shadow-public-net + shadow-transport)"]
        TOR["Plane 1: Embedded Tor\n(arti-client + Vanguards + Relay Pub/Poll)"]
        I2P["Plane 2: Embedded I2P\n(emissary-core Tor-Proxied Reseed*)"]
        VEILID["Plane 3: Veilid-Compatible\n(WSS TLS 1.3 Probe + VLD0 Framing*)"]
        DHT["Plane 4: Mainline BEP-44\n(Live Signed Mutable DHT — Raw UDP IP!)"]
        MIX["Plane 5: Live 5-Hop PQ-Sphinx Mixnet\n(13,248 B cells · TLS WebTunnel / quinn QUIC-MASQUE + Anti-DPI Wrappers)"]
    end

    subgraph Storage["Zero-Trust Unlinkable Mailboxes & Cover"]
        BOX["shadow-box Replicas\nSliding-Window BACAP · 2-Server XOR-PIR\n1,312 B PQ OMR Clues + <96 KiB N=2048 RLWE PIR"]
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

## Network Transport Maturity Matrix

Piristu strictly separates **production live-wired transports** from **early-stage plane scaffolds** (reported honestly in runtime telemetry via `real_mixnet_hops` and `active_planes`):

| Transport / Plane | Implementation Status | What Runs Live on the Wire Today | Planned Next Milestone (`v1.2`) |
|---|---|---|---|
| **5-Hop PQ-Sphinx Mixnet** (`LiveNetworkMixnetFabric` + `servers/shadow-{mixnode,box,delegate}`) | **Production Live Wired** | Constant-size (`13,248 B`) 5-hop PQ-Sphinx TCP/UDP routing, Poisson delays, persistent replay cache, PQ-Noise pooled framing, challenge-bound PoW, compact `1,312 B` OMR + `<96 KiB` `N=2048` RLWE PIR, 24/7 DP-jittered cover | Multi-operator public directory bootstrapping |
| **Full-Stack Anti-DPI Transports** (`quinn` QUIC-MASQUE, `tokio-rustls` TLS 1.3 WebTunnel) | **Production Live Wired** | Native RFC 9000 UDP QUIC-MASQUE (`alpn=h3`), native RFC 6455 TLS 1.3 WebTunnel with secret path + HMAC cookie active-probe HTML 200 deflection (`deploy/`) | Automated pluggable-transport fallback telemetry |
| **Custom Wire Anti-DPI Wrappers & Stego Libraries** (`AmneziaWgObfuscator`, `XtlsRealityObfuscator`, `SnowflakeBridgeObfuscator`, `shadow-stego`) | **Custom Framing / Abstract Libraries** | Zero-magic Dual-PRF stream framing (`AmneziaWG`), Chrome JA4 ClientHello + TLS 1.3 record framing (`XTLS REALITY`), RFC 6347 DTLS-SRTP framing (`SnowflakeBridge`), `Stegozoa`/`Conjure`/`LoRa` RS-FEC + KISS math *(not kernel WireGuard, not third-party TLS-borrowing Xray REALITY, and no physical LoRa radio driver yet)* | Native Xray REALITY relay borrowing & Android RNode LoRa BLE/USB driver |
| **Plane 1 — Embedded Tor** (`shadow-public-net::tor_plane`, `arti-client`) | **Production Live Wired (3-Hop Tor + Nostr)** | Live 3-hop `arti-client` Tor bootstrap, isolated Tor TCP stream tunneling (`open_tor_stream`), and parallel Tor-routed Nostr `kind: 30078` `EVENT` publish + `REQ` polling with ephemeral NIP-42 `AUTH` across 5 verified relays *(E2E verified across 2 live Android emulators)* | Persistent WebSocket connection pooling & Tor onion service hosting |
| **Plane 2 — Embedded I2P** (`shadow-public-net::i2p_plane`, `emissary-core`) | **Bootstrap + Local Share Store** | Live Tor-proxied `.su3` reseed fetching + validated Hidden-Mode NTCP2 Elligator2 configuration | Full background `emissary_core::Router` tunnel share dispatch |
| **Plane 3 — Veilid-Compatible WSS** (`shadow-public-net::veilid_plane`) | **Bootstrap Probe + Local Share Store** | Live `tokio-rustls` TLS 1.3 WSS bootstrap probing + `DualPRF` Triple-AEAD `VLD0` record framing | Full Veilid wire-RPC private-route dispatch |
| **Plane 4 — BitTorrent Mainline DHT** (`shadow-public-net::bep44_plane`, `mainline`) | **Live Wired (Raw UDP — Exposes Public IP!)** | Client-only `mainline::Dht` bootstrap + deterministic Ed25519-signed `put_mutable` / `get_mutable_most_recent` across `6 × ≤920 B` sub-slots. **Privacy Warning:** raw UDP DHT traffic reveals your public IP address to BitTorrent DHT peers/crawlers; use behind VPN/Tor isolation or disable Plane 4 if direct IP exposure is unacceptable | Optional SOCKS5/UDP proxy relay & peer-table persistence |
| **Plane 5 — Optional Nym Slot** (`shadow-public-net::nym_plane`) | **Local Share-Bus Scaffold** | Optional zk-nym gateway placeholder; production 5-hop PQ-Sphinx mixing runs via `LiveNetworkMixnetFabric` | Optional external Nym gateway client adapter |

---

## Four Security Pillars

### 1. Defense-in-Depth Post-Quantum Cryptography (`shadow-crypto`)
- **Triple-Hybrid Default + Opt-In Ultra Quad-Hybrid (`PQXDH` / `quad_hybrid`):** Standard 1:1 sessions combine `X25519` + `NIST FIPS 203 ML-KEM-1024` + `HQC-256 (NIST draft FIPS 207)` (code-based) via Extract-then-Expand `Dual-PRF (BLAKE3 ⊕ NIST SP 800-185 KMAC256)`. High-security sessions can opt into `OmegaUltraMcElieceOtpV2`, adding `Category-5 Classic McEliece 6688128f` (`~1 MiB` PK) + directional mutual commit-reveal **Shannon OTP**. Even a simultaneous catastrophic break of elliptic curves *and* lattices cannot decrypt recorded traffic.
- **Dual Signatures & 3-Family Key-Committing AEAD Cascade:** Every long-term identity and group commit uses `Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f` (plus `FIPS 204 ML-DSA-87`). Payloads traverse a **3-Family Key-Committing AEAD Cascade**: `256-bit XChaCha20-Poly1305 → 256-bit Subkeyed AES-256-GCM → 128-bit NIST SP 800-232 Ascon-AEAD128` + a **256-bit Key-Committing Dual-PRF MAC** (full 128-bit PQ Grover security).
- **Erasure-Coded SPQR Triple Ratchet & `O(log N)` PQ-MLS Groups:** Forward secrecy and post-compromise security (PCS) for 1:1 chats (`ML-KEM-1024 + HQC-256` with **MDS `GF(256)` Cauchy erasure coding (`+3` parity chunks)** so losing up to 3 mixnet packets never stalls PCS!) and RFC 9420 `TreeKEM` groups (with blind SURB encrypted Welcomes, voluntary `LeaveProposal`, split-brain rollback tie-breaking, and per-sender within-epoch ratchets).
- **4-Step `Ristretto255` ZK-SMP & `DAKE` Deniability:** Zero-knowledge contact authentication immune to offline dictionary attacks, paired with cryptographic repudiability.

### 2. Zero Metadata & Global Passive Adversary Defense (`shadow-transport`, `shadow-public-net`, `shadow-omr`, `shadow-aont`)
- **Live 5-Hop Constant-Size PQ-Sphinx Mixnet (`13,248 B`):** `servers/shadow-mixnode` implements Danezis–Goldberg PRG tail restoration, full-packet Dual-PRF MACs, persistent replay protection, Poisson mixing delays, and honest `real_mixnet_hops` telemetry.
- **Multi-Plane Splitting & Byzantine Resilience (`shadow-aont`, `shadow-public-net`):** Splits envelopes via `(3, 5)` verifiable AONT + Shamir sharing across disjoint planes with per-plane blinded tags, Byzantine poisoned-share elimination, and `CanaryMonitor` auto-quarantine.
- **Dual-Ring Post-Quantum OMR (`1,312 B` Clues) & `< 96 KiB` `N = 2048` RLWE PIR (`shadow-omr`):** Phase-1 OMR clues use compact NewHope-1024 ring parameters (`CLUE_N = 1024, CLUE_Q = 12_289`, >200-bit PQ, Kyber-style `10-bit`/`4-bit` compression) at **`1,312 B` per clue (`3.12×` smaller than `4,096 B` raw cells** — `656 KiB` vs `2,048 KiB` for 512 slots!), paired with Phase-2 `< 96 KiB` compressed `N = 2048` 128-bit+ PQ Single-Server Homomorphic PIR, 2-Server IT XOR-PIR, and sliding-window `BACAP` mailboxes (`LOOKAHEAD = 64`, `MAX_GAP = 12`).
- **Continuous Cover & Active Traffic Defense:** `AsyncPoissonDriver` (`ShaperConfig::mobile_balanced()` at `15 s` / ~`2.3 GB/mo` for cellular handsets with 24/7 cover offloaded to `shadow-delegate`, or `ShaperConfig::max_paranoia()` at `1.5 s` / ~`22.9 GB/mo` for Wi-Fi/desktop) + `Maybenot` (`FRONT + RegulaTor`) active defense machines, outer-AEAD sealed uniform `4096 B` wire cells, 24/7 `shadow-delegate` DP-jittered cover traffic (with zero-sensitivity Poisson fallback when DP budget resets), 5-minute timestamp quantization, and Dual-Signed `DC-Net` ring (`shadow-dcnet`).

### 3. Undetectable Transport & Forensic Plausible Deniability (`shadow-vault`, `shadow-stego`, `android/`)
- **Anti-DPI Transports & Wire Framing:** Full-stack native RFC 6455 TLS 1.3 `WebTunnel` (`tokio-rustls`) and RFC 9000 UDP `QUIC-MASQUE` (`quinn`), paired with custom zero-magic wire wrappers (`AmneziaWG`, Chrome JA4 `XTLS REALITY`, RFC 6347 `SnowflakeBridge`) and abstract stego/radio libraries (`Conjure`, `Stegozoa` WebRTC RTP/VP8, Sub-GHz `LoRa ≤ 220 B` Reed-Solomon FEC + KISS TNC + Bloom Relay).
- **Headerless Forensic Vault v5 (`blob_cache_0.bin`):** Dual-superblock (A/B crash-safe) single encrypted container with zero file magic bytes and uniform random entropy (`~7.995 bits/byte`), protected with `mlockall`, `MADV_DONTDUMP`, and `PR_SET_DUMPABLE(0)`. *(Note: the 3-slot layout hides the existence of the hidden/real slot under coercion, not the existence of the `blob_cache_0.bin` container itself.)*
- **3-Slot Coercion & Border Defense:** Independent **Real**, **Duress Decoy**, and **Hidden Secondary** vaults inside the exact same container, unlockable with either a **6-digit PIN** or a **12+ character strong passphrase** + optional **CTAP2 NFC FIDO2** hardware key, plus **Panic Wipe**, Dead-Man Inactivity TTL, `k-of-n` PQ Remote Kill-Pill, functional **Calculator / Notes** OS camouflage, `.shdw` v4 encrypted backup, and **2-of-3 Shamir** key recovery.

### 4. Zero-Click, Biometric & Supply-Chain Hardening (`shadow-cdr`, `shadow-media`, `shadow-airgap`, `shadow-tuf`)
- **Isolated Pure-Rust CDR:** Decodes untrusted `PNG`, `JPEG`, `WebP`, and `GIF` files strictly inside `android:isolatedProcess="true"` (streamed via `ParcelFileDescriptor` up to 64 MiB — zero 1 MB Binder cap) into clean RGBA8 pixels (`cdr_reconstructed: true`) and scrubs camera sensor fingerprints via **Non-Rigid Anti-PRNU**. For `MP4` videos, applies strict ISO-BMFF allowlist metadata rewriting (`stco`/`co64`) and H.264/HEVC SEI scrubbing (`cdr_reconstructed: false` — elementary H.264/HEVC video & AAC audio bitstreams are preserved, not re-encoded).
- **Invisible Voice & Live OPSEC Guard:** Custom pure-Rust **700/1200 bps LPC-PARCOR parametric vocoder (`SHC2`, Codec2-class bitrates)** for ultra-low-bitrate CBR voice & live 5-hop CBR calls with drift-tolerant 27-harmonic **Anti-ENF** (50–800 Hz) hum stripping, true **LPC-pole McAdams formant warping**, and pre-send OPSEC leak detection (emails, phone numbers, zero-width/Tag-Plane watermarks, plus deterministic punctuation/whitespace normalization via `StylometryNeutralizer` — not LLM paraphrasing).
- **Hardware Air-Gap & Platform Lock:** Bidirectional keyed `GF(2)` Optical QR Fountain (`160 B` blocks, `OfflineAirGappedVault ↔ UntrustedOnlineCarrier`), default-on in-app zero-log QWERTY keyboard & reshuffling PIN pad, default-locked **Zero-Export** `/Downloads` guard, `FLAG_SECURE` + Android 12/14/15 `HIDE_OVERLAY_WINDOWS` / `DETECT_SCREEN_CAPTURE` / `DETECT_SCREEN_RECORDING`, release-enforced Root/SELinux/Frida/system-Accessibility shield, and `m-of-n` dual-signed **TUF + RFC 6962 Binary Transparency** verification libraries (`shadow-tuf` / `shadow-directory` — ready for multi-operator root key pinning).

---

## Comparison

Updated for 2026 protocol capabilities — including **honest trade-offs** (audits, bandwidth/latency cost, platform reach, and anonymity-set maturity):

| Capability / Trade-Off | Piristu (`SHADOW-Ω`) | Signal | SimpleX | Briar | Session |
|---|:---:|:---:|:---:|:---:|:---:|
| **Zero Central Server Required** | **Yes (self-host cluster / public planes)** | No | Optional self-host | Yes (Tor P2P) | Service nodes |
| **Post-Quantum Key Agreement** | **Triple-Hybrid default (`X25519 + ML-KEM-1024 + HQC-256`) + Opt-In McEliece/OTP** | PQXDH + SPQR Triple Ratchet (ML-KEM + X25519) | ML-KEM Quantum-Resistant Double Ratchet | Classical | Classical |
| **Post-Quantum Signatures** | **Ed25519 + SLH-DSA-SHAKE-256f** | Classical | Classical | Classical | Classical |
| **Global Passive Adversary (Mixnet + Cover)** | **5-Hop PQ-Sphinx + Poisson + Maybenot** | No | No | Tor only | Onion routing |
| **Zero-Trust PIR / OMR Mailboxes** | **Compact `1,312 B` PQ OMR Clues + `<96 KiB` `N=2048` RLWE PIR + 2-Server XOR-PIR** | No | Queue servers | Direct P2P | Swarm storage |
| **3-Slot Plausible Deniability & Camouflage** | **Headerless 3-Slot Vault + Calc/Notes + Panic Wipe** | No | No | No | No |
| **Isolated Zero-Click Media CDR + Anti-PRNU** | **Images (`isolatedProcess` RGBA8 CDR) · MP4 metadata/SEI only** | No | No | No | No |
| **Voice Biometric & ENF Anonymization** | **SHC2 Vocoder + Anti-ENF + McAdams Warp** | No | No | No | No |
| **Zero-GMS / Zero-FCM & Reproducible APK** | **Yes (Verified in CI)** | Reproducible (optional FCM) | Yes | Yes | Yes (Zero-GMS / F-Droid) |
| **Independent 3rd-Party Security Audit** | **Not yet** *(CI + ProVerif + 30 fuzz targets only)* | **Multiple** | **Yes** *(Trail of Bits)* | **Yes** *(Cure53)* | **Yes** *(Quarkslab)* |
| **Bandwidth & Latency Overhead** | **High** *(constant 4096 B / 13,248 B cells + Poisson delays)* | Low | Low–Medium | Medium (Tor) | Low–Medium |
| **Platform Coverage** | **Android (API 28+) + Linux daemons** | Android, iOS, Desktop | Android, iOS, Desktop | Android, Linux | Android, iOS, Desktop |
| **Public Anonymity Set Size** | **Small / early-stage** *(or public Tor / Mainline DHT)* | Very large *(centralized)* | Growing | Tor network | ~2,000+ service nodes |

---

## Verified Releases

Prebuilt reproducible CI artifacts (3-ABI Android APKs + Linux `x86_64` hardened daemon binaries + `SHA256SUMS.txt`) are published on **[GitHub Releases](https://github.com/mirzakk/piristu/releases/latest)**. See **[docs/INSTALL_ANDROID.md](docs/INSTALL_ANDROID.md)** for full checksum verification and local `apksigner` signing steps.

```bash
# Download release assets and verify exact SHA-256 checksums
sha256sum -c SHA256SUMS.txt
```

- `piristu-<tag>-android-release.apk` *(when release signing secrets are configured)* — Directly phone-installable R8-hardened, 3-ABI stripped Release APK signed with APK Signature Scheme v2 + v3
- `piristu-<tag>-android-release-unsigned.apk` — Bit-for-bit reproducible unsigned Release APK (**Android rejects unsigned APKs directly with `INSTALL_PARSE_FAILED_NO_CERTIFICATES`**; sign in 1 command with `./scripts/sign-apk.sh` or `.\scripts\sign-apk.ps1` — see [docs/INSTALL_ANDROID.md](docs/INSTALL_ANDROID.md))
- `piristu-<tag>-android-debug.apk` — **Testing & evaluation only** *(directly installable debug-signed APK; never use for sensitive communications)*
- `piristu-<tag>-daemons-linux-x86_64.tar.gz` — Prebuilt `shadow-mixnode`, `shadow-box`, and `shadow-delegate` Linux `x86_64` binaries

---

## Build from Source

### Prerequisites
- **Rust:** `stable` (Edition 2024, `rustfmt`, `clippy`) — configured automatically via [rust-toolchain.toml](rust-toolchain.toml)
- **Android Builds:** JDK 21 (Eclipse Temurin), Android SDK (API 36), Android NDK `28.2.13676358`, Rust targets:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  ```

### 1. Build & Test the 21-Crate Rust Workspace
```bash
# Full automated verification gate (Linux / macOS)
./scripts/verify-formal.sh
```

Or on Windows PowerShell:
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
Piristu ships hardened non-root Distroless Dockerfiles, `docker-compose.yml`, and `systemd` / `nftables` / `Caddy` / `Nginx` templates in [deploy/](deploy/) (full operator walkthrough in [deploy/README.md](deploy/README.md)):

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

---

## Verification & Audits

Full reproducible evidence, ProVerif formal-model scope & limitations, `cargo-deny` policy explanations, and local 3-VM QEMU forensic methodology are documented in **[docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md)**.

Every push and pull request is verified automatically by [.github/workflows/ci.yml](.github/workflows/ci.yml):

| Gate | Scope | Guarantee |
|---|---|---|
| **Rust Security & Tests** | All 21 workspace crates & daemons | `cargo fmt --check`, `clippy -D warnings`, zero production `unwrap`/`expect`, `#![forbid(unsafe_code)]` on 19/21 crates, full Debug + Release tests (incl. `dudect` `\|t\| < 4.5` constant-time checks) |
| **Fuzzing Surface** | [fuzz/Cargo.toml](fuzz/Cargo.toml) | **30 `libFuzzer` targets** compiled in CI + **live AddressSanitizer coverage-guided `cargo fuzz run` smoke execution** on every push/PR across core parsers & the multi-step stateful `fuzz_pqxdh_ratchet` driver |
| **Formal Verification** | [specs/formal/](specs/formal/) | **3 ProVerif symbolic models** (`protocol_model.pv`, `pake_weaksecret_model.pv`, `anonymity_diff_model.pv`) — fails CI on any `is false` OR `cannot be proved` *(symbolic Dolev-Yao scope; see [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md))* |
| **Supply-Chain Audit** | [deny.toml](deny.toml) | `cargo-deny` check over RustSec advisories (2 documented unused transitive exemptions), SPDX licenses, dependency bans, and registry sources |
| **Android Hardening** | [android/](android/) | Zero-GMS / Zero-FCM transitive dependency audit on `releaseRuntimeClasspath`, unit tests, `:app:lintDebug` (0 errors), 3-ABI stripped ELF verification, and R8 reproducible Release APK |
| **Local 3-VM Forensic Exam** | Alice · Bob · Charlie QEMU VMs | Local non-CI verification of 9-node 5-hop PQ-Sphinx cluster, 6-digit PIN & 12+ strong passphrase, 3-slot coercion, Panic Wipe, and simulated Cellebrite AFU forensic scan |

---

## Repository Structure

```text
├── crates/               # 18 modular Rust library crates (shadow-crypto, shadow-public-net, shadow-vault, ...)
├── servers/              # 3 hardened network daemons (shadow-mixnode, shadow-box, shadow-delegate)
├── android/              # Zero-GMS Jetpack Compose Android client (org.piristu.app)
├── fuzz/                 # 30 libFuzzer targets covering every untrusted parser & state machine
├── specs/                # Formal Threat Model + 3 ProVerif verification models (.pv)
├── docs/                 # Android install/signing guide & detailed verification/evidence report
├── deploy/               # Distroless Dockerfiles, docker-compose, systemd, nftables, Caddy & Nginx configs
├── scripts/              # Reproducible cross-platform JNI & formal verification scripts (.sh / .ps1)
└── assets/               # Brand marks, social banner, and EXIF-stripped Android UI screenshots
```

---

## License & Audit FAQ

- **Can individuals use, compile, and self-host Piristu for free?**
  **Yes.** Under [`PNPL-1.0`](LICENSE), any natural person may inspect, build from source, audit, and run Piristu (including personal non-commercial self-hosted clusters) for private personal communications.
- **Can independent security researchers audit and report vulnerabilities?**
  **Yes — strongly encouraged!** Inspecting the source, running ProVerif/fuzzers, and privately reporting issues via [GitHub Security Advisories](https://github.com/mirzakk/piristu/security/advisories/new) is explicitly welcomed.
- **Why isn't Piristu MIT / Apache-2.0 / GPL-3.0?**
  `PNPL-1.0` ensures the codebase remains source-available for individual privacy and verification while strictly prohibiting commercial repackaging, corporate SaaS/hosted-relay monetization, government/defense exploitation, and commercial AI/ML training without explicit written authorization. Because the author retains sole copyright (see [IP_AND_PATENTS.md](IP_AND_PATENTS.md) and [NOTICE](NOTICE)), licensing may be expanded or dual-licensed in future releases.
- **What about third-party dependencies?**
  All third-party Rust and Android libraries retain their own respective open-source licenses as verified in [deny.toml](deny.toml) and [NOTICE](NOTICE).

---

## Contributing & Security

- **Security Vulnerabilities:** Please **never** open public issues for security bugs. Report privately via [GitHub Security Advisories](https://github.com/mirzakk/piristu/security/advisories/new) following [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).
- **Changelog:** Release history is tracked in [CHANGELOG.md](CHANGELOG.md).
- **Citation:** Academic and security-audit citation metadata are provided in [CITATION.cff](CITATION.cff).
