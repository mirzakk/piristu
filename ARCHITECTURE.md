# Piristu Architecture (`SHADOW-Ω` Protocol)

> **21 Modular Rust Crates & Daemons + Hardened 3-ABI Zero-GMS Android Application (`org.piristu.app`)**

## Naming Convention

- **Brand / User-Facing Application:** **Piristu** (`org.piristu.app`, URI scheme `piristu://`, backwards-compatible with `shadow://`).
- **Wire Protocol & Internal Code Identifiers:** **`SHADOW-Ω`**, preserved across Rust crate names (`crates/shadow-*`), server binaries (`servers/shadow-*`), and Kotlin package paths (`org.shadow.app`) to avoid disruptive churn across JNI symbols and wire formats.

## Workspace Crate & Daemon Map

| Layer | Crate / Binary | Safety Invariant | Role |
|---|---|---|---|
| Foundation | `crates/shadow-types` | `#![forbid(unsafe_code)]` | Uniform `4096 B` cell types, bounded deserializers, `SecretBytes<N>`, `BlindedEpochId`, domain models |
| OS Memory | `crates/shadow-memlock` | Controlled OS `mlock` | `mlockall`, `mlock`, `MADV_DONTDUMP`, `PR_SET_DUMPABLE(0)`, honest `MemlockStatus` reporting |
| Cryptography | `crates/shadow-crypto` | `#![forbid(unsafe_code)]` | Hybrid OS+hardware entropy pool, `X25519 + NIST FIPS 203 ML-KEM-1024 + HQC-256 (NIST draft FIPS 207) + Cat-5 Classic McEliece 6688128f`, `Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f + FIPS 204 ML-DSA-87`, `3×256-bit` AEAD cascade (`XChaCha20-Poly1305 → AES-256-GCM → Ascon-AEAD128`), outer-sealed `4096 B` cell framing, continuous SPQR triple ratchet, `O(log N)` RFC 9420 TreeKEM PQ-MLS (voluntary `LeaveProposal` + split-brain rollback), 4-step `Ristretto255` ZK-SMP, `DAKE` deniability, Mutual Commit-Reveal Directional Shannon OTP |
| Multi-Path VSS | `crates/shadow-aont` | `#![forbid(unsafe_code)]` | Correlation-free verifiable `(k, n)` AONT + Shamir secret sharing over `GF(256)` with per-plane blinded tags & Byzantine poisoned-share elimination |
| Zero-Trust PIR | `crates/shadow-omr` | `#![forbid(unsafe_code)]` | 128-bit PQ compressed `N = 2048` NTT Ring-LWE Single-Server Homomorphic PIR (`< 96 KiB` queries) & Two-Phase Zero-Leak Clue-Scanning OMR |
| Unconditional Ring | `crates/shadow-dcnet` | `#![forbid(unsafe_code)]` | Dual-signed Dining Cryptographers (`DC-Net`) ring with privacy-preserving commitment blame & slot reservations |
| Steganography | `crates/shadow-stego` | `#![forbid(unsafe_code)]` | `Stegozoa` WebRTC (`STUN/ICE + DTLS + RTP/VP8 + RTCP`), asymmetric `Conjure` TLS 1.3 decoy routing, Sub-GHz `LoRa` (`≤ 220 B` Reed-Solomon FEC + KISS TNC + Bloom Relay) |
| Hardware Air-Gap | `crates/shadow-airgap` | `#![forbid(unsafe_code)]` | `OfflineAirGappedVault ↔ UntrustedOnlineCarrier` bidirectional keyed `GF(2)` optical QR Fountain (`220 B` blocks, fanout-preserving) |
| Transport | `crates/shadow-transport` | `#![forbid(unsafe_code)]` | Constant-size (`13,248 B`) 5-hop `PqSphinxPacket`, `PQ-Noise` persistent pooled TCP/UDP, `Maybenot` (`FRONT + RegulaTor`) active traffic analysis defenses, zero-magic Anti-DPI wrappers (`XTLS REALITY`, `AmneziaWG`, native RFC 6455 TLS 1.3 `WebTunnel`, `quinn` RFC 9000 `QUIC-MASQUE`, RFC 6347 `SnowflakeBridge`), `AsyncPoissonDriver`, `LEO/NTN` latency profile, `FivePlaneSplitRouter`, replay-protected `CanaryMonitor`, `DiversityGuard`, `ControlPiggybacker`, bounded `OfflineDtnQueue` |
| Zero-Server Public Net | `crates/shadow-public-net` | `#![forbid(unsafe_code)]` | Multi-plane public anonymity fabric: live **Tor (`arti-client` + Vanguards + relay publish hook)** and **BitTorrent Mainline BEP-44 DHT (`mainline`)**, plus **I2P (`emissary-core` Tor-proxied `.su3` reseed + Hidden-Mode config)**, **Veilid-compatible WSS TLS 1.3 bootstrap probe + `VLD0` framing**, and optional **Nym** slot (see Transport Maturity Matrix below) |
| Directory | `crates/shadow-directory` | `#![forbid(unsafe_code)]` | `m-of-n` dual-signed `ConsensusDirectory` (live `FetchDirectory` wire DTOs + anti-rollback) & `BridgeBootstrapBundle` |
| Supply Chain | `crates/shadow-tuf` | `#![forbid(unsafe_code)]` | `m-of-n` dual-signed TUF release verifier & RFC 6962 Merkle Binary Transparency inclusion + consistency proof verifier |
| Mailboxes | `crates/shadow-mailbox` | `#![forbid(unsafe_code)]` | Sliding-window `BACAP` (`LOOKAHEAD = 64`, `MAX_GAP = 12`), separated `write_auth_token` / `outer_cell_key` / `e2e_subkey`, signed `piristu://` (and backwards-compatible `shadow://`) invites, deterministic 2-Server IT XOR-PIR |
| Forensic Vault | `crates/shadow-vault` | `#![forbid(unsafe_code)]` | Headerless crash-safe A/B superblock single-container Vault v5 (`blob_cache_0.bin`, ~`7.995` bit/B entropy), 3 slots (`Real`, `DuressDecoy`, `HiddenSecondary`), 6-digit PIN or 12+ character passphrase + CTAP2 NFC FIDO2 binding, Dead-Man Inactivity TTL, `k-of-n` PQ `SignedRemoteKillPill`, synchronous `HardwareKeyDestructor`, Turkish-aware frequency-padded search, streaming `.shdw` v4 backup + 2-of-3 Shamir key recovery |
| Zero-Click CDR | `crates/shadow-cdr` | `#![forbid(unsafe_code)]` | Multi-format pure-Rust pixel CDR (`PNG`/`JPEG`/`WebP`/`GIF` → clean RGBA8), Non-Rigid bilinear Anti-PRNU CMOS sensor destroyer, strict allowlist ISO-BMFF MP4 scrubber with `stco`/`co64` offset rewriting & H.264/HEVC SEI stripping |
| Media & Voice | `crates/shadow-media` | `#![forbid(unsafe_code)]` | Uniform `4096 B` RFC 6962 BLAKE3-Merkle chunked files, custom pure-Rust **700/1200 bps LPC-PARCOR parametric vocoder (`SHC2`, Codec2-class bitrates)**, 8-harmonic Anti-ENF 50/60 Hz scrubber, true LPC-pole McAdams formant warping & `SyntheticFlat` prosody flattener, rotating-BACAP CBR calls & Group CBR PTT |
| Core Orchestrator | `crates/shadow-core` | `#![forbid(unsafe_code)]` | `ShadowMessengerService`, `LiveNetworkMixnetFabric` (5-hop mixnodes + multi-replica quorum + embedded `shadow-public-net` + live Poisson/Maybenot cover), `OmegaSubsystem`, `LockedBackgroundSpooler` (local-only drain, zero private keys while locked), live pre-send `StylometryAndWatermarkGuard` + `StylometryNeutralizer` |
| Android JNI | `crates/shadow-ffi` | `jni_bridge.rs` only | Hardened `jni 0.22.5` exports (3-slot init, 6-digit PIN / 12+ passphrase, CTAP2 NFC FIDO2, synchronous StrongBox `HardwareKeyDestructor`, `ParcelFileDescriptor` streaming `nativeSanitizeMediaFd`, 32 MiB JSON cap) |
| Mixnet Relay | `servers/shadow-mixnode` | `#![forbid(unsafe_code)]` | Live 5-hop constant-size (`13,248 B`) PQ-Sphinx relay daemon with Poisson mixing delays, persistent replay cache, and live `FetchDirectory` serving |
| Mailbox Daemon | `servers/shadow-box` | `#![forbid(unsafe_code)]` | Live `PQ-Noise` TCP replica, challenge-bound adaptive PoW + `AnonymousQuotaToken`, loop-free replication, `O(log N)` LRU, encrypted `0600` atomic persistence, lock-free `spawn_blocking` compressed `N=2048` RLWE PIR/OMR |
| Cover Delegate | `servers/shadow-delegate` | `#![forbid(unsafe_code)]` | Live `PQ-Noise` TCP `t`-of-`n` Threshold Groove daemon with bounded memory, PoW, `(\epsilon, \delta)` DP Laplace jitter, and honest cover telemetry |

## Network Transport Maturity Summary

- **Production Live Wired:** `LiveNetworkMixnetFabric` (5-hop `shadow-mixnode` PQ-Sphinx, `shadow-box`, `shadow-delegate`), `quinn` QUIC-MASQUE, `tokio-rustls` RFC 6455 WebTunnel, `XTLS REALITY` / `AmneziaWG`, `Mainline BEP-44 DHT` (`put_mutable`/`get_mutable_most_recent`), and `Tor (arti-client)` bootstrap + Tor stream tunneling + background Tor-routed Nostr relay publishing.
- **Bootstrap / Wire-Framing Scaffold + Local Share Store (v1.1 Full Wire Dispatch):** `I2pHiddenPlane` (live Tor-proxied `.su3` reseed + validated Hidden-Mode `emissary-core` config; local share store), `VeilidDhtWssPlane` (live TLS 1.3 WSS bootstrap probe + Triple-AEAD `VLD0` record framing; local share store), and `NymOrClusterPlane` (optional gateway slot). `GlobalZeroServerFabric::real_mixnet_hops()` counts **only** live-ready non-simulation hops (`0` when simulated or before live bootstrap succeeds).

## Android Client Hardening (`android/` — `org.piristu.app`)

- **Zero-GMS / Zero-FCM:** Enforced statically in `scripts/verify-formal.{sh,ps1}` and dynamically on `releaseRuntimeClasspath` in CI.
- **3-ABI Reproducible Native Stripping:** `arm64-v8a`, `armeabi-v7a`, and `x86_64` built with `--locked`, `--remap-path-prefix`, `-Wl,--build-id=none`, `GNU_RELRO + BIND_NOW`, `llvm-strip --strip-unneeded`, and `.comment` stripping.
- **Process & Window Isolation:** `IsolatedCdrService` runs in `android:isolatedProcess="true"`; `MainActivity` enforces `FLAG_SECURE`, `HIDE_OVERLAY_WINDOWS`, `DETECT_SCREEN_CAPTURE`, `DETECT_SCREEN_RECORDING`, `filterTouchesWhenObscured`, ContentCapture/Autofill exclusion, default-on zero-log in-app QWERTY keyboard & reshuffling PIN pad, default-locked Zero-Export `/Downloads`, and functional Calculator / Notes `activity-alias` camouflage.
