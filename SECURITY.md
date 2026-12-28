# Security Policy — Piristu (`SHADOW-Ω`)

> [!CAUTION]
> **Independent Audit Notice:** Piristu has **not yet undergone an independent third-party cryptography or mobile security audit**. All formal proofs, fuzzing runs, and CI hardening checks are currently author-maintained. Do not rely on Piristu alone for life-or-death operations until independent external audits are published.

## Supported Versions

Only the latest commit on `main` and tagged reproducible releases verified via `shadow-tuf`
(threshold `m-of-n` Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f + RFC 6962 Binary Transparency)
receive security fixes.

| Version | Supported |
| --- | :---: |
| `main` / `v1.x` | Yes |
| Pre-1.0 / unverified forks | No |

## Reporting a Vulnerability

- **Do NOT open public GitHub issues or pull requests** for security vulnerabilities.
- Report privately via **GitHub Private Security Advisories**:
  👉 [Report a vulnerability privately](https://github.com/mirzakk/piristu/security/advisories/new)
- Please include:
  1. Affected crate, daemon, or Android component and commit SHA / tag.
  2. Minimal proof-of-concept, `libFuzzer` crash input, or ProVerif counterexample.
  3. The specific threat-model property violated (see [specs/THREAT_MODEL.md](specs/THREAT_MODEL.md)).
- We aim to acknowledge reports within **48 hours** and coordinate a responsible disclosure timeline after patch verification and reproducible build publication.

## Security Guarantees, Supply-Chain Policy & Explicit Non-Claims

- **Honest Runtime Telemetry:** Security claims in [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [docs/VERIFICATION_REPORT.md](docs/VERIFICATION_REPORT.md) are bound to real code and honest runtime telemetry (`real_mixnet_hops`, `active_planes`, `mlockall_locked`, `dumpable=0`).
- **Memory & Platform Hardening:** **Zero Google Play Services** (`com.google.android.gms.*`), **Zero Firebase** (`com.google.firebase.*`), and **`#![forbid(unsafe_code)]`** across 19/21 Rust workspace crates/daemons (only `shadow-memlock` and `shadow-ffi/src/jni_bridge.rs` encapsulate minimal OS/JNI FFI boundaries).
- **Documented `cargo-deny` Exemptions (`deny.toml`):** Two transitive advisories are explicitly ignored with strict usage bounds because upstream crates have not yet migrated:
  - `RUSTSEC-2023-0071` (`rsa 0.9.10` via `arti-client 0.49.0 → tor-key-forge → ssh-key-fork-arti`; completely unused — Piristu never uses RSA).
  - `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5` via `emissary-core 0.4.0 → p256 0.13.2` and `shadow-public-net → k256 0.13.4`; Piristu never uses P-256, and `k256` is invoked **strictly** for throwaway single-use ephemeral BIP-340 Nostr relay envelopes over Tor — never for long-term identity keys, E2EE sessions, or vault encryption).
  Transitive version multiplicity (`multiple-versions = "warn"`) comes from upstream `arti-client` and `emissary-core` pinning distinct sub-versions; all builds compile strictly with `--locked`.
- **Non-Claim:** No software messenger can protect an endpoint whose kernel, bootloader, or hardware TEE is already actively subverted by physical implant or privileged kernel rootkit. For hostile-endpoint workflows, use Piristu's **Bidirectional Optical Air-Gap (`shadow-airgap`)** so long-term identity keys never touch a networked device.
