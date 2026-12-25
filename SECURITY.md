# Security Policy — Piristu (`SHADOW-Ω`)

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

## Security Guarantees & Explicit Non-Claims

- Every security claim in [README.md](README.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [specs/THREAT_MODEL.md](specs/THREAT_MODEL.md) is bound to real, audited code and honest runtime telemetry (`real_mixnet_hops`, `active_planes`, `mlockall_locked`, `dumpable=0`).
- **Zero Google Play Services** (`com.google.android.gms.*`), **Zero Firebase** (`com.google.firebase.*`), and **`#![forbid(unsafe_code)]`** across 19/21 Rust workspace crates/daemons (only `shadow-memlock` and `shadow-ffi/src/jni_bridge.rs` encapsulate minimal OS/JNI FFI boundaries).
- **Non-Claim:** No software messenger can protect an endpoint whose kernel, bootloader, or hardware TEE is already actively subverted by physical implant or privileged kernel rootkit. For hostile-endpoint workflows, use Piristu's **Bidirectional Optical Air-Gap (`shadow-airgap`)** so long-term identity keys never touch a networked device.
