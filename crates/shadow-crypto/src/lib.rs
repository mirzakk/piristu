#![forbid(unsafe_code)]

//! Post-Quantum & Unconditional Cryptographic Core (`SHADOW-Ω` Zero-Defect).
//!
//! 4 Orthogonal Mathematical Assumptions + Cryptographic Deniability + Zero-Panic:
//! 1. Elliptic Curves (`X25519`, `Ed25519`, `Ristretto255` True Zero-Knowledge SMP)
//! 2. Module-Lattices (`NIST FIPS 203 ML-KEM-1024`, Category 5)
//! 3. Error-Correcting Codes (`NIST draft FIPS 207 HQC-256` default + opt-in Category-5 `Classic McEliece 6688128f`)
//! 4. Information-Theoretic Secrecy (Consume-Once Physical `OtpPadPool`, Shannon 1949, opt-in Ultra profile)
//! + Stateless Hash-Based Dual Signatures (`Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f` & `FIPS 204 ML-DSA-87`)
//! + Extract-then-Expand Dual-PRF Combiner (`BLAKE3 ⊕ NIST SP 800-185 KMAC256`) + Hybrid Entropy Harvester
//! + 3-Family Key-Committing AEAD Cascade (`XChaCha20-Poly1305 (256-bit) -> Subkeyed AES-256-GCM (256-bit) -> NIST SP 800-232 Ascon-AEAD128 (128-bit) + 256-bit Dual-PRF Commit MAC`)
//! + Continuous Multi-Epoch GF(256)-Erasure-Coded `SPQR` Triple Ratchet & `O(log N)` RFC 9420 `PQ-MLS TreeKEM`

pub mod aead;
pub mod code_kem;
pub mod deniability;
pub mod diceware;
pub mod dual_prf;
pub mod entropy;
pub mod kem;
pub mod mls;
pub mod otp;
pub mod otp_sync;
pub mod padding;
pub mod pqxdh;
pub mod quad_hybrid;
pub mod ratchet;
pub mod slh_dsa;
pub mod smp;
pub mod triple_aead;
