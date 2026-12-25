#![forbid(unsafe_code)]

//! Post-Quantum & Unconditional Cryptographic Core (`SHADOW-Ω` Zero-Defect).
//!
//! 4 Orthogonal Mathematical Assumptions + Cryptographic Deniability + Zero-Panic:
//! 1. Elliptic Curves (`X25519`, `Ed25519`, `Ristretto255` True Zero-Knowledge SMP)
//! 2. Module-Lattices (`NIST FIPS 203 ML-KEM-1024`, Category 5)
//! 3. Error-Correcting Codes (`NIST FIPS 207 HQC-256` + `NIST Round 4 Classic McEliece 348864f`)
//! 4. Information-Theoretic Secrecy (Consume-Once Physical `OtpPadPool`, Shannon 1949)
//! + Stateless Hash-Based Dual Signatures (`Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-256f`)
//! + Dual-PRF Combiner (`BLAKE3 ⊕ SHA3-512`) + Hybrid User-Space Entropy Harvester
//! + 3×256-Bit Quantum-Resistant AEAD Cascade (`XChaCha20-Poly1305 -> AES-256-GCM -> KeccakSponge256`)
//! + Continuous Multi-Epoch `SPQR` Triple Ratchet & `O(log N)` RFC 9420 `PQ-MLS TreeKEM`

pub mod aead;
pub mod code_kem;
pub mod deniability;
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
