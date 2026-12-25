#![forbid(unsafe_code)]

//! Crypto-agile Mixnet Transport, MAX-PARANOIA Constant-Rate Shaper,
//! AS/Jurisdiction/Framing DiversityGuard (PoPETs 2026 mitigation), DPI Obfuscation,
//! Zero-Leak Control Piggybacker, Self-Loop Canary Active-Attack Detector,
//! 5-Network AONT+Shamir Multi-Path Router, and Blackout DTN Mesh traits.

pub mod adapters;
pub mod canary;
pub mod diversity;
pub mod loopback_mixnet;
pub mod multipath;
pub mod obfuscation;
pub mod piggyback;
pub mod shaper;
