//! Hardened Zero-Knowledge Socialist Millionaire Protocol (Ristretto255 + Argon2id 64 MiB + NFC)
//! & Offline-Oracle-Free Hybrid CPace + Committed ML-KEM-1024 PAKE + High-Entropy Dual-PRF SAS.
//!
//! ZERO-DEFECT HARDENING (`VLN-11`, `VLN-35`, `VLN-61`, `VLN-64`, `CRYPTO-01`, `CRYPTO-08` FIXED):
//! 1. **Offline-Oracle-Free Hybrid CPace + ML-KEM-1024 PAKE (`CRYPTO-01` FIXED):**
//!    Completely removes raw XOR masking of ML-KEM-1024 `[0, 3328]` coefficients! Instead combines
//!    an Elligator/Ristretto255 balanced **CPace PAKE** (`G_pw = RistrettoPoint::from_uniform_bytes`,
//!    1-guess-per-session CDH protection) with an independent ephemeral **ML-KEM-1024** key exchange
//!    bound into the session key + mutual confirmation MACs (`finalize_responder` included!).
//!    - Passive classical OR quantum (CRQC) eavesdropper: **0 offline dictionary guesses**!
//!    - Active MITM: **strictly 1 online guess per one-shot session**!
//! 2. **Hardened Argon2id (`64 MiB, t=3, p=1`) + Unicode NFC (`CRYPTO-08`):**
//!    Normalizes inputs via Unicode NFC + Turkish `İ`/`I`/`ı` folding, stretches with 64 MiB Argon2id,
//!    hashes Fiat-Shamir challenges via Dual-PRF (`BLAKE3 XOF ⊕ SHAKE256 XOF`), verifies `Pa != Pb && Qa != Qb`,
//!    and scrubs all session secrets on EVERY error or terminal transition!

use crate::dual_prf::dual_prf_combine_parts;
use crate::entropy::hybrid_random_array;
use crate::kem::{HybridKemKeypair, encapsulate_ml_kem_only};
use argon2::{Algorithm, Argon2, Params, Version};
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT as G,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use serde::{Deserialize, Serialize};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use shadow_types::bounded_serde::{deserialize_bytes_max, deserialize_string_max};
use shadow_types::{PROTOCOL_VERSION_V2, ShadowError};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Schnorr NIZK proof of knowledge of `w` such that `Y = w * G`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofDlog {
    pub c: [u8; 32],
    pub d: [u8; 32],
}

/// NIZK proof of knowledge of `(r, s)` such that `P = r * G3` and `Q = r * G + s * G2`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofCoords {
    pub c: [u8; 32],
    pub d1: [u8; 32],
    pub d2: [u8; 32],
}

/// Chaum-Pedersen NIZK proof of equal discrete logarithm: `Y1 = w * B1` and `Y2 = w * B2`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofEqualDlog {
    pub c: [u8; 32],
    pub d: [u8; 32],
}

/// 4-Step Zero-Knowledge Ristretto255 SMP Wire Frames (`VLN-35` per-run nonce + version bound).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SmpFrame {
    Step1Init {
        #[serde(default = "default_proto_v2")]
        protocol_version: u16,
        #[serde(default)]
        smp_run_id: [u8; 32],
        #[serde(deserialize_with = "deserialize_string_max::<_, 512>")]
        question: String,
        g2a: [u8; 32],
        g3a: [u8; 32],
        pi_a2: ProofDlog,
        pi_a3: ProofDlog,
    },
    Step2Respond {
        #[serde(default)]
        smp_run_id: [u8; 32],
        g2b: [u8; 32],
        g3b: [u8; 32],
        pi_b2: ProofDlog,
        pi_b3: ProofDlog,
        pb: [u8; 32],
        qb: [u8; 32],
        pi_pb_qb: ProofCoords,
    },
    Step3AliceCommit {
        #[serde(default)]
        smp_run_id: [u8; 32],
        pa: [u8; 32],
        qa: [u8; 32],
        pi_pa_qa: ProofCoords,
        ra: [u8; 32],
        pi_ra: ProofEqualDlog,
    },
    Step4BobFinalize {
        #[serde(default)]
        smp_run_id: [u8; 32],
        rb: [u8; 32],
        pi_rb: ProofEqualDlog,
    },
}

fn default_proto_v2() -> u16 {
    PROTOCOL_VERSION_V2
}

/// Strict linear state-machine phase guaranteeing strictly ONE guess per `SmpSession` (`VLN-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmpPhase {
    Ready,
    InitiatorAwaitingStep2,
    ResponderAwaitingStep3,
    InitiatorAwaitingStep4,
    Terminal,
}

/// Zero-knowledge Ristretto255 Socialist Millionaire Protocol state machine (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SmpSession {
    #[zeroize(skip)]
    transcript_hash: [u8; 32],
    #[zeroize(skip)]
    smp_run_id: [u8; 32],
    #[zeroize(skip)]
    cumulative_ctx: [u8; 32],
    #[zeroize(skip)]
    phase: SmpPhase,
    secret_scalar: Scalar,
    e2: Scalar,
    e3: Scalar,
    blind_r: Scalar,
    #[zeroize(skip)]
    g2_shared: Option<RistrettoPoint>,
    #[zeroize(skip)]
    g3_shared: Option<RistrettoPoint>,
    #[zeroize(skip)]
    peer_g3: Option<RistrettoPoint>,
    #[zeroize(skip)]
    peer_p: Option<RistrettoPoint>,
    #[zeroize(skip)]
    peer_q: Option<RistrettoPoint>,
    #[zeroize(skip)]
    self_p: Option<RistrettoPoint>,
    #[zeroize(skip)]
    self_q: Option<RistrettoPoint>,
    #[zeroize(skip)]
    verified: Option<bool>,
}

impl core::fmt::Debug for SmpSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SmpSession")
            .field("phase", &self.phase)
            .field("verified", &self.verified)
            .finish()
    }
}

/// Turkish-aware + Unicode NFC canonical normalization (`VLN-64`, `CRYPTO-08`):
/// Normalizes combining marks to NFC, folds Turkish `İ`/`I`/`ı` consistently, and collapses
/// consecutive whitespace so `"İstanbul  1998"` == `"istanbul 1998"` across iOS/Android/Desktop!
pub fn normalize_smp_answer(input: &str) -> Zeroizing<String> {
    let nfc_input: String = input.trim().nfc().collect();
    let mut out = String::with_capacity(nfc_input.len());
    let mut prev_ws = true;
    for ch in nfc_input.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
            continue;
        }
        prev_ws = false;
        match ch {
            'İ' | 'I' | 'ı' => out.push('i'),
            '\u{0307}' => {}
            other => {
                for lc in other.to_lowercase() {
                    if lc != '\u{0307}' {
                        out.push(lc);
                    }
                }
            }
        }
    }
    let final_nfc: String = out.nfc().collect();
    out.zeroize();
    Zeroizing::new(final_nfc)
}

fn stretch_smp_secret(transcript_hash: &[u8; 32], normalized: &str) -> Result<Scalar, ShadowError> {
    // CRYPTO-08 FIX: Memory-hard Argon2id (64 MiB, t=3, p=1) slows offline guessing!
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|_| ShadowError::Crypto("invalid SMP Argon2id params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(normalized.as_bytes(), transcript_hash, &mut *stretched)
        .map_err(|_| ShadowError::Crypto("SMP Argon2id secret stretching failed"))?;

    let secret_digest = dual_prf_combine_parts(
        "SHADOW-OMEGA-ZKSMP-SECRET-SCALAR-v4",
        &[transcript_hash, &*stretched],
    );
    Ok(scalar_from_hash(
        b"SMP-SECRET-MAP-v4",
        &[secret_digest.as_bytes()],
    ))
}

impl SmpSession {
    /// Initialize a new ZK-SMP session bound to the conversation's `transcript_hash`.
    pub fn new(transcript_hash: [u8; 32], shared_answer: &str) -> Result<Self, ShadowError> {
        let normalized = normalize_smp_answer(shared_answer);
        let secret_scalar = stretch_smp_secret(&transcript_hash, &normalized)?;
        let e2 = random_nonzero_scalar()?;
        let e3 = random_nonzero_scalar()?;
        let blind_r = random_nonzero_scalar()?;
        let smp_run_id = hybrid_random_array::<32>()?;

        Ok(Self {
            transcript_hash,
            smp_run_id,
            cumulative_ctx: transcript_hash,
            phase: SmpPhase::Ready,
            secret_scalar,
            e2,
            e3,
            blind_r,
            g2_shared: None,
            g3_shared: None,
            peer_g3: None,
            peer_p: None,
            peer_q: None,
            self_p: None,
            self_q: None,
            verified: None,
        })
    }

    fn scrub_secrets_on_terminal(&mut self) {
        self.secret_scalar.zeroize();
        self.e2.zeroize();
        self.e3.zeroize();
        self.blind_r.zeroize();
        self.phase = SmpPhase::Terminal;
    }

    fn absorb_context(&mut self, tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut all = Vec::with_capacity(parts.len() + 4);
        all.push(&self.transcript_hash[..]);
        all.push(&self.smp_run_id[..]);
        all.push(&self.cumulative_ctx[..]);
        all.push(tag);
        all.extend_from_slice(parts);
        let next = *dual_prf_combine_parts("SHADOW-SMP-CUMULATIVE-CTX-v4", &all).as_bytes();
        self.cumulative_ctx = next;
        next
    }

    /// Step 1 (Alice): Publish ephemeral blinded generator commitments `G2a, G3a` + Schnorr NIZKs.
    pub fn initiate(&mut self, question: String) -> Result<SmpFrame, ShadowError> {
        if self.phase != SmpPhase::Ready {
            return Err(ShadowError::Crypto("SMP initiate called in invalid phase"));
        }
        let res = (|| -> Result<SmpFrame, ShadowError> {
            let ctx1 = self.absorb_context(
                b"STEP1-INIT",
                &[&PROTOCOL_VERSION_V2.to_be_bytes(), question.as_bytes()],
            );
            let g2a = self.e2 * G;
            let g3a = self.e3 * G;
            let g2a_b = g2a.compress().to_bytes();
            let g3a_b = g3a.compress().to_bytes();
            let pi_a2 = prove_dlog(&self.e2, &g2a, &ctx1, b"SMP-A2-v4")?;
            let pi_a3 = prove_dlog(&self.e3, &g3a, &ctx1, b"SMP-A3-v4")?;
            let _ = self.absorb_context(b"STEP1-POINTS", &[&g2a_b, &g3a_b]);
            self.phase = SmpPhase::InitiatorAwaitingStep2;
            Ok(SmpFrame::Step1Init {
                protocol_version: PROTOCOL_VERSION_V2,
                smp_run_id: self.smp_run_id,
                question,
                g2a: g2a_b,
                g3a: g3a_b,
                pi_a2,
                pi_a3,
            })
        })();
        if res.is_err() {
            self.scrub_secrets_on_terminal();
        }
        res
    }

    /// Step 2 (Bob): Verify Alice's proofs, bind `smp_run_id` + `question`, and emit `(Pb, Qb)`.
    pub fn respond(&mut self, frame: &SmpFrame) -> Result<SmpFrame, ShadowError> {
        if self.phase != SmpPhase::Ready {
            return Err(ShadowError::Crypto("SMP respond called in invalid phase"));
        }
        let res = (|| -> Result<SmpFrame, ShadowError> {
            let SmpFrame::Step1Init {
                protocol_version,
                smp_run_id,
                question,
                g2a,
                g3a,
                pi_a2,
                pi_a3,
            } = frame
            else {
                return Err(ShadowError::Crypto("expected SMP Step1Init"));
            };
            if *protocol_version != PROTOCOL_VERSION_V2 {
                return Err(ShadowError::Crypto("unsupported SMP protocol version"));
            }
            self.smp_run_id = *smp_run_id;
            let ctx1 = self.absorb_context(
                b"STEP1-INIT",
                &[&protocol_version.to_be_bytes(), question.as_bytes()],
            );

            let p_g2a = decompress_non_identity(g2a)?;
            let p_g3a = decompress_non_identity(g3a)?;
            if !verify_dlog(&p_g2a, pi_a2, &ctx1, b"SMP-A2-v4")
                || !verify_dlog(&p_g3a, pi_a3, &ctx1, b"SMP-A3-v4")
            {
                return Err(ShadowError::Crypto("invalid Alice SMP Step1 NIZK proof"));
            }
            let ctx2 = self.absorb_context(b"STEP1-POINTS", &[g2a, g3a]);

            let g2b = self.e2 * G;
            let g3b = self.e3 * G;
            let g2b_b = g2b.compress().to_bytes();
            let g3b_b = g3b.compress().to_bytes();
            let pi_b2 = prove_dlog(&self.e2, &g2b, &ctx2, b"SMP-B2-v4")?;
            let pi_b3 = prove_dlog(&self.e3, &g3b, &ctx2, b"SMP-B3-v4")?;

            let g2 = self.e2 * p_g2a;
            let g3 = self.e3 * p_g3a;
            let pb = self.blind_r * g3;
            let qb = self.blind_r * G + self.secret_scalar * g2;
            let pb_b = pb.compress().to_bytes();
            let qb_b = qb.compress().to_bytes();
            let pi_pb_qb = prove_coords(
                &self.blind_r,
                &self.secret_scalar,
                &g2,
                &g3,
                &pb,
                &qb,
                &ctx2,
                b"SMP-BOB-PQ-v4",
            )?;

            let _ = self.absorb_context(b"STEP2-POINTS", &[&g2b_b, &g3b_b, &pb_b, &qb_b]);
            self.g2_shared = Some(g2);
            self.g3_shared = Some(g3);
            self.peer_g3 = Some(p_g3a);
            self.self_p = Some(pb);
            self.self_q = Some(qb);
            self.phase = SmpPhase::ResponderAwaitingStep3;

            Ok(SmpFrame::Step2Respond {
                smp_run_id: self.smp_run_id,
                g2b: g2b_b,
                g3b: g3b_b,
                pi_b2,
                pi_b3,
                pb: pb_b,
                qb: qb_b,
                pi_pb_qb,
            })
        })();
        if res.is_err() {
            self.scrub_secrets_on_terminal();
        }
        res
    }

    /// Step 3 (Alice): Verify Bob's proofs and emit `(Pa, Qa, Ra)` + NIZKs.
    pub fn process_step2(&mut self, frame: &SmpFrame) -> Result<SmpFrame, ShadowError> {
        if self.phase != SmpPhase::InitiatorAwaitingStep2 {
            return Err(ShadowError::Crypto(
                "SMP process_step2 called in invalid phase",
            ));
        }
        let res = (|| -> Result<SmpFrame, ShadowError> {
            let SmpFrame::Step2Respond {
                smp_run_id,
                g2b,
                g3b,
                pi_b2,
                pi_b3,
                pb,
                qb,
                pi_pb_qb,
            } = frame
            else {
                return Err(ShadowError::Crypto("expected SMP Step2Respond"));
            };
            if *smp_run_id != self.smp_run_id {
                return Err(ShadowError::Crypto("SMP Step2 run_id mismatch"));
            }
            let ctx2 = self.cumulative_ctx;
            let p_g2b = decompress_non_identity(g2b)?;
            let p_g3b = decompress_non_identity(g3b)?;
            let p_pb = decompress_non_identity(pb)?;
            let p_qb = decompress_non_identity(qb)?;

            if !verify_dlog(&p_g2b, pi_b2, &ctx2, b"SMP-B2-v4")
                || !verify_dlog(&p_g3b, pi_b3, &ctx2, b"SMP-B3-v4")
            {
                return Err(ShadowError::Crypto("invalid Bob SMP Step2 generator NIZK"));
            }

            let g2 = self.e2 * p_g2b;
            let g3 = self.e3 * p_g3b;
            if !verify_coords(&g2, &g3, &p_pb, &p_qb, pi_pb_qb, &ctx2, b"SMP-BOB-PQ-v4") {
                return Err(ShadowError::Crypto("invalid Bob SMP Step2 PQ NIZK"));
            }
            let ctx3 = self.absorb_context(b"STEP2-POINTS", &[g2b, g3b, pb, qb]);

            let pa = self.blind_r * g3;
            let qa = self.blind_r * G + self.secret_scalar * g2;
            // CRYPTO-08: Reject degenerate reflection Pa == Pb || Qa == Qb!
            if pa == p_pb || qa == p_qb {
                return Err(ShadowError::Crypto(
                    "degenerate SMP reflection (Pa == Pb or Qa == Qb) rejected",
                ));
            }
            let pa_b = pa.compress().to_bytes();
            let qa_b = qa.compress().to_bytes();
            let pi_pa_qa = prove_coords(
                &self.blind_r,
                &self.secret_scalar,
                &g2,
                &g3,
                &pa,
                &qa,
                &ctx3,
                b"SMP-ALICE-PQ-v4",
            )?;

            let q_diff = qa - p_qb;
            let ra = self.e3 * q_diff;
            let ra_b = ra.compress().to_bytes();
            let g3a = self.e3 * G;
            let pi_ra =
                prove_equal_dlog(&self.e3, &G, &q_diff, &g3a, &ra, &ctx3, b"SMP-ALICE-RA-v4")?;

            let _ = self.absorb_context(b"STEP3-POINTS", &[&pa_b, &qa_b, &ra_b]);
            self.g2_shared = Some(g2);
            self.g3_shared = Some(g3);
            self.peer_g3 = Some(p_g3b);
            self.peer_p = Some(p_pb);
            self.peer_q = Some(p_qb);
            self.self_p = Some(pa);
            self.self_q = Some(qa);
            self.phase = SmpPhase::InitiatorAwaitingStep4;

            Ok(SmpFrame::Step3AliceCommit {
                smp_run_id: self.smp_run_id,
                pa: pa_b,
                qa: qa_b,
                pi_pa_qa,
                ra: ra_b,
                pi_ra,
            })
        })();
        if res.is_err() {
            self.scrub_secrets_on_terminal();
        }
        res
    }

    /// Step 4 (Bob): Verify Alice's Step 3 proofs, enforce `Pa != Pb && Qa != Qb`, compute equality,
    /// emit `Rb`, AND IMMEDIATELY scrub ALL secrets!
    pub fn process_step3_and_verify(
        &mut self,
        frame: &SmpFrame,
    ) -> Result<(bool, SmpFrame), ShadowError> {
        if self.phase != SmpPhase::ResponderAwaitingStep3 {
            return Err(ShadowError::Crypto(
                "SMP Step3 rejected: session not awaiting Step3 or already completed",
            ));
        }
        let res = (|| -> Result<(bool, SmpFrame), ShadowError> {
            let SmpFrame::Step3AliceCommit {
                smp_run_id,
                pa,
                qa,
                pi_pa_qa,
                ra,
                pi_ra,
            } = frame
            else {
                return Err(ShadowError::Crypto("expected SMP Step3AliceCommit"));
            };
            if *smp_run_id != self.smp_run_id {
                return Err(ShadowError::Crypto("SMP Step3 run_id mismatch"));
            }
            let g2 = self
                .g2_shared
                .ok_or(ShadowError::Crypto("SMP missing shared G2"))?;
            let g3 = self
                .g3_shared
                .ok_or(ShadowError::Crypto("SMP missing shared G3"))?;
            let g3a = self
                .peer_g3
                .ok_or(ShadowError::Crypto("SMP missing peer G3a"))?;
            let pb = self
                .self_p
                .ok_or(ShadowError::Crypto("SMP missing Bob Pb"))?;
            let qb = self
                .self_q
                .ok_or(ShadowError::Crypto("SMP missing Bob Qb"))?;

            let ctx3 = self.cumulative_ctx;
            let p_pa = decompress_non_identity(pa)?;
            let p_qa = decompress_non_identity(qa)?;
            let p_ra = decompress_point(ra)?;

            // CRYPTO-08: Reject reflection attacks where attacker replays Bob's (Pb, Qb) as (Pa, Qa)!
            if p_pa == pb || p_qa == qb {
                return Err(ShadowError::Crypto(
                    "SMP reflection attack rejected (Pa == Pb or Qa == Qb)",
                ));
            }
            if !verify_coords(&g2, &g3, &p_pa, &p_qa, pi_pa_qa, &ctx3, b"SMP-ALICE-PQ-v4") {
                return Err(ShadowError::Crypto("invalid Alice SMP Step3 PQ NIZK"));
            }
            let q_diff = p_qa - qb;
            if !verify_equal_dlog(&G, &q_diff, &g3a, &p_ra, pi_ra, &ctx3, b"SMP-ALICE-RA-v4") {
                return Err(ShadowError::Crypto("invalid Alice SMP Step3 Ra NIZK"));
            }
            let ctx4 = self.absorb_context(b"STEP3-POINTS", &[pa, qa, ra]);

            let rb = self.e3 * q_diff;
            let g3b = self.e3 * G;
            let pi_rb =
                prove_equal_dlog(&self.e3, &G, &q_diff, &g3b, &rb, &ctx4, b"SMP-BOB-RB-v4")?;

            let r_ab = self.e3 * p_ra;
            let p_diff = p_pa - pb;
            let ok = bool::from(
                r_ab.compress()
                    .to_bytes()
                    .ct_eq(&p_diff.compress().to_bytes()),
            );
            self.verified = Some(ok);
            Ok((
                ok,
                SmpFrame::Step4BobFinalize {
                    smp_run_id: self.smp_run_id,
                    rb: rb.compress().to_bytes(),
                    pi_rb,
                },
            ))
        })();
        self.scrub_secrets_on_terminal();
        res
    }

    /// Final Step (Alice): Verify Bob's Step 4 proof, check `R_ab == Pa - Pb`, and scrub ALL secrets!
    pub fn finalize(&mut self, frame: &SmpFrame) -> Result<bool, ShadowError> {
        if self.phase != SmpPhase::InitiatorAwaitingStep4 {
            return Err(ShadowError::Crypto(
                "SMP finalize rejected: session not awaiting Step4 or already completed",
            ));
        }
        let res = (|| -> Result<bool, ShadowError> {
            let SmpFrame::Step4BobFinalize {
                smp_run_id,
                rb,
                pi_rb,
            } = frame
            else {
                return Err(ShadowError::Crypto("expected SMP Step4BobFinalize"));
            };
            if *smp_run_id != self.smp_run_id {
                return Err(ShadowError::Crypto("SMP Step4 run_id mismatch"));
            }
            let g3b = self
                .peer_g3
                .ok_or(ShadowError::Crypto("SMP missing peer G3b"))?;
            let pa = self
                .self_p
                .ok_or(ShadowError::Crypto("SMP missing Alice Pa"))?;
            let qa = self
                .self_q
                .ok_or(ShadowError::Crypto("SMP missing Alice Qa"))?;
            let pb = self
                .peer_p
                .ok_or(ShadowError::Crypto("SMP missing Bob Pb"))?;
            let qb = self
                .peer_q
                .ok_or(ShadowError::Crypto("SMP missing Bob Qb"))?;

            if pa == pb || qa == qb {
                return Err(ShadowError::Crypto(
                    "SMP reflection attack rejected (Pa == Pb or Qa == Qb)",
                ));
            }
            let ctx4 = self.cumulative_ctx;
            let p_rb = decompress_point(rb)?;
            let q_diff = qa - qb;
            if !verify_equal_dlog(&G, &q_diff, &g3b, &p_rb, pi_rb, &ctx4, b"SMP-BOB-RB-v4") {
                return Err(ShadowError::Crypto("invalid Bob SMP Step4 Rb NIZK"));
            }

            let r_ab = self.e3 * p_rb;
            let p_diff = pa - pb;
            let ok = bool::from(
                r_ab.compress()
                    .to_bytes()
                    .ct_eq(&p_diff.compress().to_bytes()),
            );
            self.verified = Some(ok);
            Ok(ok)
        })();
        self.scrub_secrets_on_terminal();
        res
    }

    pub fn is_verified(&self) -> Option<bool> {
        self.verified
    }

    pub fn is_terminal(&self) -> bool {
        self.phase == SmpPhase::Terminal
    }
}

/// Offline-Oracle-Free Hybrid **CPace (Ristretto255) + Transcript-Bound ML-KEM-1024 PAKE** (`CRYPTO-01` FIXED):
/// - ZERO XOR masking of ML-KEM-1024 coefficients (eliminates the `2^-306` offline dictionary oracle!).
/// - Ephemeral `ml_kem_pk` is completely independent of the password, while password binding occurs
///   via uniform Ristretto255 generator `G_pw = RistrettoPoint::from_uniform_bytes(...)` (CPace)
///   combined with ML-KEM-1024 `ss_pq` into a Dual-PRF session key + mutual confirmation MACs!
/// - Strictly one-shot with full `finalize_responder` verification and bounded deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PakePhase {
    Fresh,
    InitiatorSent,
    ResponderSent,
    Completed,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqHybridPakeSession {
    #[zeroize(skip)]
    transcript_hash: [u8; 32],
    stretched_secret: [u8; 32],
    cpace_scalar: Scalar,
    eph_kem: Option<HybridKemKeypair>,
    #[zeroize(skip)]
    init_nonce_a: Option<[u8; 32]>,
    #[zeroize(skip)]
    init_point_a: Option<[u8; 32]>,
    #[zeroize(skip)]
    expected_confirm_a: Option<[u8; 32]>,
    #[zeroize(skip)]
    phase: PakePhase,
}

impl core::fmt::Debug for PqHybridPakeSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqHybridPakeSession")
            .field("phase", &self.phase)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqPakeInitFrame {
    pub protocol_version: u16,
    pub nonce_a: [u8; 32],
    /// CPace ephemeral point `A = a * G_pw` (uniform Ristretto255 element — zero offline oracle!).
    pub cpace_point_a: [u8; 32],
    /// Fresh password-independent ML-KEM-1024 encapsulation key (bounded <= 2048 B).
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub ml_kem_pk: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqPakeRespondFrame {
    pub nonce_b: [u8; 32],
    /// CPace ephemeral point `B = b * G_pw`.
    pub cpace_point_b: [u8; 32],
    /// ML-KEM-1024 ciphertext encapsulated to `ml_kem_pk` (bounded <= 2048 B).
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub ml_kem_ct: Vec<u8>,
    pub confirmation_b: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqPakeFinalizeFrame {
    pub confirmation_a: [u8; 32],
}

fn cpace_password_generator(
    transcript_hash: &[u8; 32],
    stretched_secret: &[u8; 32],
    nonce_a: &[u8; 32],
) -> RistrettoPoint {
    let uniform = dual_prf_expand_64(
        b"SHADOW-HYBRID-CPACE-GEN-v2",
        &[transcript_hash, stretched_secret, nonce_a],
    );
    RistrettoPoint::from_uniform_bytes(&uniform)
}

#[allow(clippy::too_many_arguments)]
fn derive_pake_confirmations(
    transcript_hash: &[u8; 32],
    stretched_secret: &[u8; 32],
    cpace_shared: &[u8; 32],
    pq_ss: &[u8; 32],
    nonce_a: &[u8; 32],
    nonce_b: &[u8; 32],
    point_a: &[u8; 32],
    point_b: &[u8; 32],
    ml_kem_pk: &[u8],
    ml_kem_ct: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let session_key = dual_prf_combine_parts(
        "SHADOW-HYBRID-CPACE-MLKEM-SESS-v2",
        &[
            transcript_hash,
            stretched_secret,
            cpace_shared,
            pq_ss,
            nonce_a,
            nonce_b,
            point_a,
            point_b,
            ml_kem_pk,
            ml_kem_ct,
        ],
    );
    let confirm_b = *dual_prf_combine_parts(
        "SHADOW-HYBRID-CPACE-CONFIRM-B-v2",
        &[session_key.as_bytes(), nonce_a, nonce_b, point_a, point_b],
    )
    .as_bytes();
    let confirm_a = *dual_prf_combine_parts(
        "SHADOW-HYBRID-CPACE-CONFIRM-A-v2",
        &[session_key.as_bytes(), nonce_a, nonce_b, point_a, point_b],
    )
    .as_bytes();
    (confirm_b, confirm_a)
}

impl PqHybridPakeSession {
    pub fn new(transcript_hash: [u8; 32], shared_answer: &str) -> Result<Self, ShadowError> {
        let norm = normalize_smp_answer(shared_answer);
        let sc = stretch_smp_secret(&transcript_hash, &norm)?;
        let cpace_scalar = random_nonzero_scalar()?;
        Ok(Self {
            transcript_hash,
            stretched_secret: sc.to_bytes(),
            cpace_scalar,
            eph_kem: None,
            init_nonce_a: None,
            init_point_a: None,
            expected_confirm_a: None,
            phase: PakePhase::Fresh,
        })
    }

    fn scrub_all(&mut self) {
        self.stretched_secret.zeroize();
        self.cpace_scalar.zeroize();
        self.eph_kem = None;
        self.expected_confirm_a = None;
        self.phase = PakePhase::Completed;
    }

    /// Step 1 (Initiator): Emit `A = a * G_pw` + password-independent ephemeral ML-KEM-1024 EK.
    pub fn initiate(&mut self) -> Result<PqPakeInitFrame, ShadowError> {
        if self.phase != PakePhase::Fresh {
            return Err(ShadowError::Crypto("PQ-PAKE session already used"));
        }
        let kp = HybridKemKeypair::generate()?;
        let nonce_a = hybrid_random_array::<32>()?;
        let g_pw =
            cpace_password_generator(&self.transcript_hash, &self.stretched_secret, &nonce_a);
        let point_a = (self.cpace_scalar * g_pw).compress().to_bytes();
        let ml_kem_pk = kp.public_key().ml_kem_1024.clone();
        self.eph_kem = Some(kp);
        self.init_nonce_a = Some(nonce_a);
        self.init_point_a = Some(point_a);
        self.phase = PakePhase::InitiatorSent;
        Ok(PqPakeInitFrame {
            protocol_version: PROTOCOL_VERSION_V2,
            nonce_a,
            cpace_point_a: point_a,
            ml_kem_pk,
        })
    }

    /// Step 2 (Responder): Compute CPace shared point `b * A` + ML-KEM-1024 encapsulation,
    /// emit `B, ct, confirmation_b`, and save `expected_confirm_a` for `finalize_responder`!
    pub fn respond(
        &mut self,
        init: &PqPakeInitFrame,
    ) -> Result<(PqPakeRespondFrame, [u8; 32]), ShadowError> {
        if self.phase != PakePhase::Fresh || init.protocol_version != PROTOCOL_VERSION_V2 {
            self.scrub_all();
            return Err(ShadowError::Crypto("invalid PQ-PAKE state or version"));
        }
        let res = (|| -> Result<(PqPakeRespondFrame, [u8; 32]), ShadowError> {
            let p_a = decompress_non_identity(&init.cpace_point_a)?;
            let g_pw = cpace_password_generator(
                &self.transcript_hash,
                &self.stretched_secret,
                &init.nonce_a,
            );
            let point_b = (self.cpace_scalar * g_pw).compress().to_bytes();
            if point_b == init.cpace_point_a {
                return Err(ShadowError::Crypto("PQ-PAKE reflection point rejected"));
            }
            let shared_pt = self.cpace_scalar * p_a;
            if shared_pt == RistrettoPoint::default() {
                return Err(ShadowError::Crypto("degenerate CPace shared point"));
            }
            let cpace_shared = Zeroizing::new(shared_pt.compress().to_bytes());

            let (ct, ss_pq) = encapsulate_ml_kem_only(&init.ml_kem_pk)?;
            let nonce_b = hybrid_random_array::<32>()?;
            if nonce_b == init.nonce_a {
                return Err(ShadowError::Crypto("PQ-PAKE nonce collision rejected"));
            }
            let (confirm_b, expected_a) = derive_pake_confirmations(
                &self.transcript_hash,
                &self.stretched_secret,
                &cpace_shared,
                ss_pq.as_bytes(),
                &init.nonce_a,
                &nonce_b,
                &init.cpace_point_a,
                &point_b,
                &init.ml_kem_pk,
                &ct,
            );
            self.expected_confirm_a = Some(expected_a);
            Ok((
                PqPakeRespondFrame {
                    nonce_b,
                    cpace_point_b: point_b,
                    ml_kem_ct: ct,
                    confirmation_b: confirm_b,
                },
                expected_a,
            ))
        })();
        // Responder has finished using password & ephemeral scalar -> scrub immediately!
        self.stretched_secret.zeroize();
        self.cpace_scalar.zeroize();
        if res.is_err() {
            self.scrub_all();
        } else {
            self.phase = PakePhase::ResponderSent;
        }
        res
    }

    /// Step 3 (Initiator): Verify Responder's `confirmation_b`, emit `confirmation_a`, scrub ALL secrets!
    pub fn verify_and_finalize(
        &mut self,
        init_nonce_a: &[u8; 32],
        resp: &PqPakeRespondFrame,
    ) -> Result<(bool, PqPakeFinalizeFrame), ShadowError> {
        if self.phase != PakePhase::InitiatorSent {
            return Err(ShadowError::Crypto("PQ-PAKE session not awaiting response"));
        }
        let res = (|| -> Result<(bool, PqPakeFinalizeFrame), ShadowError> {
            let kp = self
                .eph_kem
                .take()
                .ok_or(ShadowError::Crypto("PQ-PAKE missing initiator keypair"))?;
            let point_a = self
                .init_point_a
                .ok_or(ShadowError::Crypto("PQ-PAKE missing initiator point A"))?;
            if self.init_nonce_a != Some(*init_nonce_a) {
                return Err(ShadowError::Crypto("PQ-PAKE nonce_a mismatch"));
            }
            if resp.cpace_point_b == point_a || resp.nonce_b == *init_nonce_a {
                return Err(ShadowError::Crypto(
                    "PQ-PAKE reflection attack rejected (point_b == point_a or nonce_b == nonce_a)",
                ));
            }
            let p_b = decompress_non_identity(&resp.cpace_point_b)?;
            let shared_pt = self.cpace_scalar * p_b;
            if shared_pt == RistrettoPoint::default() {
                return Err(ShadowError::Crypto("degenerate CPace shared point"));
            }
            let cpace_shared = Zeroizing::new(shared_pt.compress().to_bytes());
            let ss_pq = kp.decapsulate_ml_kem_only(&resp.ml_kem_ct)?;
            let (expected_b, confirmation_a) = derive_pake_confirmations(
                &self.transcript_hash,
                &self.stretched_secret,
                &cpace_shared,
                ss_pq.as_bytes(),
                init_nonce_a,
                &resp.nonce_b,
                &point_a,
                &resp.cpace_point_b,
                &kp.public_key().ml_kem_1024,
                &resp.ml_kem_ct,
            );
            let ok = bool::from(expected_b.ct_eq(&resp.confirmation_b));
            Ok((ok, PqPakeFinalizeFrame { confirmation_a }))
        })();
        self.scrub_all();
        res
    }

    /// Step 4 (Responder): Verify Initiator's `PqPakeFinalizeFrame` in constant time (`CRYPTO-01`).
    pub fn finalize_responder(&mut self, fin: &PqPakeFinalizeFrame) -> Result<bool, ShadowError> {
        if self.phase != PakePhase::ResponderSent {
            return Err(ShadowError::Crypto(
                "PQ-PAKE responder not awaiting finalize",
            ));
        }
        let expected = self.expected_confirm_a.take().ok_or(ShadowError::Crypto(
            "PQ-PAKE responder not awaiting finalize",
        ))?;
        let ok = bool::from(expected.ct_eq(&fin.confirmation_a));
        self.scrub_all();
        Ok(ok)
    }
}

fn random_nonzero_scalar() -> Result<Scalar, ShadowError> {
    loop {
        let mut wide = hybrid_random_array::<64>()?;
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
}

/// Dual-PRF 64-byte XOF expander (`BLAKE3 XOF ⊕ SHAKE256 XOF`) for Fiat-Shamir & CPace (`CRYPTO-08`).
fn dual_prf_expand_64(domain: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut b3 = blake3::Hasher::new_derive_key("SHADOW-OMEGA-ZKSMP-DUAL-XOF-v4");
    b3.update(&(domain.len() as u64).to_be_bytes());
    b3.update(domain);
    b3.update(&(parts.len() as u64).to_be_bytes());

    let mut shake = Shake256::default();
    shake.update(b"SHADOW-OMEGA-ZKSMP-DUAL-XOF-v4");
    shake.update(&(domain.len() as u64).to_be_bytes());
    shake.update(domain);
    shake.update(&(parts.len() as u64).to_be_bytes());

    for p in parts {
        let len_be = (p.len() as u64).to_be_bytes();
        b3.update(&len_be);
        b3.update(p);
        shake.update(&len_be);
        shake.update(p);
    }

    let mut out_b3 = Zeroizing::new([0u8; 64]);
    b3.finalize_xof().fill(&mut *out_b3);
    b3.reset();

    let mut out_s = Zeroizing::new([0u8; 64]);
    shake.finalize_xof().read(&mut *out_s);

    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = out_b3[i] ^ out_s[i];
    }
    out
}

fn scalar_from_hash(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut wide = dual_prf_expand_64(domain, parts);
    let sc = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    sc
}

fn decompress_point(bytes: &[u8; 32]) -> Result<RistrettoPoint, ShadowError> {
    CompressedRistretto(*bytes)
        .decompress()
        .ok_or(ShadowError::Crypto("invalid Ristretto255 point"))
}

fn decompress_non_identity(bytes: &[u8; 32]) -> Result<RistrettoPoint, ShadowError> {
    let pt = decompress_point(bytes)?;
    if pt == RistrettoPoint::default() {
        return Err(ShadowError::Crypto("identity Ristretto255 point rejected"));
    }
    Ok(pt)
}

fn prove_dlog(
    w: &Scalar,
    y: &RistrettoPoint,
    ctx: &[u8; 32],
    tag: &[u8],
) -> Result<ProofDlog, ShadowError> {
    let mut r = random_nonzero_scalar()?;
    let t = r * G;
    let c = scalar_from_hash(
        tag,
        &[ctx, &y.compress().to_bytes(), &t.compress().to_bytes()],
    );
    let d = r - c * w;
    r.zeroize();
    Ok(ProofDlog {
        c: c.to_bytes(),
        d: d.to_bytes(),
    })
}

fn verify_dlog(y: &RistrettoPoint, proof: &ProofDlog, ctx: &[u8; 32], tag: &[u8]) -> bool {
    let Some(c) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.c)) else {
        return false;
    };
    let Some(d) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.d)) else {
        return false;
    };
    let t = d * G + c * y;
    let expected = scalar_from_hash(
        tag,
        &[ctx, &y.compress().to_bytes(), &t.compress().to_bytes()],
    );
    bool::from(expected.to_bytes().ct_eq(&proof.c))
}

#[allow(clippy::too_many_arguments)]
fn prove_coords(
    r_sec: &Scalar,
    s_sec: &Scalar,
    g2: &RistrettoPoint,
    g3: &RistrettoPoint,
    p_pt: &RistrettoPoint,
    q_pt: &RistrettoPoint,
    ctx: &[u8; 32],
    tag: &[u8],
) -> Result<ProofCoords, ShadowError> {
    let mut k1 = random_nonzero_scalar()?;
    let mut k2 = random_nonzero_scalar()?;
    let t1 = k1 * g3;
    let t2 = k1 * G + k2 * g2;
    let c = scalar_from_hash(
        tag,
        &[
            ctx,
            &g2.compress().to_bytes(),
            &g3.compress().to_bytes(),
            &p_pt.compress().to_bytes(),
            &q_pt.compress().to_bytes(),
            &t1.compress().to_bytes(),
            &t2.compress().to_bytes(),
        ],
    );
    let d1 = k1 - c * r_sec;
    let d2 = k2 - c * s_sec;
    k1.zeroize();
    k2.zeroize();
    Ok(ProofCoords {
        c: c.to_bytes(),
        d1: d1.to_bytes(),
        d2: d2.to_bytes(),
    })
}

fn verify_coords(
    g2: &RistrettoPoint,
    g3: &RistrettoPoint,
    p_pt: &RistrettoPoint,
    q_pt: &RistrettoPoint,
    proof: &ProofCoords,
    ctx: &[u8; 32],
    tag: &[u8],
) -> bool {
    let Some(c) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.c)) else {
        return false;
    };
    let Some(d1) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.d1)) else {
        return false;
    };
    let Some(d2) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.d2)) else {
        return false;
    };
    let t1 = d1 * g3 + c * p_pt;
    let t2 = d1 * G + d2 * g2 + c * q_pt;
    let expected = scalar_from_hash(
        tag,
        &[
            ctx,
            &g2.compress().to_bytes(),
            &g3.compress().to_bytes(),
            &p_pt.compress().to_bytes(),
            &q_pt.compress().to_bytes(),
            &t1.compress().to_bytes(),
            &t2.compress().to_bytes(),
        ],
    );
    bool::from(expected.to_bytes().ct_eq(&proof.c))
}

fn prove_equal_dlog(
    w: &Scalar,
    b1: &RistrettoPoint,
    b2: &RistrettoPoint,
    y1: &RistrettoPoint,
    y2: &RistrettoPoint,
    ctx: &[u8; 32],
    tag: &[u8],
) -> Result<ProofEqualDlog, ShadowError> {
    let mut k = random_nonzero_scalar()?;
    let t1 = k * b1;
    let t2 = k * b2;
    let c = scalar_from_hash(
        tag,
        &[
            ctx,
            &b1.compress().to_bytes(),
            &b2.compress().to_bytes(),
            &y1.compress().to_bytes(),
            &y2.compress().to_bytes(),
            &t1.compress().to_bytes(),
            &t2.compress().to_bytes(),
        ],
    );
    let d = k - c * w;
    k.zeroize();
    Ok(ProofEqualDlog {
        c: c.to_bytes(),
        d: d.to_bytes(),
    })
}

fn verify_equal_dlog(
    b1: &RistrettoPoint,
    b2: &RistrettoPoint,
    y1: &RistrettoPoint,
    y2: &RistrettoPoint,
    proof: &ProofEqualDlog,
    ctx: &[u8; 32],
    tag: &[u8],
) -> bool {
    let Some(c) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.c)) else {
        return false;
    };
    let Some(d) = Option::<Scalar>::from(Scalar::from_canonical_bytes(proof.d)) else {
        return false;
    };
    let t1 = d * b1 + c * y1;
    let t2 = d * b2 + c * y2;
    let expected = scalar_from_hash(
        tag,
        &[
            ctx,
            &b1.compress().to_bytes(),
            &b2.compress().to_bytes(),
            &y1.compress().to_bytes(),
            &y2.compress().to_bytes(),
            &t1.compress().to_bytes(),
            &t2.compress().to_bytes(),
        ],
    );
    bool::from(expected.to_bytes().ct_eq(&proof.c))
}

/// Deterministic High-Entropy Dual-PRF Short Authentication String (`VLN-64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SasCode {
    pub emojis: String,
    pub words: String,
}

const SAS_EMOJIS: [&str; 32] = [
    "🛡️", "🔑", "🧭", "🦉", "🦊", "🐺", "🦅", "⚓", "🏔️", "🌊", "⚡", "🔥", "🌙", "⭐", "🌲", "🌵",
    "💎", "🔔", "⏳", "📡", "🛰️", "🧊", "🌋", "🪁", "🎯", "🧩", "🔮", "🪐", "🧬", "⚙️", "🎺", "🗝️",
];

const SAS_WORDS: [&str; 64] = [
    "amber", "anchor", "atlas", "aurora", "basalt", "beacon", "birch", "bison", "canyon", "cedar",
    "cipher", "cobalt", "comet", "condor", "coral", "crest", "delta", "drift", "echo", "ember",
    "falcon", "fjord", "flint", "forest", "glacier", "granite", "harbor", "horizon", "indigo",
    "iron", "ivory", "jasper", "kestrel", "lagoon", "lantern", "lotus", "lynx", "marble", "meadow",
    "meteor", "nebula", "nomad", "obsidian", "onyx", "orbit", "osprey", "pebble", "phoenix",
    "pine", "prism", "quartz", "raven", "ridge", "river", "sable", "shield", "silver", "solstice",
    "spruce", "summit", "timber", "titan", "vortex", "zenith",
];

/// Derive a high-entropy 8-emoji (40-bit) + 6-word (36-bit) Dual-PRF SAS code (`VLN-64`).
pub fn derive_sas(transcript_hash: &[u8; 32], domain: &str) -> SasCode {
    let digest = dual_prf_combine_parts(domain, &[transcript_hash]);
    let b = digest.as_bytes();
    let emojis = (0..8)
        .map(|i| SAS_EMOJIS[(b[i] as usize) % SAS_EMOJIS.len()])
        .collect::<Vec<_>>()
        .join(" ");
    let words = (8..14)
        .map(|i| SAS_WORDS[(b[i] as usize) % SAS_WORDS.len()])
        .collect::<Vec<_>>()
        .join("-");
    SasCode { emojis, words }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ristretto255_zk_smp_enforces_turkish_nfc_norm_one_shot_and_question_binding() {
        let unique: HashSet<&str> = SAS_EMOJIS.iter().copied().collect();
        assert_eq!(unique.len(), 32);

        let transcript = [7u8; 32];
        // Combining acute accent (NFD) vs precomposed NFC must normalize identically!
        let mut alice = SmpSession::new(transcript, "İstanbul  cafe\u{0301} 1998").unwrap();
        let mut bob = SmpSession::new(transcript, "istanbul caf\u{00e9} 1998").unwrap();

        let s1 = alice.initiate("Nerede tanıştık?".into()).unwrap();
        assert!(alice.initiate("Again?".into()).is_err());

        let mut tampered_q = s1.clone();
        if let SmpFrame::Step1Init {
            ref mut question, ..
        } = tampered_q
        {
            *question = "Tampered question?".into();
        }
        let mut bob_tamper = SmpSession::new(transcript, "istanbul caf\u{00e9} 1998").unwrap();
        assert!(bob_tamper.respond(&tampered_q).is_err());
        assert!(bob_tamper.is_terminal());

        let s2 = bob.respond(&s1).unwrap();
        let s3 = alice.process_step2(&s2).unwrap();
        let (bob_ok, s4) = bob.process_step3_and_verify(&s3).unwrap();
        assert!(bob_ok);
        assert!(bob.is_terminal());
        assert!(bob.process_step3_and_verify(&s3).is_err());

        let alice_ok = alice.finalize(&s4).unwrap();
        assert!(alice_ok);
        assert!(alice.is_terminal());
        assert!(alice.finalize(&s4).is_err());
    }

    #[test]
    fn hybrid_cpace_mlkem_pake_verifies_both_sides_with_zero_offline_oracle() {
        let t = [9u8; 32];
        let mut a = PqHybridPakeSession::new(t, "Ankara-42").unwrap();
        let mut b = PqHybridPakeSession::new(t, "ankara-42").unwrap();
        let init = a.initiate().unwrap();
        // CRYPTO-01: init.ml_kem_pk is an unmasked valid ML-KEM-1024 EK independent of password,
        // while init.cpace_point_a is a uniform Ristretto255 point (zero offline oracle!).
        assert_eq!(init.ml_kem_pk.len(), 1568);

        let (resp, exp_a) = b.respond(&init).unwrap();
        let (ok_a, fin) = a.verify_and_finalize(&init.nonce_a, &resp).unwrap();
        assert!(ok_a);
        assert_eq!(fin.confirmation_a, exp_a);
        let ok_b = b.finalize_responder(&fin).unwrap();
        assert!(ok_b);

        // Wrong password fails mutual confirmation cleanly!
        let mut a2 = PqHybridPakeSession::new(t, "Ankara-42").unwrap();
        let mut eve = PqHybridPakeSession::new(t, "WrongPass").unwrap();
        let init2 = a2.initiate().unwrap();
        let (resp2, _) = eve.respond(&init2).unwrap();
        let (ok2, fin2) = a2.verify_and_finalize(&init2.nonce_a, &resp2).unwrap();
        assert!(!ok2);
        assert!(!eve.finalize_responder(&fin2).unwrap());
    }
}
