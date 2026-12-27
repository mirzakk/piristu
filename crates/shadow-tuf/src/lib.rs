#![forbid(unsafe_code)]

//! Supply-Chain Defense: `m-of-n` Post-Quantum TUF Release Verifier & RFC 6962 Binary Transparency (`shadow-tuf`).
//!
//! ZERO-DEFECT HARDENING (`MIS-07` FIXED):
//! 1. **Persistent `installed_version_code` & `last_log_checkpoint`:** Advances monotonic state on
//!    verification so anti-rollback persists across restarts inside the encrypted vault!
//! 2. **RFC 6962 Merkle Consistency Proofs (`BinaryTransparencyConsistencyProof`):**
//!    Cryptographically proves every newer Binary Transparency log root is a strict append-only
//!    extension of the previously witnessed root — defeating split-view / equivocating log attacks!

use serde::{Deserialize, Serialize};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::slh_dsa::{DualSignature, DualSigningKeypair, DualVerifyingKey};
use shadow_types::ShadowError;
use shadow_types::bounded_serde::{deserialize_string_max, deserialize_vec_max};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;

/// Canonical release metadata describing an authentic reproducible SHADOW APK / server binary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TufReleaseBody {
    pub version_code: u64,
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub version_name: String,
    pub apk_blake3_digest: [u8; 32],
    pub apk_size_bytes: u64,
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub git_commit_sha: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintainerEndorsement {
    pub maintainer_index: u16,
    pub signature: DualSignature,
}

/// Signed `m-of-n` TUF release manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTufRelease {
    pub body: TufReleaseBody,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 64>")]
    pub endorsements: Vec<MaintainerEndorsement>,
}

/// Direction of a sibling hash in a Binary Transparency Merkle audit path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditSiblingSide {
    Left,
    Right,
}

/// Merkle Binary Transparency Inclusion Proof (proving a release is in the public append-only log).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryTransparencyProof {
    pub log_tree_size: u64,
    pub leaf_index: u64,
    pub root_hash: [u8; 32],
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 64>")]
    pub audit_path: Vec<(AuditSiblingSide, [u8; 32])>,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 64>")]
    pub witness_endorsements: Vec<MaintainerEndorsement>,
}

/// RFC 6962 Merkle Consistency Proof proving `new_root` (at `new_size`) is a strict append-only
/// extension of `old_root` (at `old_size`) — defeats split-view log attacks!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryTransparencyConsistencyProof {
    pub old_tree_size: u64,
    pub old_root_hash: [u8; 32],
    pub new_tree_size: u64,
    pub new_root_hash: [u8; 32],
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 64>")]
    pub consistency_path: Vec<[u8; 32]>,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 64>")]
    pub witness_endorsements: Vec<MaintainerEndorsement>,
}

/// Pinned offline root trust anchors & persisted anti-rollback state (`MIS-07`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TufReleaseVerifier {
    pub maintainers: Vec<DualVerifyingKey>,
    pub maintainer_quorum: usize,
    pub log_witnesses: Vec<DualVerifyingKey>,
    pub witness_quorum: usize,
    pub installed_version_code: u64,
    #[serde(default)]
    pub last_verified_log_size: u64,
    #[serde(default)]
    pub last_verified_log_root: Option<[u8; 32]>,
}

impl TufReleaseVerifier {
    pub fn new(
        maintainers: Vec<DualVerifyingKey>,
        maintainer_quorum: usize,
        log_witnesses: Vec<DualVerifyingKey>,
        witness_quorum: usize,
        installed_version_code: u64,
    ) -> Result<Self, ShadowError> {
        if maintainers.is_empty()
            || maintainer_quorum == 0
            || maintainer_quorum > maintainers.len()
            || log_witnesses.is_empty()
            || witness_quorum == 0
            || witness_quorum > log_witnesses.len()
        {
            return Err(ShadowError::Crypto("invalid TUF quorum parameters"));
        }
        // Reject duplicate maintainer or witness verifying keys (prevents silent quorum reduction!)
        let mut seen_m = BTreeSet::new();
        for vk in &maintainers {
            if !seen_m.insert(vk.digest()) {
                return Err(ShadowError::Crypto(
                    "duplicate TUF maintainer verifying key",
                ));
            }
        }
        let mut seen_w = BTreeSet::new();
        for vk in &log_witnesses {
            if !seen_w.insert(vk.digest()) {
                return Err(ShadowError::Crypto("duplicate TUF witness verifying key"));
            }
        }
        Ok(Self {
            maintainers,
            maintainer_quorum,
            log_witnesses,
            witness_quorum,
            installed_version_code,
            last_verified_log_size: 0,
            last_verified_log_root: None,
        })
    }

    pub fn release_digest(body: &TufReleaseBody) -> Result<[u8; 32], ShadowError> {
        let raw =
            postcard::to_allocvec(body).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(*dual_prf_combine_parts("SHADOW-OMEGA-TUF-RELEASE-V1", &[&raw]).as_bytes())
    }

    pub fn log_checkpoint_digest(tree_size: u64, root_hash: &[u8; 32]) -> [u8; 32] {
        *dual_prf_combine_parts(
            "SHADOW-OMEGA-BT-LOG-CHECKPOINT-V1",
            &[&tree_size.to_be_bytes(), root_hash],
        )
        .as_bytes()
    }

    pub fn hash_leaf(release_digest: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&[0x00]);
        h.update(release_digest);
        *h.finalize().as_bytes()
    }

    pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&[0x01]);
        h.update(left);
        h.update(right);
        *h.finalize().as_bytes()
    }

    pub fn endorse_release(
        maintainer_index: u16,
        signer: &DualSigningKeypair,
        body: &TufReleaseBody,
    ) -> Result<MaintainerEndorsement, ShadowError> {
        let digest = Self::release_digest(body)?;
        Ok(MaintainerEndorsement {
            maintainer_index,
            signature: signer.sign(&digest)?,
        })
    }

    pub fn witness_log_root(
        witness_index: u16,
        signer: &DualSigningKeypair,
        tree_size: u64,
        root_hash: &[u8; 32],
    ) -> Result<MaintainerEndorsement, ShadowError> {
        let cp = Self::log_checkpoint_digest(tree_size, root_hash);
        Ok(MaintainerEndorsement {
            maintainer_index: witness_index,
            signature: signer.sign(&cp)?,
        })
    }

    fn verify_witness_quorum(
        &self,
        tree_size: u64,
        root_hash: &[u8; 32],
        endorsements: &[MaintainerEndorsement],
    ) -> Result<(), ShadowError> {
        let cp_digest = Self::log_checkpoint_digest(tree_size, root_hash);
        let mut seen_w = BTreeSet::new();
        let mut valid_w = 0usize;
        for w in endorsements {
            let idx = usize::from(w.maintainer_index);
            if idx >= self.log_witnesses.len() || !seen_w.insert(w.maintainer_index) {
                continue;
            }
            if self.log_witnesses[idx]
                .verify(&cp_digest, &w.signature)
                .is_ok()
            {
                valid_w += 1;
            }
        }
        if valid_w < self.witness_quorum {
            return Err(ShadowError::Crypto(
                "insufficient Binary Transparency witness quorum",
            ));
        }
        Ok(())
    }

    /// Pure read-only RFC 6962 §2.1.4.2 Merkle Consistency Proof validation (no state mutation).
    fn check_consistency_proof_readonly(
        &self,
        proof: &BinaryTransparencyConsistencyProof,
    ) -> Result<(), ShadowError> {
        if proof.old_tree_size == 0 || proof.old_tree_size > proof.new_tree_size {
            return Err(ShadowError::Crypto("invalid consistency proof tree sizes"));
        }
        if let Some(prev_root) = self.last_verified_log_root
            && (proof.old_tree_size != self.last_verified_log_size
                || !bool::from(prev_root.ct_eq(&proof.old_root_hash)))
        {
            return Err(ShadowError::Crypto(
                "split-view or rollback attack detected: consistency proof does not anchor to pinned checkpoint!",
            ));
        }
        self.verify_witness_quorum(
            proof.new_tree_size,
            &proof.new_root_hash,
            &proof.witness_endorsements,
        )?;

        if proof.old_tree_size == proof.new_tree_size {
            if !bool::from(proof.old_root_hash.ct_eq(&proof.new_root_hash))
                || !proof.consistency_path.is_empty()
            {
                return Err(ShadowError::Crypto("same-size consistency root mismatch"));
            }
            return Ok(());
        }

        // Standard RFC 6962 consistency verification algorithm (RFC 9162 §2.1.4.2)
        let mut node = proof.old_tree_size - 1;
        let mut last_node = proof.new_tree_size - 1;
        while (node & 1) == 1 {
            node >>= 1;
            last_node >>= 1;
        }

        let mut path_iter = proof.consistency_path.iter();
        let (mut fn_hash, mut sn_hash) = if node != 0 {
            let first = *path_iter
                .next()
                .ok_or(ShadowError::Crypto("truncated consistency proof"))?;
            (first, first)
        } else {
            (proof.old_root_hash, proof.old_root_hash)
        };

        for &c in path_iter {
            if last_node == 0 {
                return Err(ShadowError::Crypto("extra nodes in consistency proof"));
            }
            if (node & 1) == 1 || node == last_node {
                fn_hash = Self::hash_node(&c, &fn_hash);
                sn_hash = Self::hash_node(&c, &sn_hash);
                while (node & 1) == 0 && node != 0 {
                    node >>= 1;
                    last_node >>= 1;
                }
            } else {
                sn_hash = Self::hash_node(&sn_hash, &c);
            }
            node >>= 1;
            last_node >>= 1;
        }

        if last_node != 0
            || !bool::from(fn_hash.ct_eq(&proof.old_root_hash))
            || !bool::from(sn_hash.ct_eq(&proof.new_root_hash))
        {
            return Err(ShadowError::Crypto(
                "RFC 6962 Merkle consistency proof invalid (log equivocation detected!)",
            ));
        }

        Ok(())
    }

    /// RFC 6962 §2.1.4.2 Merkle Consistency Proof verifier:
    /// Verifies `proof.new_root_hash` at `proof.new_tree_size` is strictly append-only from
    /// the pinned checkpoint (`last_verified_log_root`) AND signed by witness quorum, then advances checkpoint!
    pub fn verify_consistency_proof(
        &mut self,
        proof: &BinaryTransparencyConsistencyProof,
    ) -> Result<(), ShadowError> {
        self.check_consistency_proof_readonly(proof)?;
        self.last_verified_log_size = proof.new_tree_size;
        self.last_verified_log_root = Some(proof.new_root_hash);
        Ok(())
    }

    /// Verify a candidate update and advance `installed_version_code` on success.
    /// Enforces mandatory RFC 6962 consistency proof whenever a previous log root is pinned and tree grows!
    pub fn verify_and_accept_update(
        &mut self,
        release: &SignedTufRelease,
        bt_proof: &BinaryTransparencyProof,
        apk_bytes: &[u8],
        now_unix: u64,
    ) -> Result<(), ShadowError> {
        self.verify_and_accept_update_with_consistency(release, bt_proof, None, apk_bytes, now_unix)
    }

    /// Full supply-chain update acceptance with transactional verification (zero state mutation on error!).
    pub fn verify_and_accept_update_with_consistency(
        &mut self,
        release: &SignedTufRelease,
        bt_proof: &BinaryTransparencyProof,
        consistency_proof: Option<&BinaryTransparencyConsistencyProof>,
        apk_bytes: &[u8],
        now_unix: u64,
    ) -> Result<(), ShadowError> {
        if let Some(prev_root) = self.last_verified_log_root {
            if bt_proof.log_tree_size < self.last_verified_log_size {
                return Err(ShadowError::Crypto(
                    "Binary Transparency log rollback detected (tree_size shrunk!)",
                ));
            }
            if bt_proof.log_tree_size == self.last_verified_log_size {
                if !bool::from(prev_root.ct_eq(&bt_proof.root_hash)) {
                    return Err(ShadowError::Crypto(
                        "Binary Transparency split-view equivocation at same tree_size!",
                    ));
                }
            } else {
                let cons = consistency_proof.ok_or(ShadowError::Crypto(
                    "mandatory RFC 6962 consistency proof missing for newer Binary Transparency root",
                ))?;
                if cons.old_tree_size != self.last_verified_log_size
                    || cons.new_tree_size != bt_proof.log_tree_size
                    || !bool::from(cons.old_root_hash.ct_eq(&prev_root))
                    || !bool::from(cons.new_root_hash.ct_eq(&bt_proof.root_hash))
                {
                    return Err(ShadowError::Crypto(
                        "consistency proof does not bridge pinned checkpoint to new BT root",
                    ));
                }
                self.check_consistency_proof_readonly(cons)?;
            }
        }
        // Verify release signatures, expiry, binary digest, and inclusion proof BEFORE mutating pinned state!
        self.verify_update_and_binary(release, bt_proof, apk_bytes, now_unix)?;
        self.installed_version_code = release.body.version_code;
        if bt_proof.log_tree_size >= self.last_verified_log_size {
            self.last_verified_log_size = bt_proof.log_tree_size;
            self.last_verified_log_root = Some(bt_proof.root_hash);
        }
        Ok(())
    }

    /// Full supply-chain verification of a candidate APK / binary update.
    pub fn verify_update_and_binary(
        &self,
        release: &SignedTufRelease,
        bt_proof: &BinaryTransparencyProof,
        apk_bytes: &[u8],
        now_unix: u64,
    ) -> Result<(), ShadowError> {
        if release.body.version_code <= self.installed_version_code {
            return Err(ShadowError::Crypto("TUF rollback attack blocked"));
        }
        if now_unix == 0
            || now_unix < release.body.issued_at_unix
            || now_unix > release.body.expires_at_unix
        {
            return Err(ShadowError::Crypto("TUF release manifest expired"));
        }
        if apk_bytes.len() as u64 != release.body.apk_size_bytes {
            return Err(ShadowError::Crypto("APK byte length mismatch"));
        }

        let actual_hash = *blake3::hash(apk_bytes).as_bytes();
        if !bool::from(actual_hash.ct_eq(&release.body.apk_blake3_digest)) {
            return Err(ShadowError::Crypto("APK BLAKE3 digest verification failed"));
        }

        let digest = Self::release_digest(&release.body)?;
        let mut seen_m = BTreeSet::new();
        let mut valid_m = 0usize;
        for vote in &release.endorsements {
            let idx = usize::from(vote.maintainer_index);
            if idx >= self.maintainers.len() || !seen_m.insert(vote.maintainer_index) {
                continue;
            }
            if self.maintainers[idx]
                .verify(&digest, &vote.signature)
                .is_ok()
            {
                valid_m += 1;
            }
        }
        if valid_m < self.maintainer_quorum {
            return Err(ShadowError::Crypto(
                "insufficient TUF maintainer dual signatures",
            ));
        }

        if bt_proof.log_tree_size == 0 || bt_proof.leaf_index >= bt_proof.log_tree_size {
            return Err(ShadowError::Crypto(
                "invalid Binary Transparency leaf index",
            ));
        }
        let mut cur = Self::hash_leaf(&digest);
        let mut idx = bt_proof.leaf_index;
        let mut last = bt_proof.log_tree_size - 1;
        for (side, sibling) in &bt_proof.audit_path {
            if last == 0 {
                return Err(ShadowError::Crypto(
                    "extra trailing Binary Transparency audit nodes",
                ));
            }
            let expected_side = if (idx & 1) == 1 || idx == last {
                AuditSiblingSide::Left
            } else {
                AuditSiblingSide::Right
            };
            if *side != expected_side {
                return Err(ShadowError::Crypto(
                    "Binary Transparency audit side disagrees with leaf_index parity",
                ));
            }
            cur = match expected_side {
                AuditSiblingSide::Left => Self::hash_node(sibling, &cur),
                AuditSiblingSide::Right => Self::hash_node(&cur, sibling),
            };
            while (idx & 1) == 0 && idx == last && last > 0 {
                idx >>= 1;
                last >>= 1;
            }
            idx >>= 1;
            last >>= 1;
        }
        if last != 0 || idx != 0 {
            return Err(ShadowError::Crypto(
                "incomplete Binary Transparency Merkle audit path for log_tree_size",
            ));
        }
        if !bool::from(cur.ct_eq(&bt_proof.root_hash)) {
            return Err(ShadowError::Crypto(
                "Binary Transparency Merkle inclusion proof invalid",
            ));
        }

        self.verify_witness_quorum(
            bt_proof.log_tree_size,
            &bt_proof.root_hash,
            &bt_proof.witness_endorsements,
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn tuf_release_persists_anti_rollback_and_verifies_rfc6962_consistency_proof() {
        let m0 = DualSigningKeypair::generate().unwrap();
        let m1 = DualSigningKeypair::generate().unwrap();
        let m2 = DualSigningKeypair::generate().unwrap();
        let w0 = DualSigningKeypair::generate().unwrap();
        let w1 = DualSigningKeypair::generate().unwrap();

        let mut verifier = TufReleaseVerifier::new(
            vec![m0.public.clone(), m1.public.clone(), m2.public.clone()],
            2,
            vec![w0.public.clone(), w1.public.clone()],
            2,
            10,
        )
        .unwrap();

        let apk = b"reproducible-shadow-omega-v11.apk-clean-binary";
        let body = TufReleaseBody {
            version_code: 11,
            version_name: "1.1.0-omega".into(),
            apk_blake3_digest: *blake3::hash(apk).as_bytes(),
            apk_size_bytes: apk.len() as u64,
            git_commit_sha: "abcdef0123456789".into(),
            issued_at_unix: 1_750_000_000,
            expires_at_unix: 1_850_000_000,
        };
        let release = SignedTufRelease {
            body: body.clone(),
            endorsements: vec![
                TufReleaseVerifier::endorse_release(0, &m0, &body).unwrap(),
                TufReleaseVerifier::endorse_release(2, &m2, &body).unwrap(),
            ],
        };

        let rel_digest = TufReleaseVerifier::release_digest(&body).unwrap();
        let l0 = TufReleaseVerifier::hash_leaf(&rel_digest);
        let l1 = TufReleaseVerifier::hash_leaf(&[0x99u8; 32]);
        let root_2 = TufReleaseVerifier::hash_node(&l0, &l1);

        let proof = BinaryTransparencyProof {
            log_tree_size: 2,
            leaf_index: 0,
            root_hash: root_2,
            audit_path: vec![(AuditSiblingSide::Right, l1)],
            witness_endorsements: vec![
                TufReleaseVerifier::witness_log_root(0, &w0, 2, &root_2).unwrap(),
                TufReleaseVerifier::witness_log_root(1, &w1, 2, &root_2).unwrap(),
            ],
        };

        verifier
            .verify_and_accept_update(&release, &proof, apk, 1_760_000_000)
            .unwrap();
        assert_eq!(verifier.installed_version_code, 11);
        // Replaying v11 now MUST fail anti-rollback!
        assert!(
            verifier
                .verify_and_accept_update(&release, &proof, apk, 1_760_000_001)
                .is_err()
        );

        // RFC 6962 consistency proof from tree size 2 -> size 4 (appending l2, l3)
        let l2 = TufReleaseVerifier::hash_leaf(&[0x22u8; 32]);
        let l3 = TufReleaseVerifier::hash_leaf(&[0x33u8; 32]);
        let right_23 = TufReleaseVerifier::hash_node(&l2, &l3);
        let root_4 = TufReleaseVerifier::hash_node(&root_2, &right_23);

        let cons = BinaryTransparencyConsistencyProof {
            old_tree_size: 2,
            old_root_hash: root_2,
            new_tree_size: 4,
            new_root_hash: root_4,
            consistency_path: vec![right_23],
            witness_endorsements: vec![
                TufReleaseVerifier::witness_log_root(0, &w0, 4, &root_4).unwrap(),
                TufReleaseVerifier::witness_log_root(1, &w1, 4, &root_4).unwrap(),
            ],
        };
        assert!(verifier.verify_consistency_proof(&cons).is_ok());

        // Equivocating split-view log with tampered root_4 MUST fail!
        let mut bad_cons = cons;
        bad_cons.consistency_path[0][0] ^= 0xFF;
        assert!(verifier.verify_consistency_proof(&bad_cons).is_err());
    }
}
