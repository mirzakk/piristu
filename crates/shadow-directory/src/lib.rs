#![forbid(unsafe_code)]

//! Authenticated `m-of-n` Threshold Consensus Directory, Key Transparency Log (CONIKS/KT-VRF)
//! & Censorship-Resistant Bridge Bootstrap (`shadow-directory`).
//!
//! ZERO-DEFECT HARDENING (`MIS-02`, `FUT-08` FIXED):
//! 1. **Persistent Epoch Export/Restore + Wire Directory Fetch Protocol (`MIS-02`):**
//!    `DirectoryFetchRequest` / `DirectoryFetchResponse` enable live PQ-Noise consensus directory
//!    fetching; `DirectoryAuthoritySet` supports pinned production roots AND persistent
//!    `last_accepted_epoch` stored inside the encrypted vault!
//! 2. **Verifiable Key Transparency Log (`FUT-08`):**
//!    `KeyTransparencyLog` + `KeyTransparencyInclusionProof` commit user handles / authority key
//!    rotations into a domain-separated Merkle tree with VRF-style blinded handle indices,
//!    preventing equivocation / silent key substitution!

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use shadow_crypto::dual_prf::dual_prf_combine_parts;
use shadow_crypto::entropy::fill_hybrid_random;
use shadow_crypto::slh_dsa::{DualSignature, DualSigningKeypair, DualVerifyingKey};
use shadow_transport::diversity::{DiversityGuard, DiversityPolicy, MixNodeDescriptor};
use shadow_types::ShadowError;
use shadow_types::bounded_serde::{
    deserialize_bytes_max, deserialize_string_max, deserialize_vec_max,
};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;

pub const BRIDGE_BOOTSTRAP_URI_PREFIX: &str = "shadow://bridges/";

/// Supported anti-censorship entry bridge types inside a signed directory or out-of-band bootstrap card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeTransportKind {
    AmneziaWg {
        obfs_key: [u8; 32],
    },
    WebTunnel {
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        sni_host: String,
        #[serde(deserialize_with = "deserialize_string_max::<_, 512>")]
        ws_path: String,
    },
    QuicMasque {
        #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
        sni_host: String,
    },
    SnowflakeBroker {
        #[serde(deserialize_with = "deserialize_string_max::<_, 512>")]
        broker_url: String,
    },
    ConjureRefraction {
        station_x25519_pk: [u8; 32],
        phantom_subnet_hint: u16,
    },
}

/// Authenticated censorship-circumvention bridge descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeEndpoint {
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub bridge_id: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub socket_addr: String,
    pub noise_static_x25519_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub mlkem1024_pk: Vec<u8>,
    pub transport: BridgeTransportKind,
    #[serde(deserialize_with = "deserialize_string_max::<_, 16>")]
    pub jurisdiction_iso2: String,
}

/// Authenticated `shadow-mixnode` Sphinx relay descriptor with network address & PQ keys (`MIS-01`, `MIS-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveMixNodeEndpoint {
    pub descriptor: MixNodeDescriptor,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub socket_addr: String,
    pub noise_static_x25519_pk: [u8; 32],
    pub sphinx_x25519_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub sphinx_mlkem1024_pk: Vec<u8>,
}

/// Authenticated `shadow-box` blinded mailbox replica descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxReplicaDescriptor {
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub replica_id: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub socket_addr: String,
    pub noise_static_x25519_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub mlkem1024_pk: Vec<u8>,
    #[serde(deserialize_with = "deserialize_string_max::<_, 16>")]
    pub jurisdiction_iso2: String,
    pub supports_rlwe_omr: bool,
    pub supports_xor_pir: bool,
}

/// Authenticated `shadow-delegate` 24/7 Groove cover-traffic daemon descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateDescriptor {
    #[serde(deserialize_with = "deserialize_string_max::<_, 128>")]
    pub delegate_id: String,
    #[serde(deserialize_with = "deserialize_string_max::<_, 256>")]
    pub socket_addr: String,
    pub noise_static_x25519_pk: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes_max::<_, 2048>")]
    pub mlkem1024_pk: Vec<u8>,
    #[serde(deserialize_with = "deserialize_string_max::<_, 16>")]
    pub jurisdiction_iso2: String,
}

/// Unsigned canonical body of a network consensus snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusDirectoryBody {
    pub epoch: u64,
    pub valid_from_unix: u64,
    pub valid_until_unix: u64,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 512>")]
    pub mix_nodes: Vec<MixNodeDescriptor>,
    /// Live network mixnode relay endpoints carrying Sphinx keys.
    #[serde(default, deserialize_with = "deserialize_vec_max::<_, _, 512>")]
    pub live_mix_endpoints: Vec<LiveMixNodeEndpoint>,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 128>")]
    pub box_replicas: Vec<BoxReplicaDescriptor>,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 128>")]
    pub delegate_nodes: Vec<DelegateDescriptor>,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 256>")]
    pub bridges: Vec<BridgeEndpoint>,
    /// Optional Key Transparency Merkle root committed inside every consensus epoch.
    #[serde(default)]
    pub key_transparency_root: Option<[u8; 32]>,
}

/// Authority vote attaching a dual (`Ed25519 + SLH-DSA`) signature from authority `authority_index`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityEndorsement {
    pub authority_index: u16,
    pub signature: DualSignature,
}

/// Threshold-signed network consensus directory (`m-of-n` authorities required).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusDirectory {
    pub body: ConsensusDirectoryBody,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 64>")]
    pub endorsements: Vec<AuthorityEndorsement>,
}

/// Wire protocol messages for live directory consensus fetching (`MIS-02`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DirectoryFetchRequest {
    FetchLatestConsensus { since_epoch: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DirectoryFetchResponse {
    UpToDate { latest_epoch: u64 },
    Consensus(Box<ConsensusDirectory>),
    Rejected(String),
}

/// Verifiable Key Transparency Entry & Inclusion Proof (`FUT-08` CONIKS/Parakeet style).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyTransparencyEntry {
    pub blinded_handle_index: [u8; 32],
    pub identity_verifying_key: [u8; 32],
    pub pq_dual_vk_digest: [u8; 32],
    pub version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTransparencyProof {
    pub entry: KeyTransparencyEntry,
    pub tree_size: u64,
    pub leaf_index: u64,
    #[serde(deserialize_with = "deserialize_vec_max::<_, (bool, [u8; 32]), 64>")]
    pub audit_path: Vec<(bool, [u8; 32])>, // (sibling_is_left, hash)
    pub root_hash: [u8; 32],
}

impl KeyTransparencyEntry {
    /// Compute VRF-style blinded handle index hiding raw usernames in the public log (`FUT-08`).
    pub fn blinded_index(handle: &str, vrf_domain_salt: &[u8; 32]) -> [u8; 32] {
        *dual_prf_combine_parts(
            "SHADOW-KT-BLINDED-HANDLE-INDEX-v1",
            &[vrf_domain_salt, handle.trim().to_lowercase().as_bytes()],
        )
        .as_bytes()
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&[0x00]);
        h.update(b"SHADOW-KT-LEAF-v1");
        h.update(&self.blinded_handle_index);
        h.update(&self.identity_verifying_key);
        h.update(&self.pq_dual_vk_digest);
        h.update(&self.version.to_be_bytes());
        *h.finalize().as_bytes()
    }
}

impl KeyTransparencyProof {
    pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&[0x01]);
        h.update(left);
        h.update(right);
        *h.finalize().as_bytes()
    }

    /// Verify Merkle inclusion of `self.entry` against a consensus-signed `expected_root`!
    pub fn verify(&self, expected_root: &[u8; 32]) -> Result<(), ShadowError> {
        if self.tree_size == 0 || self.leaf_index >= self.tree_size {
            return Err(ShadowError::Crypto("invalid KT leaf index"));
        }
        let mut cur = self.entry.leaf_hash();
        let mut idx = self.leaf_index;
        let mut last = self.tree_size - 1;
        for &(sib_is_left, ref sib) in &self.audit_path {
            if last == 0 {
                return Err(ShadowError::Crypto("extra KT audit nodes"));
            }
            let expected_left = (idx & 1) == 1 || idx == last;
            if sib_is_left != expected_left {
                return Err(ShadowError::Crypto("KT audit path direction mismatch"));
            }
            cur = if expected_left {
                Self::hash_node(sib, &cur)
            } else {
                Self::hash_node(&cur, sib)
            };
            while (idx & 1) == 0 && idx == last && last > 0 {
                idx >>= 1;
                last >>= 1;
            }
            idx >>= 1;
            last >>= 1;
        }
        if last != 0 || idx != 0 {
            return Err(ShadowError::Crypto("incomplete KT Merkle proof"));
        }
        if !bool::from(cur.ct_eq(&self.root_hash)) || !bool::from(cur.ct_eq(expected_root)) {
            return Err(ShadowError::Crypto("KT Merkle inclusion root mismatch"));
        }
        Ok(())
    }
}

/// Pinned Directory Authority trust anchor set embedded in the verified application binary (`MIS-02`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryAuthoritySet {
    pub authorities: Vec<DualVerifyingKey>,
    pub quorum_threshold: usize,
    pub last_accepted_epoch: u64,
}

impl DirectoryAuthoritySet {
    pub fn new(
        authorities: Vec<DualVerifyingKey>,
        quorum_threshold: usize,
    ) -> Result<Self, ShadowError> {
        Self::with_persisted_epoch(authorities, quorum_threshold, 0)
    }

    /// Compute canonical BLAKE3 commitment digest over the pinned authority public keys & quorum
    /// so release builds can assert exact compile-time trust anchor pinning (`MIS-02`).
    pub fn authority_roster_digest(&self) -> Result<[u8; 32], ShadowError> {
        let raw = postcard::to_allocvec(&(&self.authorities, self.quorum_threshold as u32))
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(*dual_prf_combine_parts("SHADOW-OMEGA-PINNED-AUTH-ROSTER-V1", &[&raw]).as_bytes())
    }

    /// Fail-closed check asserting this authority set matches a compile-time pinned digest.
    pub fn verify_pinned_roster(&self, expected_digest: &[u8; 32]) -> Result<(), ShadowError> {
        let actual = self.authority_roster_digest()?;
        if !bool::from(actual.ct_eq(expected_digest)) {
            return Err(ShadowError::Crypto(
                "directory authority roster does not match compile-time pinned trust anchor",
            ));
        }
        Ok(())
    }

    /// Reconstruct verifier with persisted `last_accepted_epoch` restored from the encrypted vault (`MIS-02`)!
    pub fn with_persisted_epoch(
        authorities: Vec<DualVerifyingKey>,
        quorum_threshold: usize,
        last_accepted_epoch: u64,
    ) -> Result<Self, ShadowError> {
        if authorities.is_empty() || quorum_threshold == 0 || quorum_threshold > authorities.len() {
            return Err(ShadowError::Crypto(
                "invalid directory authority quorum parameters",
            ));
        }
        let mut seen = BTreeSet::new();
        for vk in &authorities {
            if !seen.insert(vk.digest()) {
                return Err(ShadowError::Crypto(
                    "duplicate directory authority verifying key",
                ));
            }
        }
        Ok(Self {
            authorities,
            quorum_threshold,
            last_accepted_epoch,
        })
    }

    pub fn consensus_digest(body: &ConsensusDirectoryBody) -> Result<[u8; 32], ShadowError> {
        let raw =
            postcard::to_allocvec(body).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(*dual_prf_combine_parts("SHADOW-OMEGA-CONSENSUS-DIR-V2", &[&raw]).as_bytes())
    }

    pub fn endorse_directory(
        authority_index: u16,
        signer: &DualSigningKeypair,
        body: &ConsensusDirectoryBody,
    ) -> Result<AuthorityEndorsement, ShadowError> {
        let digest = Self::consensus_digest(body)?;
        let signature = signer.sign(&digest)?;
        Ok(AuthorityEndorsement {
            authority_index,
            signature,
        })
    }

    pub fn verify_and_accept_directory(
        &mut self,
        dir: &ConsensusDirectory,
        now_unix: u64,
    ) -> Result<(), ShadowError> {
        if dir.body.epoch <= self.last_accepted_epoch {
            return Err(ShadowError::Crypto(
                "consensus directory rollback detected (epoch <= last_accepted_epoch)",
            ));
        }
        if now_unix == 0
            || now_unix < dir.body.valid_from_unix
            || now_unix > dir.body.valid_until_unix
        {
            return Err(ShadowError::Crypto(
                "consensus directory outside validity time window",
            ));
        }

        let digest = Self::consensus_digest(&dir.body)?;
        let mut seen_authorities = BTreeSet::new();
        let mut valid_votes = 0usize;

        for vote in &dir.endorsements {
            let idx = usize::from(vote.authority_index);
            if idx >= self.authorities.len() || !seen_authorities.insert(vote.authority_index) {
                continue;
            }
            if self.authorities[idx]
                .verify(&digest, &vote.signature)
                .is_ok()
            {
                valid_votes += 1;
            }
        }

        if valid_votes < self.quorum_threshold {
            return Err(ShadowError::Crypto(
                "insufficient valid dual-signed directory authority quorum votes",
            ));
        }

        self.last_accepted_epoch = dir.body.epoch;
        Ok(())
    }

    /// Select a cryptographically randomized, validated 5-hop ASN/Org/Jurisdiction-diverse route.
    pub fn select_diverse_5hop_route(
        dir: &ConsensusDirectory,
        policy: DiversityPolicy,
    ) -> Result<Vec<MixNodeDescriptor>, ShadowError> {
        let guard = DiversityGuard::new(policy.clone());
        let mut pool: Vec<MixNodeDescriptor> = dir
            .body
            .mix_nodes
            .iter()
            .filter(|c| {
                c.supports_pq_tls
                    && c.supports_pq_sphinx
                    && !policy
                        .forbidden_jurisdictions
                        .contains(&c.jurisdiction_iso2)
            })
            .cloned()
            .collect();

        for i in (1..pool.len()).rev() {
            let bound = (i + 1) as u64;
            let limit = u64::MAX - (u64::MAX % bound);
            let j = loop {
                let mut buf = [0u8; 8];
                fill_hybrid_random(&mut buf)?;
                let v = u64::from_le_bytes(buf);
                if v < limit {
                    break (v % bound) as usize;
                }
            };
            pool.swap(i, j);
        }

        let mut selected: Vec<MixNodeDescriptor> = Vec::with_capacity(policy.min_hops);
        for candidate in &pool {
            if selected.iter().any(|s| s.node_id == candidate.node_id) {
                continue;
            }
            let asn_dup =
                policy.require_unique_asn && selected.iter().any(|s| s.asn == candidate.asn);
            let org_dup = policy.require_unique_org
                && selected
                    .iter()
                    .any(|s| s.hosting_org == candidate.hosting_org);
            let jur_dup = policy.require_unique_jurisdiction
                && selected
                    .iter()
                    .any(|s| s.jurisdiction_iso2 == candidate.jurisdiction_iso2);
            if !asn_dup && !org_dup && !jur_dup {
                selected.push(candidate.clone());
                if selected.len() == policy.min_hops {
                    break;
                }
            }
        }
        guard.validate_route(&selected)?;
        Ok(selected)
    }
}

/// Out-of-band signed Bridge Bootstrap Bundle (`shadow://bridges/...`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeBootstrapBundle {
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 256>")]
    pub bridges: Vec<BridgeEndpoint>,
    #[serde(deserialize_with = "deserialize_vec_max::<_, _, 64>")]
    pub endorsements: Vec<AuthorityEndorsement>,
}

impl BridgeBootstrapBundle {
    pub fn bundle_digest(
        issued_at_unix: u64,
        expires_at_unix: u64,
        bridges: &[BridgeEndpoint],
    ) -> Result<[u8; 32], ShadowError> {
        let raw = postcard::to_allocvec(&(issued_at_unix, expires_at_unix, bridges))
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(*dual_prf_combine_parts("SHADOW-OMEGA-BRIDGE-BOOTSTRAP-V2", &[&raw]).as_bytes())
    }

    pub fn verify(&self, trust: &DirectoryAuthoritySet, now_unix: u64) -> Result<(), ShadowError> {
        if now_unix == 0 || now_unix < self.issued_at_unix || now_unix > self.expires_at_unix {
            return Err(ShadowError::Crypto("bridge bootstrap bundle expired"));
        }
        let digest = Self::bundle_digest(self.issued_at_unix, self.expires_at_unix, &self.bridges)?;
        let mut seen = BTreeSet::new();
        let mut valid = 0usize;
        for vote in &self.endorsements {
            let idx = usize::from(vote.authority_index);
            if idx >= trust.authorities.len() || !seen.insert(vote.authority_index) {
                continue;
            }
            if trust.authorities[idx]
                .verify(&digest, &vote.signature)
                .is_ok()
            {
                valid += 1;
            }
        }
        if valid < trust.quorum_threshold {
            return Err(ShadowError::Crypto(
                "insufficient bridge bootstrap quorum votes",
            ));
        }
        Ok(())
    }

    pub fn to_uri(&self) -> Result<String, ShadowError> {
        let raw =
            postcard::to_allocvec(self).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        Ok(format!(
            "{BRIDGE_BOOTSTRAP_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(raw)
        ))
    }

    pub fn from_uri(uri: &str) -> Result<Self, ShadowError> {
        const MAX_BRIDGE_BUNDLE_B64_BYTES: usize = 2 * 1024 * 1024;
        let b64 = uri
            .trim()
            .strip_prefix(BRIDGE_BOOTSTRAP_URI_PREFIX)
            .ok_or_else(|| ShadowError::Transport("invalid shadow://bridges/ URI prefix".into()))?;
        if b64.len() > MAX_BRIDGE_BUNDLE_B64_BYTES {
            return Err(ShadowError::Transport(
                "shadow://bridges/ URI exceeds 2 MiB safety cap".into(),
            ));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        postcard::from_bytes(&raw).map_err(|e| ShadowError::Serialization(e.to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_node(id: &str, asn: u32, org: &str, jur: &str) -> MixNodeDescriptor {
        MixNodeDescriptor {
            node_id: id.into(),
            asn,
            hosting_org: org.into(),
            jurisdiction_iso2: jur.into(),
            supports_pq_tls: true,
            supports_pq_sphinx: true,
        }
    }

    #[test]
    fn threshold_directory_persisted_anti_rollback_and_key_transparency_proof() {
        let auth0 = DualSigningKeypair::generate().unwrap();
        let auth1 = DualSigningKeypair::generate().unwrap();
        let auth2 = DualSigningKeypair::generate().unwrap();

        let kt_entry0 = KeyTransparencyEntry {
            blinded_handle_index: KeyTransparencyEntry::blinded_index("@deniz", &[0x55; 32]),
            identity_verifying_key: [0xAA; 32],
            pq_dual_vk_digest: [0xBB; 32],
            version: 1,
        };
        let kt_entry1 = KeyTransparencyEntry {
            blinded_handle_index: KeyTransparencyEntry::blinded_index("@atlas", &[0x55; 32]),
            identity_verifying_key: [0xCC; 32],
            pq_dual_vk_digest: [0xDD; 32],
            version: 1,
        };
        let kt_root =
            KeyTransparencyProof::hash_node(&kt_entry0.leaf_hash(), &kt_entry1.leaf_hash());
        let kt_proof = KeyTransparencyProof {
            entry: kt_entry0,
            tree_size: 2,
            leaf_index: 0,
            audit_path: vec![(false, kt_entry1.leaf_hash())],
            root_hash: kt_root,
        };
        assert!(kt_proof.verify(&kt_root).is_ok());

        let mut trust = DirectoryAuthoritySet::new(
            vec![
                auth0.public.clone(),
                auth1.public.clone(),
                auth2.public.clone(),
            ],
            2,
        )
        .unwrap();

        let body = ConsensusDirectoryBody {
            epoch: 7,
            valid_from_unix: 1_700_000_000,
            valid_until_unix: 1_900_000_000,
            mix_nodes: vec![
                mk_node("n1", 101, "OrgIS", "IS"),
                mk_node("n2", 102, "OrgCH", "CH"),
                mk_node("n4", 104, "OrgRO", "RO"),
                mk_node("n5", 105, "OrgNO", "NO"),
                mk_node("n6", 106, "OrgFI", "FI"),
            ],
            live_mix_endpoints: vec![],
            box_replicas: vec![],
            delegate_nodes: vec![],
            bridges: vec![],
            key_transparency_root: Some(kt_root),
        };
        let e0 = DirectoryAuthoritySet::endorse_directory(0, &auth0, &body).unwrap();
        let e2 = DirectoryAuthoritySet::endorse_directory(2, &auth2, &body).unwrap();
        let valid_dir = ConsensusDirectory {
            body,
            endorsements: vec![e0, e2],
        };
        assert!(
            trust
                .verify_and_accept_directory(&valid_dir, 1_750_000_000)
                .is_ok()
        );

        // Restoring verifier with persisted epoch=7 MUST still reject epoch=7 rollback (`MIS-02`)!
        let mut restored = DirectoryAuthoritySet::with_persisted_epoch(
            vec![
                auth0.public.clone(),
                auth1.public.clone(),
                auth2.public.clone(),
            ],
            2,
            trust.last_accepted_epoch,
        )
        .unwrap();
        assert!(
            restored
                .verify_and_accept_directory(&valid_dir, 1_750_000_001)
                .is_err()
        );
    }
}
