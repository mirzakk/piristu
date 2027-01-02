//! Phases 4.2, 4.3 & 5 Core Protocol Extensions for `ShadowMessengerService` (`#![forbid(unsafe_code)]`):
//! - `Y3` Zero-OOM 64 KiB Streaming `.shdw` File-Path Export/Import + Authenticated Ratchet Auto-Resync
//! - `Y2` Real Signal Sesame Multi-Device Sync (History + `SignedDeviceList` + Sibling Fan-Out)
//! - `D1a` Over-the-Network Multi-Member Group DC-Net (3..=16 members via MLS Leaf X25519 Pairwise Seeds)
//! - `D1b` Real E2E Background Category-5 Classic McEliece 6688128f Ratchet Upgrade
//! - `D2` Multi-Admin Group Join Admission (`AdminDelegationCert` preserving strict `MLS-02` pinning)

use super::*;
use shadow_crypto::code_kem::ClassicMcElieceKeypair;
use shadow_crypto::pqxdh::{DEFAULT_PREKEY_TTL_SECS, SignedPrekeyBundle, verify_prekey_bundle_at};
use shadow_dcnet::{
    DcNetMember, DcNetReservation, DcNetSubmission, RoundBlameReveal, aggregate_dcnet_round,
    identify_disruptors_privacy_preserving, resolve_reservations,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};

const GROUP_DCNET_SLOT_BYTES: usize = 512;
const MCELIECE_CHUNK_BYTES: usize = 65_536;
const MAX_MCELIECE_PK_BYTES: usize = 1_100_000;
const MAX_RECENT_SYNC_MSGS_PER_CONV: usize = 200;

/// Status snapshot for an over-the-network multi-member Group DC-Net round (`D1a`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupDcNetRoundStatus {
    pub group_id: GroupId,
    pub round_id: u64,
    pub expected_members: usize,
    pub reservations_received: usize,
    pub submissions_received: usize,
    pub completed: bool,
    pub recovered_message: Option<String>,
    pub disruptors_detected: Vec<u8>,
}

/// Live state of an over-the-network multi-member Group DC-Net round (`D1a`, persisted encrypted in `meta:v2:runtime`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct GroupDcNetRoundState {
    pub expected_members: usize,
    pub slot_bytes: usize,
    pub member_vks: BTreeMap<u8, DualVerifyingKey>,
    pub reservations: BTreeMap<u8, DcNetReservation>,
    pub submissions: BTreeMap<u8, DcNetSubmission>,
    pub blame_reveals: BTreeMap<u8, RoundBlameReveal>,
    pub own_blame_reveal: Option<RoundBlameReveal>,
    pub finalized: bool,
    pub recovered_message: Option<String>,
    pub disruptors_detected: Vec<u8>,
}

/// Live in-RAM state of an active background Category-5 Classic McEliece 6688128f E2E ratchet upgrade (`D1b`).
pub(super) struct McElieceUpgradeSession {
    pub upgrade_id: u64,
    pub own_keypair: Option<ClassicMcElieceKeypair>,
    pub peer_pk_total_chunks: u16,
    pub peer_pk_chunks: BTreeMap<u16, Vec<u8>>,
    pub pending_ss: Option<SecretBytes<32>>,
    pub verified: bool,
}

impl core::fmt::Debug for McElieceUpgradeSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("McElieceUpgradeSession")
            .field("upgrade_id", &self.upgrade_id)
            .field("chunks_received", &self.peer_pk_chunks.len())
            .field("verified", &self.verified)
            .finish()
    }
}

/// Status returned by `initiate_contact_mceliece_upgrade` (`D1b`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McElieceUpgradeStatus {
    pub contact_id: ContactId,
    pub upgrade_id: u64,
    pub chunks_sent: u16,
    pub verified: bool,
}

/// Out-of-band authenticated `SessionResync` mailbox frame (`Y3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
enum ResyncMailboxEnvelope {
    Offer {
        resync_nonce: [u8; 16],
        sender_vk: [u8; 32],
        fresh_prekey_bundle: SignedPrekeyBundle,
        signature: Vec<u8>,
    },
    Accept {
        resync_nonce: [u8; 16],
        sender_vk: [u8; 32],
        init_msg: PqxdhInitMessage,
        signature: Vec<u8>,
    },
}

/// Out-of-band Signal Sesame handshake deposited by a contact into a companion device's rendezvous mailbox (`Y2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SiblingHandshakeEnvelope {
    peer_primary_vk: [u8; 32],
    peer_display_name: String,
    init_msg: PqxdhInitMessage,
}

pub(super) fn resync_mailbox_and_key(
    sender_vk: &[u8; 32],
    receiver_vk: &[u8; 32],
) -> (BlindedEpochId, SecretBytes<32>) {
    let ep = dual_prf_combine_parts("SHADOW-SESSION-RESYNC-MBOX-v1", &[sender_vk, receiver_vk]);
    let key = dual_prf_combine_parts(
        "SHADOW-SESSION-RESYNC-OUTER-KEY-v1",
        &[sender_vk, receiver_vk, ep.as_bytes()],
    );
    (BlindedEpochId(*ep.as_bytes()), key)
}

fn resync_offer_sig_msg(
    resync_nonce: &[u8; 16],
    sender_vk: &[u8; 32],
    receiver_vk: &[u8; 32],
    bundle: &SignedPrekeyBundle,
) -> Result<Vec<u8>, ShadowError> {
    let b = postcard::to_allocvec(bundle).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let mut m = Vec::with_capacity(64 + b.len());
    m.extend_from_slice(b"SHADOW-SESSION-RESYNC-OFFER-v1");
    m.extend_from_slice(resync_nonce);
    m.extend_from_slice(sender_vk);
    m.extend_from_slice(receiver_vk);
    m.extend_from_slice(&b);
    Ok(m)
}

fn resync_accept_sig_msg(
    resync_nonce: &[u8; 16],
    sender_vk: &[u8; 32],
    receiver_vk: &[u8; 32],
    init_msg: &PqxdhInitMessage,
) -> Result<Vec<u8>, ShadowError> {
    let b =
        postcard::to_allocvec(init_msg).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let mut m = Vec::with_capacity(64 + b.len());
    m.extend_from_slice(b"SHADOW-SESSION-RESYNC-ACCEPT-v1");
    m.extend_from_slice(resync_nonce);
    m.extend_from_slice(sender_vk);
    m.extend_from_slice(receiver_vk);
    m.extend_from_slice(&b);
    Ok(m)
}

fn signed_device_list_transcript(
    list_seq: u64,
    primary_vk: &[u8; 32],
    devices: &[SignedDeviceEntry],
) -> Result<Vec<u8>, ShadowError> {
    let body =
        postcard::to_allocvec(devices).map_err(|e| ShadowError::Serialization(e.to_string()))?;
    let mut msg = Vec::with_capacity(64 + body.len());
    msg.extend_from_slice(b"SHADOW-SIGNED-DEVICE-LIST-v1");
    msg.extend_from_slice(&list_seq.to_be_bytes());
    msg.extend_from_slice(primary_vk);
    msg.extend_from_slice(&body);
    Ok(msg)
}

fn admin_delegation_sig_msg(
    group_id: &GroupId,
    creator_vk: &[u8; 32],
    delegated_admin_vk: &[u8; 32],
    expires_at_unix: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(b"SHADOW-ADMIN-DELEGATION-CERT-v1");
    msg.extend_from_slice(&group_id.0);
    msg.extend_from_slice(creator_vk);
    msg.extend_from_slice(delegated_admin_vk);
    msg.extend_from_slice(&expires_at_unix.to_be_bytes());
    msg
}

pub(super) fn verify_admin_delegation_cert(
    cert: &AdminDelegationCert,
    expected_group_id: &GroupId,
    expected_creator_vk: &[u8; 32],
    now: u64,
) -> Result<(), ShadowError> {
    if cert.group_id != *expected_group_id {
        return Err(ShadowError::Crypto("admin delegation cert group mismatch"));
    }
    if cert.creator_vk != *expected_creator_vk {
        return Err(ShadowError::Crypto(
            "admin delegation cert creator mismatch",
        ));
    }
    if now > cert.expires_at_unix {
        return Err(ShadowError::Crypto("admin delegation cert expired"));
    }
    let msg = admin_delegation_sig_msg(
        &cert.group_id,
        &cert.creator_vk,
        &cert.delegated_admin_vk,
        cert.expires_at_unix,
    );
    ConversationIdentityKeypair::verify(&cert.creator_vk, &msg, &cert.signature)
}

fn sibling_handshake_outer_key(
    sibling_vk: &[u8; 32],
    rendezvous_epoch: &BlindedEpochId,
) -> SecretBytes<32> {
    dual_prf_combine_parts(
        "SHADOW-SIBLING-HANDSHAKE-OUTER-v1",
        &[sibling_vk, &rendezvous_epoch.0],
    )
}

impl ShadowMessengerService {
    // =========================================================================
    // PHASE 4.2a (`Y3`): ZERO-OOM 64 KiB STREAMING `.shdw` BACKUP / RESTORE
    // =========================================================================

    /// Zero-OOM 64 KiB streaming `.shdw` v4 export directly to disk (`< 2 MB` RAM!).
    pub fn export_airgapped_backup_to_path(
        &self,
        path: &Path,
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<u64, ShadowError> {
        let file = File::create(path)
            .map_err(|e| ShadowError::Storage(format!("create streaming backup file: {e}")))?;
        let mut writer = BufWriter::with_capacity(65_536, file);
        self.vault
            .export_airgapped_backup_to_writer(&mut writer, passphrase, kdf)?;
        writer
            .flush()
            .map_err(|e| ShadowError::Storage(format!("flush streaming backup file: {e}")))?;
        let file = writer
            .into_inner()
            .map_err(|e| ShadowError::Storage(format!("finalize streaming backup writer: {e}")))?;
        let _ = file.sync_all();
        let bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(bytes)
    }

    /// Zero-OOM 64 KiB streaming `.shdw` v4 restore directly from disk (`< 2 MB` RAM!)
    /// + automatically schedules authenticated `SessionResyncOffer` for restored contacts!
    pub fn import_airgapped_backup_from_path(
        &mut self,
        path: &Path,
        passphrase: &[u8],
        kdf: VaultKdfParams,
    ) -> Result<usize, ShadowError> {
        let file = File::open(path)
            .map_err(|e| ShadowError::Storage(format!("open streaming backup file: {e}")))?;
        let mut reader = BufReader::with_capacity(65_536, file);
        let blobs = self
            .vault
            .import_airgapped_backup_from_reader(&mut reader, passphrase, kdf)?;
        // Automatically queue authenticated SessionResyncOffers for restored contacts if online!
        let restored_contacts: Vec<ContactId> =
            self.vault.store.contact_sessions.keys().copied().collect();
        for cid in restored_contacts {
            let _ = self.request_session_resync(cid);
        }
        Ok(blobs)
    }

    // =========================================================================
    // PHASE 4.2b (`Y3`): AUTHENTICATED RATCHET AUTO-RESYNC (`Offer` / `Accept`)
    // =========================================================================

    /// Initiate an authenticated Quad-Hybrid PQXDH ratchet resync with an existing contact
    /// WITHOUT losing any chat history, media, reactions, or `VerificationLevel`!
    pub fn request_session_resync(
        &mut self,
        contact_id: ContactId,
    ) -> Result<[u8; 16], ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let peer_vk = self
            .vault
            .store
            .contacts
            .get(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact".into()))?
            .identity_verifying_key;
        let my_id_exp = self
            .vault
            .store
            .contact_sessions
            .get(&contact_id)
            .and_then(|b| b.self_contact_identity.clone())
            .ok_or(ShadowError::Crypto(
                "contact session lacks pinned self identity for resync",
            ))?;
        let my_id = ConversationIdentityKeypair::try_from_vault_export(&my_id_exp)?;
        let now = now_unix();
        let fresh_resp = ResponderPrekeyState::generate_for_identity(
            my_id.clone(),
            true,
            now.saturating_add(DEFAULT_PREKEY_TTL_SECS),
            true,
        )?;
        let resync_nonce = hybrid_random_array::<16>()?;
        let sig_msg = resync_offer_sig_msg(
            &resync_nonce,
            &my_id.verifying_key,
            &peer_vk,
            &fresh_resp.bundle,
        )?;
        let signature = my_id.sign(&sig_msg).to_vec();

        // Persist pending resync responder state (survives screen lock / restart!)
        self.vault
            .store
            .runtime
            .pending_session_resyncs
            .retain(|p| p.contact_id != contact_id);
        self.vault
            .store
            .runtime
            .pending_session_resyncs
            .push(PendingSessionResyncOffer {
                contact_id,
                resync_nonce,
                responder_state: fresh_resp.export_for_vault(),
                created_at_unix: now,
            });
        if let Some(bundle) = self.vault.store.contact_sessions.get_mut(&contact_id) {
            bundle.consecutive_decrypt_failures = 0;
        }
        self.vault.commit()?;

        // 1. Always deposit onto out-of-band deterministic resync rendezvous mailbox (works even when
        //    both BACAP epochs and TripleRatchets are completely desynced after a backup restore!)
        let (resync_mbox, resync_key) = resync_mailbox_and_key(&my_id.verifying_key, &peer_vk);
        let oob = ResyncMailboxEnvelope::Offer {
            resync_nonce,
            sender_vk: my_id.verifying_key,
            fresh_prekey_bundle: fresh_resp.bundle.clone(),
            signature: signature.clone(),
        };
        let oob_bytes =
            postcard::to_allocvec(&oob).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let oob_cells = seal_into_uniform_4096_cells(
            &resync_key,
            &resync_mbox,
            EnvelopeKind::DirectMessage,
            &oob_bytes,
        )?;
        let _ = self.emit_one_shot_cells_through_mixnet_with_cover(resync_mbox, oob_cells);

        // 2. Also attempt in-band delivery if current ratchet is still functional
        let _ = self.send_dm_wire_payload(
            contact_id,
            DirectWirePayload::SessionResyncOffer {
                resync_nonce,
                sender_vk: my_id.verifying_key,
                fresh_prekey_bundle: fresh_resp.bundle.clone(),
                signature,
            },
        );
        Ok(resync_nonce)
    }

    pub(super) fn poll_session_resync_mailboxes(&mut self, events: &mut usize) {
        let targets: Vec<(ContactId, [u8; 32], [u8; 32])> = self
            .vault
            .store
            .contact_sessions
            .iter()
            .filter_map(|(&cid, bundle)| {
                let my_vk = bundle.self_contact_identity.as_ref()?.verifying_key;
                let contact = self.vault.store.contacts.get(&cid)?;
                if contact.blocked {
                    return None;
                }
                Some((cid, my_vk, contact.identity_verifying_key))
            })
            .collect();

        for (cid, my_vk, peer_vk) in targets {
            let (rx_mbox, rx_key) = resync_mailbox_and_key(&peer_vk, &my_vk);
            let mut iters = 0usize;
            while iters < MAX_FETCH_CELLS_PER_SLOT {
                let Some(env) = self.fabric.fetch_once(&rx_mbox) else {
                    break;
                };
                iters += 1;
                if let Ok(Some((EnvelopeKind::DirectMessage, raw))) = self
                    .reassembler_for(rx_mbox.0)
                    .ingest_sealed_envelope(&rx_key, &rx_mbox, &env)
                {
                    if let Ok(msg) = postcard::from_bytes::<ResyncMailboxEnvelope>(&raw) {
                        match msg {
                            ResyncMailboxEnvelope::Offer {
                                resync_nonce,
                                sender_vk,
                                fresh_prekey_bundle,
                                signature,
                            } => {
                                if self
                                    .handle_session_resync_offer(
                                        cid,
                                        resync_nonce,
                                        sender_vk,
                                        fresh_prekey_bundle,
                                        &signature,
                                    )
                                    .is_ok()
                                {
                                    *events += 1;
                                }
                            }
                            ResyncMailboxEnvelope::Accept {
                                resync_nonce,
                                sender_vk,
                                init_msg,
                                signature,
                            } => {
                                if self
                                    .handle_session_resync_accept(
                                        cid,
                                        resync_nonce,
                                        sender_vk,
                                        init_msg,
                                        &signature,
                                    )
                                    .is_ok()
                                {
                                    *events += 1;
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    pub(super) fn handle_session_resync_offer(
        &mut self,
        contact_id: ContactId,
        resync_nonce: [u8; 16],
        sender_vk: [u8; 32],
        fresh_prekey_bundle: SignedPrekeyBundle,
        signature: &[u8],
    ) -> Result<(), ShadowError> {
        if self
            .vault
            .store
            .runtime
            .seen_resync_nonces
            .contains(&resync_nonce)
        {
            return Ok(());
        }
        let peer_vk = self
            .vault
            .store
            .contacts
            .get(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact".into()))?
            .identity_verifying_key;
        if sender_vk != peer_vk || fresh_prekey_bundle.identity_verifying_key != peer_vk {
            return Err(ShadowError::Crypto(
                "SessionResyncOffer identity mismatch with pinned contact key",
            ));
        }
        let my_id_exp = self
            .vault
            .store
            .contact_sessions
            .get(&contact_id)
            .and_then(|b| b.self_contact_identity.clone())
            .ok_or(ShadowError::Crypto("missing pinned self contact identity"))?;
        let my_id = ConversationIdentityKeypair::try_from_vault_export(&my_id_exp)?;

        let sig_msg = resync_offer_sig_msg(
            &resync_nonce,
            &sender_vk,
            &my_id.verifying_key,
            &fresh_prekey_bundle,
        )?;
        ConversationIdentityKeypair::verify(&peer_vk, &sig_msg, signature)?;
        verify_prekey_bundle_at(&fresh_prekey_bundle, now_unix())?;

        // Establish brand-new Quad-Hybrid PQXDH session + fresh epoch-0 BACAP mailboxes!
        let (init_msg, secrets) = initiate_pqxdh(&my_id, &fresh_prekey_bundle)?;
        let new_ratchet = TripleRatchetState::init_initiator_from_pqxdh(
            &secrets,
            fresh_prekey_bundle.signed_prekey_hybrid.x25519,
            &my_id.verifying_key,
            &peer_vk,
        )?;
        let accept_sig_msg =
            resync_accept_sig_msg(&resync_nonce, &my_id.verifying_key, &peer_vk, &init_msg)?;
        let accept_sig = my_id.sign(&accept_sig_msg).to_vec();

        // Send `SessionResyncAccept` over out-of-band deterministic resync mailbox
        let (tx_mbox, tx_key) = resync_mailbox_and_key(&my_id.verifying_key, &peer_vk);
        let oob = ResyncMailboxEnvelope::Accept {
            resync_nonce,
            sender_vk: my_id.verifying_key,
            init_msg,
            signature: accept_sig,
        };
        let oob_bytes =
            postcard::to_allocvec(&oob).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let oob_cells = seal_into_uniform_4096_cells(
            &tx_key,
            &tx_mbox,
            EnvelopeKind::DirectMessage,
            &oob_bytes,
        )?;
        self.emit_one_shot_cells_through_mixnet_with_cover(tx_mbox, oob_cells)?;

        // Swap ONLY the cryptographic session — 100% of chat history & VerificationLevel stay intact!
        let new_bundle = ContactSessionBundle {
            ratchet: new_ratchet.snapshot(),
            tx_mailbox_secret: *secrets.mailbox_seed_a_to_b.as_bytes(),
            tx_mailbox_epoch: 0,
            rx_mailbox_secret: *secrets.mailbox_seed_b_to_a.as_bytes(),
            rx_mailbox_epoch: 0,
            rx_consumed_epochs: BTreeSet::new(),
            unacked_outbound: Vec::new(),
            transcript_hash: secrets.transcript_hash,
            otp_pool: None,
            tx_otp_pool: None,
            rx_otp_pool: None,
            self_contact_identity: Some(my_id_exp),
            consecutive_decrypt_failures: 0,
            quad_hybrid_mceliece_verified: false,
        };
        self.vault
            .store
            .contact_sessions
            .insert(contact_id, new_bundle);
        if self.vault.store.runtime.seen_resync_nonces.len() >= 128 {
            self.vault.store.runtime.seen_resync_nonces.remove(0);
        }
        self.vault
            .store
            .runtime
            .seen_resync_nonces
            .push(resync_nonce);
        self.vault.commit()?;
        Ok(())
    }

    pub(super) fn handle_session_resync_accept(
        &mut self,
        contact_id: ContactId,
        resync_nonce: [u8; 16],
        sender_vk: [u8; 32],
        init_msg: PqxdhInitMessage,
        signature: &[u8],
    ) -> Result<(), ShadowError> {
        let peer_vk = self
            .vault
            .store
            .contacts
            .get(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact".into()))?
            .identity_verifying_key;
        if sender_vk != peer_vk || init_msg.initiator_verifying_key != peer_vk {
            return Err(ShadowError::Crypto(
                "SessionResyncAccept signer mismatch with pinned contact key",
            ));
        }
        let Some(pos) = self
            .vault
            .store
            .runtime
            .pending_session_resyncs
            .iter()
            .position(|p| p.contact_id == contact_id && p.resync_nonce == resync_nonce)
        else {
            return Ok(());
        };
        let pending = self.vault.store.runtime.pending_session_resyncs[pos].clone();
        let mut resp_state = ResponderPrekeyState::from_vault_export(&pending.responder_state);
        let sig_msg = resync_accept_sig_msg(
            &resync_nonce,
            &sender_vk,
            &resp_state.identity.verifying_key,
            &init_msg,
        )?;
        ConversationIdentityKeypair::verify(&peer_vk, &sig_msg, signature)?;

        let secrets = respond_pqxdh(&mut resp_state, &init_msg)?;
        let spk_exp = resp_state.signed_prekey.export_for_vault();
        let new_ratchet = TripleRatchetState::init_responder_from_pqxdh(
            &secrets,
            spk_exp.x25519_secret,
            spk_exp.public.x25519,
            &resp_state.bundle.identity_verifying_key,
            &init_msg.initiator_verifying_key,
        );
        let new_bundle = ContactSessionBundle {
            ratchet: new_ratchet.snapshot(),
            tx_mailbox_secret: *secrets.mailbox_seed_b_to_a.as_bytes(),
            tx_mailbox_epoch: 0,
            rx_mailbox_secret: *secrets.mailbox_seed_a_to_b.as_bytes(),
            rx_mailbox_epoch: 0,
            rx_consumed_epochs: BTreeSet::new(),
            unacked_outbound: Vec::new(),
            transcript_hash: secrets.transcript_hash,
            otp_pool: None,
            tx_otp_pool: None,
            rx_otp_pool: None,
            self_contact_identity: Some(resp_state.identity.export_for_vault()),
            consecutive_decrypt_failures: 0,
            quad_hybrid_mceliece_verified: false,
        };
        self.vault.store.runtime.pending_session_resyncs.remove(pos);
        self.vault
            .store
            .contact_sessions
            .insert(contact_id, new_bundle);
        self.vault.commit()?;
        Ok(())
    }

    // =========================================================================
    // PHASE 4.3 (`Y2`): REAL SIGNAL SESAME MULTI-DEVICE SYNC + SIBLING FAN-OUT
    // =========================================================================

    /// Called on Companion Device B: generates an independent `device_sub_identity` + rendezvous
    /// mailbox so contacts establish independent per-device sessions with Device B (zero ratchet collision!).
    pub fn prepare_companion_device_registration(
        &mut self,
        device_name: String,
    ) -> Result<SignedDeviceEntry, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let device_id = match self.vault.store.runtime.own_device_id {
            Some(id) => id,
            None => {
                let id = hybrid_random_array::<16>()?;
                self.vault.store.runtime.own_device_id = Some(id);
                id
            }
        };
        let now = now_unix();
        let resp = ResponderPrekeyState::generate_with_expiry(
            true,
            now.saturating_add(DEFAULT_PREKEY_TTL_SECS * 4),
            true,
        )?;
        let rendezvous_epoch_id = BlindedEpochId(hybrid_random_array::<32>()?);
        let entry = SignedDeviceEntry {
            device_id,
            device_name,
            rendezvous_epoch_id,
            prekey_bundle: resp.bundle.clone(),
        };
        self.vault.store.runtime.own_sibling_rendezvous_epoch_id = Some(rendezvous_epoch_id);
        self.vault.store.runtime.own_sibling_responder_state = Some(resp.export_for_vault());
        self.vault.commit()?;
        Ok(entry)
    }

    /// Called on Primary Device A: registers Companion Device B's `SignedDeviceEntry`, signs an
    /// authenticated `SignedDeviceList` for EVERY contact using each contact's pinned primary identity,
    /// and transmits `DirectWirePayload::PeerDeviceListUpdate` so contacts fan-out to Device B!
    pub fn register_and_broadcast_companion_device(
        &mut self,
        entry: SignedDeviceEntry,
    ) -> Result<usize, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        verify_prekey_bundle_at(&entry.prekey_bundle, now_unix())?;
        self.vault
            .store
            .runtime
            .registered_sibling_entries
            .retain(|d| d.device_id != entry.device_id);
        self.vault
            .store
            .runtime
            .registered_sibling_entries
            .push(entry);
        self.vault.store.runtime.device_list_seq =
            self.vault.store.runtime.device_list_seq.saturating_add(1);
        let list_seq = self.vault.store.runtime.device_list_seq;
        let devices = self.vault.store.runtime.registered_sibling_entries.clone();
        self.vault.commit()?;

        let contact_ids: Vec<ContactId> =
            self.vault.store.contact_sessions.keys().copied().collect();
        let mut notified = 0usize;
        for cid in contact_ids {
            let Some(my_id_exp) = self
                .vault
                .store
                .contact_sessions
                .get(&cid)
                .and_then(|b| b.self_contact_identity.clone())
            else {
                continue;
            };
            let Ok(my_id) = ConversationIdentityKeypair::try_from_vault_export(&my_id_exp) else {
                continue;
            };
            let Ok(transcript) =
                signed_device_list_transcript(list_seq, &my_id.verifying_key, &devices)
            else {
                continue;
            };
            let signed_list = SignedDeviceList {
                list_seq,
                primary_vk: my_id.verifying_key,
                devices: devices.clone(),
                signature: my_id.sign(&transcript).to_vec(),
            };
            if self
                .send_dm_wire_payload(cid, DirectWirePayload::PeerDeviceListUpdate(signed_list))
                .is_ok()
            {
                notified += 1;
            }
        }
        Ok(notified)
    }

    pub(super) fn collect_recent_messages_for_sync(
        &self,
    ) -> Vec<(ConversationId, Vec<ChatMessage>)> {
        let mut out = Vec::new();
        for (&conv_id, list) in &self.vault.store.messages_by_conv {
            let start = list.len().saturating_sub(MAX_RECENT_SYNC_MSGS_PER_CONV);
            out.push((conv_id, list[start..].to_vec()));
        }
        out
    }

    pub(super) fn handle_peer_device_list_update(
        &mut self,
        contact_id: ContactId,
        signed_list: SignedDeviceList,
    ) -> Result<(), ShadowError> {
        let contact_vk = self
            .vault
            .store
            .contacts
            .get(&contact_id)
            .ok_or_else(|| ShadowError::NotFound("contact".into()))?
            .identity_verifying_key;
        if signed_list.primary_vk != contact_vk {
            return Err(ShadowError::Crypto(
                "PeerDeviceListUpdate primary_vk does not match pinned contact key",
            ));
        }
        let prev_seq = self
            .vault
            .store
            .runtime
            .peer_device_lists
            .get(&contact_id)
            .map(|l| l.list_seq)
            .unwrap_or(0);
        if signed_list.list_seq <= prev_seq {
            return Ok(());
        }
        let transcript = signed_device_list_transcript(
            signed_list.list_seq,
            &signed_list.primary_vk,
            &signed_list.devices,
        )?;
        ConversationIdentityKeypair::verify(&contact_vk, &transcript, &signed_list.signature)?;

        let my_id_exp = self
            .vault
            .store
            .contact_sessions
            .get(&contact_id)
            .and_then(|b| b.self_contact_identity.clone())
            .ok_or(ShadowError::Crypto("missing pinned self contact identity"))?;
        let my_id = ConversationIdentityKeypair::try_from_vault_export(&my_id_exp)?;
        let now = now_unix();

        // Remove revoked sibling sessions
        let active_ids: HashSet<[u8; 16]> =
            signed_list.devices.iter().map(|d| d.device_id).collect();
        self.vault
            .store
            .runtime
            .peer_sibling_sessions
            .retain(|(c, dev_id), _| *c != contact_id || active_ids.contains(dev_id));

        // Establish independent PQXDH + TripleRatchet session with each new sibling device!
        for entry in &signed_list.devices {
            if self
                .vault
                .store
                .runtime
                .peer_sibling_sessions
                .contains_key(&(contact_id, entry.device_id))
            {
                continue;
            }
            if verify_prekey_bundle_at(&entry.prekey_bundle, now).is_err() {
                continue;
            }
            let (init_msg, secrets) = initiate_pqxdh(&my_id, &entry.prekey_bundle)?;
            let ratchet = TripleRatchetState::init_initiator_from_pqxdh(
                &secrets,
                entry.prekey_bundle.signed_prekey_hybrid.x25519,
                &my_id.verifying_key,
                &entry.prekey_bundle.identity_verifying_key,
            )?;
            let hs = SiblingHandshakeEnvelope {
                peer_primary_vk: my_id.verifying_key,
                peer_display_name: self.vault.store.settings.self_display_name.clone(),
                init_msg,
            };
            let raw = postcard::to_allocvec(&hs)
                .map_err(|e| ShadowError::Serialization(e.to_string()))?;
            let outer_key = sibling_handshake_outer_key(
                &entry.prekey_bundle.identity_verifying_key,
                &entry.rendezvous_epoch_id,
            );
            let cells = seal_into_uniform_4096_cells(
                &outer_key,
                &entry.rendezvous_epoch_id,
                EnvelopeKind::ContactHandshake,
                &raw,
            )?;
            let _ = self
                .emit_one_shot_cells_through_mixnet_with_cover(entry.rendezvous_epoch_id, cells);
            self.vault.store.runtime.peer_sibling_sessions.insert(
                (contact_id, entry.device_id),
                SiblingDeviceSession {
                    ratchet: ratchet.snapshot(),
                    tx_mailbox_secret: *secrets.mailbox_seed_a_to_b.as_bytes(),
                    tx_mailbox_epoch: 0,
                    rx_mailbox_secret: *secrets.mailbox_seed_b_to_a.as_bytes(),
                    rx_mailbox_epoch: 0,
                    rx_consumed_epochs: BTreeSet::new(),
                    transcript_hash: secrets.transcript_hash,
                },
            );
        }

        self.vault
            .store
            .runtime
            .peer_device_lists
            .insert(contact_id, signed_list);
        self.vault.commit()?;
        Ok(())
    }

    /// Fan-out encrypted DM payloads to all verified companion sibling devices of `contact_id` (`Y2`).
    pub(super) fn fanout_dm_to_peer_siblings(
        &mut self,
        contact_id: ContactId,
        payload: &DirectWirePayload,
    ) {
        // Only fan-out user chat payloads (never double-send resync/device-list control loops!)
        if !matches!(payload, DirectWirePayload::Chat { .. }) {
            return;
        }
        let sibling_keys: Vec<(ContactId, [u8; 16])> = self
            .vault
            .store
            .runtime
            .peer_sibling_sessions
            .keys()
            .copied()
            .filter(|(c, _)| *c == contact_id)
            .collect();
        if sibling_keys.is_empty() {
            return;
        }
        let Ok(inner_plain) = postcard::to_allocvec(payload) else {
            return;
        };
        let mut dirty = false;
        for key in sibling_keys {
            let sealed_step = {
                let Some(sess) = self.vault.store.runtime.peer_sibling_sessions.get_mut(&key)
                else {
                    continue;
                };
                let mut cap = MailboxCapability::from_epoch_state(
                    sess.tx_mailbox_secret,
                    sess.tx_mailbox_epoch,
                );
                let ticket = cap.current_ticket();
                cap.advance_epoch();
                sess.tx_mailbox_secret = cap.export_secret();
                sess.tx_mailbox_epoch = cap.current_epoch();

                let mut ratchet = TripleRatchetState::from_snapshot(sess.ratchet.clone());
                match ratchet.encrypt_message(&inner_plain, &sess.transcript_hash) {
                    Ok(pkt) => {
                        sess.ratchet = ratchet.snapshot();
                        dirty = true;
                        Some((
                            ticket.epoch_id,
                            SecretBytes::from_array(ticket.outer_cell_key),
                            pkt,
                        ))
                    }
                    Err(_) => None,
                }
            };
            if let Some((ep, outer_key, pkt)) = sealed_step
                && let Ok(pkt_bytes) = postcard::to_allocvec(&pkt)
                && let Ok(cells) = seal_into_uniform_4096_cells(
                    &outer_key,
                    &ep,
                    EnvelopeKind::DirectMessage,
                    &pkt_bytes,
                )
            {
                for env in cells {
                    let _ = self.emit_through_mixnet_with_cover(ep, env);
                }
            }
        }
        if dirty {
            let _ = self.vault.commit();
        }
    }

    /// Poll companion-device handshake inbox (on Device B) AND sibling-device DM inboxes (on contacts like Bob!).
    pub(super) fn poll_sibling_device_inboxes(&mut self, events: &mut usize) {
        // 1. On Companion Device B: accept incoming `SiblingHandshakeEnvelope`s from peers!
        if let (Some(mbox), Some(resp_exp)) = (
            self.vault.store.runtime.own_sibling_rendezvous_epoch_id,
            self.vault.store.runtime.own_sibling_responder_state.clone(),
        ) {
            let mut resp_state = ResponderPrekeyState::from_vault_export(&resp_exp);
            let outer_key =
                sibling_handshake_outer_key(&resp_state.bundle.identity_verifying_key, &mbox);
            let mut accepted_any = false;
            let mut iters = 0usize;
            while iters < MAX_FETCH_CELLS_PER_SLOT {
                let Some(env) = self.fabric.fetch_once(&mbox) else {
                    break;
                };
                iters += 1;
                if let Ok(Some((EnvelopeKind::ContactHandshake, raw))) = self
                    .reassembler_for(mbox.0)
                    .ingest_sealed_envelope(&outer_key, &mbox, &env)
                    && let Ok(hs) = postcard::from_bytes::<SiblingHandshakeEnvelope>(&raw)
                    && let Ok(secrets) = respond_pqxdh(&mut resp_state, &hs.init_msg)
                {
                    let spk_exp = resp_state.signed_prekey.export_for_vault();
                    let ratchet = TripleRatchetState::init_responder_from_pqxdh(
                        &secrets,
                        spk_exp.x25519_secret,
                        spk_exp.public.x25519,
                        &resp_state.bundle.identity_verifying_key,
                        &hs.init_msg.initiator_verifying_key,
                    );
                    // Match synced ContactRecord by peer's pinned `identity_verifying_key`!
                    if let Some(cid) = self
                        .vault
                        .store
                        .contacts
                        .values()
                        .find(|c| c.identity_verifying_key == hs.peer_primary_vk)
                        .map(|c| c.id)
                    {
                        let bundle = ContactSessionBundle {
                            ratchet: ratchet.snapshot(),
                            tx_mailbox_secret: *secrets.mailbox_seed_b_to_a.as_bytes(),
                            tx_mailbox_epoch: 0,
                            rx_mailbox_secret: *secrets.mailbox_seed_a_to_b.as_bytes(),
                            rx_mailbox_epoch: 0,
                            rx_consumed_epochs: BTreeSet::new(),
                            unacked_outbound: Vec::new(),
                            transcript_hash: secrets.transcript_hash,
                            otp_pool: None,
                            tx_otp_pool: None,
                            rx_otp_pool: None,
                            self_contact_identity: Some(resp_state.identity.export_for_vault()),
                            consecutive_decrypt_failures: 0,
                            quad_hybrid_mceliece_verified: false,
                        };
                        self.vault.store.contact_sessions.insert(cid, bundle);
                        accepted_any = true;
                        *events += 1;
                    }
                }
            }
            if accepted_any {
                self.vault.store.runtime.own_sibling_responder_state =
                    Some(resp_state.export_for_vault());
                let _ = self.vault.commit();
            }
        }

        // 2. On Contacts (e.g. Bob): poll every `peer_sibling_sessions` RX mailbox so messages sent
        //    from Alice's Companion Device B land directly inside Alice's DM conversation!
        let sibling_keys: Vec<(ContactId, [u8; 16])> = self
            .vault
            .store
            .runtime
            .peer_sibling_sessions
            .keys()
            .copied()
            .collect();
        for key in sibling_keys {
            let (cid, dev_id) = key;
            let (tickets, conv_id) = {
                let Some(sess) = self.vault.store.runtime.peer_sibling_sessions.get(&key) else {
                    continue;
                };
                let cap = MailboxCapability::from_epoch_state(
                    sess.rx_mailbox_secret,
                    sess.rx_mailbox_epoch,
                );
                let tickets = cap.sliding_window_tickets(&sess.rx_consumed_epochs, 8);
                let conv = self
                    .vault
                    .store
                    .conversations
                    .values()
                    .find(|c| {
                        matches!(c.kind, ConversationKind::DirectMessage { contact_id } if contact_id == cid)
                    })
                    .map(|c| c.id);
                (tickets, conv)
            };
            let mut ctx_id = cid.0;
            for i in 0..16 {
                ctx_id[i] ^= dev_id[i];
            }
            for (ep_num, ticket) in tickets {
                let outer_key = SecretBytes::from_array(ticket.outer_cell_key);
                let mut iters = 0usize;
                while iters < MAX_FETCH_CELLS_PER_SLOT {
                    let Some(env) = self.fabric.fetch_once(&ticket.epoch_id) else {
                        break;
                    };
                    iters += 1;
                    if let Ok(Some((EnvelopeKind::DirectMessage, raw))) = self
                        .reassembler_for(ctx_id)
                        .ingest_sealed_envelope(&outer_key, &ticket.epoch_id, &env)
                    {
                        if let Ok(pkt) = postcard::from_bytes::<TripleRatchetPacket>(&raw) {
                            let pt_and_transcript = {
                                let Some(sess) =
                                    self.vault.store.runtime.peer_sibling_sessions.get_mut(&key)
                                else {
                                    break;
                                };
                                let mut ratchet =
                                    TripleRatchetState::from_snapshot(sess.ratchet.clone());
                                match ratchet.decrypt_message(&pkt, &sess.transcript_hash) {
                                    Ok(pt) => {
                                        sess.ratchet = ratchet.snapshot();
                                        let mut cap = MailboxCapability::from_epoch_state(
                                            sess.rx_mailbox_secret,
                                            sess.rx_mailbox_epoch,
                                        );
                                        cap.mark_consumed_and_slide(
                                            &mut sess.rx_consumed_epochs,
                                            ep_num,
                                            BACAP_SLIDING_WINDOW,
                                        );
                                        sess.rx_mailbox_secret = cap.export_secret();
                                        sess.rx_mailbox_epoch = cap.current_epoch();
                                        Some((pt, sess.transcript_hash))
                                    }
                                    Err(_) => None,
                                }
                            };
                            if let Some((pt, sib_transcript)) = pt_and_transcript
                                && let Ok(raw_payload) =
                                    postcard::from_bytes::<DirectWirePayload>(&pt)
                            {
                                // Unwrap sibling's OmegaTripleAndOtpEnvelope using the sibling session's own `transcript_hash`!
                                let final_payload = match raw_payload {
                                    DirectWirePayload::OmegaTripleAndOtpEnvelope {
                                        triple_salt,
                                        otp_offset: None,
                                        triple_ciphertext,
                                        deniable_mac: Some(mac_bytes),
                                    } => {
                                        let dake_key = SecretBytes::from_array(ticket.e2e_subkey);
                                        if verify_deniable_mac(
                                            &dake_key,
                                            &sib_transcript,
                                            &triple_ciphertext,
                                            &DeniableMacTag(mac_bytes),
                                        ) {
                                            let triple_key = dual_prf_combine_parts(
                                                "SHADOW-OMEGA-DM-FS-TRIPLE-CASCADE-v3",
                                                &[
                                                    &ticket.e2e_subkey,
                                                    &sib_transcript,
                                                    &triple_salt,
                                                ],
                                            );
                                            triple_cascade_open(
                                                &triple_key,
                                                &triple_salt,
                                                b"SHADOW-OMEGA-DM-AAD-v3",
                                                &triple_ciphertext,
                                            )
                                            .ok()
                                            .and_then(
                                                |inner| {
                                                    postcard::from_bytes::<DirectWirePayload>(
                                                        &inner,
                                                    )
                                                    .ok()
                                                },
                                            )
                                        } else {
                                            None
                                        }
                                    }
                                    other => Some(other),
                                };
                                if let Some(payload) = final_payload
                                    && self
                                        .handle_direct_wire_payload(
                                            cid,
                                            conv_id,
                                            ticket.e2e_subkey,
                                            payload,
                                            0,
                                        )
                                        .is_ok()
                                {
                                    *events += 1;
                                    let _ = self.vault.commit();
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    // =========================================================================
    // PHASE 5.1 (`D1a`): OVER-THE-NETWORK MULTI-MEMBER GROUP DC-NET
    // =========================================================================

    /// Broadcast a `GroupWirePayload` inside the group's current PQ-MLS epoch fanout mailbox.
    pub(super) fn send_group_wire_payload(
        &mut self,
        group_id: GroupId,
        payload: GroupWirePayload,
    ) -> Result<(), ShadowError> {
        let snap = self
            .vault
            .store
            .group_mls_states
            .get(&group_id)
            .ok_or_else(|| ShadowError::NotFound("group mls state".into()))?
            .clone();
        let mut mls = PqMlsGroupState::from_snapshot(snap);
        let actor_id = self.get_group_identity(&group_id)?;
        let mbox_id = mls.current_mailbox_epoch_id();
        let outer_key = group_outer_cell_key(&mls.current_epoch_secret_key(), &mbox_id);
        let raw = postcard::to_allocvec(&payload)
            .map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let ct = mls.seal_group_message(&actor_id, &raw)?;
        let ct_bytes =
            postcard::to_allocvec(&ct).map_err(|e| ShadowError::Serialization(e.to_string()))?;
        let cells = seal_into_uniform_4096_cells(
            &outer_key,
            &mbox_id,
            EnvelopeKind::GroupMlsMessage,
            &ct_bytes,
        )?;
        self.vault
            .store
            .group_mls_states
            .insert(group_id, mls.snapshot());
        self.vault.commit()?;
        for env in cells {
            self.emit_fanout_through_mixnet_with_cover(mbox_id, env)?;
        }
        Ok(())
    }

    /// Participate in (or initiate) a real over-the-network multi-member Group DC-Net round (`3..=16` members).
    /// Pairwise DC-Net pads are derived strictly via X25519 ECDH between MLS leaf keys bound to the current epoch!
    pub fn start_or_participate_group_dcnet_round(
        &mut self,
        group_id: GroupId,
        round_id: u64,
        anonymous_message: Option<String>,
    ) -> Result<GroupDcNetRoundStatus, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        let snap = self
            .vault
            .store
            .group_mls_states
            .get(&group_id)
            .ok_or_else(|| ShadowError::NotFound("group mls state".into()))?
            .clone();
        let mls = PqMlsGroupState::from_snapshot(snap);
        let actor_id = self.get_group_identity(&group_id)?;
        let (my_pos, sorted_leaves, _sorted_vks, pairwise_vec) =
            mls.derive_dcnet_pairwise_seeds(round_id)?;
        let n = sorted_leaves.len();

        let mut member_vks: BTreeMap<u8, DualVerifyingKey> = BTreeMap::new();
        for (idx, leaf) in sorted_leaves.iter().enumerate() {
            let member = mls
                .members()
                .find(|m| m.leaf_index == *leaf)
                .ok_or_else(|| ShadowError::Group("MLS member missing".into()))?;
            let dvk = member.dual_verifying_key.clone().ok_or_else(|| {
                ShadowError::Group("MLS member missing DualVerifyingKey for DC-Net".into())
            })?;
            member_vks.insert(idx as u8, dvk);
        }

        let mut seed_map: BTreeMap<u8, SecretBytes<32>> = BTreeMap::new();
        for (pos, seed) in pairwise_vec {
            seed_map.insert(pos as u8, seed);
        }
        let mut dc_member = DcNetMember::new(
            my_pos as u8,
            GROUP_DCNET_SLOT_BYTES,
            actor_id.dual_signing_keypair().clone(),
            seed_map,
        )?;
        let active: Vec<u8> = (0..n as u8).collect();
        let wants_to_speak = anonymous_message.is_some();
        let (_, reservation) = dc_member.produce_reservation(round_id, &active, wants_to_speak)?;

        let padded_slot: Option<Vec<u8>> = if let Some(msg) = anonymous_message {
            let clean = StylometryAndWatermarkGuard::sanitize_and_audit(&msg).clean_text;
            let bytes = clean.as_bytes();
            if bytes.len() > GROUP_DCNET_SLOT_BYTES - 2 {
                return Err(ShadowError::PayloadTooLarge {
                    max: GROUP_DCNET_SLOT_BYTES - 2,
                    actual: bytes.len(),
                });
            }
            let mut slot = vec![0u8; GROUP_DCNET_SLOT_BYTES];
            slot[0..2].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
            slot[2..2 + bytes.len()].copy_from_slice(bytes);
            Some(slot)
        } else {
            None
        };
        let submission =
            dc_member.produce_round_submission(round_id, &active, padded_slot.as_deref())?;
        let own_blame = dc_member.reveal_round_for_blame(round_id, &active, 1)?;

        // Record own reservation + submission locally and persist in encrypted vault before fanout
        // so screen-off / idle auto-lock mid-round NEVER loses own or peer DC-Net shares!
        {
            let st = self
                .group_dcnet_rounds
                .entry((group_id, round_id))
                .or_default();
            st.expected_members = n;
            st.slot_bytes = GROUP_DCNET_SLOT_BYTES;
            st.member_vks = member_vks;
            st.reservations.insert(my_pos as u8, reservation.clone());
            st.submissions.insert(my_pos as u8, submission.clone());
            st.own_blame_reveal = Some(own_blame);
        }
        self.persist_group_dcnet_round(group_id, round_id);
        self.vault.commit()?;

        // Broadcast BOTH reservation and XOR submission over real PQ-MLS group fanout!
        self.send_group_wire_payload(
            group_id,
            GroupWirePayload::DcNetReservation {
                round_id,
                slot_bytes: GROUP_DCNET_SLOT_BYTES,
                reservation,
            },
        )?;
        self.send_group_wire_payload(
            group_id,
            GroupWirePayload::DcNetSubmission {
                round_id,
                slot_bytes: GROUP_DCNET_SLOT_BYTES,
                submission,
            },
        )?;

        self.try_finalize_group_dcnet_round(group_id, round_id);
        self.group_dcnet_round_status(group_id, round_id)
    }

    pub(super) fn persist_group_dcnet_round(&mut self, group_id: GroupId, round_id: u64) {
        const MAX_PERSISTED_DCNET_ROUNDS_PER_GROUP: usize = 16;
        if let Some(st) = self.group_dcnet_rounds.get(&(group_id, round_id))
            && let Ok(blob) = postcard::to_allocvec(st)
        {
            self.vault
                .store
                .runtime
                .group_dcnet_rounds_blob
                .insert((group_id, round_id), blob);
            let group_keys: Vec<(GroupId, u64)> = self
                .vault
                .store
                .runtime
                .group_dcnet_rounds_blob
                .keys()
                .filter(|(gid, _)| *gid == group_id)
                .copied()
                .collect();
            if group_keys.len() > MAX_PERSISTED_DCNET_ROUNDS_PER_GROUP {
                let excess = group_keys.len() - MAX_PERSISTED_DCNET_ROUNDS_PER_GROUP;
                for old_key in group_keys.into_iter().take(excess) {
                    self.vault
                        .store
                        .runtime
                        .group_dcnet_rounds_blob
                        .remove(&old_key);
                }
            }
        }
    }

    pub fn group_dcnet_round_status(
        &self,
        group_id: GroupId,
        round_id: u64,
    ) -> Result<GroupDcNetRoundStatus, ShadowError> {
        let Some(st) = self.group_dcnet_rounds.get(&(group_id, round_id)) else {
            return Ok(GroupDcNetRoundStatus {
                group_id,
                round_id,
                expected_members: self
                    .vault
                    .store
                    .groups
                    .get(&group_id)
                    .map(|g| g.members.len())
                    .unwrap_or(0),
                reservations_received: 0,
                submissions_received: 0,
                completed: false,
                recovered_message: None,
                disruptors_detected: Vec::new(),
            });
        };
        Ok(GroupDcNetRoundStatus {
            group_id,
            round_id,
            expected_members: st.expected_members,
            reservations_received: st.reservations.len(),
            submissions_received: st.submissions.len(),
            completed: st.finalized,
            recovered_message: st.recovered_message.clone(),
            disruptors_detected: st.disruptors_detected.clone(),
        })
    }

    fn ensure_dcnet_round_vks(&mut self, group_id: GroupId, round_id: u64, slot_bytes: usize) {
        let st = self
            .group_dcnet_rounds
            .entry((group_id, round_id))
            .or_default();
        if !st.member_vks.is_empty() {
            return;
        }
        if let Some(snap) = self.vault.store.group_mls_states.get(&group_id).cloned() {
            let mls = PqMlsGroupState::from_snapshot(snap);
            let mut members: Vec<_> = mls.members().collect();
            members.sort_by_key(|m| m.leaf_index);
            st.expected_members = members.len();
            st.slot_bytes = slot_bytes.max(64);
            for (idx, m) in members.into_iter().enumerate() {
                if let Some(dvk) = m.dual_verifying_key.clone() {
                    st.member_vks.insert(idx as u8, dvk);
                }
            }
        }
    }

    pub(super) fn try_finalize_group_dcnet_round(&mut self, group_id: GroupId, round_id: u64) {
        let maybe_action = {
            let Some(st) = self.group_dcnet_rounds.get_mut(&(group_id, round_id)) else {
                return;
            };
            if st.finalized
                || st.expected_members < 3
                || st.submissions.len() < st.expected_members
                || st.member_vks.len() < st.expected_members
            {
                return;
            }
            if st.reservations.len() >= st.expected_members {
                let res_vec: Vec<DcNetReservation> = st.reservations.values().cloned().collect();
                let _ = resolve_reservations(&res_vec, &st.member_vks);
            }
            let subs: Vec<DcNetSubmission> = st.submissions.values().cloned().collect();
            match aggregate_dcnet_round(&subs, &st.member_vks, st.slot_bytes) {
                Ok(recovered) if recovered.len() >= 2 => {
                    let msg_len = u16::from_be_bytes([recovered[0], recovered[1]]) as usize;
                    if msg_len > 0 && 2 + msg_len <= recovered.len() {
                        if let Ok(text) = core::str::from_utf8(&recovered[2..2 + msg_len]) {
                            let s = text.to_string();
                            st.finalized = true;
                            st.own_blame_reveal = None;
                            st.recovered_message = Some(s.clone());
                            Some(Ok(s))
                        } else {
                            // Jammed/corrupted XOR slot -> trigger privacy-preserving blame reveal!
                            Some(Err(st.own_blame_reveal.clone()))
                        }
                    } else if msg_len == 0 && recovered[2..].iter().all(|&b| b == 0) {
                        // All-silent cover round succeeded cleanly
                        st.finalized = true;
                        st.own_blame_reveal = None;
                        Some(Ok(String::new()))
                    } else {
                        Some(Err(st.own_blame_reveal.clone()))
                    }
                }
                _ => Some(Err(st.own_blame_reveal.clone())),
            }
        };

        match maybe_action {
            Some(Ok(recovered_text)) => {
                self.persist_group_dcnet_round(group_id, round_id);
                self.omega.dcnet_rounds_completed =
                    self.omega.dcnet_rounds_completed.saturating_add(1);
                if !recovered_text.is_empty()
                    && let Some(conv_id) = self
                        .vault
                        .store
                        .groups
                        .get(&group_id)
                        .map(|g| g.conversation_id)
                {
                    let msg_id = MessageId(
                        *blake3::Hasher::new_derive_key("SHADOW-GROUP-DCNET-MSG-ID-v1")
                            .update(&group_id.0)
                            .update(&round_id.to_be_bytes())
                            .update(recovered_text.as_bytes())
                            .finalize()
                            .as_bytes(),
                    );
                    let already = self
                        .vault
                        .store
                        .messages_by_conv
                        .get(&conv_id)
                        .is_some_and(|l| l.iter().any(|m| m.id == msg_id));
                    if !already {
                        let chat_msg = ChatMessage {
                            id: msg_id,
                            conversation_id: conv_id,
                            sender_is_self: false,
                            sender_display_tag: "🛡️ DC-Net Anonim Üye".into(),
                            author_tag: Some([0u8; 32]),
                            created_at_unix: quantize_timestamp_5min(now_unix()),
                            edited_at_unix: None,
                            expires_at_unix: None,
                            delivery: MessageDeliveryState::Delivered,
                            body: MessageBody::Text {
                                text: recovered_text.clone(),
                                reply_to: None,
                            },
                            reactions: Vec::new(),
                            pinned: false,
                            starred: false,
                        };
                        let _ = self.vault.store.append_message(chat_msg);
                        self.vault
                            .search_index
                            .index_message(conv_id, msg_id, &recovered_text);
                    }
                }
                let _ = self.vault.commit();
            }
            Some(Err(Some(own_reveal))) => {
                let _ = self.send_group_wire_payload(
                    group_id,
                    GroupWirePayload::DcNetBlameReveal {
                        round_id,
                        reveal: own_reveal,
                    },
                );
            }
            _ => {}
        }
    }

    // =========================================================================
    // PHASE 5.2 (`D1b`): REAL E2E BACKGROUND CLASSIC MCELIECE 6688128f UPGRADE
    // =========================================================================

    /// Initiate a real background NIST Category-5 Classic McEliece (`6688128f`) E2E ratchet upgrade
    /// with `contact_id` using 16 x 64 KiB chunked ratchet frames (auto-sealed into uniform 4096 B cells!).
    pub fn initiate_contact_mceliece_upgrade(
        &mut self,
        contact_id: ContactId,
    ) -> Result<McElieceUpgradeStatus, ShadowError> {
        self.omega.airgap_guard.require_private_key_custody()?;
        if !self.vault.store.contact_sessions.contains_key(&contact_id) {
            return Err(ShadowError::NotFound("contact session".into()));
        }
        let mc_kp = ClassicMcElieceKeypair::generate()?;
        let pk_bytes = mc_kp.public_key_bytes().to_vec();
        let upgrade_id = u64::from_be_bytes(hybrid_random_array::<8>()?);
        let total_chunks = pk_bytes.len().div_ceil(MCELIECE_CHUNK_BYTES) as u16;

        self.mceliece_upgrades.insert(
            contact_id,
            McElieceUpgradeSession {
                upgrade_id,
                own_keypair: Some(mc_kp),
                peer_pk_total_chunks: 0,
                peer_pk_chunks: BTreeMap::new(),
                pending_ss: None,
                verified: false,
            },
        );

        for (idx, chunk) in pk_bytes.chunks(MCELIECE_CHUNK_BYTES).enumerate() {
            self.send_dm_wire_payload(
                contact_id,
                DirectWirePayload::McElieceUpgradeChunk {
                    upgrade_id,
                    kind: 0, // Public Key chunk
                    chunk_index: idx as u16,
                    total_chunks,
                    fragment: chunk.to_vec(),
                },
            )?;
        }

        Ok(McElieceUpgradeStatus {
            contact_id,
            upgrade_id,
            chunks_sent: total_chunks,
            verified: false,
        })
    }

    pub(super) fn handle_mceliece_upgrade_chunk(
        &mut self,
        contact_id: ContactId,
        upgrade_id: u64,
        kind: u8,
        chunk_index: u16,
        total_chunks: u16,
        fragment: Vec<u8>,
    ) -> Result<(), ShadowError> {
        if total_chunks == 0 || total_chunks > 32 || chunk_index >= total_chunks {
            return Err(ShadowError::Crypto("invalid McEliece upgrade chunk index"));
        }
        if kind == 0 {
            // Responder receiving initiator's 1,044,992 B Category-5 Classic McEliece PK chunks
            let assembled_pk = {
                let sess = self.mceliece_upgrades.entry(contact_id).or_insert_with(|| {
                    McElieceUpgradeSession {
                        upgrade_id,
                        own_keypair: None,
                        peer_pk_total_chunks: total_chunks,
                        peer_pk_chunks: BTreeMap::new(),
                        pending_ss: None,
                        verified: false,
                    }
                });
                if sess.upgrade_id != upgrade_id {
                    sess.upgrade_id = upgrade_id;
                    sess.peer_pk_total_chunks = total_chunks;
                    sess.peer_pk_chunks.clear();
                }
                sess.peer_pk_chunks.insert(chunk_index, fragment);
                if sess.peer_pk_chunks.len() == usize::from(total_chunks) {
                    let mut pk = Vec::with_capacity(MAX_MCELIECE_PK_BYTES);
                    for i in 0..total_chunks {
                        if let Some(c) = sess.peer_pk_chunks.get(&i) {
                            pk.extend_from_slice(c);
                        }
                    }
                    sess.peer_pk_chunks.clear();
                    Some(pk)
                } else {
                    None
                }
            };
            if let Some(pk) = assembled_pk {
                let (ct, ss) = ClassicMcElieceKeypair::encapsulate_to_pk_bytes(&pk)?;
                // IMPORTANT: Send CT BEFORE mixing `ss` into our send ratchet so initiator can decrypt CT first!
                self.send_dm_wire_payload(
                    contact_id,
                    DirectWirePayload::McElieceUpgradeChunk {
                        upgrade_id,
                        kind: 1, // Ciphertext (194 B!)
                        chunk_index: 0,
                        total_chunks: 1,
                        fragment: ct,
                    },
                )?;
                if let Some(bundle) = self.vault.store.contact_sessions.get_mut(&contact_id) {
                    let mut ratchet = TripleRatchetState::from_snapshot(bundle.ratchet.clone());
                    ratchet.mix_spqr_secret(&ss);
                    bundle.ratchet = ratchet.snapshot();
                    bundle.quad_hybrid_mceliece_verified = true;
                }
                if let Some(contact) = self.vault.store.contacts.get_mut(&contact_id) {
                    contact.quad_hybrid_mceliece_verified = true;
                }
                if let Some(sess) = self.mceliece_upgrades.get_mut(&contact_id) {
                    sess.pending_ss = Some(ss);
                    sess.verified = true;
                }
                self.vault.commit()?;
            }
        } else if kind == 1 {
            // Initiator receiving responder's 194 B Classic McEliece ciphertext
            let ss = {
                let Some(sess) = self.mceliece_upgrades.get_mut(&contact_id) else {
                    return Ok(());
                };
                if sess.upgrade_id != upgrade_id {
                    return Ok(());
                }
                let Some(ref kp) = sess.own_keypair else {
                    return Ok(());
                };
                let ss = kp.decapsulate_ct_bytes(&fragment)?;
                sess.own_keypair = None;
                sess.pending_ss = Some(ss.clone());
                sess.verified = true;
                ss
            };
            let transcript = {
                let bundle = self
                    .vault
                    .store
                    .contact_sessions
                    .get_mut(&contact_id)
                    .ok_or_else(|| ShadowError::NotFound("contact session".into()))?;
                let mut ratchet = TripleRatchetState::from_snapshot(bundle.ratchet.clone());
                ratchet.mix_spqr_secret(&ss);
                bundle.ratchet = ratchet.snapshot();
                bundle.quad_hybrid_mceliece_verified = true;
                bundle.transcript_hash
            };
            if let Some(contact) = self.vault.store.contacts.get_mut(&contact_id) {
                contact.quad_hybrid_mceliece_verified = true;
            }
            let confirm_mac = *dual_prf_combine_parts(
                "SHADOW-MCELIECE-UPGRADE-CONFIRM-v1",
                &[ss.as_bytes(), &transcript, &upgrade_id.to_be_bytes()],
            )
            .as_bytes();
            self.vault.commit()?;
            // Send confirmation encrypted under the NEW post-McEliece-mixed ratchet!
            self.send_dm_wire_payload(
                contact_id,
                DirectWirePayload::McElieceUpgradeComplete {
                    upgrade_id,
                    confirm_mac,
                },
            )?;
        }
        Ok(())
    }

    pub(super) fn handle_mceliece_upgrade_complete(
        &mut self,
        contact_id: ContactId,
        upgrade_id: u64,
        confirm_mac: [u8; 32],
    ) -> Result<(), ShadowError> {
        let Some(transcript) = self
            .vault
            .store
            .contact_sessions
            .get(&contact_id)
            .map(|b| b.transcript_hash)
        else {
            return Ok(());
        };
        if let Some(sess) = self.mceliece_upgrades.get_mut(&contact_id)
            && sess.upgrade_id == upgrade_id
            && let Some(ref ss) = sess.pending_ss
        {
            let expected = *dual_prf_combine_parts(
                "SHADOW-MCELIECE-UPGRADE-CONFIRM-v1",
                &[ss.as_bytes(), &transcript, &upgrade_id.to_be_bytes()],
            )
            .as_bytes();
            if expected == confirm_mac {
                sess.verified = true;
                if let Some(bundle) = self.vault.store.contact_sessions.get_mut(&contact_id) {
                    bundle.quad_hybrid_mceliece_verified = true;
                }
                if let Some(contact) = self.vault.store.contacts.get_mut(&contact_id) {
                    contact.quad_hybrid_mceliece_verified = true;
                }
                let _ = self.vault.commit();
            }
        }
        Ok(())
    }

    // =========================================================================
    // PHASE 5.3 (`D2`): MULTI-ADMIN GROUP JOIN ADMISSION (`AdminJoinLinkSync`)
    // =========================================================================

    /// Distribute active group join links + creator-signed `AdminDelegationCert` to all `Admin`
    /// members over encrypted PQ-MLS so ANY online Admin can admit joiners if the creator is offline!
    pub fn sync_group_join_links_to_admins(
        &mut self,
        group_id: GroupId,
    ) -> Result<usize, ShadowError> {
        let Some(snap) = self.vault.store.group_mls_states.get(&group_id).cloned() else {
            return Ok(0);
        };
        let mls = PqMlsGroupState::from_snapshot(snap);
        let actor_id = self.get_group_identity(&group_id)?;
        let other_admins: Vec<[u8; 32]> = mls
            .members()
            .filter(|m| {
                m.leaf_index != mls.self_leaf_index
                    && matches!(m.role, GroupRole::Owner | GroupRole::Admin)
            })
            .map(|m| m.verifying_key)
            .collect();
        if other_admins.is_empty() {
            return Ok(0);
        }

        let now = now_unix();
        let active_links: Vec<PersistedPendingGroupJoinLink> = self
            .vault
            .store
            .runtime
            .pending_group_join_links
            .iter()
            .filter(|l| {
                l.group_id == group_id
                    && !l.revoked
                    && l.expires_at_unix > now
                    && l.used_count < l.max_uses
            })
            .cloned()
            .collect();
        let mut synced = 0usize;
        for link in active_links {
            // Only the original link creator signs delegation certs for their own links!
            if link.admin_delegation_cert.is_some() {
                continue;
            }
            for admin_vk in &other_admins {
                let sig_msg = admin_delegation_sig_msg(
                    &group_id,
                    &actor_id.verifying_key,
                    admin_vk,
                    link.expires_at_unix,
                );
                let cert = AdminDelegationCert {
                    group_id,
                    creator_vk: actor_id.verifying_key,
                    delegated_admin_vk: *admin_vk,
                    expires_at_unix: link.expires_at_unix,
                    signature: actor_id.sign(&sig_msg).to_vec(),
                };
                let mut delegated_link = link.clone();
                delegated_link.admin_delegation_cert = Some(cert);
                if self
                    .send_group_wire_payload(
                        group_id,
                        GroupWirePayload::AdminJoinLinkSync {
                            link: delegated_link,
                        },
                    )
                    .is_ok()
                {
                    synced += 1;
                }
            }
        }
        Ok(synced)
    }

    pub(super) fn handle_faz4_faz5_direct_payload(
        &mut self,
        contact_id: ContactId,
        payload: DirectWirePayload,
    ) -> Result<(), ShadowError> {
        match payload {
            DirectWirePayload::SessionResyncOffer {
                resync_nonce,
                sender_vk,
                fresh_prekey_bundle,
                signature,
            } => self.handle_session_resync_offer(
                contact_id,
                resync_nonce,
                sender_vk,
                fresh_prekey_bundle,
                &signature,
            ),
            DirectWirePayload::SessionResyncAccept {
                resync_nonce,
                sender_vk,
                init_msg,
                signature,
            } => self.handle_session_resync_accept(
                contact_id,
                resync_nonce,
                sender_vk,
                init_msg,
                &signature,
            ),
            DirectWirePayload::PeerDeviceListUpdate(signed_list) => {
                self.handle_peer_device_list_update(contact_id, signed_list)
            }
            DirectWirePayload::McElieceUpgradeChunk {
                upgrade_id,
                kind,
                chunk_index,
                total_chunks,
                fragment,
            } => self.handle_mceliece_upgrade_chunk(
                contact_id,
                upgrade_id,
                kind,
                chunk_index,
                total_chunks,
                fragment,
            ),
            DirectWirePayload::McElieceUpgradeComplete {
                upgrade_id,
                confirm_mac,
            } => self.handle_mceliece_upgrade_complete(contact_id, upgrade_id, confirm_mac),
            _ => Ok(()),
        }
    }

    pub(super) fn handle_faz4_faz5_group_payload(
        &mut self,
        group_id: GroupId,
        sender_leaf: u32,
        sender_vk: [u8; 32],
        is_sender_admin: bool,
        payload: GroupWirePayload,
        events: &mut usize,
    ) {
        match payload {
            GroupWirePayload::DcNetReservation {
                round_id,
                slot_bytes,
                reservation,
            } => {
                self.ensure_dcnet_round_vks(group_id, round_id, slot_bytes);
                if let Some(st) = self.group_dcnet_rounds.get_mut(&(group_id, round_id)) {
                    st.reservations.insert(reservation.member_id, reservation);
                }
                self.persist_group_dcnet_round(group_id, round_id);
                *events += 1;
            }
            GroupWirePayload::DcNetSubmission {
                round_id,
                slot_bytes,
                submission,
            } => {
                self.ensure_dcnet_round_vks(group_id, round_id, slot_bytes);
                if let Some(st) = self.group_dcnet_rounds.get_mut(&(group_id, round_id)) {
                    st.submissions.insert(submission.member_id, submission);
                }
                self.persist_group_dcnet_round(group_id, round_id);
                self.try_finalize_group_dcnet_round(group_id, round_id);
                *events += 1;
            }
            GroupWirePayload::DcNetBlameReveal { round_id, reveal } => {
                if let Some(st) = self.group_dcnet_rounds.get_mut(&(group_id, round_id)) {
                    st.blame_reveals.insert(reveal.member_id, reveal);
                    let reveals: Vec<RoundBlameReveal> =
                        st.blame_reveals.values().cloned().collect();
                    let subs: Vec<DcNetSubmission> = st.submissions.values().cloned().collect();
                    if let Ok(disruptors) =
                        identify_disruptors_privacy_preserving(&reveals, &subs, &st.member_vks)
                    {
                        st.disruptors_detected = disruptors;
                    }
                }
                self.persist_group_dcnet_round(group_id, round_id);
                *events += 1;
            }
            GroupWirePayload::AdminJoinLinkSync { link } => {
                if !is_sender_admin || link.group_id != group_id {
                    return;
                }
                let Ok(my_id) = self.get_group_identity(&group_id) else {
                    return;
                };
                let Some(ref cert) = link.admin_delegation_cert else {
                    return;
                };
                // Only accept delegation certs targeting US and cryptographically signed by the Admin sender!
                if cert.delegated_admin_vk != my_id.verifying_key {
                    return;
                }
                if verify_admin_delegation_cert(cert, &group_id, &sender_vk, now_unix()).is_err() {
                    return;
                }
                let _ = sender_leaf;
                let exists = self
                    .vault
                    .store
                    .runtime
                    .pending_group_join_links
                    .iter()
                    .any(|p| p.group_id == group_id && p.token_id == link.token_id);
                if !exists {
                    self.vault.store.runtime.pending_group_join_links.push(link);
                    let _ = self.vault.commit();
                    *events += 1;
                }
            }
            _ => {}
        }
    }
}
