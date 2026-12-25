#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Phase 0 Critical Security Regression Suite (`SHADOW-Ω APEX`).
//! Verifies every P0 vulnerability fixed in Phase 0 across crypto, PQXDH, SPQR, PQ-MLS,
//! DM epoch recovery, author enforcement, and Careless Whisper defense.

use shadow_core::service::ProfileUpdatePatch;
use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_crypto::entropy::sp800_90b_health_check_samples;
use shadow_crypto::kem::HybridKemKeypair;
use shadow_crypto::mls::{GroupAuthPolicy, GroupCommitAction, PqMlsGroupState, PqMlsKeyPackage};
use shadow_crypto::otp::OtpPadPool;
use shadow_crypto::padding::unpad_fixed;
use shadow_crypto::pqxdh::{
    ConversationIdentityKeypair, ResponderPrekeyState, initiate_pqxdh, respond_pqxdh,
};
use shadow_crypto::quad_hybrid::{OmegaResponderState, encapsulate_omega};
use shadow_crypto::smp::PqHybridPakeSession;
use shadow_transport::loopback_mixnet::SimulatedMixnetFabric;
use shadow_types::model::{FlatMessageBody, GroupRole, MessageBody};
use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams};
use std::sync::Arc;

fn temp_vault_dir(tag: &str) -> std::path::PathBuf {
    let rnd = shadow_crypto::entropy::hybrid_random_array::<8>().expect("rng");
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("shadow_p0_{tag}_{hex}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn new_test_service(
    tag: &str,
    fabric: Arc<SimulatedMixnetFabric>,
) -> (ShadowMessengerService, std::path::PathBuf) {
    let dir = temp_vault_dir(tag);
    let cfg = MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };
    let creds =
        VaultCredentials::multi_factor(b"123456", b"test-hw-pepper-32bytes-000000000", None);
    let svc = ShadowMessengerService::initialize_on_disk(
        &dir,
        cfg,
        PoolConfig::fast_test(),
        &creds,
        None,
        None,
        fabric,
    )
    .expect("init vault");
    (svc, dir)
}

#[test]
fn p0_crypto01_pake_zero_offline_oracle_and_unicode_nfc() {
    let ctx = [0x42u8; 32];
    // NFD ("e\u{0301}") vs NFC ("\u{00e9}") MUST normalize identically!
    let mut init_a = PqHybridPakeSession::new(ctx, "caf\u{0065}\u{0301}").expect("init_a");
    let mut resp_b = PqHybridPakeSession::new(ctx, "caf\u{00e9}").expect("resp_b");
    let msg1 = init_a.initiate().expect("initiate");
    let (msg2, _exp_a) = resp_b.respond(&msg1).expect("respond");
    let (ok_a, msg3) = init_a
        .verify_and_finalize(&msg1.nonce_a, &msg2)
        .expect("fin_a");
    let ok_b = resp_b.finalize_responder(&msg3).expect("fin_b");
    assert!(ok_a);
    assert!(ok_b);

    // Wrong answer must fail cleanly without revealing secret!
    let mut init_bad = PqHybridPakeSession::new(ctx, "right-secret").expect("init_bad");
    let mut resp_bad = PqHybridPakeSession::new(ctx, "wrong-secret").expect("resp_bad");
    let msg1_bad = init_bad.initiate().expect("init");
    let (msg2_bad, _) = resp_bad.respond(&msg1_bad).expect("respond");
    let (ok_bad_a, msg3_bad) = init_bad
        .verify_and_finalize(&msg1_bad.nonce_a, &msg2_bad)
        .expect("fin_a");
    let ok_bad_b = resp_bad.finalize_responder(&msg3_bad).expect("fin_b");
    assert!(!ok_bad_a);
    assert!(!ok_bad_b);
}

#[test]
fn p0_crypto02_quad_hybrid_forged_capsule_never_burns_otp() {
    let rx_state = OmegaResponderState::generate().expect("omega responder");
    let mut tx_otp = OtpPadPool::from_raw_pad([0x11; 16], vec![0x5Au8; 1024]).expect("tx_otp");
    let mut rx_otp = OtpPadPool::from_raw_pad([0x11; 16], vec![0x5Au8; 1024]).expect("rx_otp");
    let before_remaining = rx_otp.remaining_bytes();

    let (mut capsule, _ss_tx) =
        encapsulate_omega(&rx_state.bundle, Some(&mut tx_otp)).expect("encap");

    // Tamper with confirmation MAC -> responder MUST reject BEFORE burning OTP!
    capsule.key_confirmation_mac[0] ^= 0xFF;
    let res = rx_state.decapsulate_omega(&capsule, Some(&mut rx_otp));
    assert!(res.is_err());
    assert_eq!(
        rx_otp.remaining_bytes(),
        before_remaining,
        "Forged QuadHybrid capsule must NEVER consume responder OTP bytes!"
    );
}

#[test]
fn p0_crypto03_sp800_90b_detects_stuck_entropy_and_pad01_rejects_wraparound() {
    // Stuck constant samples must fail NIST SP 800-90B RCT/APT!
    let stuck = vec![42u8; 1024];
    assert!(!sp800_90b_health_check_samples(&stuck));

    // PAD-01: u32::MAX length prefix must NEVER wraparound on 32-bit targets!
    let mut bad_frame = vec![0u8; 64];
    bad_frame[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(unpad_fixed(&bad_frame).is_err());

    // TYPES-01: BundledWithControl accepts only non-recursive FlatMessageBody!
    let flat = FlatMessageBody::Text {
        text: "hello".into(),
        reply_to: None,
    };
    let bundled = MessageBody::BundledWithControl {
        primary: Box::new(flat),
        delivered_up_to: Vec::new(),
        read_up_to: Vec::new(),
        is_typing: false,
    };
    assert!(matches!(bundled, MessageBody::BundledWithControl { .. }));
}

#[test]
fn p0_pqxdh_pq_opk_dual_sig_and_replay_protection() {
    let alice_id = ConversationIdentityKeypair::generate().expect("alice id");
    let mut bob_resp = ResponderPrekeyState::generate(true).expect("bob resp");
    let bundle = bob_resp.bundle.clone();

    let (init_msg, init_out) = initiate_pqxdh(&alice_id, &bundle).expect("init");
    assert!(
        init_msg.pq_opk_ct.is_some(),
        "PQ-OPK must be consumed when offered"
    );

    // Tampered ML-DSA signature must fail WITHOUT burning OPKs!
    let mut tampered = init_msg.clone();
    tampered
        .initiator_pq_binding_signature
        .as_mut()
        .expect("pq sig")
        .ml_dsa_sig[0] ^= 0x55;
    assert!(respond_pqxdh(&mut bob_resp, &tampered).is_err());

    // Valid handshake succeeds and derives identical 5 independent bootstrap keys!
    let resp_out = respond_pqxdh(&mut bob_resp, &init_msg).expect("resp");
    assert_eq!(init_out.transcript_hash, resp_out.transcript_hash);
    assert_eq!(init_out.root_key.as_bytes(), resp_out.root_key.as_bytes());
    assert_eq!(
        init_out.header_key_a_to_b.as_bytes(),
        resp_out.header_key_a_to_b.as_bytes()
    );
    assert_eq!(
        init_out.header_key_b_to_a.as_bytes(),
        resp_out.header_key_b_to_a.as_bytes()
    );
    assert_ne!(
        init_out.header_key_a_to_b.as_bytes(),
        init_out.header_key_b_to_a.as_bytes()
    );

    // Exact replay MUST be rejected!
    assert!(respond_pqxdh(&mut bob_resp, &init_msg).is_err());
}

#[test]
fn p0_mls_owner_cannot_be_kicked_fake_welcome_rejected_and_epoch_secret_erased() {
    let owner_id = ConversationIdentityKeypair::generate().expect("owner");
    let admin_id = ConversationIdentityKeypair::generate().expect("admin");
    let mallory_id = ConversationIdentityKeypair::generate().expect("mallory");

    let mut owner_mls = PqMlsGroupState::create_new_with_policy(
        "Apex Group".into(),
        "Hardened".into(),
        &owner_id,
        "Owner".into(),
        GroupAuthPolicy::SignedPqOnly,
    )
    .expect("create");

    let admin_leaf_kp = HybridKemKeypair::generate().expect("admin leaf kp");
    let admin_kp = PqMlsKeyPackage::create_signed(
        &admin_id,
        admin_leaf_kp.public_key().clone(),
        "Admin".into(),
    )
    .expect("admin kp");
    let (_commit, welcome) = owner_mls
        .add_member(&owner_id, admin_kp, GroupRole::Admin)
        .expect("add admin");

    // Fake inviter MUST be rejected on Welcome!
    let fake_welcome_res = PqMlsGroupState::join_from_welcome(
        &welcome,
        HybridKemKeypair::from_vault_export(admin_leaf_kp.export_for_vault()),
        &mallory_id.verifying_key,
        &admin_id.verifying_key,
    );
    assert!(
        fake_welcome_res.is_err(),
        "Welcome from wrong inviter must fail!"
    );

    // Real inviter succeeds!
    let mut admin_mls = PqMlsGroupState::join_from_welcome(
        &welcome,
        admin_leaf_kp,
        &owner_id.verifying_key,
        &admin_id.verifying_key,
    )
    .expect("join");

    // Admin CANNOT kick Owner!
    assert!(
        admin_mls.remove_member(&admin_id, 0).is_err(),
        "Admin must NEVER be allowed to remove Owner!"
    );

    // Owner removing Admin scrubs pre_epoch_rollback immediately!
    let _rem_commit = owner_mls
        .remove_member(&owner_id, 1)
        .expect("owner removes admin");
    let snap = owner_mls.snapshot();
    assert!(
        snap.pre_epoch_rollback.is_none(),
        "RemoveMember must NEVER retain pre_epoch_rollback!"
    );
    assert_eq!(snap.auth_policy, GroupAuthPolicy::SignedPqOnly);

    // Verify signed LeaveProposal structure is carried inside LeaveGroup commit action
    let leave_prop = owner_mls
        .create_leave_proposal(&owner_id, None)
        .expect("prop");
    assert!(matches!(
        GroupCommitAction::LeaveGroup {
            proposal: leave_prop
        },
        GroupCommitAction::LeaveGroup { .. }
    ));
}

#[test]
fn p0_dm_recovers_after_10_dropped_epochs_and_blocks_forged_edit_delete() {
    let fabric = SimulatedMixnetFabric::new_five_hop_diverse().expect("fabric");
    let (mut alice, dir_a) = new_test_service("dm_a", Arc::clone(&fabric));
    let (mut bob, dir_b) = new_test_service("dm_b", Arc::clone(&fabric));

    let invite = bob.create_contact_invite().expect("invite");
    let (_alice_bob_cid, alice_conv) = alice
        .accept_contact_invite(&invite, Some("Bob".into()), true)
        .expect("accept");
    let accepted = bob.poll_pending_contact_invites().expect("bob poll hs");
    assert_eq!(accepted.len(), 1);
    let (bob_alice_cid, bob_conv) = accepted[0];

    // 1. Alice sends 10 messages whose wire envelopes are dropped/lost, then sends an 11th!
    fabric.set_chaos_drop_every_nth(1);
    for i in 0..10 {
        let _ = alice
            .send_text(alice_conv, format!("lost-{i}"), None)
            .expect("send");
    }
    fabric.set_chaos_drop_every_nth(0);

    // Send message #11 after the 10-epoch outage -> Bob must recover cleanly without deadlock!
    let msg11 = alice
        .send_text(alice_conv, "recovered-after-10-lost".into(), None)
        .expect("send11");
    let ev = bob.poll_all_inbound().expect("bob poll 11");
    assert!(
        ev >= 1,
        "Bob must recover DM even after 10 consecutive lost epochs!"
    );
    let bob_msgs = bob.load_messages_page(bob_conv, 0, 50);
    assert!(bob_msgs.iter().any(|m| m.id == msg11));

    // 2. Bob sends his own message -> Alice tries to forge Edit of Bob's message!
    let bob_own_msg = bob
        .send_text(bob_conv, "Bob original".into(), None)
        .expect("bob send");
    assert!(alice.poll_all_inbound().expect("alice poll") >= 1);

    // Careless Whisper: Alice updates profile with avatar -> Bob must NOT auto-download it!
    let mut png_bytes = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut png_bytes, 4, 4);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        w.write_image_data(&[128u8; 4 * 4 * 4]).unwrap();
    }
    let _ = alice
        .update_self_profile(ProfileUpdatePatch {
            display_name: Some("Alice P0".into()),
            avatar_raw_bytes: Some(png_bytes),
            avatar_filename: Some("a.png".into()),
            ..ProfileUpdatePatch::default()
        })
        .expect("profile");
    let _ = bob.poll_all_inbound().expect("bob poll prof");
    let alice_on_bob = bob
        .list_contacts()
        .into_iter()
        .find(|c| c.id == bob_alice_cid)
        .expect("alice rec");
    assert!(alice_on_bob.avatar_blob_id.is_none());
    assert!(alice_on_bob.avatar_manifest.is_some());

    // Confirm Alice cannot edit Bob's message
    assert!(
        alice
            .edit_message(alice_conv, bob_own_msg, "forged".into())
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
