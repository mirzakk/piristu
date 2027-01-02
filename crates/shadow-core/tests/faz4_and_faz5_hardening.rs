#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-End Integration Tests for Phases 4.2, 4.3 & 5 Hardening (`Y3`, `Y2`, `D1a`, `D1b`, `D2`).

use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_types::model::{ContactId, ConversationId, GroupRole, MessageBody};
use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams};
use std::sync::Arc;

fn make_user(
    name: &str,
    dir: &std::path::Path,
    fabric: Arc<dyn MixnetFabric>,
) -> ShadowMessengerService {
    let cfg = MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };
    let pin = format!("{name}-pin-9988");
    let creds = VaultCredentials::pin_only(pin.as_bytes());
    let mut svc = ShadowMessengerService::initialize_on_disk(
        dir,
        cfg,
        PoolConfig::fast_test(),
        &creds,
        None,
        None,
        fabric,
    )
    .unwrap();
    svc.set_self_display_name(name.into()).unwrap();
    svc
}

fn pair_two_users(
    alice: &mut ShadowMessengerService,
    bob: &mut ShadowMessengerService,
) -> (ContactId, ConversationId, ContactId, ConversationId) {
    let inv = alice.create_contact_invite().unwrap();
    let (bob_alice_cid, bob_conv) = bob
        .accept_contact_invite(&inv, Some("Alice".into()), true)
        .unwrap();
    let accepted = alice.poll_pending_contact_invites().unwrap();
    assert_eq!(accepted.len(), 1);
    let (alice_bob_cid, alice_conv) = accepted[0];
    (alice_bob_cid, alice_conv, bob_alice_cid, bob_conv)
}

#[test]
fn faz4_y3_streaming_shdw_backup_and_authenticated_session_resync_preserves_history() {
    let root = std::env::temp_dir().join(format!("shadow_faz4_y3_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();

    let mut alice = make_user("Alice", &root.join("alice"), Arc::clone(&fabric));
    let mut bob = make_user("Bob", &root.join("bob"), Arc::clone(&fabric));
    let (alice_bob_cid, alice_conv, _bob_alice_cid, bob_conv) =
        pair_two_users(&mut alice, &mut bob);

    // Exchange initial messages before backup
    alice
        .send_text(alice_conv, "Tarihce 1".into(), None)
        .unwrap();
    assert_eq!(bob.poll_all_inbound().unwrap(), 1);
    bob.send_text(bob_conv, "Tarihce 2".into(), None).unwrap();
    assert_eq!(alice.poll_all_inbound().unwrap(), 1);

    // 1. Export Alice's vault via Zero-OOM 64 KiB streaming file path API
    let shdw_path = root.join("alice_backup.shdw");
    let written = alice
        .export_airgapped_backup_to_path(
            &shdw_path,
            b"strong-pass-256",
            VaultKdfParams::fast_test(),
        )
        .unwrap();
    assert!(written > 65_536);

    // Advance live session AFTER backup so Alice's backup snapshot becomes stale/desynced!
    for i in 0..4 {
        alice
            .send_text(alice_conv, format!("Post-backup {i}"), None)
            .unwrap();
        let _ = bob.poll_all_inbound().unwrap();
        bob.send_text(bob_conv, format!("Bob reply {i}"), None)
            .unwrap();
        let _ = alice.poll_all_inbound().unwrap();
    }

    // 2. Restore backup onto fresh device AliceRestored (auto-queues SessionResyncOffer!)
    let mut alice_restored = make_user(
        "AliceRestored",
        &root.join("alice_restored"),
        Arc::clone(&fabric),
    );
    let _blobs = alice_restored
        .import_airgapped_backup_from_path(
            &shdw_path,
            b"strong-pass-256",
            VaultKdfParams::fast_test(),
        )
        .unwrap();
    assert!(
        alice_restored.load_messages_page(alice_conv, 0, 20).len() >= 2,
        "restored vault must retain pre-backup history"
    );

    // 3. Bob polls (receives authenticated SessionResyncOffer -> sends SessionResyncAccept + resets session!)
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    // 4. AliceRestored polls (receives SessionResyncAccept -> completes new Quad-Hybrid PQXDH ratchet!)
    assert!(alice_restored.poll_all_inbound().unwrap() >= 1);

    // 5. Both sides immediately exchange messages on the resynchronized ratchet with ALL old history intact!
    alice_restored
        .send_text(alice_conv, "Resync sonrasi canli mesaj!".into(), None)
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    let bob_msgs = bob.load_messages_page(bob_conv, 0, 50);
    assert!(
        bob_msgs
            .iter()
            .any(|m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Resync sonrasi canli mesaj!"))
    );

    bob.send_text(bob_conv, "Bob resync onayi!".into(), None)
        .unwrap();
    assert!(alice_restored.poll_all_inbound().unwrap() >= 1);
    let alice_msgs = alice_restored.load_messages_page(alice_conv, 0, 50);
    assert!(
        alice_msgs
            .iter()
            .any(|m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Tarihce 1"))
    );
    assert!(
        alice_msgs.iter().any(
            |m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Bob resync onayi!")
        )
    );

    // Also test explicit manual resync call
    assert!(alice_restored.request_session_resync(alice_bob_cid).is_ok());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn faz4_y2_multi_device_sync_history_and_independent_live_messaging() {
    let root = std::env::temp_dir().join(format!("shadow_faz4_y2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();

    let mut alice_a = make_user("Alice", &root.join("alice_a"), Arc::clone(&fabric));
    let mut alice_b = make_user("AliceTablet", &root.join("alice_b"), Arc::clone(&fabric));
    let mut bob = make_user("Bob", &root.join("bob"), Arc::clone(&fabric));

    let (_alice_bob_cid, alice_conv, _bob_alice_cid, bob_conv) =
        pair_two_users(&mut alice_a, &mut bob);
    alice_a
        .send_text(alice_conv, "Gecmis mesaj A->B".into(), None)
        .unwrap();
    assert_eq!(bob.poll_all_inbound().unwrap(), 1);

    // 1. Companion Device B prepares its independent Signal Sesame sub-identity registration
    let reg_b = alice_b
        .prepare_companion_device_registration("Tablet-B".into())
        .unwrap();
    // 2. Primary Device A links Device B, exports sync delta (INCLUDING recent_messages!), and broadcasts SignedDeviceList to Bob!
    let linked = alice_a.link_secondary_device("Tablet-B".into()).unwrap();
    let notified = alice_a
        .register_and_broadcast_companion_device(reg_b)
        .unwrap();
    assert_eq!(notified, 1);
    let delta = alice_a
        .export_multi_device_sync_delta(linked.device_id)
        .unwrap();

    // 3. Device B applies delta -> immediately sees old chat history!
    alice_b
        .apply_multi_device_sync_delta(linked.device_id, *linked.sync_key.as_bytes(), &delta)
        .unwrap();
    let b_hist = alice_b.load_messages_page(alice_conv, 0, 20);
    assert!(
        b_hist.iter().any(
            |m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Gecmis mesaj A->B")
        ),
        "companion device B must receive recent chat history"
    );

    // 4. Bob polls (verifies SignedDeviceList & sends SiblingHandshakeEnvelope to Device B!)
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    // 5. Device B polls (accepts SiblingHandshakeEnvelope -> independent ratchet session with Bob!)
    assert!(alice_b.poll_all_inbound().unwrap() >= 1);

    // 6. Bob sends live message -> BOTH Device A AND Companion Device B receive it with zero ratchet collision!
    bob.send_text(bob_conv, "Merhaba her iki cihaz!".into(), None)
        .unwrap();
    assert!(alice_a.poll_all_inbound().unwrap() >= 1);
    assert!(alice_b.poll_all_inbound().unwrap() >= 1);
    assert!(alice_a.load_messages_page(alice_conv, 0, 20).iter().any(
        |m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Merhaba her iki cihaz!")
    ));
    assert!(alice_b.load_messages_page(alice_conv, 0, 20).iter().any(
        |m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Merhaba her iki cihaz!")
    ));

    // 7. Companion Device B sends an independent reply directly to Bob (even while Device A is offline!)
    alice_b
        .send_text(alice_conv, "Tablet-B bagimsiz yanit!".into(), None)
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    assert!(bob.load_messages_page(bob_conv, 0, 20).iter().any(
        |m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Tablet-B bagimsiz yanit!")
    ));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn faz5_d1a_d1b_d2_network_dcnet_mceliece_upgrade_and_multi_admin_offline_creator() {
    let root = std::env::temp_dir().join(format!("shadow_faz5_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();

    let mut alice = make_user("Alice", &root.join("alice"), Arc::clone(&fabric));
    let mut bob = make_user("Bob", &root.join("bob"), Arc::clone(&fabric));
    let mut carol = make_user("Carol", &root.join("carol"), Arc::clone(&fabric));

    // --- D1b: Real E2E Background Category-5 Classic McEliece 6688128f Ratchet Upgrade ---
    let (alice_bob_cid, alice_conv, bob_alice_cid, bob_conv) = pair_two_users(&mut alice, &mut bob);
    let upg = alice
        .initiate_contact_mceliece_upgrade(alice_bob_cid)
        .unwrap();
    assert!(upg.chunks_sent >= 16);
    // Bob polls 16 PK chunks -> encapsulates 194B CT -> mixes Cat-5 McEliece secret into ratchet!
    assert!(bob.poll_all_inbound().unwrap() >= 16);
    // Alice polls 194B CT -> decapsulates -> mixes Cat-5 McEliece secret into ratchet -> sends Confirm!
    assert!(alice.poll_all_inbound().unwrap() >= 1);
    // Bob polls Confirm on post-McEliece-mixed ratchet!
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    assert!(alice.vault.store.contacts[&alice_bob_cid].quad_hybrid_mceliece_verified);
    assert!(bob.vault.store.contacts[&bob_alice_cid].quad_hybrid_mceliece_verified);
    // Verify post-upgrade live messaging works seamlessly on the Cat-5 McEliece-mixed ratchet!
    alice
        .send_text(alice_conv, "McEliece 6688128f sonrasi mesaj!".into(), None)
        .unwrap();
    assert_eq!(bob.poll_all_inbound().unwrap(), 1);
    assert!(
        bob.load_messages_page(bob_conv, 0, 10)
            .iter()
            .any(|m| matches!(&m.body, MessageBody::Text { text, .. } if text == "McEliece 6688128f sonrasi mesaj!"))
    );

    // --- D2: Multi-Admin Group Join Admission While Original Creator (Alice) Is OFFLINE! ---
    let (gid, alice_gconv) = alice
        .create_group("Omega Council".into(), "Gizli konsey".into())
        .unwrap();
    let link_uri = alice.create_group_join_link(gid, 3600, 10).unwrap();

    // Bob joins via Alice first
    bob.request_join_group_via_link(&link_uri).unwrap();
    assert_eq!(alice.process_pending_group_joins().unwrap(), 1);
    let bob_joined = bob.poll_group_welcomes().unwrap();
    assert_eq!(bob_joined.len(), 1);
    let bob_gconv = bob_joined[0].1;

    // Alice promotes Bob to GroupRole::Admin -> automatically syncs link + creator-signed AdminDelegationCert!
    let bob_leaf = alice.vault.store.groups[&gid]
        .members
        .iter()
        .find(|m| m.display_name == "Bob")
        .unwrap()
        .leaf_index;
    alice
        .change_group_member_role(gid, bob_leaf, GroupRole::Admin)
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);

    // NOW ALICE GOES COMPLETELY OFFLINE (Alice NEVER calls process_pending_group_joins!)
    // Carol joins using Alice's original QR link, and BOB (delegated Admin!) admits Carol!
    carol.request_join_group_via_link(&link_uri).unwrap();
    assert_eq!(
        bob.process_pending_group_joins().unwrap(),
        1,
        "delegated Admin Bob must admit Carol while creator Alice is offline!"
    );
    let carol_joined = carol.poll_group_welcomes().unwrap();
    assert_eq!(carol_joined.len(), 1);
    let carol_gconv = carol_joined[0].1;
    // Alice comes back online later and converges onto Bob's epoch commit
    let _ = alice.poll_all_inbound().unwrap();

    // --- D1a: Real Over-the-Network 3-Member Group DC-Net (Alice + Bob + Carol) ---
    let round_id = 77u64;
    alice
        .start_or_participate_group_dcnet_round(gid, round_id, None)
        .unwrap();
    bob.start_or_participate_group_dcnet_round(gid, round_id, None)
        .unwrap();
    carol
        .start_or_participate_group_dcnet_round(
            gid,
            round_id,
            Some("DC-Net Anonim Ihbar #77".into()),
        )
        .unwrap();

    // All 3 members poll the real PQ-MLS group fanout mailbox and recover the anonymous message!
    let _ = alice.poll_all_inbound().unwrap();
    let _ = bob.poll_all_inbound().unwrap();
    let _ = carol.poll_all_inbound().unwrap();

    for (who, svc, gconv) in [
        ("Alice", &alice, alice_gconv),
        ("Bob", &bob, bob_gconv),
        ("Carol", &carol, carol_gconv),
    ] {
        let st = svc.group_dcnet_round_status(gid, round_id).unwrap();
        assert!(
            st.completed,
            "{who} must complete 3-member network DC-Net round"
        );
        assert_eq!(
            st.recovered_message.as_deref(),
            Some("DC-Net Anonim Ihbar #77"),
            "{who} must recover exact anonymous DC-Net plaintext"
        );
        let msgs = svc.load_messages_page(gconv, 0, 20);
        assert!(
            msgs.iter().any(|m| m.sender_display_tag.contains("DC-Net")
                && matches!(&m.body, MessageBody::Text { text, .. } if text == "DC-Net Anonim Ihbar #77")),
            "{who} group chat must show anonymous DC-Net message"
        );
    }

    // --- D1a Lock-Survival Regression: Round #78 survives vault lock/reopen mid-round! ---
    let round_lock = 78u64;
    alice
        .start_or_participate_group_dcnet_round(
            gid,
            round_lock,
            Some("Lock-Surviving Anonim #78".into()),
        )
        .unwrap();
    bob.start_or_participate_group_dcnet_round(gid, round_lock, None)
        .unwrap();
    let _ = alice.poll_all_inbound().unwrap();
    let mid = alice.group_dcnet_round_status(gid, round_lock).unwrap();
    assert_eq!(mid.reservations_received, 2);
    assert_eq!(mid.submissions_received, 2);
    assert!(!mid.completed);

    // Simulate real Android auto-lock / screen-off zeroizing Alice's RAM completely!
    drop(alice);
    carol
        .start_or_participate_group_dcnet_round(gid, round_lock, None)
        .unwrap();

    // Alice unlocks from disk and polls Carol's final share -> must decode 3/3 cleanly!
    let alice_creds = VaultCredentials::pin_only(b"Alice-pin-9988");
    let mut alice = ShadowMessengerService::open_on_disk(
        &root.join("alice"),
        MaxParanoiaConfig {
            vault_kdf: VaultKdfParams::fast_test(),
            ..MaxParanoiaConfig::default()
        },
        PoolConfig::fast_test(),
        &alice_creds,
        fabric.clone(),
    )
    .unwrap();
    let _ = alice.poll_all_inbound().unwrap();
    let fin = alice.group_dcnet_round_status(gid, round_lock).unwrap();
    assert!(
        fin.completed,
        "Group DC-Net round MUST survive vault lock/unlock mid-round!"
    );
    assert_eq!(fin.reservations_received, 3);
    assert_eq!(fin.submissions_received, 3);
    assert_eq!(
        fin.recovered_message.as_deref(),
        Some("Lock-Surviving Anonim #78")
    );

    let _ = std::fs::remove_dir_all(&root);
}
