#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Exhaustive End-to-End Pairing, Static QR, Link Extraction, Async Tor/PendingNetwork,
//! Offline `.shadowcard`, Group Join, Multi-Plane Zero-Server, Air-Gap QR Fountain,
//! and FFI JSON Contract Verification Suite!

use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_mailbox::rendezvous::{
    COMPACT_CONTACT_INVITE_PREFIX, COMPACT_GROUP_JOIN_PREFIX, CONTACT_INVITE_PREFIX,
    CompactContactInvitePointer, ParsedContactInviteUri, ParsedGroupJoinUri,
    extract_and_normalize_invite_uri,
};
use shadow_public_net::config::{GlobalNetProfile, PublicNetConfig};
use shadow_public_net::fabric::GlobalZeroServerFabric;
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_types::model::{MessageBody, MessageId, VerificationLevel};
use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn make_temp_vault_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "piristu-pairing-test-{tag}-{}",
        MessageId::random().unwrap().short_hex()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn new_disk_user(
    dir: &Path,
    pin: &[u8],
    name: &str,
    fabric: Arc<dyn MixnetFabric>,
) -> ShadowMessengerService {
    let cfg = MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };
    let pcfg = PoolConfig::fast_test();
    let creds = VaultCredentials::multi_factor(pin, b"hw-strongbox-pepper-32b-testing!", None);
    let mut svc =
        ShadowMessengerService::initialize_on_disk(dir, cfg, pcfg, &creds, None, None, fabric)
            .unwrap();
    svc.set_self_display_name(name.into()).unwrap();
    svc
}

fn reopen_disk_user(
    dir: &Path,
    pin: &[u8],
    fabric: Arc<dyn MixnetFabric>,
) -> ShadowMessengerService {
    let cfg = MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };
    let pcfg = PoolConfig::fast_test();
    let creds = VaultCredentials::multi_factor(pin, b"hw-strongbox-pepper-32b-testing!", None);
    ShadowMessengerService::open_on_disk(dir, cfg, pcfg, &creds, fabric).unwrap()
}

#[test]
fn compact_contact_qr_and_link_pairing_reuse_prose_idempotency_and_smp_e2e() {
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let dir_a = make_temp_vault_dir("compact-a");
    let dir_b = make_temp_vault_dir("compact-b");

    let mut alice = new_disk_user(&dir_a, b"112233", "Alice", Arc::clone(&fabric));
    let mut bob = new_disk_user(&dir_b, b"445566", "Bob", Arc::clone(&fabric));

    // 1. Static QR guarantee: compact URI <= 350 chars AND reuse_existing=true returns IDENTICAL URI!
    let b1 = alice.get_or_create_contact_invite_detailed(true).unwrap();
    assert!(b1.uri.starts_with(COMPACT_CONTACT_INVITE_PREFIX));
    assert!(
        b1.uri.len() <= 350,
        "compact URI must fit in a single static QR: got {} chars",
        b1.uri.len()
    );
    assert!(b1.offline_uri.starts_with(CONTACT_INVITE_PREFIX));

    let b2 = alice.get_or_create_contact_invite_detailed(true).unwrap();
    assert_eq!(
        b1.uri, b2.uri,
        "reuse_existing=true must return identical static QR URI"
    );
    assert_eq!(b1.offline_uri, b2.offline_uri);

    // Explicit force-new (`reuse_existing=false`) generates a fresh single-use invite
    let b3 = alice.get_or_create_contact_invite_detailed(false).unwrap();
    assert_ne!(
        b1.uri, b3.uri,
        "reuse_existing=false must mint a fresh invite"
    );

    // 2. Cryptographic inspection without network
    let preview_self = alice.inspect_invite_uri(&b1.uri).unwrap();
    assert_eq!(preview_self.kind, "contact");
    assert_eq!(preview_self.format, "compact");
    assert_eq!(preview_self.display_name, "Alice");
    assert!(preview_self.is_self);
    assert!(!preview_self.is_expired);

    let preview_peer = bob.inspect_invite_uri(&b1.uri).unwrap();
    assert_eq!(preview_peer.kind, "contact");
    assert_eq!(preview_peer.format, "compact");
    assert_eq!(preview_peer.display_name, "Alice");
    assert!(!preview_peer.is_self);
    assert!(!preview_peer.is_expired);

    // 3. Self-invite MUST be rejected cleanly (both compact and full!)
    assert!(
        alice
            .accept_contact_invite_detailed(&b1.uri, None, true)
            .is_err()
    );
    assert!(
        alice
            .accept_contact_invite_detailed(&b1.offline_uri, None, true)
            .is_err()
    );

    // 4. Prose-embedded & trailing Turkish/English word extraction MUST NOT corrupt URI!
    let dirty_turkish = format!("Selam, Piristu linkim:\n  {} merhaba arkadaslar!\n", b1.uri);
    assert_eq!(
        extract_and_normalize_invite_uri(&dirty_turkish).as_deref(),
        Some(b1.uri.as_str())
    );
    let upper_scheme = b1.uri.replacen("piristu://i/", "PIRISTU://I/", 1);
    assert_eq!(
        extract_and_normalize_invite_uri(&format!("Add me: {upper_scheme} thanks")).as_deref(),
        Some(b1.uri.as_str())
    );

    // 5. Bob accepts dirty Turkish-prose wrapped link as QR-verified
    let outcome = bob
        .accept_contact_invite_detailed(&dirty_turkish, Some("Alice QR".into()), true)
        .unwrap();
    let shadow_core::service::ContactAcceptOutcome::Paired {
        contact_id: bob_alice_cid,
        conversation_id: bob_dm_id,
        display_name,
    } = outcome
    else {
        panic!("expected immediate Paired outcome on shared fabric");
    };
    assert_eq!(display_name, "Alice");

    // 6. Idempotent duplicate accept returns exact same contact & DM without cloning!
    let dup_outcome = bob
        .accept_contact_invite_detailed(&b1.uri, None, true)
        .unwrap();
    match dup_outcome {
        shadow_core::service::ContactAcceptOutcome::Paired {
            contact_id,
            conversation_id,
            ..
        } => {
            assert_eq!(contact_id, bob_alice_cid);
            assert_eq!(conversation_id, bob_dm_id);
        }
        _ => panic!("duplicate accept must return Paired idempotently"),
    }
    assert_eq!(bob.list_contacts().len(), 1);
    assert_eq!(
        bob.list_contacts()[0].verification,
        VerificationLevel::QrNfcVerified
    );

    // 7. Alice polls inbound handshake and completes mutual pairing with matching SAS!
    let newly_paired = alice.poll_pending_contact_invites().unwrap();
    assert_eq!(newly_paired.len(), 1);
    let (alice_bob_cid, alice_dm_id) = newly_paired[0];
    assert_eq!(
        alice.list_contacts()[0].sas_fingerprint,
        bob.list_contacts()[0].sas_fingerprint
    );

    // 8. Bidirectional PQ Triple-Ratchet messaging works immediately!
    bob.send_text(
        bob_dm_id,
        "Merhaba Alice, QR ile anında eşleştik!".into(),
        None,
    )
    .unwrap();
    assert!(alice.poll_all_inbound().unwrap() >= 1);
    let alice_msgs = alice.load_messages_page(alice_dm_id, 0, 10);
    assert!(alice_msgs.iter().any(|m| matches!(
        &m.body,
        MessageBody::Text { text, .. } if text == "Merhaba Alice, QR ile anında eşleştik!"
    )));

    alice
        .send_text(
            alice_dm_id,
            "Harika Bob, çift yönlü tam şifreli!".into(),
            None,
        )
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    let bob_msgs = bob.load_messages_page(bob_dm_id, 0, 10);
    assert!(bob_msgs.iter().any(|m| matches!(
        &m.body,
        MessageBody::Text { text, .. } if text == "Harika Bob, çift yönlü tam şifreli!"
    )));

    // 9. 4-Step ZK-SMP verification succeeds with matching secret!
    alice
        .start_smp_verification(alice_bob_cid, "Gizli parola?".into(), "kripton-42")
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    assert_eq!(
        bob.pending_smp_question(&bob_alice_cid).as_deref(),
        Some("Gizli parola?")
    );
    bob.respond_smp_verification(bob_alice_cid, None, "kripton-42")
        .unwrap();
    assert!(alice.poll_all_inbound().unwrap() >= 1);
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    assert!(alice.poll_all_inbound().unwrap() >= 1);
    assert_eq!(
        alice.list_contacts()[0].verification,
        VerificationLevel::SmpVerified
    );
    assert_eq!(
        bob.list_contacts()[0].verification,
        VerificationLevel::SmpVerified
    );

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn async_offline_pending_compact_invite_survives_vault_restart_and_auto_completes() {
    // Alice mints invite on isolated offline fabric (card NOT yet published to shared network!).
    let offline_fab_a: Arc<dyn MixnetFabric> =
        SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let shared_fabric: Arc<dyn MixnetFabric> =
        SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let dir_a = make_temp_vault_dir("async-a");
    let dir_b = make_temp_vault_dir("async-b");

    let mut alice = new_disk_user(
        &dir_a,
        b"121212",
        "Alice Offline",
        Arc::clone(&offline_fab_a),
    );
    let bundle = alice.create_contact_invite_detailed().unwrap();
    drop(alice);

    // Bob scans Alice's compact QR while card cells have NOT reached the shared network yet -> PendingNetwork!
    let mut bob = new_disk_user(&dir_b, b"343434", "Bob Online", Arc::clone(&shared_fabric));
    let outcome = bob
        .accept_contact_invite_detailed(&bundle.uri, Some("Alice Delayed".into()), true)
        .unwrap();
    assert!(matches!(
        outcome,
        shadow_core::service::ContactAcceptOutcome::PendingNetwork { .. }
    ));
    assert_eq!(bob.pending_compact_invite_count(), 1);
    // Re-scanning the same pending URI MUST NOT create duplicate queue entries
    let _ = bob
        .accept_contact_invite_detailed(&bundle.uri, Some("Alice Delayed".into()), true)
        .unwrap();
    assert_eq!(bob.pending_compact_invite_count(), 1);
    drop(bob);

    // Reopen BOTH vaults on the shared network (simulating Tor coming online after app restart!)
    let mut alice2 = reopen_disk_user(&dir_a, b"121212", Arc::clone(&shared_fabric));
    // Re-publish Alice's persisted sealed_card_cells onto the newly connected shared fabric
    // (simulating live network publish once Tor connects!)
    let ptr = CompactContactInvitePointer::from_uri(&bundle.uri).unwrap();
    let persisted = alice2
        .vault
        .store
        .runtime
        .pending_contact_invites
        .iter()
        .find(|p| p.card_epoch_id == Some(ptr.card_epoch_id))
        .unwrap()
        .sealed_card_cells
        .clone();
    for raw in persisted {
        let env = shadow_types::WireEnvelope::new_checked(raw).unwrap();
        shared_fabric
            .deposit_through_mixnet(ptr.card_epoch_id, env, true)
            .unwrap();
    }

    // Bob reopens from disk -> pending_compact_invite_count == 1 persisted across restart!
    let mut bob2 = reopen_disk_user(&dir_b, b"343434", Arc::clone(&shared_fabric));
    assert_eq!(bob2.pending_compact_invite_count(), 1);

    // Bob polls -> automatically resolves PendingNetwork & pairs WITHOUT re-scanning!
    let bob_paired = bob2.poll_pending_contact_invites().unwrap();
    assert_eq!(bob_paired.len(), 1);
    assert_eq!(bob2.pending_compact_invite_count(), 0);
    assert_eq!(bob2.list_contacts().len(), 1);
    assert_eq!(bob2.list_contacts()[0].display_name, "Alice Offline");

    // Alice polls -> receives Bob's handshake & pairs!
    let alice_paired = alice2.poll_pending_contact_invites().unwrap();
    assert_eq!(alice_paired.len(), 1);
    assert_eq!(
        alice2.list_contacts()[0].sas_fingerprint,
        bob2.list_contacts()[0].sas_fingerprint
    );

    // End-to-end message confirms full ratchet symmetry!
    let (_, bob_dm) = bob_paired[0];
    let (_, alice_dm) = alice_paired[0];
    bob2.send_text(bob_dm, "Gecikmeli Tor eşleşmesi kusursuz!".into(), None)
        .unwrap();
    assert!(alice2.poll_all_inbound().unwrap() >= 1);
    assert!(alice2.load_messages_page(alice_dm, 0, 10).iter().any(
        |m| matches!(&m.body, MessageBody::Text { text, .. } if text.contains("Gecikmeli Tor"))
    ));

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn offline_full_shadowcard_hard_wrapped_and_tamper_rejection() {
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let dir_a = make_temp_vault_dir("offline-card-a");
    let dir_b = make_temp_vault_dir("offline-card-b");

    let mut alice = new_disk_user(&dir_a, b"777777", "Alice Card", Arc::clone(&fabric));
    let mut bob = new_disk_user(&dir_b, b"888888", "Bob Card", Arc::clone(&fabric));

    let bundle = alice.create_contact_invite_detailed().unwrap();
    // Simulate a 64-column hard-wrapped email/file `.shadowcard` PLUS trailing prose!
    let payload_only = bundle
        .offline_uri
        .strip_prefix(CONTACT_INVITE_PREFIX)
        .unwrap();
    let mut hard_wrapped = String::from("Piristu Offline Card:\r\nshadow://invite/");
    for chunk in payload_only.as_bytes().chunks(64) {
        hard_wrapped.push_str(std::str::from_utf8(chunk).unwrap());
        hard_wrapped.push_str("\r\n");
    }
    hard_wrapped.push_str("\r\nBest regards from Alice!");

    let parsed = ParsedContactInviteUri::parse(&hard_wrapped).unwrap();
    assert!(matches!(parsed, ParsedContactInviteUri::Full(_)));

    let outcome = bob
        .accept_contact_invite_detailed(&hard_wrapped, None, false)
        .unwrap();
    assert!(matches!(
        outcome,
        shadow_core::service::ContactAcceptOutcome::Paired { .. }
    ));
    assert_eq!(
        bob.list_contacts()[0].verification,
        VerificationLevel::Unverified
    );
    assert_eq!(alice.poll_pending_contact_invites().unwrap().len(), 1);

    // Tampered compact URI MUST fail signature verification
    let mut tampered = bundle.uri.clone().into_bytes();
    let flip_idx = tampered.len() - 5;
    tampered[flip_idx] = if tampered[flip_idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered_str = String::from_utf8(tampered).unwrap();
    assert!(bob.inspect_invite_uri(&tampered_str).is_err());
    assert!(
        bob.accept_contact_invite_detailed(&tampered_str, None, false)
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn compact_and_full_group_join_links_revocation_and_3way_pq_mls_messaging() {
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let dir_a = make_temp_vault_dir("grp-a");
    let dir_b = make_temp_vault_dir("grp-b");
    let dir_c = make_temp_vault_dir("grp-c");

    let mut alice = new_disk_user(&dir_a, b"111111", "Alice Admin", Arc::clone(&fabric));
    let mut bob = new_disk_user(&dir_b, b"222222", "Bob Member", Arc::clone(&fabric));
    let mut charlie = new_disk_user(&dir_c, b"333333", "Charlie Member", Arc::clone(&fabric));

    let (gid, alice_gconv) = alice
        .create_group("Piristu Ops".into(), "PQ-MLS 3-way test".into())
        .unwrap();
    let g_bundle = alice
        .create_group_join_link_detailed(gid, 86_400, 2)
        .unwrap();
    assert!(g_bundle.uri.starts_with(COMPACT_GROUP_JOIN_PREFIX));
    assert!(
        g_bundle.uri.len() <= 400,
        "compact group URI must fit in a single static QR: got {} chars",
        g_bundle.uri.len()
    );

    // Inspect group invite preview
    let g_preview = bob.inspect_invite_uri(&g_bundle.uri).unwrap();
    assert_eq!(g_preview.kind, "group");
    assert_eq!(g_preview.format, "compact");
    assert_eq!(g_preview.display_name, "Piristu Ops");
    assert!(!g_preview.is_expired);

    // Already-a-member guard: Alice cannot join her own group!
    assert!(
        alice
            .request_join_group_via_link_detailed(&g_bundle.uri)
            .is_err()
    );

    // Bob joins via prose-wrapped compact `piristu://g/...` URI!
    let prose_group = format!("Grubumuza katıl: {} hemen bekliyoruz!", g_bundle.uri);
    assert!(matches!(
        ParsedGroupJoinUri::parse(&prose_group).unwrap(),
        ParsedGroupJoinUri::Compact(_)
    ));
    let bob_join = bob
        .request_join_group_via_link_detailed(&prose_group)
        .unwrap();
    assert!(matches!(
        bob_join,
        shadow_core::service::GroupJoinOutcome::Requested { .. }
    ));

    // Charlie joins via full offline `.shadowcard` URI!
    let charlie_join = charlie
        .request_join_group_via_link_detailed(&g_bundle.offline_uri)
        .unwrap();
    assert!(matches!(
        charlie_join,
        shadow_core::service::GroupJoinOutcome::Requested { .. }
    ));

    // Alice admits both Bob & Charlie!
    assert_eq!(alice.process_pending_group_joins().unwrap(), 2);
    let bob_welcomes = bob.poll_group_welcomes().unwrap();
    let charlie_welcomes = charlie.poll_group_welcomes().unwrap();
    assert_eq!(bob_welcomes.len(), 1);
    assert_eq!(charlie_welcomes.len(), 1);
    let (_, bob_gconv) = bob_welcomes[0];
    let (_, charlie_gconv) = charlie_welcomes[0];

    // 3-way PQ-MLS messaging!
    alice
        .send_text(alice_gconv, "Hoş geldiniz Bob ve Charlie!".into(), None)
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    assert!(charlie.poll_all_inbound().unwrap() >= 1);
    assert!(bob.load_messages_page(bob_gconv, 0, 10).iter().any(
        |m| matches!(&m.body, MessageBody::Text { text, .. } if text.contains("Hoş geldiniz"))
    ));
    assert!(charlie.load_messages_page(charlie_gconv, 0, 10).iter().any(
        |m| matches!(&m.body, MessageBody::Text { text, .. } if text.contains("Hoş geldiniz"))
    ));

    // Revocation check: mint a fresh link, revoke it, and verify join is NOT admitted!
    let rev_bundle = alice
        .create_group_join_link_detailed(gid, 86_400, 5)
        .unwrap();
    let tok_id = alice
        .get_group_metadata(&gid)
        .unwrap()
        .join_links
        .last()
        .unwrap()
        .token_id;
    alice.revoke_group_join_link(gid, tok_id).unwrap();
    let dir_d = make_temp_vault_dir("grp-d");
    let mut dave = new_disk_user(&dir_d, b"444444", "Dave Revoked", Arc::clone(&fabric));
    let _ = dave.request_join_group_via_link_detailed(&rev_bundle.uri);
    assert_eq!(alice.process_pending_group_joins().unwrap(), 0);

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
    let _ = std::fs::remove_dir_all(&dir_d);
}

#[test]
fn multi_plane_global_zero_server_fabric_compact_contact_and_group_pairing() {
    for profile in [
        GlobalNetProfile::SinglePlaneTorOnly,
        GlobalNetProfile::BalancedDualPlane,
        GlobalNetProfile::MaxParanoiaMultiPlane,
    ] {
        let cfg = PublicNetConfig {
            profile,
            local_simulation_only: true,
            ..Default::default()
        };
        let shared_fab: Arc<dyn MixnetFabric> = GlobalZeroServerFabric::new(cfg).unwrap();

        let dir_a = make_temp_vault_dir(&format!("pubnet-{profile:?}-a"));
        let dir_b = make_temp_vault_dir(&format!("pubnet-{profile:?}-b"));

        let mut alice = new_disk_user(&dir_a, b"555555", "Alice Global", Arc::clone(&shared_fab));
        let mut bob = new_disk_user(&dir_b, b"666666", "Bob Global", Arc::clone(&shared_fab));

        // Compact 17-cell PQ contact invite over GlobalZeroServerFabric!
        let bundle = alice.create_contact_invite_detailed().unwrap();
        let out = bob
            .accept_contact_invite_detailed(&bundle.uri, None, true)
            .unwrap();
        let shadow_core::service::ContactAcceptOutcome::Paired {
            conversation_id: bob_dm,
            ..
        } = out
        else {
            panic!(
                "profile {profile:?}: compact contact pairing should resolve over shared GlobalZeroServerFabric"
            );
        };
        let alice_paired = alice.poll_pending_contact_invites().unwrap();
        assert_eq!(
            alice_paired.len(),
            1,
            "profile {profile:?}: Alice must receive Bob's handshake"
        );
        let (_, alice_dm) = alice_paired[0];

        bob.send_text(bob_dm, format!("Global {profile:?} ok!"), None)
            .unwrap();
        assert!(alice.poll_all_inbound().unwrap() >= 1);
        assert!(
            alice.load_messages_page(alice_dm, 0, 10).iter().any(
                |m| matches!(&m.body, MessageBody::Text { text, .. } if text.contains("Global"))
            )
        );

        // Compact group invite over GlobalZeroServerFabric too!
        let (gid, alice_gconv) = alice
            .create_group(format!("Group {profile:?}"), "Global test".into())
            .unwrap();
        let g_bundle = alice.create_group_join_link_detailed(gid, 3600, 5).unwrap();
        let g_out = bob
            .request_join_group_via_link_detailed(&g_bundle.uri)
            .unwrap();
        assert!(matches!(
            g_out,
            shadow_core::service::GroupJoinOutcome::Requested { .. }
        ));
        assert_eq!(alice.process_pending_group_joins().unwrap(), 1);
        let bob_welcomes = bob.poll_group_welcomes().unwrap();
        assert_eq!(bob_welcomes.len(), 1);
        let (_, bob_gconv) = bob_welcomes[0];
        alice
            .send_text(alice_gconv, format!("Group {profile:?} hello!"), None)
            .unwrap();
        assert!(bob.poll_all_inbound().unwrap() >= 1);
        assert!(
            bob.load_messages_page(bob_gconv, 0, 10).iter().any(
                |m| matches!(&m.body, MessageBody::Text { text, .. } if text.contains("Group"))
            )
        );

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }
}

#[test]
#[ignore = "Requires live internet + 3-hop Arti Tor + public Nostr relays"]
fn live_3hop_tor_compact_group_join_e2e() {
    let dir_a = make_temp_vault_dir("live-tor-grp-a");
    let dir_b = make_temp_vault_dir("live-tor-grp-b");

    let cfg_a = PublicNetConfig {
        profile: GlobalNetProfile::SinglePlaneTorOnly,
        local_simulation_only: false,
        cache_dir: Some(dir_a.join("tor_cache").to_string_lossy().to_string()),
        ..Default::default()
    };
    let cfg_b = PublicNetConfig {
        profile: GlobalNetProfile::SinglePlaneTorOnly,
        local_simulation_only: false,
        cache_dir: Some(dir_b.join("tor_cache").to_string_lossy().to_string()),
        ..Default::default()
    };
    let fab_a = GlobalZeroServerFabric::new(cfg_a).unwrap();
    let fab_b = GlobalZeroServerFabric::new(cfg_b).unwrap();
    fab_a.spawn_staggered_bootstrap();
    fab_b.spawn_staggered_bootstrap();

    println!("Waiting for BOTH Alice & Bob live 3-hop Tor bootstrap...");
    for i in 0..90 {
        let ha = fab_a.real_mixnet_hops();
        let hb = fab_b.real_mixnet_hops();
        if ha >= 3 && hb >= 3 {
            println!("Tor READY after {}s (Alice={ha} hops, Bob={hb} hops)", i);
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!(fab_a.real_mixnet_hops() >= 3, "Alice Tor bootstrap failed");
    assert!(fab_b.real_mixnet_hops() >= 3, "Bob Tor bootstrap failed");

    let mut alice = new_disk_user(
        &dir_a,
        b"123456",
        "AliceLive",
        Arc::clone(&fab_a) as Arc<dyn MixnetFabric>,
    );
    let mut bob = new_disk_user(
        &dir_b,
        b"654321",
        "BobLive",
        Arc::clone(&fab_b) as Arc<dyn MixnetFabric>,
    );

    let (gid, _alice_gconv) = alice
        .create_group("PiristuLiveGrp".into(), "Live Tor Diag".into())
        .unwrap();
    let g_bundle = alice
        .create_group_join_link_detailed(gid, 86_400, 25)
        .unwrap();
    println!(
        "Alice created compact Group QR URI len={} offline_len={}",
        g_bundle.uri.len(),
        g_bundle.offline_uri.len()
    );
    println!(
        "Alice reports right after create_group_join_link: {:?}",
        fab_a.plane_reports()[0]
    );

    // Give Tor publish worker 6 seconds to push GroupInviteCard to Nostr relays
    std::thread::sleep(std::time::Duration::from_secs(6));
    println!("Alice reports after 6s: {:?}", fab_a.plane_reports()[0]);

    let join_out = bob
        .request_join_group_via_link_detailed(&g_bundle.uri)
        .unwrap();
    println!("Bob initial request_join_group_via_link_detailed -> {join_out:?}");

    let mut bob_joined = false;
    for tick in 1..=35 {
        let a_adm = alice.process_pending_group_joins().unwrap();
        let b_wel = bob.poll_group_welcomes().unwrap();
        let b_pending_compact = bob.pending_compact_invite_count();
        println!(
            "[tick {tick:02}] alice_admitted={a_adm} bob_welcomes={} bob_pending_compact={b_pending_compact} | A_tor={:?} | B_tor={:?}",
            b_wel.len(),
            fab_a.plane_reports()[0].shares_sent,
            fab_b.plane_reports()[0].shares_sent,
        );
        if !b_wel.is_empty() {
            bob_joined = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    assert!(
        bob_joined,
        "Bob did NOT receive PQ-MLS Welcome over live 3-hop Tor!"
    );
}

#[test]
fn static_qr_invite_pairs_multiple_friends_simultaneously_without_dropping_second_peer() {
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let dir_a = make_temp_vault_dir("multi-peer-a");
    let dir_b = make_temp_vault_dir("multi-peer-b");
    let dir_c = make_temp_vault_dir("multi-peer-c");

    let mut alice = new_disk_user(&dir_a, b"111111", "Alice", Arc::clone(&fabric));
    let mut bob = new_disk_user(&dir_b, b"222222", "Bob", Arc::clone(&fabric));
    let mut charlie = new_disk_user(&dir_c, b"333333", "Charlie", Arc::clone(&fabric));

    // Alice mints ONE static multi-reader QR invite
    let bundle = alice.get_or_create_contact_invite_detailed(true).unwrap();
    assert!(bundle.uri.starts_with(COMPACT_CONTACT_INVITE_PREFIX));

    // BOTH Bob AND Charlie scan the SAME static QR URI simultaneously!
    let bob_out = bob
        .accept_contact_invite_detailed(&bundle.uri, Some("Alice".into()), true)
        .unwrap();
    let charlie_out = charlie
        .accept_contact_invite_detailed(&bundle.uri, Some("Alice".into()), true)
        .unwrap();
    let bob_dm = match bob_out {
        shadow_core::service::ContactAcceptOutcome::Paired {
            conversation_id, ..
        } => conversation_id,
        other => panic!("Bob expected Paired, got {other:?}"),
    };
    let charlie_dm = match charlie_out {
        shadow_core::service::ContactAcceptOutcome::Paired {
            conversation_id, ..
        } => conversation_id,
        other => panic!("Charlie expected Paired, got {other:?}"),
    };

    // Alice polls ONCE -> MUST accept BOTH Bob AND Charlie without dropping the 2nd peer!
    let accepted = alice.poll_pending_contact_invites().unwrap();
    assert_eq!(
        accepted.len(),
        2,
        "Alice must pair with BOTH Bob and Charlie from a single static QR invite!"
    );
    let names: Vec<String> = alice
        .list_contacts()
        .into_iter()
        .map(|c| c.display_name)
        .collect();
    assert!(names.contains(&"Bob".to_string()), "Missing Bob: {names:?}");
    assert!(
        names.contains(&"Charlie".to_string()),
        "Missing Charlie: {names:?}"
    );

    // Bidirectional PQ-E2EE DMs prove independent sessions for both Bob and Charlie!
    bob.send_text(bob_dm, "Hello from Bob on shared QR".into(), None)
        .unwrap();
    charlie
        .send_text(charlie_dm, "Hello from Charlie on shared QR".into(), None)
        .unwrap();
    let events = alice.poll_all_inbound().unwrap();
    assert!(events >= 2, "Alice must decrypt messages from both peers!");
    let all_texts: Vec<String> = alice
        .list_conversations()
        .into_iter()
        .flat_map(|c| alice.load_messages_page(c.id, 0, 20))
        .filter_map(|m| match &m.body {
            MessageBody::Text { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect();
    assert!(all_texts.iter().any(|t| t == "Hello from Bob on shared QR"));
    assert!(
        all_texts
            .iter()
            .any(|t| t == "Hello from Charlie on shared QR")
    );

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}
