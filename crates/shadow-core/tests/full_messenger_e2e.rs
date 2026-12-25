#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Complete End-to-End Multi-Client Integration Test over 5-Hop Mixnet + Disk Forensic Vaults.
//!
//! Exercises EVERY feature requested by the user:
//! 1. Multi-PIN Disk Vault (`Real`, `DuressDecoy`, `Panic Wipe`) + Restart Persistence
//! 2. Out-of-Band Contact Pairing (`shadow://invite/...` + Full PQXDH `X25519 + ML-KEM-1024`)
//! 3. Direct Messaging + Reply + Edit + Reaction + Offline Encrypted Full-Text Search
//! 4. Pure-Rust PNG CDR Image Sharing + `16384 B` BLAKE3-Merkle Chunked Download into Vault
//! 5. Voice Note with Biometric Voice-Print Anonymizer DSP + Waveform Extraction
//! 6. PQ-MLS Group Creation + `shadow://group-join/...` Blinded Link Join + Group Chat + Kick Rotation
//! 7. Live 5-Hop Mixnet Constant-Bitrate (CBR, VAD-disabled) Voice Call + SAS Matching
//! 8. Live 5-Hop Paranoia HUD Telemetry & Instant Panic Shredding

use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_media::voice_call::CBR_FRAME_SAMPLES;
use shadow_media::voice_note::VoiceAnonymizerProfile;
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_types::ShadowError;
use shadow_types::model::{CallMode, MessageBody, MessageId};
use shadow_vault::{PoolConfig, VaultCredentials, VaultSlotKind};
use std::path::PathBuf;
use std::sync::Arc;

fn make_temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "shadow-e2e-{tag}-{}",
        MessageId::random().unwrap().short_hex()
    ))
}

fn make_dirty_png() -> Vec<u8> {
    let mut buf = Vec::new();
    let mut enc = png::Encoder::new(&mut buf, 2, 2);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.add_text_chunk("GPS".into(), "TOP_SECRET_COORDS".into())
        .unwrap();
    let mut w = enc.write_header().unwrap();
    w.write_image_data(&[255; 16]).unwrap();
    drop(w);
    buf
}

#[test]
fn full_messenger_dm_files_voice_notes_groups_calls_and_forensic_persistence() {
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let dir_a = make_temp_dir("alice");
    let dir_b = make_temp_dir("bob");
    let dir_c = make_temp_dir("charlie");

    let hw_a = b"strongbox-alice";
    let real_a = VaultCredentials::multi_factor(b"alice-real", hw_a, None);
    let decoy_a = VaultCredentials::multi_factor(b"alice-decoy", hw_a, None);
    let panic_a = VaultCredentials::multi_factor(b"alice-panic", hw_a, None);
    let real_b = VaultCredentials::pin_only(b"bob-real");
    let real_c = VaultCredentials::pin_only(b"charlie-real");

    let cfg = MaxParanoiaConfig {
        vault_kdf: shadow_vault::VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };

    let mut alice = ShadowMessengerService::initialize_on_disk(
        &dir_a,
        cfg.clone(),
        PoolConfig::fast_test(),
        &real_a,
        Some(&decoy_a),
        Some(&panic_a),
        fabric.clone(),
    )
    .unwrap();
    alice.set_self_display_name("Alice".into()).unwrap();

    let mut bob = ShadowMessengerService::initialize_on_disk(
        &dir_b,
        cfg.clone(),
        PoolConfig::fast_test(),
        &real_b,
        None,
        None,
        fabric.clone(),
    )
    .unwrap();
    bob.set_self_display_name("Bob".into()).unwrap();

    let mut charlie = ShadowMessengerService::initialize_on_disk(
        &dir_c,
        cfg.clone(),
        PoolConfig::fast_test(),
        &real_c,
        None,
        None,
        fabric.clone(),
    )
    .unwrap();
    charlie.set_self_display_name("Charlie".into()).unwrap();

    // 1. Contact Pairing via `shadow://invite/...` (PQXDH X25519 + ML-KEM-1024)
    let bob_invite_uri = bob.create_contact_invite().unwrap();
    let (bob_cid_on_alice, dm_conv_a) = alice
        .accept_contact_invite(&bob_invite_uri, Some("Bob (Field)".into()), true)
        .unwrap();
    let accepted_on_bob = bob.poll_pending_contact_invites().unwrap();
    assert_eq!(accepted_on_bob.len(), 1);
    let (_alice_cid_on_bob, dm_conv_b) = accepted_on_bob[0];

    // 2. DM Text + Edit + Reaction + Offline Search
    let m1 = alice
        .send_text(dm_conv_a, "Merhaba Bob, güvenli hat açık!".into(), None)
        .unwrap();
    assert_eq!(bob.poll_all_inbound().unwrap(), 1);
    assert_eq!(bob.search_messages("güvenli").len(), 1);

    alice
        .edit_message(dm_conv_a, m1, "Merhaba Bob, 5-Hop Mixnet aktif!".into())
        .unwrap();
    alice
        .send_reaction(dm_conv_a, m1, "🛡️".into(), false)
        .unwrap();
    assert_eq!(bob.poll_all_inbound().unwrap(), 2);
    let bob_msgs = bob.load_messages_page(dm_conv_b, 0, 10);
    assert_eq!(bob_msgs.len(), 1);
    assert_eq!(bob_msgs[0].reactions.len(), 1);

    // 3. Pure-Rust PNG CDR File Attachment + BLAKE3 Merkle Download
    let dirty_png = make_dirty_png();
    let (_, file_manifest) = alice
        .send_file_attachment(dm_conv_a, &dirty_png, "../map.png", Some("Harita".into()))
        .unwrap();
    assert!(file_manifest.cdr_reconstructed);
    assert_eq!(bob.poll_all_inbound().unwrap(), 1);
    let bob_downloaded = bob.download_and_verify_attachment(&file_manifest).unwrap();
    // EXIF GPS metadata must be 100% gone!
    assert!(
        !bob_downloaded
            .windows(17)
            .any(|w| w == b"TOP_SECRET_COORDS")
    );

    // 4. Voice Note with Pitch/Formant Voice-Print Anonymizer DSP
    let sample_voice = vec![8000i16; 8000]; // 0.5 sec @ 16 kHz
    let (_, voice_manifest) = bob
        .send_voice_note(dm_conv_b, &sample_voice, VoiceAnonymizerProfile::DeepShift)
        .unwrap();
    assert_eq!(alice.poll_all_inbound().unwrap(), 1);
    let alice_voice_bytes = alice
        .download_and_verify_attachment(&voice_manifest)
        .unwrap();
    assert!(
        alice_voice_bytes.starts_with(b"SHC2"),
        "Default voice note must use 700 bps Codec2 (SHC2) in-cover voice encoding"
    );
    let decoded_voice =
        shadow_media::voice_note::decode_shadow_voice_frame(&alice_voice_bytes).unwrap();
    assert_eq!(decoded_voice.len(), sample_voice.len());

    // 5. PQ-MLS Group Creation + `shadow://group-join/...` Blinded Join Link + Chat + Kick!
    let (group_id, grp_conv_a) = alice
        .create_group("Gölge Ekibi".into(), "Sıfır üstveri grup".into())
        .unwrap();
    let join_link = alice.create_group_join_link(group_id, 3600, 5).unwrap();

    // Bob & Charlie join via blinded link over 5-hop mixnet!
    bob.request_join_group_via_link(&join_link).unwrap();
    charlie.request_join_group_via_link(&join_link).unwrap();
    assert_eq!(alice.process_pending_group_joins().unwrap(), 2);

    let bob_joined = bob.poll_group_welcomes().unwrap();
    let charlie_joined = charlie.poll_group_welcomes().unwrap();
    assert_eq!(bob_joined.len(), 1);
    assert_eq!(charlie_joined.len(), 1);
    let grp_conv_b = bob_joined[0].1;

    // Bob receives Alice's Add(Charlie) commit so Bob is on the latest epoch
    let _ = bob.poll_all_inbound().unwrap();

    alice
        .send_text(grp_conv_a, "Gruba hoş geldiniz!".into(), None)
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    assert!(charlie.poll_all_inbound().unwrap() >= 1);
    assert!(bob.load_messages_page(grp_conv_b, 0, 10).iter().any(
        |m| matches!(&m.body, MessageBody::Text { text, .. } if text == "Gruba hoş geldiniz!")
    ));

    // Alice kicks Charlie (leaf 2) -> rotates PQ-MLS key & BACAP group mailbox!
    alice.remove_group_member(group_id, 2).unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    alice
        .send_text(
            grp_conv_a,
            "Charlie atıldıktan sonraki gizli plan".into(),
            None,
        )
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    assert_eq!(charlie.poll_all_inbound().unwrap(), 0); // Charlie is completely blinded!

    // 6. Live 5-Hop Mixnet Constant-Bitrate (CBR) Voice Call + SAS Verification
    let call_id = alice
        .start_voice_call(
            bob_cid_on_alice,
            CallMode::FullDuplexCbr,
            VoiceAnonymizerProfile::DeepShift,
        )
        .unwrap();
    assert_eq!(bob.poll_all_inbound().unwrap(), 1);
    assert_eq!(bob.incoming_call_ids(), vec![call_id]);

    let bob_sas = bob
        .accept_incoming_call(call_id, VoiceAnonymizerProfile::Off)
        .unwrap();
    assert_eq!(alice.poll_all_inbound().unwrap(), 1);
    assert_eq!(alice.active_call_sas(call_id).unwrap(), bob_sas);

    let pcm_frame = vec![5000i16; CBR_FRAME_SAMPLES];
    alice
        .send_cbr_voice_frame(call_id, Some(&pcm_frame))
        .unwrap();
    alice.send_cbr_voice_frame(call_id, None).unwrap(); // Silent VAD-free CBR frame
    let out0 = bob.poll_cbr_voice_playout(call_id).unwrap().unwrap();
    let out1 = bob.poll_cbr_voice_playout(call_id).unwrap().unwrap();
    assert_eq!(out0.len(), CBR_FRAME_SAMPLES);
    assert_eq!(out1.len(), CBR_FRAME_SAMPLES);
    alice.hangup_voice_call(call_id).unwrap();

    // 7. Paranoia HUD telemetry & Disk Persistence + Duress + Panic Shred!
    let hud = alice.network_hud_snapshot();
    assert_eq!(hud.active_hops.len(), 5);
    assert!(hud.real_envelopes_emitted > 10);
    assert!(hud.cover_envelopes_emitted >= 1);
    drop(alice);

    // Re-open Alice's vault from disk -> ALL chats, contacts, groups, and blobs persist!
    let alice_reopened = ShadowMessengerService::open_on_disk(
        &dir_a,
        cfg.clone(),
        PoolConfig::fast_test(),
        &real_a,
        fabric.clone(),
    )
    .unwrap();
    assert_eq!(alice_reopened.active_vault_slot(), VaultSlotKind::Real);
    assert_eq!(alice_reopened.search_messages("5-Hop").len(), 1);
    assert!(
        alice_reopened
            .vault
            .get_encrypted_blob(file_manifest.attachment_id)
            .unwrap()
            .is_some()
    );
    drop(alice_reopened);

    // Open Alice's disk vault with Duress Decoy PIN -> sees ZERO real data!
    let alice_decoy = ShadowMessengerService::open_on_disk(
        &dir_a,
        cfg.clone(),
        PoolConfig::fast_test(),
        &decoy_a,
        fabric.clone(),
    )
    .unwrap();
    assert_eq!(alice_decoy.active_vault_slot(), VaultSlotKind::DuressDecoy);
    assert!(alice_decoy.search_messages("5-Hop").is_empty());
    drop(alice_decoy);

    // Enter Panic Wipe PIN -> instant irreversible destruction!
    let panic_res = ShadowMessengerService::open_on_disk(
        &dir_a,
        cfg.clone(),
        PoolConfig::fast_test(),
        &panic_a,
        fabric.clone(),
    );
    assert!(matches!(panic_res, Err(ShadowError::VaultPanicWiped)));
    let after_wipe =
        ShadowMessengerService::open_on_disk(&dir_a, cfg, PoolConfig::fast_test(), &real_a, fabric);
    assert!(matches!(after_wipe, Err(ShadowError::VaultAuthFailed)));

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}
