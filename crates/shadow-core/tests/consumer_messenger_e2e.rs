#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-End Consumer Messenger Features Test (`SHADOW-Ω` Modern UX Backend).
//!
//! Verifies every WhatsApp/Signal/Telegram consumer feature wired through real E2EE mixnet + disk vault:
//! 1. Self profile update (name, bio, handle, theme/accent, CDR + Anti-PRNU avatar photo) + silent
//!    encrypted `ProfileUpdate` sync to contacts!
//! 2. 24-hour encrypted Status/Story posting (text + CDR photo), reception on peer, view marking,
//!    and automatic cryptographic expiry shredding!
//! 3. In-chat encrypted Polls (`SendPoll` + `VotePoll` + live tally across Alice & Bob)!
//! 4. Shared Contact cards, Starred messages aggregation, Conversation Media gallery,
//!    Custom Chat Folders, Call Logs (`list_call_logs` / `clear_call_logs`), and History clearing!

use shadow_core::service::ProfileUpdatePatch;
use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_media::voice_note::VoiceAnonymizerProfile;
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_types::model::{CallMode, ChatFolderRecord, MessageBody, MessageId};
use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams};
use std::sync::Arc;

fn make_tiny_png(r: u8, g: u8, b: u8) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, 8, 8);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let mut pixels = Vec::with_capacity(8 * 8 * 4);
        for _ in 0..64 {
            pixels.extend_from_slice(&[r, g, b, 255]);
        }
        writer.write_image_data(&pixels).unwrap();
    }
    out
}

#[test]
fn consumer_profile_stories_polls_media_starred_folders_and_calls_e2e() {
    let fabric: Arc<dyn MixnetFabric> =
        SimulatedMixnetFabric::new_five_hop_diverse().expect("5-hop mixnet");
    let tag = MessageId::random().unwrap().short_hex();
    let alice_dir = std::env::temp_dir().join(format!("shadow-ux-alice-{tag}"));
    let bob_dir = std::env::temp_dir().join(format!("shadow-ux-bob-{tag}"));

    let cfg = MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };
    let pool_cfg = PoolConfig::fast_test();
    let alice_creds = VaultCredentials::multi_factor(b"112233", b"hw-a", None);
    let bob_creds = VaultCredentials::multi_factor(b"445566", b"hw-b", None);

    let mut alice = ShadowMessengerService::initialize_on_disk(
        &alice_dir,
        cfg.clone(),
        pool_cfg,
        &alice_creds,
        None,
        None,
        Arc::clone(&fabric),
    )
    .unwrap();
    let mut bob = ShadowMessengerService::initialize_on_disk(
        &bob_dir,
        cfg,
        pool_cfg,
        &bob_creds,
        None,
        None,
        Arc::clone(&fabric),
    )
    .unwrap();

    // Pair Alice & Bob
    let bob_invite = bob.create_contact_invite().unwrap();
    let (bob_cid_on_alice, alice_dm_conv) = alice
        .accept_contact_invite(&bob_invite, None, true)
        .unwrap();
    let accepted = bob.poll_pending_contact_invites().unwrap();
    assert_eq!(accepted.len(), 1);
    let (alice_cid_on_bob, bob_dm_conv) = accepted[0];

    // 1. Alice updates her consumer profile (name, bio, handle, light theme, emerald accent, CDR avatar)
    let avatar_png = make_tiny_png(16, 185, 129);
    let prof = alice
        .update_self_profile(ProfileUpdatePatch {
            display_name: Some("Deniz Yılmaz".into()),
            bio: Some("Toplantıda · Akşam dönerim".into()),
            handle: Some("@deniz".into()),
            avatar_raw_bytes: Some(avatar_png.clone()),
            avatar_filename: Some("profil.png".into()),
            avatar_color_seed: Some(3),
            theme_mode: Some("light".into()),
            accent_palette: Some("emerald".into()),
            font_scale: Some(1.1),
            expert_mode_enabled: Some(false),
            ..ProfileUpdatePatch::default()
        })
        .unwrap();
    assert_eq!(prof.display_name, "Deniz Yılmaz");
    assert_eq!(prof.bio, "Toplantıda · Akşam dönerim");
    assert_eq!(prof.theme_mode, "light");
    assert_eq!(prof.accent_palette, "emerald");
    assert!(!prof.expert_mode_enabled);
    assert!(prof.avatar_blob_id.is_some());
    assert!(alice.get_self_avatar_bytes().unwrap().is_some());

    // Bob polls mixnet -> receives Alice's silent ProfileUpdate metadata WITHOUT Careless-Whisper auto-downloading avatar!
    let ev = bob.poll_all_inbound().unwrap();
    assert!(ev >= 1);
    let bob_contacts = bob.list_contacts();
    let alice_rec = bob_contacts
        .iter()
        .find(|c| c.id == alice_cid_on_bob)
        .unwrap();
    assert_eq!(alice_rec.display_name, "Deniz Yılmaz");
    assert_eq!(alice_rec.bio, "Toplantıda · Akşam dönerim");
    assert!(
        alice_rec.avatar_blob_id.is_none(),
        "Careless Whisper defense: background poll must NEVER auto-download remote avatar chunks"
    );
    assert!(alice_rec.avatar_manifest.is_some());

    // When Bob explicitly opens Alice's profile, on-demand fetch retrieves and verifies the avatar!
    let fetched_avatar = bob
        .fetch_contact_avatar_on_demand(alice_cid_on_bob)
        .unwrap();
    assert!(fetched_avatar.is_some());
    let alice_rec_after = bob
        .list_contacts()
        .into_iter()
        .find(|c| c.id == alice_cid_on_bob)
        .unwrap();
    assert_eq!(alice_rec_after.avatar_blob_id, fetched_avatar);

    // Bob marks Alice as favorite and gives local note
    let updated_alice = bob
        .update_contact_details(
            alice_cid_on_bob,
            Some(Some("Deniz (Ofis)".into())),
            Some("Proje lideri".into()),
            Some(true),
        )
        .unwrap();
    assert!(updated_alice.favorite);
    assert_eq!(
        updated_alice.local_nickname.as_deref(),
        Some("Deniz (Ofis)")
    );

    // 2. Alice posts a 24h encrypted Status/Story with photo -> Bob receives, views, then expires!
    let story_png = make_tiny_png(59, 130, 246);
    let story = alice
        .post_story(
            "İstanbul'dan günaydın ☀️".into(),
            2,
            Some((&story_png, "gunaydin.png")),
            Some(3600),
        )
        .unwrap();
    assert!(story.is_self);
    assert!(story.media_manifest.is_some());

    assert!(bob.poll_all_inbound().unwrap() >= 1);
    let bob_stories = bob.list_active_stories().unwrap();
    assert_eq!(bob_stories.len(), 1);
    // PRT-28: Emoji presentation selector immediately after an emoji is cleanly preserved!
    assert_eq!(bob_stories[0].text, "İstanbul'dan günaydın ☀️");
    assert!(!bob_stories[0].viewed);
    bob.mark_story_viewed(bob_stories[0].story_id).unwrap();
    assert!(bob.list_active_stories().unwrap()[0].viewed);

    // Simulate 24h expiry -> automatic crypto-shredding of expired story & photo blob!
    let shredded = bob.purge_expired_at(story.expires_at_unix + 10).unwrap();
    assert_eq!(shredded, 1);
    assert!(bob.list_active_stories().unwrap().is_empty());

    // 3. Encrypted In-Chat Poll + Multi-User Voting
    let poll_id = alice
        .send_poll(
            alice_dm_conv,
            "Akşam buluşma saati?".into(),
            vec!["19:00".into(), "20:00".into(), "21:00".into()],
            false,
        )
        .unwrap();
    let alice_tally = alice.vote_poll(alice_dm_conv, poll_id, vec![1]).unwrap();
    assert_eq!(alice_tally.option_counts, vec![0, 1, 0]);

    assert!(bob.poll_all_inbound().unwrap() >= 2);
    let bob_tally_after_vote = bob.vote_poll(bob_dm_conv, poll_id, vec![1]).unwrap();
    assert_eq!(bob_tally_after_vote.option_counts, vec![0, 2, 0]);
    assert_eq!(bob_tally_after_vote.total_votes, 2);

    // 4. Shared Contact card + Photo Attachment + Starred Messages + Media Gallery
    let card_msg_id = alice
        .send_shared_contact(
            alice_dm_conv,
            "Kaan Demir".into(),
            "shadow://invite/demo-card".into(),
        )
        .unwrap();
    alice
        .toggle_message_pin_or_star(alice_dm_conv, card_msg_id, Some(true), Some(true))
        .unwrap();
    let (_, _) = alice
        .send_file_attachment_uniform_4096(
            alice_dm_conv,
            &avatar_png,
            "manzara.png",
            Some("Hafta sonu".into()),
        )
        .unwrap();

    let starred = alice.list_starred_messages();
    assert_eq!(starred.len(), 1);
    assert!(matches!(
        starred[0].message.body,
        MessageBody::SharedContact { .. }
    ));

    let media = alice.list_conversation_media(alice_dm_conv);
    assert_eq!(media.len(), 1);
    assert_eq!(media[0].kind, "image");
    assert!(
        media[0].manifest.safe_filename.starts_with("gorsel_")
            && media[0].manifest.safe_filename.ends_with(".png")
            && !media[0].manifest.safe_filename.contains("manzara"),
        "O3 privacy filename anonymizer must strip original filename while preserving .png"
    );

    // 5. Voice note ADPCM real download & PCM playback decode + Mark Read + Group Info Update + Storage Stats
    let sample_voice: Vec<i16> = (0..8_000)
        .map(|i| ((i as f32 * 0.08).sin() * 8000.0) as i16)
        .collect();
    let (_, vn_manifest) = alice
        .send_voice_note(alice_dm_conv, &sample_voice, VoiceAnonymizerProfile::Off)
        .unwrap();
    let decoded_pcm = alice.download_voice_note_pcm(&vn_manifest).unwrap();
    assert_eq!(decoded_pcm.len(), sample_voice.len());

    alice.mark_conversation_read(alice_dm_conv).unwrap();
    alice
        .set_conversation_draft(alice_dm_conv, Some("Taslak metin".into()))
        .unwrap();
    let (gid, _) = alice
        .create_group("Eski Ad".into(), "Eski Açıklama".into())
        .unwrap();
    let updated_grp = alice
        .update_group_info(
            gid,
            Some("Yeni Grup Adı".into()),
            Some("Güncel ekip".into()),
        )
        .unwrap();
    assert_eq!(updated_grp.title, "Yeni Grup Adı");
    assert_eq!(updated_grp.description, "Güncel ekip");

    let stats = alice.storage_stats();
    assert!(stats.message_count >= 4);
    assert!(stats.media_item_count >= 2);
    assert!(stats.total_media_bytes > 0);

    // 6. Custom Chat Folders + Call Logs + Clear History
    alice
        .save_chat_folders(vec![ChatFolderRecord {
            folder_id: "work".into(),
            title: "İş".into(),
            include_dms: true,
            include_groups: true,
            unread_only: false,
            pinned_conv_ids: vec![alice_dm_conv],
        }])
        .unwrap();
    assert_eq!(alice.list_chat_folders().len(), 1);

    let call_id = alice
        .start_voice_call(
            bob_cid_on_alice,
            CallMode::FullDuplexCbr,
            VoiceAnonymizerProfile::Off,
        )
        .unwrap();
    let _ = alice.hangup_voice_call(call_id);
    assert_eq!(alice.list_call_logs().len(), 1);
    alice.clear_call_logs().unwrap();
    assert!(alice.list_call_logs().is_empty());

    let cleared = alice.clear_conversation_history(alice_dm_conv).unwrap();
    assert!(cleared >= 3);
    assert!(alice.load_messages_page(alice_dm_conv, 0, 50).is_empty());

    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}
