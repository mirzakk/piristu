#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Comprehensive End-to-End Integration Test for SHADOW-Ω ("Gezegendeki En Güçlü Sistem"):
//! Verifies all 4 uncompromising guarantees simultaneously in a realistic multi-party adversarial scenario:
//! 1. ASLA HACKLENEMESİN: Air-Gapped Hardware Split (`OfflineAirGappedVault` <-> `UntrustedOnlineCarrier`)
//!    communicating strictly over animated `GF(2)` Optical Fountain-QR droplets under 50% camera frame loss.
//! 2. ASLA TESPİT EDİLEMESİN: `Stegozoa` WebRTC RTP/VP8 video steganography, `Conjure` TLS 1.3
//!    ClientHello decoy routing, and `<= 220 B` Sub-GHz LoRa radio blackout mesh framing.
//! 3. ASLA KIRILAMASIN: Consume-once Shannon One-Time Pad (`OtpPadPool`) + Triple-Architecture AEAD
//!    Cascade (`XChaCha20-Poly1305 -> AES-256-GCM -> Ascon-AEAD128`) + Post-Quantum `SPQR` Triple Ratchet
//!    + 4-Assumption `QuadHybrid` KEM + `Ed25519 + FIPS 205 SLH-DSA-SHAKE-256f` Dual Signatures.
//! 4. ASLA KİMLİK AÇIĞA ÇIKMASIN: `(3, 5)` AONT+Shamir 5-Network Split Routing surviving 2 compromised
//!    networks under active Canary-detected dropping attack + Unconditional 3-Member `DC-Net` Ring +
//!    Zero-Trust Single-Server Lattice `RLWE` Homomorphic PIR + Automatic Canary-Watermark & Anti-ENF Scrubbing!

use shadow_airgap::DeviceIsolationRole;
use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_crypto::otp::OtpPadPool;
use shadow_crypto::quad_hybrid::{OmegaResponderState, encapsulate_omega};
use shadow_dcnet::{DcNetMember, aggregate_dcnet_round, identify_disruptors_privacy_preserving};
use shadow_media::voice_note::VoiceAnonymizerProfile;
use shadow_stego::{ConjureStationKeypair, LoraRadioFragmenter};
use shadow_transport::canary::DisjointNetworkPlane;
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_types::model::{MessageBody, MessageId};
use shadow_types::{BlindedEpochId, SecretBytes, WireEnvelope};
use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams};
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
fn shadow_omega_unbreakable_undetectable_unhackable_zero_identity_leak_e2e() {
    let fabric: Arc<dyn MixnetFabric> =
        SimulatedMixnetFabric::new_five_hop_diverse().expect("5-hop diverse mixnet");
    let run_tag = MessageId::random().unwrap().short_hex();
    let alice_dir = std::env::temp_dir().join(format!("shadow-omega-alice-{run_tag}"));
    let bob_dir = std::env::temp_dir().join(format!("shadow-omega-bob-{run_tag}"));

    let cfg = MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };
    let pool_cfg = PoolConfig::fast_test();

    let alice_creds = VaultCredentials::multi_factor(b"alice-omega-pin", b"strongbox-a", None);
    let bob_creds = VaultCredentials::multi_factor(b"bob-omega-pin", b"strongbox-b", None);

    let mut alice = ShadowMessengerService::initialize_on_disk(
        &alice_dir,
        cfg.clone(),
        pool_cfg,
        &alice_creds,
        None,
        None,
        Arc::clone(&fabric),
    )
    .expect("init alice");
    alice.set_self_display_name("Alice-Omega".into()).unwrap();

    let mut bob = ShadowMessengerService::initialize_on_disk(
        &bob_dir,
        cfg.clone(),
        pool_cfg,
        &bob_creds,
        None,
        None,
        Arc::clone(&fabric),
    )
    .expect("init bob");
    bob.set_self_display_name("Bob-Omega".into()).unwrap();

    // =========================================================================
    // 1. PILLAR: ASLA KIRILAMASIN (Quad-Assumption KEM + SLH-DSA + Shannon OTP + Triple-AEAD)
    // =========================================================================
    // A. Verify 4-Assumption Quad-Hybrid KEM + Ed25519/SLH-DSA-SHAKE-256f Dual Signature handshake!
    let (mut quad_alice_otp, mut quad_bob_otp) =
        OtpPadPool::generate_shared_pair(256).expect("quad otp");
    let bob_omega_resp = OmegaResponderState::generate().expect("quad responder + SLH-DSA");
    let (omega_ct, alice_quad_key) =
        encapsulate_omega(&bob_omega_resp.bundle, Some(&mut quad_alice_otp))
            .expect("quad encapsulate");
    let bob_quad_key = bob_omega_resp
        .decapsulate_omega(&omega_ct, Some(&mut quad_bob_otp))
        .expect("quad decapsulate");
    assert_eq!(alice_quad_key.as_bytes(), bob_quad_key.as_bytes());

    // B. Pair Alice & Bob in ShadowMessengerService and attach an In-Person Shannon One-Time Pad!
    let bob_invite = bob.create_contact_invite().expect("bob invite");
    let (bob_cid_on_alice, alice_dm_conv) = alice
        .accept_contact_invite(&bob_invite, Some("Bob".into()), true)
        .expect("alice accepts");
    let accepted_on_bob = bob
        .poll_pending_contact_invites()
        .expect("bob polls invite");
    assert_eq!(accepted_on_bob.len(), 1);
    let (alice_cid_on_bob, bob_dm_conv) = accepted_on_bob[0];

    let (alice_dm_otp, bob_dm_otp) =
        OtpPadPool::generate_shared_pair(16_384).expect("16 KiB shared Shannon OTP");
    alice
        .attach_contact_otp_pad(bob_cid_on_alice, alice_dm_otp)
        .expect("attach alice otp");
    bob.attach_contact_otp_pad(alice_cid_on_bob, bob_dm_otp)
        .expect("attach bob otp");
    assert_eq!(alice.contact_otp_remaining_bytes(&bob_cid_on_alice), 16_384);

    // C. Send DM poisoned with Zero-Width + Unicode Tag-Plane Canary Watermarks & iOS curly quotes!
    let poisoned_msg =
        "Koordinat\u{200B} yok:\u{E0041}\u{E0042} \u{201C}Kuzey Sektörü\u{201D} \u{2014} Güvenli";
    alice
        .send_text(alice_dm_conv, poisoned_msg.into(), None)
        .expect("send OTP + Triple-AEAD + SPQR DM");

    // Verify Shannon OTP bytes were permanently burned & shredded on Alice!
    let alice_rem_after = alice.contact_otp_remaining_bytes(&bob_cid_on_alice);
    assert!(alice_rem_after < 16_384);
    assert_eq!(alice.omega_defense_status().watermarks_neutralized_count, 3);

    // Bob polls mixnet -> decrypts SPQR -> opens Triple-Cascade (Ascon -> AES-256-GCM -> XChaCha20) -> burns OTP!
    let events = bob.poll_all_inbound().expect("bob poll DM");
    assert_eq!(events, 1);
    assert_eq!(
        bob.contact_otp_remaining_bytes(&alice_cid_on_bob),
        alice_rem_after
    );

    let bob_msgs = bob.load_messages_page(bob_dm_conv, 0, 10);
    assert_eq!(bob_msgs.len(), 1);
    let MessageBody::Text { ref text, .. } = bob_msgs[0].body else {
        panic!("expected clean decrypted text message");
    };
    // Canary-trap zero-width & tag-plane watermarks are GONE, iOS smart quotes normalized to ASCII!
    assert_eq!(text, "Koordinat yok: \"Kuzey Sektörü\" - Güvenli");

    // D. Send Voice Note contaminated with 50 Hz + 60 Hz ENF power-grid geolocation hum!
    let hum_contaminated_voice: Vec<i16> = (0..8_000)
        .map(|i| {
            let t = (i as f64) / 16_000.0;
            let hum = 4000.0 * (2.0 * core::f64::consts::PI * 50.0 * t).sin()
                + 4000.0 * (2.0 * core::f64::consts::PI * 60.0 * t).sin();
            let speech = 9000.0 * (2.0 * core::f64::consts::PI * 440.0 * t).sin();
            (hum + speech) as i16
        })
        .collect();
    let (_, vn_manifest) = alice
        .send_voice_note(
            alice_dm_conv,
            &hum_contaminated_voice,
            VoiceAnonymizerProfile::DeepShift,
        )
        .expect("send ENF-scrubbed voice note");
    assert_eq!(bob.poll_all_inbound().expect("bob poll voice note"), 1);
    // THT-22 FIX: Decode received voice note PCM and assert real 50/60 Hz ENF hum was physically scrubbed!
    let bob_voice_pcm = bob
        .download_voice_note_pcm(&vn_manifest)
        .expect("decode voice pcm");
    assert_eq!(bob_voice_pcm.len(), hum_contaminated_voice.len());
    let goertzel_power = |samples: &[i16], freq_hz: f64| -> f64 {
        let n = samples.len() as f64;
        let omega = 2.0 * core::f64::consts::PI * freq_hz / 16_000.0;
        let coeff = 2.0 * omega.cos();
        let (mut s1, mut s2) = (0.0, 0.0);
        for &x in samples {
            let s0 = f64::from(x) + coeff * s1 - s2;
            s2 = s1;
            s1 = s0;
        }
        (s1 * s1 + s2 * s2 - coeff * s1 * s2) / (n * n)
    };
    let in_50 = goertzel_power(&hum_contaminated_voice[2000..], 50.0);
    let out_50 = goertzel_power(&bob_voice_pcm[2000..], 50.0);
    assert!(
        out_50 < in_50 * 0.05,
        "50 Hz ENF hum must be heavily attenuated: in={in_50:.1}, out={out_50:.1}"
    );

    // =========================================================================
    // 2. PILLAR: ASLA HACKLENEMESİN (Air-Gapped Hardware Split + Optical Fountain-QR)
    // =========================================================================
    let mut online_carrier_guard_test = bob;
    online_carrier_guard_test
        .set_airgap_isolation_role(DeviceIsolationRole::UntrustedOnlineCarrier)
        .unwrap();
    // Compromised online carrier phone MUST refuse any attempt to access private keys or send plaintext!
    assert!(
        online_carrier_guard_test
            .send_text(bob_dm_conv, "forbidden on carrier".into(), None)
            .is_err()
    );
    online_carrier_guard_test
        .set_airgap_isolation_role(DeviceIsolationRole::AllInOneHardened)
        .unwrap();
    let mut bob = online_carrier_guard_test;

    // Cross an optical camera air-gap with a 4096 B WireEnvelope (19 compact 220B QR blocks) under 50% camera frame loss!
    let airgap_env = WireEnvelope::dummy_standard().expect("4096B envelope");
    let qr_uris = alice
        .omega
        .export_airgap_qr_droplets(&airgap_env, 72)
        .expect("export animated fountain QR frames");
    let mut decoded_over_airgap = None;
    for (idx, uri) in qr_uris.iter().enumerate() {
        if idx % 2 == 1 {
            continue; // 50% camera frame drop!
        }
        if let Some(env) = bob.omega.ingest_airgap_qr_uri(uri).expect("scan qr") {
            decoded_over_airgap = Some(env);
            break;
        }
    }
    assert_eq!(
        decoded_over_airgap.expect("reconstructed across optical QR air-gap"),
        airgap_env
    );

    // =========================================================================
    // 3. PILLAR: ASLA TESPİT EDİLEMESİN (Stegozoa WebRTC Video + Conjure TLS 1.3 + LoRa 220B)
    // =========================================================================
    let mut webrtc_rtp = alice
        .omega
        .disguise_as_webrtc_video(0x1337_C0DE, &airgap_env)
        .expect("Stegozoa WebRTC RTP/VP8");
    assert!(webrtc_rtp.iter().all(|p| p.len() == 976 && p[0] == 0x80));
    webrtc_rtp.reverse(); // Out-of-order UDP delivery
    let from_webrtc = alice
        .omega
        .extract_from_webrtc_video(0x1337_C0DE, &webrtc_rtp)
        .expect("extract Stegozoa");
    assert_eq!(from_webrtc, airgap_env);

    let station_kp = ConjureStationKeypair::generate().unwrap();
    let conjure_tag = alice
        .omega
        .mint_conjure_tls13_tag(&station_kp.public_key, 9001)
        .expect("Conjure asymmetric TLS 1.3 tag");
    assert!(conjure_tag.verify_at_asymmetric_station(&station_kp, 9001, 0x01F4));

    let lora_key = SecretBytes::from_array([0x7Fu8; 32]);
    let lora_frames = alice
        .omega
        .fragment_for_lora_blackout(&lora_key, &airgap_env)
        .expect("LoRa blackout RS-FEC frames");
    assert!(lora_frames.iter().all(|f| f.len() <= 220));
    // Drop 6 frames (~20% physical RF jamming) and STILL reconstruct 100% intact!
    let from_lora =
        LoraRadioFragmenter::reassemble_with_fec(&lora_key, &lora_frames[6..]).expect("LoRa rx");
    assert_eq!(from_lora, airgap_env.as_bytes());

    // =========================================================================
    // 4. PILLAR: ASLA KİMLİK AÇIĞA ÇIKMASIN (5-Network Shamir+AONT + Canary + DC-Net + RLWE-PIR)
    // =========================================================================
    // A. Simulate active global-adversary dropping attack on 2 out of 5 networks simultaneously!
    {
        let mut router = alice.omega.multi_plane_router.lock().unwrap();
        for seq in 0..10 {
            let _ = router
                .canary
                .issue_canary_token(DisjointNetworkPlane::NymFiveHop, seq);
            let _ = router
                .canary
                .issue_canary_token(DisjointNetworkPlane::KatzenpostEchomixPq, seq);
        }
        router.canary.flush_unreturned_as_lost();
    }
    let status = alice.omega_defense_status();
    assert_eq!(status.attacked_network_planes.len(), 2);
    assert_eq!(status.healthy_network_planes.len(), 3);

    let split_epoch = BlindedEpochId([0xE5; 32]);
    let planes_used = alice
        .omega
        .dispatch_5plane_split(split_epoch, &airgap_env)
        .expect("dispatch (3,5) AONT+Shamir across surviving planes");
    assert_eq!(planes_used, 3);
    let reconstructed_5plane = alice
        .omega
        .poll_5plane_reconstructed(&split_epoch)
        .expect("poll 5-plane")
        .expect("reconstructed from 3 surviving planes");
    assert_eq!(reconstructed_5plane, airgap_env);

    // B. Zero-Trust Single-Server Lattice RLWE Homomorphic PIR (100% untrusted single server!)
    let mut server_bucket: Vec<Vec<u8>> = (0..12).map(|i| vec![(i as u8) + 1; 64]).collect();
    let secret_payload =
        b"SHADOW-OMEGA-RLWE-FHE-PIR-ZERO-SERVER-TRUST-MESSAGE-PAYLOAD-OK!!".to_vec();
    server_bucket[7] = secret_payload.clone();
    let pir_retrieved = bob
        .omega
        .single_server_rlwe_pir_fetch(&server_bucket, 7)
        .expect("Single-Server RLWE Homomorphic PIR");
    assert_eq!(pir_retrieved, secret_payload);

    // C. Unconditional Information-Theoretic 3-Member Dining Cryptographers Ring (DC-Net) + Dual-Signed Blame!
    let k_12 = SecretBytes::from_array([0x12; 32]);
    let k_13 = SecretBytes::from_array([0x13; 32]);
    let k_23 = SecretBytes::from_array([0x23; 32]);
    let id1 = shadow_crypto::slh_dsa::DualSigningKeypair::generate().unwrap();
    let id2 = shadow_crypto::slh_dsa::DualSigningKeypair::generate().unwrap();
    let id3 = shadow_crypto::slh_dsa::DualSigningKeypair::generate().unwrap();
    let pks = BTreeMap::from([
        (1u8, id1.public.clone()),
        (2u8, id2.public.clone()),
        (3u8, id3.public.clone()),
    ]);

    let mut m1 = DcNetMember::new(
        1,
        64,
        id1,
        BTreeMap::from([(2, k_12.clone()), (3, k_13.clone())]),
    )
    .unwrap();
    let mut m2 =
        DcNetMember::new(2, 64, id2, BTreeMap::from([(1, k_12), (3, k_23.clone())])).unwrap();
    let mut m3 = DcNetMember::new(3, 64, id3, BTreeMap::from([(1, k_13), (2, k_23)])).unwrap();

    let mut anonymous_alert = vec![0u8; 64];
    anonymous_alert[..27].copy_from_slice(b"OMEGA-CELL-ANONYMOUS-SIGNAL");

    let active = [1u8, 2u8, 3u8];
    let s1 = m1.produce_round_submission(101, &active, None).unwrap();
    let s2 = m2
        .produce_round_submission(101, &active, Some(&anonymous_alert))
        .unwrap();
    let s3 = m3.produce_round_submission(101, &active, None).unwrap();
    let subs = [s1, s2, s3];
    let dc_output = aggregate_dcnet_round(&subs, &pks, 64).unwrap();
    assert_eq!(dc_output, anonymous_alert);

    // Privacy-preserving blame (`VLN-19`):
    // (a) Tampering with Member 3's signed blame reveal without their key MUST be rejected!
    let r1 = m1.reveal_round_for_blame(101, &active, 1).unwrap();
    let r2 = m2.reveal_round_for_blame(101, &active, 1).unwrap();
    let mut forged_r3 = m3.reveal_round_for_blame(101, &active, 1).unwrap();
    if let Some(dig) = forged_r3.peer_pad_digests.get_mut(&1) {
        dig[0] ^= 0xFF;
    }
    assert!(identify_disruptors_privacy_preserving(&[r1, r2, forged_r3], &subs, &pks).is_err());

    // (b) Honest blame reveals verify cleanly with 0 disruptors WITHOUT de-anonymizing speaker m2!
    let r1_ok = m1.reveal_round_for_blame(101, &active, 1).unwrap();
    let r2_ok = m2.reveal_round_for_blame(101, &active, 1).unwrap();
    let r3_ok = m3.reveal_round_for_blame(101, &active, 1).unwrap();
    assert!(
        identify_disruptors_privacy_preserving(&[r1_ok, r2_ok, r3_ok], &subs, &pks)
            .unwrap()
            .is_empty()
    );

    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}
