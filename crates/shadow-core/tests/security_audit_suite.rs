#![allow(clippy::unwrap_used, clippy::expect_used)]

//! SHADOW-OMEGA Cryptographic Property Tests (`proptest`), Constant-Time Side-Channel
//! Welch's t-Test (`dudect`-style), and Wire Uniformity / Anti-Fingerprinting Statistical Audit.

use proptest::prelude::*;
use shadow_aont::{combine_verified_subsets, split_multi_network_blinded};
use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_crypto::deniability::{DeniableMacTag, compute_deniable_mac, verify_deniable_mac};
use shadow_crypto::otp::OtpPadPool;
use shadow_crypto::padding::{
    UniformCellReassembler, pad_exact, split_into_uniform_4096_cells, unpad_fixed,
};
use shadow_crypto::triple_aead::{triple_cascade_open, triple_cascade_seal};
use shadow_mailbox::{MailboxCapability, verify_write_auth_token};
use shadow_media::voice_call::CBR_FRAME_SAMPLES;
use shadow_media::voice_note::VoiceAnonymizerProfile;
use shadow_omr::RlweSecretKey;
use shadow_transport::diversity::MixNodeDescriptor;
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_transport::obfuscation::DpiObfuscationMode;
use shadow_types::model::{CallMode, MessageBody, MessageId};
use shadow_types::{
    BlindedEpochId, EnvelopeKind, STANDARD_ENVELOPE_BYTES, SecretBytes, ShadowError, WireEnvelope,
};
use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

// -----------------------------------------------------------------------------
// 1. Wire-Tap Spy Fabric for Full Traffic-Analysis / Fingerprinting Audit
// -----------------------------------------------------------------------------

#[derive(Debug)]
struct WireTapSpyFabric {
    inner: Arc<SimulatedMixnetFabric>,
    captured: Mutex<Vec<Vec<u8>>>,
}

impl WireTapSpyFabric {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: SimulatedMixnetFabric::new_five_hop_diverse().unwrap(),
            captured: Mutex::new(Vec::new()),
        })
    }

    fn snapshot_captured(&self) -> Vec<Vec<u8>> {
        self.captured.lock().unwrap().clone()
    }
}

impl MixnetFabric for WireTapSpyFabric {
    fn active_route(&self) -> &[MixNodeDescriptor] {
        self.inner.active_route()
    }

    fn deposit_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError> {
        self.captured
            .lock()
            .unwrap()
            .push(envelope.as_bytes().to_vec());
        self.inner
            .deposit_through_mixnet(epoch_id, envelope, is_real)
    }

    fn deposit_fanout_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        self.captured
            .lock()
            .unwrap()
            .push(envelope.as_bytes().to_vec());
        self.inner.deposit_fanout_through_mixnet(epoch_id, envelope)
    }

    fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope> {
        self.inner.fetch_once(epoch_id)
    }

    fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope> {
        self.inner.read_all_fanout(epoch_id)
    }

    fn telemetry(&self) -> (u64, u64) {
        self.inner.telemetry()
    }

    fn dpi_mode(&self) -> DpiObfuscationMode {
        self.inner.dpi_mode()
    }

    fn set_dpi_mode(&self, mode: DpiObfuscationMode) {
        self.inner.set_dpi_mode(mode);
    }
}

fn tmp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "shadow-audit-{tag}-{}",
        MessageId::random().unwrap().short_hex()
    ))
}

fn make_minimal_png_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, 8, 8);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().unwrap();
    let pixels = vec![0x7Fu8; 8 * 8 * 4];
    writer.write_image_data(&pixels).unwrap();
    drop(writer);
    out
}

fn shannon_entropy_bits_per_byte(packets: &[Vec<u8>]) -> f64 {
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    for pkt in packets {
        for &b in pkt {
            counts[usize::from(b)] += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut h = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total_f;
            h -= p * p.log2();
        }
    }
    h
}

#[test]
fn wire_uniformity_and_anti_fingerprinting_across_mixed_messenger_workload() {
    let spy = WireTapSpyFabric::new();
    let fabric: Arc<dyn MixnetFabric> = spy.clone();
    let dir_a = tmp_dir("alice");
    let dir_b = tmp_dir("bob");

    let fast_cfg = || MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };

    let mut alice = ShadowMessengerService::initialize_on_disk(
        &dir_a,
        fast_cfg(),
        PoolConfig::fast_test(),
        &VaultCredentials::pin_only(b"alice-audit-1111"),
        None,
        None,
        fabric.clone(),
    )
    .unwrap();
    alice.set_self_display_name("Alice".into()).unwrap();

    let mut bob = ShadowMessengerService::initialize_on_disk(
        &dir_b,
        fast_cfg(),
        PoolConfig::fast_test(),
        &VaultCredentials::pin_only(b"bob-audit-2222"),
        None,
        None,
        fabric,
    )
    .unwrap();
    bob.set_self_display_name("Bob".into()).unwrap();

    // 1. Pairing
    let bob_invite = bob.create_contact_invite().unwrap();
    let (bob_cid, dm_a) = alice
        .accept_contact_invite(&bob_invite, Some("Bob".into()), true)
        .unwrap();
    let accepted = bob.poll_pending_contact_invites().unwrap();
    assert_eq!(accepted.len(), 1);
    let (_alice_cid, dm_b) = accepted[0];

    // 2. Tiny DM, medium DM, and large 2.2 KiB DM
    alice.send_text(dm_a, "ok".into(), None).unwrap();
    alice
        .send_text(
            dm_a,
            "Meet at pier 7 with the red binder at 19:00.".into(),
            None,
        )
        .unwrap();
    alice.send_text(dm_a, "Z".repeat(2200), None).unwrap();

    // 3. File attachment (CDR-sanitized PNG) + Voice note
    let png_bytes = make_minimal_png_bytes();
    alice
        .send_file_attachment_uniform_4096(
            dm_a,
            &png_bytes,
            "secret_blueprint.png",
            Some("Blueprint".into()),
        )
        .unwrap();
    let pcm: Vec<i16> = (0..CBR_FRAME_SAMPLES)
        .map(|i| ((i as f32 * 0.08).sin() * 12_000.0) as i16)
        .collect();
    alice
        .send_voice_note(dm_a, &pcm, VoiceAnonymizerProfile::DeepShift)
        .unwrap();

    // 4. PQ-MLS Group lifecycle + cover ticks
    let (gid, grp_conv_a) = alice
        .create_group("Alpha Cell".into(), "Secret Group Ops".into())
        .unwrap();
    let join_link = alice.create_group_join_link(gid, 3600, 5).unwrap();
    bob.request_join_group_via_link(&join_link).unwrap();
    assert_eq!(alice.process_pending_group_joins().unwrap(), 1);
    assert_eq!(bob.poll_group_welcomes().unwrap().len(), 1);
    alice
        .send_text(
            grp_conv_a,
            "Group operation begins at midnight.".into(),
            None,
        )
        .unwrap();
    alice
        .update_group_info(gid, Some("Beta Cell".into()), Some("Rotated Title".into()))
        .unwrap();

    // 5. Live 5-Hop Mixnet CBR Voice Call frames
    let call_id = alice
        .start_voice_call(
            bob_cid,
            CallMode::FullDuplexCbr,
            VoiceAnonymizerProfile::HighShift,
        )
        .unwrap();
    assert!(bob.poll_all_inbound().unwrap() >= 1);
    let _sas = bob
        .accept_incoming_call(call_id, VoiceAnonymizerProfile::DeepShift)
        .unwrap();
    assert!(alice.poll_all_inbound().unwrap() >= 1);
    for _ in 0..4 {
        alice.send_cbr_voice_frame(call_id, Some(&pcm)).unwrap();
    }
    alice.hangup_voice_call(call_id).unwrap();
    let _ = bob.poll_all_inbound().unwrap();

    // Inspect EVERY SINGLE raw wire envelope transmitted across the entire mixed workload!
    let captured = spy.snapshot_captured();
    assert!(
        captured.len() >= 20,
        "expected >= 20 wire envelopes across mixed workload, got {}",
        captured.len()
    );

    // (a) 100.0% STRICT 4096 B UNIFORMITY — ZERO 16384 B or variable-size fingerprinting!
    let mut unique_digests = HashSet::new();
    let forbidden_plaintexts: &[&[u8]] = &[
        b"Meet at pier",
        b"secret_blueprint",
        b"Alpha Cell",
        b"Beta Cell",
        b"Group operation",
        b"SHDA",
        b"SHC2",
        b"SHF1",
        b"\x89PNG",
    ];
    for (idx, pkt) in captured.iter().enumerate() {
        assert_eq!(
            pkt.len(),
            STANDARD_ENVELOPE_BYTES,
            "wire envelope #{idx} leaked non-uniform size {} != {STANDARD_ENVELOPE_BYTES}!",
            pkt.len()
        );
        let digest = *blake3::hash(pkt).as_bytes();
        assert!(
            unique_digests.insert(digest),
            "wire envelope #{idx} duplicated an identical ciphertext!"
        );
        for needle in forbidden_plaintexts {
            assert!(
                !pkt.windows(needle.len()).any(|w| w == *needle),
                "cleartext leakage detected in wire envelope #{idx}!"
            );
        }
    }

    // (b) Shannon Entropy >= 7.98 bits/byte (indistinguishable from CSPRNG white noise)
    let entropy = shannon_entropy_bits_per_byte(&captured);
    assert!(
        entropy >= 7.98,
        "wire traffic Shannon entropy too low ({entropy:.4} bits/byte < 7.98)!"
    );

    // Verify Bob actually decrypted Alice's DMs cleanly
    let bob_msgs = bob.load_messages_page(dm_b, 0, 50);
    assert!(bob_msgs.iter().any(|m| matches!(
        &m.body,
        MessageBody::Text { text, .. } if text == "Meet at pier 7 with the red binder at 19:00."
    )));

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

// -----------------------------------------------------------------------------
// 2. `dudect`-Style Welch's t-Test Constant-Time Side-Channel Verification
// -----------------------------------------------------------------------------

fn welch_t_statistic_cropped(mut a: Vec<u128>, mut b: Vec<u128>) -> f64 {
    a.sort_unstable();
    b.sort_unstable();
    // Standard dudect percentile cropping: discard top/bottom 5% OS interrupt noise spikes
    let crop_a = a.len() / 20;
    let crop_b = b.len() / 20;
    let sa = &a[crop_a..a.len() - crop_a];
    let sb = &b[crop_b..b.len() - crop_b];

    let mean = |s: &[u128]| -> f64 { s.iter().map(|&x| x as f64).sum::<f64>() / (s.len() as f64) };
    let var = |s: &[u128], m: f64| -> f64 {
        s.iter()
            .map(|&x| {
                let d = (x as f64) - m;
                d * d
            })
            .sum::<f64>()
            / ((s.len() - 1) as f64)
    };
    let ma = mean(sa);
    let mb = mean(sb);
    let va = var(sa, ma);
    let vb = var(sb, mb);
    let denom = (va / (sa.len() as f64) + vb / (sb.len() as f64)).sqrt();
    if denom < 1e-9 { 0.0 } else { (ma - mb) / denom }
}

#[test]
fn dudect_constant_time_mac_auth_and_omr_welch_t_test() {
    let secret = SecretBytes::from_array([0xA5u8; 32]);
    let ctx = b"shadow-omega-ct-audit-context";
    let msg = b"constant-time verification payload";
    let valid_mac = compute_deniable_mac(&secret, ctx, msg);
    let mut mismatch_first_byte = valid_mac;
    mismatch_first_byte.0[0] ^= 0xFF;
    let mut mismatch_last_byte = valid_mac;
    mismatch_last_byte.0[31] ^= 0x01;

    let cap = MailboxCapability::from_shared_secret(secret.clone());
    let valid_token = cap.current_ticket().write_auth_token;
    let mut tok_first_diff = valid_token;
    tok_first_diff[0] ^= 0x80;
    let mut tok_last_diff = valid_token;
    tok_last_diff[31] ^= 0x01;

    // Warmup CPU caches & branch predictor
    for _ in 0..200 {
        let _ = std::hint::black_box(verify_deniable_mac(&secret, ctx, msg, &mismatch_first_byte));
        let _ = std::hint::black_box(verify_deniable_mac(&secret, ctx, msg, &mismatch_last_byte));
        let _ = std::hint::black_box(verify_write_auth_token(&valid_token, &tok_first_diff));
        let _ = std::hint::black_box(verify_write_auth_token(&valid_token, &tok_last_diff));
    }

    const SAMPLES: usize = 1500;
    const BATCH: usize = 16;
    let mut mac_class0 = Vec::with_capacity(SAMPLES);
    let mut mac_class1 = Vec::with_capacity(SAMPLES);
    let mut tok_class0 = Vec::with_capacity(SAMPLES);
    let mut tok_class1 = Vec::with_capacity(SAMPLES);

    for i in 0..SAMPLES {
        if i % 2 == 0 {
            let t0 = Instant::now();
            for _ in 0..BATCH {
                let _ = std::hint::black_box(verify_deniable_mac(
                    &secret,
                    ctx,
                    msg,
                    &mismatch_first_byte,
                ));
            }
            mac_class0.push(t0.elapsed().as_nanos());

            let t1 = Instant::now();
            for _ in 0..BATCH {
                let _ = std::hint::black_box(verify_deniable_mac(
                    &secret,
                    ctx,
                    msg,
                    &mismatch_last_byte,
                ));
            }
            mac_class1.push(t1.elapsed().as_nanos());
        } else {
            let t1 = Instant::now();
            for _ in 0..BATCH {
                let _ = std::hint::black_box(verify_deniable_mac(
                    &secret,
                    ctx,
                    msg,
                    &mismatch_last_byte,
                ));
            }
            mac_class1.push(t1.elapsed().as_nanos());

            let t0 = Instant::now();
            for _ in 0..BATCH {
                let _ = std::hint::black_box(verify_deniable_mac(
                    &secret,
                    ctx,
                    msg,
                    &mismatch_first_byte,
                ));
            }
            mac_class0.push(t0.elapsed().as_nanos());
        }

        // Properly alternate class order on `tok_class0`/`tok_class1` too so L1 cache warming
        // after `verify_deniable_mac` never introduces systematic ordering bias in Welch's t-test!
        if i % 2 == 0 {
            let tt0 = Instant::now();
            for _ in 0..BATCH {
                let _ =
                    std::hint::black_box(verify_write_auth_token(&valid_token, &tok_first_diff));
            }
            tok_class0.push(tt0.elapsed().as_nanos());

            let tt1 = Instant::now();
            for _ in 0..BATCH {
                let _ = std::hint::black_box(verify_write_auth_token(&valid_token, &tok_last_diff));
            }
            tok_class1.push(tt1.elapsed().as_nanos());
        } else {
            let tt1 = Instant::now();
            for _ in 0..BATCH {
                let _ = std::hint::black_box(verify_write_auth_token(&valid_token, &tok_last_diff));
            }
            tok_class1.push(tt1.elapsed().as_nanos());

            let tt0 = Instant::now();
            for _ in 0..BATCH {
                let _ =
                    std::hint::black_box(verify_write_auth_token(&valid_token, &tok_first_diff));
            }
            tok_class0.push(tt0.elapsed().as_nanos());
        }
    }

    let t_mac = welch_t_statistic_cropped(mac_class0, mac_class1);
    let t_tok = welch_t_statistic_cropped(tok_class0, tok_class1);
    assert!(verify_deniable_mac(&secret, ctx, msg, &valid_mac));
    assert!(!verify_deniable_mac(
        &secret,
        ctx,
        msg,
        &DeniableMacTag(mismatch_first_byte.0)
    ));
    assert!(verify_write_auth_token(&valid_token, &valid_token));
    assert!(!verify_write_auth_token(&valid_token, &tok_first_diff));
    // Tighter constant-time threshold in optimized release builds (`PRT-35`)!
    let max_t = if cfg!(debug_assertions) { 12.0 } else { 4.5 };
    assert!(
        t_mac.abs() < max_t,
        "potential constant-time timing leak in verify_deniable_mac: Welch |t| = {:.2} (limit {max_t})",
        t_mac.abs()
    );
    assert!(
        t_tok.abs() < max_t,
        "potential constant-time timing leak in verify_write_auth_token: Welch |t| = {:.2} (limit {max_t})",
        t_tok.abs()
    );

    // Also verify RLWE OMR clue detection constant-time decoding correctness
    let sk = RlweSecretKey::generate().unwrap();
    let pk = sk.public_key().unwrap();
    let matching_clue = pk.generate_clue().unwrap();
    let other_sk = RlweSecretKey::generate().unwrap();
    let non_matching_clue = other_sk.public_key().unwrap().generate_clue().unwrap();
    assert!(sk.detect_clue(&matching_clue));
    assert!(!sk.detect_clue(&non_matching_clue));
}

// -----------------------------------------------------------------------------
// 3. `proptest` Cryptographic Invariants
// -----------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn prop_uniform_4096_cells_arbitrary_lengths_roundtrip(
        payload in prop::collection::vec(any::<u8>(), 0..18_000)
    ) {
        let cells = split_into_uniform_4096_cells(EnvelopeKind::DirectMessage, &payload).unwrap();
        prop_assert!(!cells.is_empty());
        for c in &cells {
            prop_assert_eq!(c.as_bytes().len(), STANDARD_ENVELOPE_BYTES);
        }

        let mut reassembler = UniformCellReassembler::new();
        let mut recovered = None;
        // Deliver in reverse order to prove out-of-order mixnet resilience!
        for c in cells.iter().rev() {
            if let Some((kind, full)) = reassembler.ingest_envelope(c).unwrap() {
                prop_assert_eq!(kind, EnvelopeKind::DirectMessage);
                recovered = Some(full);
            }
        }
        prop_assert_eq!(recovered, Some(payload));
    }

    #[test]
    fn prop_triple_aead_cascade_roundtrip_and_bitflip_reject(
        key_bytes in any::<[u8; 32]>(),
        aad in prop::collection::vec(any::<u8>(), 0..128),
        plaintext in prop::collection::vec(any::<u8>(), 0..4096),
        flip_pos in 0usize..10000usize,
    ) {
        let key = SecretBytes::from_array(key_bytes);
        let mut ct = triple_cascade_seal(&key, &aad, b"prop-domain", &plaintext).unwrap();
        let dec = triple_cascade_open(&key, &aad, b"prop-domain", &ct).unwrap();
        prop_assert_eq!(dec, plaintext);

        let idx = flip_pos % ct.len();
        ct[idx] ^= 0x01;
        prop_assert!(triple_cascade_open(&key, &aad, b"prop-domain", &ct).is_err());
    }

    #[test]
    fn prop_pad_exact_unpad_fixed_roundtrip(
        payload in prop::collection::vec(any::<u8>(), 0..3800)
    ) {
        let padded = pad_exact(EnvelopeKind::DirectMessage, &payload, STANDARD_ENVELOPE_BYTES).unwrap();
        prop_assert_eq!(padded.len(), STANDARD_ENVELOPE_BYTES);
        let (kind, out) = unpad_fixed(&padded).unwrap();
        prop_assert_eq!(kind, EnvelopeKind::DirectMessage);
        prop_assert_eq!(out, payload);
    }

    #[test]
    fn prop_otp_directional_split_never_overlaps(
        raw in prop::collection::vec(any::<u8>(), 128..1024)
    ) {
        let pool_a = OtpPadPool::from_raw_pad([0x77u8; 16], raw.clone()).unwrap();
        let pool_b = OtpPadPool::from_raw_pad([0x77u8; 16], raw).unwrap();
        let (mut tx_a, mut rx_a) = pool_a.split_directional(true).unwrap();
        let (mut tx_b, mut rx_b) = pool_b.split_directional(false).unwrap();
        let half = tx_a.remaining_bytes();
        prop_assert_eq!(half, rx_b.remaining_bytes());
        prop_assert_eq!(tx_b.remaining_bytes(), rx_a.remaining_bytes());
        let (off_a, pad_a) = tx_a.consume_and_shred(32).unwrap();
        let peer_a = rx_b.consume_at_offset_and_shred(off_a, 32).unwrap();
        prop_assert_eq!(pad_a, peer_a);
        let (off_b, pad_b) = tx_b.consume_and_shred(32).unwrap();
        let peer_b = rx_a.consume_at_offset_and_shred(off_b, 32).unwrap();
        prop_assert_eq!(pad_b, peer_b);
        // Second consumption at same offset MUST be rejected (anti-two-time-pad!)
        prop_assert!(rx_b.consume_at_offset_and_shred(off_a, 32).is_err());
    }

    #[test]
    fn prop_aont_3_of_5_threshold_and_poison_detection(
        payload in prop::collection::vec(any::<u8>(), 1..1024),
        epoch_secret in any::<[u8; 32]>(),
        seq in any::<u64>(),
    ) {
        let mut shares = split_multi_network_blinded(&payload, 3, 5, &epoch_secret, seq).unwrap();
        // 2 shares MUST fail (0-bit leakage below threshold!)
        prop_assert!(combine_verified_subsets(&shares[..2]).is_err());
        // Poison share #4 (x=5) and verify automatic elimination & detection!
        shares[4].y_bytes[0] ^= 0xFF;
        let (recovered, poisoned) = combine_verified_subsets(&shares).unwrap();
        prop_assert_eq!(recovered, payload);
        prop_assert_eq!(poisoned, vec![5]);
    }
}
