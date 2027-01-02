#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Faz 3 Rust Verification Suite (`O2` Lock-Split Concurrency, `O1` Ringing-Cancel Hangup &
//! Single-Stream Tor Voice Bucket).

use shadow_core::MaxParanoiaConfig;
use shadow_core::service::ShadowMessengerService;
use shadow_ffi::ShadowFfiController;
use shadow_media::voice_call::CBR_FRAME_SAMPLES;
use shadow_media::voice_note::VoiceAnonymizerProfile;
use shadow_transport::diversity::MixNodeDescriptor;
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_transport::obfuscation::DpiObfuscationMode;
use shadow_types::model::CallMode;
use shadow_types::{BlindedEpochId, ShadowError, WireEnvelope};
use shadow_vault::{PoolConfig, VaultCredentials};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Wraps a `SimulatedMixnetFabric` with configurable read latency AND single-stream voice flag
/// so we can deterministically prove lock-split non-blocking concurrency (`O2`) and single-bucket
/// Tor voice streaming (`O1`)!
#[derive(Debug)]
struct SlowStreamMockFabric {
    inner: Arc<SimulatedMixnetFabric>,
    fetch_delay_ms: u64,
    single_stream_voice: bool,
    rtt_ms: u32,
}

impl MixnetFabric for SlowStreamMockFabric {
    fn active_route(&self) -> &[MixNodeDescriptor] {
        self.inner.active_route()
    }
    fn deposit_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
        is_real: bool,
    ) -> Result<(), ShadowError> {
        self.inner
            .deposit_through_mixnet(epoch_id, envelope, is_real)
    }
    fn deposit_fanout_through_mixnet(
        &self,
        epoch_id: BlindedEpochId,
        envelope: WireEnvelope,
    ) -> Result<(), ShadowError> {
        self.inner.deposit_fanout_through_mixnet(epoch_id, envelope)
    }
    fn fetch_once(&self, epoch_id: &BlindedEpochId) -> Option<WireEnvelope> {
        self.inner.fetch_once(epoch_id)
    }
    fn fetch_once_batch(&self, epoch_ids: &[BlindedEpochId]) -> Vec<Option<WireEnvelope>> {
        if self.fetch_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.fetch_delay_ms));
        }
        self.inner.fetch_once_batch(epoch_ids)
    }
    fn read_all_fanout(&self, epoch_id: &BlindedEpochId) -> Vec<WireEnvelope> {
        self.inner.read_all_fanout(epoch_id)
    }
    fn read_all_fanout_batch(&self, epoch_ids: &[BlindedEpochId]) -> Vec<Vec<WireEnvelope>> {
        if self.fetch_delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.fetch_delay_ms));
        }
        self.inner.read_all_fanout_batch(epoch_ids)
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
    fn prefers_single_stream_voice_bucket(&self) -> bool {
        self.single_stream_voice
    }
    fn estimated_rtt_ms(&self) -> u32 {
        self.rtt_ms
    }
}

fn temp_vault_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "piristu_faz3_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn lock_split_poll_never_blocks_concurrent_ui_reads_or_voice_tx() {
    let inner = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let slow: Arc<dyn MixnetFabric> = Arc::new(SlowStreamMockFabric {
        inner: Arc::clone(&inner),
        fetch_delay_ms: 450,
        single_stream_voice: false,
        rtt_ms: 450,
    });
    let dir = temp_vault_dir("lock_split");
    let ctrl = Arc::new(ShadowFfiController::new().unwrap());
    let init_resp = ctrl.initialize_vault_raw_bytes(
        dir.to_str().unwrap(),
        b"123456",
        None,
        None,
        &[0x42u8; 32],
        true,
    );
    assert!(init_resp.contains("\"status\":\"ok\""), "{init_resp}");

    // Create a contact invite so `PollMixnetInbound` genuinely executes `fetch_once_batch` on `slow`!
    let inv = ctrl.dispatch_json(r#"{"cmd":"create_contact_invite","reuse_existing":false}"#);
    assert!(inv.contains("\"status\":\"ok\""), "{inv}");
    // Install slow fabric directly on the controller's active service via public helper
    ctrl.replace_fabric_for_test(slow);

    // Thread A: launch slow 450ms PollMixnetInbound
    let ctrl_a = Arc::clone(&ctrl);
    let t_a = std::thread::spawn(move || {
        let started = Instant::now();
        let res = ctrl_a.dispatch_json(r#"{"cmd":"poll_mixnet_inbound"}"#);
        assert!(res.contains("\"status\":\"ok\""), "{res}");
        started.elapsed()
    });

    // Wait 60ms so Thread A is guaranteed inside `execute_inbound_poll_plan` (450ms sleep)!
    std::thread::sleep(Duration::from_millis(60));

    // Thread B: concurrent UI read (`list_conversations` + `network_hud`) MUST finish in < 100ms!
    let t_ui = Instant::now();
    let convs = ctrl.dispatch_json(r#"{"cmd":"list_conversations"}"#);
    let hud = ctrl.dispatch_json(r#"{"cmd":"network_hud"}"#);
    let ui_elapsed = t_ui.elapsed();

    assert!(convs.contains("\"status\":\"ok\""), "{convs}");
    assert!(hud.contains("\"estimated_rtt_ms\":450"), "{hud}");
    assert!(
        ui_elapsed < Duration::from_millis(120),
        "O2 REGRESSION: UI read blocked for {:?} during slow poll!",
        ui_elapsed
    );

    let poll_elapsed = t_a.join().unwrap();
    assert!(poll_elapsed >= Duration::from_millis(400));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ringing_cancel_sends_hangup_and_single_stream_voice_bucket_roundtrips() {
    let inner = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let fabric: Arc<dyn MixnetFabric> = Arc::new(SlowStreamMockFabric {
        inner,
        fetch_delay_ms: 0,
        single_stream_voice: true,
        rtt_ms: 1900,
    });
    let dir_a = temp_vault_dir("call_alice");
    let dir_b = temp_vault_dir("call_bob");

    let pcfg = PoolConfig::fast_test();
    let mut alice = ShadowMessengerService::initialize_on_disk(
        &dir_a,
        MaxParanoiaConfig::default(),
        pcfg,
        &VaultCredentials::multi_factor(b"111111", &[0x11; 32], None),
        None,
        None,
        Arc::clone(&fabric),
    )
    .unwrap();
    let mut bob = ShadowMessengerService::initialize_on_disk(
        &dir_b,
        MaxParanoiaConfig::default(),
        pcfg,
        &VaultCredentials::multi_factor(b"222222", &[0x22; 32], None),
        None,
        None,
        Arc::clone(&fabric),
    )
    .unwrap();

    // Pair Alice <-> Bob
    let invite_uri = alice.create_contact_invite().unwrap();
    let (alice_id_on_bob, _) = bob
        .accept_contact_invite(&invite_uri, Some("Alice".into()), true)
        .unwrap();
    let paired = alice.poll_pending_contact_invites().unwrap();
    assert_eq!(paired.len(), 1);
    let bob_id_on_alice = paired[0].0;

    // 1. O1 FIX: Caller cancels WHILE RINGING (before Bob accepts) -> Bob's incoming offer MUST vanish!
    let call_id_1 = alice
        .start_voice_call(
            bob_id_on_alice,
            CallMode::FullDuplexCbr,
            VoiceAnonymizerProfile::Off,
        )
        .unwrap();
    assert_eq!(bob.poll_all_inbound().unwrap(), 1);
    assert_eq!(bob.incoming_call_ids().len(), 1);

    // Alice hangs up while still ringing (`pending_outbound_calls`)!
    alice.hangup_voice_call(call_id_1).unwrap();
    let _ = bob.poll_all_inbound().unwrap();
    assert!(
        bob.incoming_call_ids().is_empty(),
        "O1 REGRESSION: Callee kept ringing after caller cancelled!"
    );

    // 2. O1 FIX: Single-bucket Tor voice stream roundtrip (prefers_single_stream_voice_bucket = true)!
    assert_eq!(alice.network_hud_snapshot().estimated_rtt_ms, 1900);
    let call_id_2 = alice
        .start_voice_call(
            bob_id_on_alice,
            CallMode::Codec2InvisibleCbr,
            VoiceAnonymizerProfile::Off,
        )
        .unwrap();
    let _ = bob.poll_all_inbound().unwrap();
    assert_eq!(bob.incoming_call_ids().len(), 1);
    let _sas = bob
        .accept_incoming_call(call_id_2, VoiceAnonymizerProfile::Off)
        .unwrap();
    let _ = alice.poll_all_inbound().unwrap();

    // Send 4 live CBR voice frames from Alice -> Bob over the single persistent stream bucket!
    let tone: Vec<i16> = (0..CBR_FRAME_SAMPLES)
        .map(|i| ((i as f32 * 0.15).sin() * 12_000.0) as i16)
        .collect();
    for _ in 0..4 {
        alice.send_cbr_voice_frame(call_id_2, Some(&tone)).unwrap();
    }
    let mut got_frames = 0usize;
    for _ in 0..6 {
        if let Some(pcm) = bob.poll_cbr_voice_playout(call_id_2).unwrap() {
            assert_eq!(pcm.len(), CBR_FRAME_SAMPLES);
            got_frames += 1;
        }
    }
    assert!(
        got_frames >= 3,
        "Expected >=3 voice frames over single stream bucket, got {got_frames}"
    );
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = alice_id_on_bob;
}
