#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_stego::{
    ConjureRefractionTag, ConjureStationKeypair, DtlsSrtpRecord, LoraMeshRelayRouter,
    LoraRadioFragmenter, StegozoaWebRtcCarrier, StunBindingFrame, kiss_decode,
};
use shadow_types::SecretBytes;
use std::sync::OnceLock;

fn station_kp() -> &'static ConjureStationKeypair {
    static KP: OnceLock<ConjureStationKeypair> = OnceLock::new();
    KP.get_or_init(|| ConjureStationKeypair::generate().unwrap())
}

fuzz_target!(|data: &[u8]| {
    let _ = kiss_decode(data);
    let _ = StunBindingFrame::validate_wire(data);
    let _ = DtlsSrtpRecord::validate_wire(data);
    if let Ok(tag) = postcard::from_bytes::<ConjureRefractionTag>(data) {
        let _ = tag.verify_at_asymmetric_station(station_kp(), 9001, 0x01F4);
    }

    // Split arbitrary input into multiple frames so multi-frame RTP & RS-FEC reassembly are exercised!
    let frames: Vec<Vec<u8>> = data.chunks(220).take(32).map(|c| c.to_vec()).collect();
    let key = SecretBytes::from_array([0x5Au8; 32]);
    let carrier = StegozoaWebRtcCarrier::new(
        SecretBytes::from_array([0x33u8; 32]),
        0x12345678,
        1,
        9000,
    );
    let _ = carrier.extract_from_rtp_video_frames(&frames);
    let _ = LoraRadioFragmenter::reassemble_with_fec(&key, &frames);
    let _ = LoraRadioFragmenter::reassemble_lora_frames(&key, &frames);
    if let Ok(mut router) = LoraMeshRelayRouter::new() {
        for f in &frames {
            let _ = router.should_relay_fec_frame(&key, f);
        }
    }
});
