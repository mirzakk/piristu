#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Deterministic Fuzz-Parser Smoke Suite (`MIS-12` FIXED):
//! Exercises every untrusted input parser across all 20 crates against adversarial seed corpora,
//! truncated frames, boundary lengths, and bit-flipped payloads ensuring ZERO panics / OOMs!

use shadow_airgap::{OpticalFountainDecoder, OpticalFountainDroplet};
use shadow_aont::{NetworkShare, aont_decode, combine_verified_subsets};
use shadow_box::{BoxRequest, ProofOfWorkStamp};
use shadow_cdr::mp4_scrubber::scrub_mp4_metadata;
use shadow_cdr::{MediaSanitizer, StrictCdrGuard};
use shadow_core::human_shield::{StylometryAndWatermarkGuard, StylometryNeutralizer};
use shadow_crypto::kem::HybridKemKeypair;
use shadow_crypto::mls::{PqMlsCiphertext, PqMlsCommit, PqMlsLeaveProposal};
use shadow_crypto::padding::{UniformCellReassembler, unpad_fixed};
use shadow_crypto::pqxdh::PqxdhInitMessage;
use shadow_crypto::ratchet::TripleRatchetPacket;
use shadow_crypto::smp::SmpFrame;
use shadow_delegate::DelegateRequest;
use shadow_directory::ConsensusDirectory;
use shadow_mailbox::rendezvous::{ContactInviteCard, GroupJoinInvite, SealedGroupJoinRequest};
use shadow_media::voice_note::decode_adpcm_frame;
use shadow_mixnode::MixNodeRequest;
use shadow_omr::{OmrClue, RlwePoly, SingleServerLatticePirQuery};
use shadow_stego::{DtlsSrtpRecord, StunBindingFrame, kiss_decode};
use shadow_transport::adapters::{PqSphinxPacket, SphinxReplayCache};
use shadow_transport::obfuscation::{
    DpiObfuscationMode, build_obfuscator_for_mode, parse_dpi_mode_strict,
};
use shadow_tuf::{BinaryTransparencyProof, SignedTufRelease};
use shadow_types::{BlindedEpochId, SecretBytes, WireEnvelope};

#[test]
fn fuzz_smoke_all_untrusted_parsers_survive_adversarial_corpus_without_panic() {
    let corpus: Vec<Vec<u8>> = vec![
        vec![],
        vec![0u8; 1],
        vec![0xFFu8; 16],
        vec![0x00u8; 4096],
        vec![0xAAu8; 4096],
        b"shadow://invite/invalid_base64!!!".to_vec(),
        b"shadow://group-join/truncated".to_vec(),
        b"shadow-qr://v1/0011223344556677/0/999999/AAAA".to_vec(),
        b"{\"cmd\":\"unknown_fuzz_cmd\"}".to_vec(),
        b"{\"cmd\":\"configure_live_network\",\"box_replicas\":[]}".to_vec(),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xff\xff\xff".to_vec(),
        b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2\xff\xff\xff\xffmoov".to_vec(),
        b"\xEF\xBB\xBF<svg onload=alert(1)>".to_vec(),
        b"SHDA\xff\xff\xff\xff\x01\x02".to_vec(),
        b"{\\rtf1\\ansi exploit}".to_vec(),
        b"PK\x03\x04zip_archive".to_vec(),
        b"OggS\x00\x02raw_ogg_payload".to_vec(),
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1ole2".to_vec(),
    ];

    let cdr = StrictCdrGuard::default();
    let hop_kp = HybridKemKeypair::generate().unwrap();
    let key = SecretBytes::from_array([0x33u8; 32]);
    let ep = BlindedEpochId([0x44u8; 32]);

    for seed in &corpus {
        let _ = WireEnvelope::new_checked(seed.clone());
        let _ = unpad_fixed(seed);
        let mut reasm = UniformCellReassembler::new();
        if let Ok(env) = WireEnvelope::new_checked(seed.clone()) {
            let _ = reasm.ingest_sealed_envelope(&key, &ep, &env);
        }
        let _ = aont_decode(seed);
        if let Ok(shares) = postcard::from_bytes::<Vec<NetworkShare>>(seed) {
            let _ = combine_verified_subsets(&shares);
        }
        for name in [
            "a.png", "a.jpg", "a.webp", "a.gif", "a.mp4", "a.svg", "a.pdf", "a.ogg",
        ] {
            let _ = cdr.disarm_and_reconstruct(seed, name);
        }
        let _ = scrub_mp4_metadata(seed);
        let _ = decode_adpcm_frame(seed);
        let _ = kiss_decode(seed);
        let _ = StunBindingFrame::validate_wire(seed);
        let _ = DtlsSrtpRecord::validate_wire(seed);
        for mode in [
            DpiObfuscationMode::AmneziaWg,
            DpiObfuscationMode::QuicMasque,
            DpiObfuscationMode::WebTunnel,
            DpiObfuscationMode::SnowflakeBridge,
        ] {
            let _ = build_obfuscator_for_mode(mode, [0x55u8; 32]).unwrap_frame(seed);
        }
        if let Ok(pkt) = postcard::from_bytes::<PqSphinxPacket>(seed) {
            let _ = pkt.peel_hop("smoke-0", &hop_kp);
        }
        let mut rc = SphinxReplayCache::new(8);
        if seed.len() >= 32 {
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&seed[..32]);
            let _ = rc.check_and_insert(tag);
        }
        let _ = postcard::from_bytes::<PqxdhInitMessage>(seed);
        let _ = postcard::from_bytes::<TripleRatchetPacket>(seed);
        let _ = postcard::from_bytes::<SmpFrame>(seed);
        let _ = postcard::from_bytes::<PqMlsCommit>(seed);
        let _ = postcard::from_bytes::<PqMlsCiphertext>(seed);
        let _ = postcard::from_bytes::<PqMlsLeaveProposal>(seed);
        let _ = postcard::from_bytes::<BoxRequest>(seed);
        let _ = postcard::from_bytes::<ProofOfWorkStamp>(seed);
        let _ = postcard::from_bytes::<DelegateRequest>(seed);
        let _ = postcard::from_bytes::<MixNodeRequest>(seed);
        let _ = postcard::from_bytes::<ConsensusDirectory>(seed);
        let _ = postcard::from_bytes::<SignedTufRelease>(seed);
        let _ = postcard::from_bytes::<BinaryTransparencyProof>(seed);
        let _ = postcard::from_bytes::<SealedGroupJoinRequest>(seed);
        let _ = postcard::from_bytes::<SingleServerLatticePirQuery>(seed);
        let _ = postcard::from_bytes::<RlwePoly>(seed);
        let _ = postcard::from_bytes::<OmrClue>(seed);

        if let Ok(s) = std::str::from_utf8(seed) {
            let _ = parse_dpi_mode_strict(s);
            let _ = ContactInviteCard::from_uri(s);
            let _ = GroupJoinInvite::from_uri(s);
            let _ = StylometryAndWatermarkGuard::sanitize_and_audit(s);
            let _ = StylometryNeutralizer::neutralize(s);
            if let Ok(d) = OpticalFountainDroplet::from_qr_uri(s) {
                let mut dec = OpticalFountainDecoder::new();
                let _ = dec.ingest_droplet(d);
            }
        }
    }
}
