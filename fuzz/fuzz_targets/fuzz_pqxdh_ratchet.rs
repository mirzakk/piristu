#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::pqxdh::{
    ConversationIdentityKeypair, PqxdhInitMessage, ResponderPrekeyState, initiate_pqxdh,
    respond_pqxdh,
};
use shadow_crypto::ratchet::{TripleRatchetPacket, TripleRatchetState, TripleRatchetSnapshot};
use shadow_types::SecretBytes;
use std::sync::OnceLock;

struct HandshakeSeed {
    responder_export: shadow_crypto::pqxdh::ResponderPrekeyExport,
    alice_snap: TripleRatchetSnapshot,
    bob_snap: TripleRatchetSnapshot,
    aad: [u8; 32],
}

fn cached_seed() -> &'static HandshakeSeed {
    static SEED: OnceLock<HandshakeSeed> = OnceLock::new();
    SEED.get_or_init(|| {
        let alice_id = ConversationIdentityKeypair::generate().unwrap();
        let mut bob_pre = ResponderPrekeyState::generate_with_expiry(true, 2_000_000_000, true)
            .unwrap();
        let responder_export = bob_pre.export_for_vault();
        let (init_msg, a_sec) = initiate_pqxdh(&alice_id, &bob_pre.bundle).unwrap();
        let b_sec = respond_pqxdh(&mut bob_pre, &init_msg).unwrap();
        let alice = TripleRatchetState::init_initiator_from_pqxdh(
            &a_sec,
            bob_pre.bundle.signed_prekey_hybrid.x25519,
            &alice_id.verifying_key,
            &bob_pre.bundle.identity_verifying_key,
        )
        .unwrap();
        let bob_spk = bob_pre.signed_prekey.export_for_vault();
        let bob = TripleRatchetState::init_responder_from_pqxdh(
            &b_sec,
            bob_spk.x25519_secret,
            bob_spk.public.x25519,
            &bob_pre.bundle.identity_verifying_key,
            &alice_id.verifying_key,
        );
        HandshakeSeed {
            responder_export,
            alice_snap: alice.snapshot(),
            bob_snap: bob.snapshot(),
            aad: a_sec.transcript_hash,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let seed = cached_seed();

    // 1. Untrusted wire-deserialization surface (zero-panic, zero-OOM)
    if let Ok(init_msg) = postcard::from_bytes::<PqxdhInitMessage>(data) {
        let mut st = ResponderPrekeyState::from_vault_export(&seed.responder_export);
        let _ = respond_pqxdh(&mut st, &init_msg);
    }
    if let Ok(pkt) = postcard::from_bytes::<TripleRatchetPacket>(data) {
        let root = SecretBytes::from_array([0x11u8; 32]);
        let hk1 = SecretBytes::from_array([0x22u8; 32]);
        let hk2 = SecretBytes::from_array([0x33u8; 32]);
        if let Ok(mut ratchet) = TripleRatchetState::init_initiator(root, [0x44u8; 32], hk1, hk2) {
            let _ = ratchet.decrypt_message(&pkt, &[0x55u8; 32]);
        }
    }

    // 2. Multi-step stateful Alice <-> Bob Triple Ratchet + SPQR invariant driver
    if data.len() < 4 {
        return;
    }
    let mut alice = TripleRatchetState::from_snapshot(seed.alice_snap.clone());
    let mut bob = TripleRatchetState::from_snapshot(seed.bob_snap.clone());
    let aad = &seed.aad;

    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos + 2 <= data.len() && steps < 24 {
        let op = data[pos] % 5;
        let msg_len = usize::from(data[pos + 1] % 64);
        pos += 2;
        let end = (pos + msg_len).min(data.len());
        let payload = &data[pos..end];
        pos = end;
        steps += 1;

        match op {
            // Alice -> Bob roundtrip + replay rejection + monotonic SPQR epoch
            0 => {
                let prev_ep = bob.spqr_epoch();
                if let Ok(pkt) = alice.encrypt_message(payload, aad) {
                    let pt = bob
                        .decrypt_message(&pkt, aad)
                        .expect("valid Alice packet must decrypt cleanly");
                    assert_eq!(pt.as_slice(), payload);
                    assert!(
                        bob.decrypt_message(&pkt, aad).is_err(),
                        "replayed packet MUST be rejected"
                    );
                    assert!(bob.spqr_epoch() >= prev_ep);
                }
            }
            // Bob -> Alice roundtrip + replay rejection
            1 => {
                let prev_ep = alice.spqr_epoch();
                if let Ok(pkt) = bob.encrypt_message(payload, aad) {
                    let pt = alice
                        .decrypt_message(&pkt, aad)
                        .expect("valid Bob packet must decrypt cleanly");
                    assert_eq!(pt.as_slice(), payload);
                    assert!(
                        alice.decrypt_message(&pkt, aad).is_err(),
                        "replayed Bob packet MUST be rejected"
                    );
                    assert!(alice.spqr_epoch() >= prev_ep);
                }
            }
            // Out-of-order burst (deliver 2nd before 1st)
            2 => {
                if let (Ok(p0), Ok(p1)) = (
                    alice.encrypt_message(payload, aad),
                    alice.encrypt_message(b"ooo-second", aad),
                ) {
                    assert_eq!(bob.decrypt_message(&p1, aad).unwrap(), b"ooo-second");
                    assert_eq!(bob.decrypt_message(&p0, aad).unwrap(), payload);
                }
            }
            // Tamper rejection + Copy-on-Write state preservation invariant
            3 => {
                if let Ok(pkt) = alice.encrypt_message(payload, aad) {
                    let mut bad = pkt.clone();
                    if let Some(first) = bad.ciphertext.first_mut() {
                        *first ^= 0xFF;
                    }
                    assert!(bob.decrypt_message(&bad, aad).is_err());
                    // Original packet MUST still decrypt after rejected tamper!
                    assert_eq!(bob.decrypt_message(&pkt, aad).unwrap(), payload);
                }
            }
            // Snapshot serialization roundtrip preservation
            _ => {
                let a_snap = alice.snapshot();
                let b_snap = bob.snapshot();
                alice = TripleRatchetState::from_snapshot(a_snap);
                bob = TripleRatchetState::from_snapshot(b_snap);
            }
        }
    }
});
