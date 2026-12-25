#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::pqxdh::{PqxdhInitMessage, ResponderPrekeyState, respond_pqxdh};
use shadow_crypto::ratchet::{TripleRatchetPacket, TripleRatchetState};
use shadow_types::SecretBytes;
use std::sync::OnceLock;

fn responder_template() -> &'static ResponderPrekeyState {
    static ST: OnceLock<ResponderPrekeyState> = OnceLock::new();
    ST.get_or_init(|| ResponderPrekeyState::generate_with_expiry(true, 2_000_000_000, true).unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(init_msg) = postcard::from_bytes::<PqxdhInitMessage>(data) {
        let exp = responder_template().export_for_vault();
        let mut st = ResponderPrekeyState::from_vault_export(&exp);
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
});
