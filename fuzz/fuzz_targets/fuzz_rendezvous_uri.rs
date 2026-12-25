#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::kem::HybridKemKeypair;
use shadow_mailbox::rendezvous::{
    ContactInviteCard, GroupJoinInvite, SealedGroupJoinRequest, open_group_join_request,
};
use shadow_types::model::GroupId;
use std::sync::OnceLock;

fn admin_kp() -> &'static HybridKemKeypair {
    static KP: OnceLock<HybridKemKeypair> = OnceLock::new();
    KP.get_or_init(|| HybridKemKeypair::generate().unwrap())
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(card) = ContactInviteCard::from_uri(s) {
            let _ = card.verify_at(1_760_000_000);
        }
        if let Ok(inv) = GroupJoinInvite::from_uri(s) {
            let _ = inv.verify_at(1_760_000_000);
        }
    }
    if let Ok(req) = postcard::from_bytes::<SealedGroupJoinRequest>(data) {
        let _ = open_group_join_request(
            admin_kp(),
            &GroupId([0x11u8; 32]),
            &[0x22u8; 16],
            &[0x33u8; 32],
            2_000_000_000,
            1_760_000_000,
            &req,
        );
    }
});
