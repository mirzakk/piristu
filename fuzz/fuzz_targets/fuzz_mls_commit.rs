#![no_main]
use libfuzzer_sys::fuzz_target;
use shadow_crypto::mls::{
    PqMlsCiphertext, PqMlsCommit, PqMlsGroupSnapshot, PqMlsGroupState, PqMlsLeaveProposal,
    PqMlsWelcome,
};
use shadow_crypto::pqxdh::ConversationIdentityKeypair;
use std::sync::OnceLock;

fn base_group_snapshot() -> &'static PqMlsGroupSnapshot {
    static SNAP: OnceLock<PqMlsGroupSnapshot> = OnceLock::new();
    SNAP.get_or_init(|| {
        let owner = ConversationIdentityKeypair::generate().unwrap();
        let g = PqMlsGroupState::create_new("fuzz-group".into(), "desc".into(), &owner, "owner".into())
            .unwrap();
        g.snapshot()
    })
}

fuzz_target!(|data: &[u8]| {
    let mut group = PqMlsGroupState::from_snapshot(base_group_snapshot().clone());
    let mbox = group.current_mailbox_epoch_id();

    if let Ok(commit) = postcard::from_bytes::<PqMlsCommit>(data) {
        let _ = group.apply_or_resolve_concurrent_commit(&commit);
    }
    let _ = group.open_commit_for_epoch(&mbox, data);
    let _ = group.open_leave_proposal_for_epoch(&mbox, data);
    if let Ok(ct) = postcard::from_bytes::<PqMlsCiphertext>(data) {
        let _ = group.open_group_message(&ct);
    }
    let _ = postcard::from_bytes::<PqMlsLeaveProposal>(data);
    let _ = postcard::from_bytes::<PqMlsWelcome>(data);
});
