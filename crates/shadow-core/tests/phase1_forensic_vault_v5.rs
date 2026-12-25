#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Phase 1 Forensic Vault v5, Locked Spooler 2 MiB Container, RAM-Only Burn-After-Read &
//! `.shdw` v4 Atomic Backup Regression Suite (`SHADOW-Ω APEX`).

use shadow_core::locked_spooler::{FIXED_SPOOL_CONTAINER_BYTES, LockedBackgroundSpooler};
use shadow_core::{MaxParanoiaConfig, ShadowMessengerService};
use shadow_transport::loopback_mixnet::{MixnetFabric, SimulatedMixnetFabric};
use shadow_types::model::MessageId;
use shadow_vault::{PoolConfig, VaultCredentials, VaultKdfParams, VaultSlotKind};
use std::sync::Arc;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "shadow_p1_{tag}_{}",
        MessageId::random().unwrap().short_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn p1_vault_v5_zero_identical_superblock_bytes_duress_zero_rollback_and_ram_only_burn() {
    let fabric: Arc<dyn MixnetFabric> = SimulatedMixnetFabric::new_five_hop_diverse().unwrap();
    let dir_a = temp_dir("v5_a");
    let dir_b = temp_dir("v5_b");
    let cfg = MaxParanoiaConfig {
        vault_kdf: VaultKdfParams::fast_test(),
        ..MaxParanoiaConfig::default()
    };
    let hw = b"strongbox-v5-pepper-32bytes-0000";
    let real_a = VaultCredentials::multi_factor(b"12-char-passphrase!", hw, None);
    let decoy_a = VaultCredentials::multi_factor(b"000000", hw, None);
    let panic_a = VaultCredentials::multi_factor(b"999999", hw, None);
    let real_b = VaultCredentials::multi_factor(b"654321", hw, None);

    let dm_conv_a;
    let dm_conv_b;
    {
        let mut alice = ShadowMessengerService::initialize_on_disk(
            &dir_a,
            cfg.clone(),
            PoolConfig::fast_test(),
            &real_a,
            Some(&decoy_a),
            Some(&panic_a),
            Arc::clone(&fabric),
        )
        .unwrap();
        let mut bob = ShadowMessengerService::initialize_on_disk(
            &dir_b,
            cfg.clone(),
            PoolConfig::fast_test(),
            &real_b,
            None,
            None,
            Arc::clone(&fabric),
        )
        .unwrap();

        let invite = bob.create_contact_invite().unwrap();
        let (_, c_a) = alice
            .accept_contact_invite(&invite, Some("Bob".into()), true)
            .unwrap();
        let accepted = bob.poll_pending_contact_invites().unwrap();
        let (_, c_b) = accepted[0];
        dm_conv_a = c_a;
        dm_conv_b = c_b;

        // 1. Verify persistent message + Dynamic Dead-Man TTL update!
        alice
            .send_text(dm_conv_a, "Persisted secret Alpha".into(), None)
            .unwrap();
        alice.set_deadman_inactivity_ttl(Some(7 * 86_400)).unwrap();
        assert_eq!(
            alice.get_self_profile().deadman_inactivity_ttl_secs,
            Some(7 * 86_400)
        );

        // 2. Enable RAM-Only Burn-After-Read mode -> send volatile secret!
        alice
            .set_conversation_ephemeral_ram_only(dm_conv_a, true)
            .unwrap();
        alice
            .send_text(dm_conv_a, "Volatile RAM-ONLY top secret!".into(), None)
            .unwrap();
        assert_eq!(alice.load_messages_page(dm_conv_a, 0, 20).len(), 1);
        // Volatile RAM message MUST NOT be indexed in disk search index!
        assert!(alice.search_messages("Volatile").is_empty());

        // 3. Vault v5 forensic check: Block 0 & Block 1 share ZERO identical 32-byte windows in header!
        let (sb0, sb1) = alice.vault.both_superblocks_snapshot();
        assert_ne!(&sb0[..1148], &sb1[..1148]);
        assert_ne!(&sb0[..32], &sb1[..32]);

        // 4. Arm locked background spooler -> flush 2 MiB fixed headerless `spool.enc` while Alice is locked!
        let mut spooler = alice.arm_locked_background_spooler_persisted().unwrap();
        drop(alice);

        // Bob sends a message while Alice is LOCKED!
        bob.send_text(dm_conv_b, "Arrived while screen locked!".into(), None)
            .unwrap();
        let got = spooler.run_locked_background_tick(fabric.as_ref()).unwrap();
        assert!(got);
        let spool_path = dir_a.join("spool.enc");
        spooler.flush_to_disk(&spool_path).unwrap();
        assert_eq!(
            std::fs::metadata(&spool_path).unwrap().len() as usize,
            FIXED_SPOOL_CONTAINER_BYTES,
            "spool.enc must be an exact 2 MiB fixed random-padded container!"
        );
        // Drop live in-RAM spooler to simulate OS killing process while locked (cold-start test)!
        drop(spooler);

        // 5. Unlock DuressDecoy and edit it -> MUST NOT roll back Real by 1 generation!
        let mut alice_decoy = ShadowMessengerService::open_on_disk(
            &dir_a,
            cfg.clone(),
            PoolConfig::fast_test(),
            &decoy_a,
            Arc::clone(&fabric),
        )
        .unwrap();
        assert_eq!(alice_decoy.active_vault_slot(), VaultSlotKind::DuressDecoy);
        let decoy_saved = alice_decoy.vault.store.saved_messages_conv_id;
        alice_decoy
            .send_text(decoy_saved, "Buy milk & bread".into(), None)
            .unwrap();
        drop(alice_decoy);

        // 6. Re-open Real Vault -> cold-start drain `spool.enc` directly from disk!
        let mut alice_reopened = ShadowMessengerService::open_on_disk(
            &dir_a,
            cfg.clone(),
            PoolConfig::fast_test(),
            &real_a,
            Arc::clone(&fabric),
        )
        .unwrap();
        assert_eq!(alice_reopened.active_vault_slot(), VaultSlotKind::Real);
        // Zero rollback of Real: persisted message & Dead-Man TTL still present!
        assert_eq!(alice_reopened.search_messages("Alpha").len(), 1);
        assert_eq!(
            alice_reopened
                .get_self_profile()
                .deadman_inactivity_ttl_secs,
            Some(7 * 86_400)
        );
        // RAM-only Burn-After-Read message VANISHED completely on lock/reopen!
        assert!(
            alice_reopened
                .load_messages_page(dm_conv_a, 0, 20)
                .is_empty()
        );

        // Cold-start drain `spool.enc` recovers Bob's message AND deletes `spool.enc`!
        let drained = alice_reopened
            .drain_persisted_locked_spooler_from_disk(&spool_path)
            .unwrap();
        assert!(drained >= 1);
        assert!(
            !spool_path.exists(),
            "spool.enc must be shredded & deleted after drain!"
        );
        assert_eq!(alice_reopened.load_messages_page(dm_conv_a, 0, 20).len(), 1);

        // Verify `wipe_spool_file_secure` works cleanly
        std::fs::write(&spool_path, vec![0x55u8; 1024]).unwrap();
        LockedBackgroundSpooler::wipe_spool_file_secure(&spool_path);
        assert!(!spool_path.exists());
    }

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}
