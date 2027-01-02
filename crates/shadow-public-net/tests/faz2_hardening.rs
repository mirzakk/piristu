#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Faz 2 Hardening Verification Suite (`K1`, `K2`, `K6`, `Y4`, `Y5`, `Y9`, `Y10`).

use shadow_aont::NetworkShare;
use shadow_crypto::kem::HybridKemKeypair;
use shadow_public_net::bep44_plane::Bep44MainlinePlane;
use shadow_public_net::config::{GlobalNetProfile, PlaneBootstrapState, PublicNetConfig};
use shadow_public_net::fabric::GlobalZeroServerFabric;
use shadow_public_net::shadow_mix_chain::PeerRelayDescriptor;
use shadow_public_net::tor_plane::{
    EphemeralNostrDeadDrop, KAnonBucketTag, TorNostrDeadDropPlane, parse_nip13_pow_requirement,
    remine_event_json_with_nip13_pow,
};
use shadow_public_net::veilid_plane::{
    VeilidDhtWssPlane, spawn_veilid_ws_dht_server_hardened, verify_ws_pow,
};
use shadow_transport::loopback_mixnet::MixnetFabric;
use shadow_transport::multipath::PlaneShareTransport;
use shadow_transport::obfuscation::RealTlsWebTunnel;
use shadow_types::{BlindedEpochId, WireEnvelope};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn veilid_honestly_degrades_on_non_vld0_server_and_enforces_pow_on_hardened_server() {
    // 1. A standard WebSocket server that does NOT understand `VLD0_HELLO` MUST trigger `Degraded`!
    let dummy_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dummy_addr = dummy_srv.local_addr().unwrap();
    let dummy_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = dummy_srv.accept().await {
            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while hdr.len() < 4096 && s.read_exact(&mut b).await.is_ok() {
                hdr.push(b[0]);
                if hdr.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let _ = s
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .await;
            let _ = s.flush().await;
            // Reply with non-VLD0 JSON notice instead of VLD0_READY
            let msg = b"[\"NOTICE\",\"not a VLD0 server\"]";
            let mut fr = vec![0x81u8, msg.len() as u8];
            fr.extend_from_slice(msg);
            let _ = s.write_all(&fr).await;
            let _ = s.flush().await;
        }
    });

    let non_vld0 = VeilidDhtWssPlane::new(vec![format!("ws://{dummy_addr}/ws")], false, None);
    assert!(non_vld0.probe_wss_bootstrap().await.is_err());
    assert!(matches!(
        non_vld0.status_report().state,
        PlaneBootstrapState::Degraded { .. }
    ));
    dummy_task.await.unwrap();

    // 2. Hardened VLD0 server requiring 12-bit BLAKE3 PoW: client auto-mines and succeeds!
    let (pow_addr, pow_srv) = spawn_veilid_ws_dht_server_hardened("127.0.0.1:0", None, 12)
        .await
        .unwrap();
    let pow_url = format!("ws://{pow_addr}/ws");
    assert!(!verify_ws_pow(
        "PIRISTU-VLD0-PUT-POW-V1",
        "deadbeef",
        "cGF5bG9hZA==",
        0,
        12
    ));

    let v_alice = VeilidDhtWssPlane::new(vec![pow_url.clone()], false, None);
    v_alice.set_runtime_handle(tokio::runtime::Handle::current());
    v_alice.probe_wss_bootstrap().await.unwrap();
    assert!(matches!(
        v_alice.status_report().state,
        PlaneBootstrapState::Ready {
            circuit_hops: 3,
            ..
        }
    ));
    VeilidDhtWssPlane::rpc_put_slot(&pow_url, "abcd0123", 1, "U0hBRE9XX1BPV19PSw==")
        .await
        .unwrap();
    let got = VeilidDhtWssPlane::rpc_get_slots(&pow_url, "abcd0123")
        .await
        .unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, "U0hBRE9XX1BPV19PSw==");
    pow_srv.abort();
}

#[tokio::test]
async fn fabric_adaptive_zero_blackhole_and_peer_mix_chain_and_delayed_release_timer() {
    // 1. MaxParanoiaMultiPlane in simulation mode (>= 3 verified ready planes) + Peer ShadowMixChain + DelayedRelease timer!
    let kp1 = HybridKemKeypair::generate().unwrap();
    let kp2 = HybridKemKeypair::generate().unwrap();
    let cfg = PublicNetConfig {
        profile: GlobalNetProfile::MaxParanoiaMultiPlane,
        local_simulation_only: true,
        delayed_release_window_ms: (10, 40),
        peer_mix_relays: vec![
            PeerRelayDescriptor {
                node_id: "peer-1".into(),
                overlay_addr: "127.0.0.1:19991".into(),
                kem_pk: kp1.public_key().clone(),
                mean_poisson_delay_ms: 50,
            },
            PeerRelayDescriptor {
                node_id: "peer-2".into(),
                overlay_addr: "127.0.0.1:19992".into(),
                kem_pk: kp2.public_key().clone(),
                mean_poisson_delay_ms: 50,
            },
        ],
        ..PublicNetConfig::default()
    };
    let fabric = GlobalZeroServerFabric::new(cfg).unwrap();
    fabric.spawn_staggered_bootstrap();
    assert!(fabric.verified_ready_planes().len() >= 3);

    let ep = BlindedEpochId([0x5A; 32]);
    let env = WireEnvelope::dummy_standard().unwrap();
    fabric
        .deposit_through_mixnet(ep, env.clone(), true)
        .unwrap();

    // Background 500ms timer or explicit drain delivers delayed envelope + dispatches via ShadowMixChain!
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    assert_eq!(fabric.peer_mix_chain_dispatches(), 1);
    let rec = fabric
        .fetch_once(&ep)
        .expect("envelope reconstructed cleanly");
    assert_eq!(rec, env);
}

#[test]
fn tor_plane_400_cell_burst_zero_drop_multi_bucket_req_and_nip13_pow() {
    // 1. 400+ cells (> 1.6 MB attachment) enqueued with ZERO silent drops!
    let plane = TorNostrDeadDropPlane::new(
        shadow_public_net::config::PluggableTransportConfig::DirectTor,
        Vec::new(),
        vec!["wss://relay.example.invalid".into()],
        10,
        false,
        None,
        None,
    );
    let ep = BlindedEpochId([0x33; 32]);
    for i in 0u16..420 {
        let mut payload = vec![0u8; 64];
        payload[..2].copy_from_slice(&i.to_be_bytes());
        let sh = NetworkShare {
            plane_blinded_tag: ep.0,
            share_x: 1,
            threshold_k: 1,
            y_bytes: payload,
        };
        plane.send_share(ep, sh).unwrap();
    }
    assert_eq!(plane.status_report().shares_sent, 420);

    // 2. Multi-bucket batched REQ JSON
    let b1 = KAnonBucketTag::derive(&BlindedEpochId([0x11; 32]), 10);
    let b2 = KAnonBucketTag::derive(&BlindedEpochId([0x22; 32]), 10);
    let req = EphemeralNostrDeadDrop::build_kanon_multi_bucket_req_json(
        "sub_batch",
        &[b1.bucket_hex.clone(), b2.bucket_hex.clone()],
        Some(1_700_000_000),
    );
    let parsed: serde_json::Value = serde_json::from_str(&req).unwrap();
    assert_eq!(parsed[0], "REQ");
    assert_eq!(parsed[2]["#t"].as_array().unwrap().len(), 2);
    assert_eq!(parsed[2]["since"].as_u64(), Some(1_700_000_000));

    // 3. NIP-13 PoW parser & mining
    assert_eq!(
        parse_nip13_pow_requirement("pow: difficulty 14 is less than 16"),
        Some(16)
    );
    let sh = NetworkShare {
        plane_blinded_tag: ep.0,
        share_x: 1,
        threshold_k: 1,
        y_bytes: vec![0xAA; 48],
    };
    let ev = EphemeralNostrDeadDrop::build(ep, sh, 10).unwrap();
    let mined_json = remine_event_json_with_nip13_pow(&ev.event_json, 10).unwrap();
    let mined_val: serde_json::Value = serde_json::from_str(&mined_json).unwrap();
    let id_hex = mined_val[1]["id"].as_str().unwrap();
    // 10 leading zero bits => first byte is 0x00 and second byte < 0x40
    assert!(id_hex.starts_with("00"));
    let second_byte = u8::from_str_radix(&id_hex[2..4], 16).unwrap();
    assert!(second_byte < 0x40);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bep44_plane_fails_closed_when_socks5_udp_proxy_is_unreachable() {
    // Y4 PRIVACY INVARIANT: unreachable SOCKS5 proxy MUST transition to Degraded, NEVER raw UDP!
    let plane = Bep44MainlinePlane::new_with_cache(
        vec!["127.0.0.1:6881".into()],
        None,
        Some("127.0.0.1:1".into()),
        false,
        None,
    );
    plane.set_runtime_handle(tokio::runtime::Handle::current());
    assert!(plane.start_live_mainline_dht().is_err());
    assert!(matches!(
        plane.status_report().state,
        PlaneBootstrapState::Degraded { ref reason } if reason.contains("fail-closed")
    ));
}

#[test]
fn real_tls_webtunnel_loads_pem_certificate_and_private_key() {
    use base64::Engine as _;
    let cert_key = rcgen::generate_simple_self_signed(vec!["piristu.test".into()]).unwrap();
    let cert_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(cert_key.cert.der().as_ref())
    );
    let key_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(cert_key.signing_key.serialize_der())
    );
    let tmp = std::env::temp_dir().join(format!("piristu_pem_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let cert_path = tmp.join("fullchain.pem");
    let key_path = tmp.join("privkey.pem");
    std::fs::write(&cert_path, cert_pem).unwrap();
    std::fs::write(&key_path, key_pem).unwrap();

    let cfg = RealTlsWebTunnel::load_tls13_server_from_pem(
        &cert_path,
        &key_path,
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    let _ = std::fs::remove_dir_all(&tmp);
}
