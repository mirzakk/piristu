#![forbid(unsafe_code)]

//! `shadow-mixnode` binary entrypoint (zero-log, mlock-hardened, `SIGTERM`-graceful 5-hop PQ-Sphinx mixnode).

use shadow_mixnode::{
    DirectoryServingState, MixNodeEngine, MixPeerEndpoint, spawn_mixnode_listener,
    spawn_mixnode_quic_masque_listener, spawn_mixnode_tls_webtunnel_listener,
};
use shadow_transport::adapters::{PqNoiseEndpointIdentity, PqNoisePublicIdentity};
use shadow_transport::obfuscation::{
    RealTlsWebTunnel, build_obfuscator_for_mode, parse_dpi_mode_strict,
};
use shadow_types::SecretBytes;
use std::path::PathBuf;
use std::sync::Arc;

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--healthcheck-tcp") {
        let addr = args
            .get(pos + 1)
            .map(String::as_str)
            .unwrap_or("127.0.0.1:9501");
        let ok = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        std::process::exit(if ok { 0 } else { 1 });
    }
    let _ = shadow_memlock::harden_process_memory();

    let print_pub_only = args.iter().any(|a| a == "--print-public-id");
    let node_id = std::env::var("SHADOW_MIXNODE_ID").unwrap_or_else(|_| "mixnode-01".into());
    let mean_delay_ms = std::env::var("SHADOW_MIXNODE_DELAY_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(50);

    let identity = match std::env::var("SHADOW_MIXNODE_KEY_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(path) => PqNoiseEndpointIdentity::load_or_generate(&PathBuf::from(path)),
        None => PqNoiseEndpointIdentity::generate(),
    };
    let identity = match identity {
        Ok(id) => Arc::new(id),
        Err(e) => {
            eprintln!("shadow-mixnode fatal identity init: {e}");
            std::process::exit(1);
        }
    };
    let pub_id = identity.public_identity();
    if let Ok(pub_out) = std::env::var("SHADOW_MIXNODE_PUB_OUT")
        && !pub_out.trim().is_empty()
        && let Err(e) = identity.write_public_id_file(&PathBuf::from(pub_out))
    {
        eprintln!("shadow-mixnode warn write pub id file: {e}");
    }
    if let Ok(b64) = pub_id.to_b64() {
        println!("SHADOW_MIXNODE_PUBLIC_ID={b64}");
        if print_pub_only {
            return;
        }
    }

    let dpi_mode = match std::env::var("SHADOW_MIXNODE_DPI_MODE") {
        Ok(s) if !s.trim().is_empty() => match parse_dpi_mode_strict(&s) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("shadow-mixnode invalid SHADOW_MIXNODE_DPI_MODE: {e}");
                std::process::exit(1);
            }
        },
        _ => None,
    };
    let dpi_obfs = dpi_mode.map(|mode| {
        let key = pub_id.derive_dpi_key("SHADOW-MIXNODE-DPI-KEY-V2");
        build_obfuscator_for_mode(mode, key)
    });

    let replay_db_path = std::env::var("SHADOW_MIXNODE_REPLAY_DB")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let engine = match MixNodeEngine::new_with_persistence(
        node_id.clone(),
        Arc::clone(&identity),
        mean_delay_ms,
        replay_db_path,
    ) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("shadow-mixnode fatal replay db init: {e}");
            std::process::exit(1);
        }
    };

    // Register downstream peers (`kind|addr|pub_b64,...` where kind is `mix`, `box`, or `delegate`)
    if let Ok(peers_env) = std::env::var("SHADOW_MIXNODE_PEERS") {
        for entry in peers_env.split(',').filter(|s| !s.trim().is_empty()) {
            let parts: Vec<&str> = entry.split('|').map(str::trim).collect();
            let (kind, addr, b64) = match parts.as_slice() {
                [k, a, p] if !a.is_empty() && !p.is_empty() => (*k, *a, *p),
                [a, p] if !a.is_empty() && !p.is_empty() => ("mix", *a, *p),
                _ => {
                    eprintln!("shadow-mixnode warn ignoring malformed SHADOW_MIXNODE_PEERS entry");
                    continue;
                }
            };
            match PqNoisePublicIdentity::from_b64(b64) {
                Ok(peer_pub) => {
                    let domain = match kind {
                        "box" => "SHADOW-BOX-DPI-KEY-V2",
                        "delegate" => "SHADOW-DELEGATE-DPI-KEY-V2",
                        "mix" => "SHADOW-MIXNODE-DPI-KEY-V2",
                        other => {
                            eprintln!(
                                "shadow-mixnode warn unknown peer kind '{other}', defaulting to mix"
                            );
                            "SHADOW-MIXNODE-DPI-KEY-V2"
                        }
                    };
                    engine
                        .register_peer(MixPeerEndpoint::new(
                            addr.to_string(),
                            peer_pub,
                            dpi_mode,
                            domain,
                        ))
                        .await;
                }
                Err(e) => {
                    eprintln!("shadow-mixnode warn invalid peer pubkey for '{addr}': {e}");
                }
            }
        }
    }

    // Register exit `shadow-box` peers (`addr|pub_b64,...`) from `SHADOW_MIXNODE_BOX_PEERS`
    if let Ok(box_peers_env) = std::env::var("SHADOW_MIXNODE_BOX_PEERS") {
        for entry in box_peers_env.split(',').filter(|s| !s.trim().is_empty()) {
            let Some((raw_addr, raw_b64)) = entry.split_once('|') else {
                eprintln!(
                    "shadow-mixnode warn SHADOW_MIXNODE_BOX_PEERS entry missing '|pub_b64' pinning"
                );
                continue;
            };
            let addr = raw_addr.trim();
            let b64 = raw_b64.trim();
            if addr.is_empty() || b64.is_empty() {
                continue;
            }
            match PqNoisePublicIdentity::from_b64(b64) {
                Ok(peer_pub) => {
                    engine
                        .register_peer(MixPeerEndpoint::new(
                            addr.to_string(),
                            peer_pub,
                            dpi_mode,
                            "SHADOW-BOX-DPI-KEY-V2",
                        ))
                        .await;
                }
                Err(e) => {
                    eprintln!("shadow-mixnode warn invalid box peer pubkey for '{addr}': {e}");
                }
            }
        }
    }

    // Periodic encrypted replay-cache flush to disk across restarts
    let flush_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            let _ = flush_engine.flush_replay_cache().await;
        }
    });

    // Optional signed ConsensusDirectory file to serve on `FetchDirectory` RPCs (`MIS-02`)
    if let Ok(dir_path) = std::env::var("SHADOW_MIXNODE_DIRECTORY_PATH")
        && !dir_path.trim().is_empty()
        && let Ok(raw) = std::fs::read(&dir_path)
        && let Ok(directory) = postcard::from_bytes::<shadow_directory::ConsensusDirectory>(&raw)
    {
        engine
            .set_directory_state(DirectoryServingState {
                directory,
                kt_entries: Vec::new(),
            })
            .await;
    }

    if std::env::var("SHADOW_MIXNODE_LISTEN").as_deref() == Ok("1") {
        let bind_addr =
            std::env::var("SHADOW_MIXNODE_BIND").unwrap_or_else(|_| "127.0.0.1:9501".into());
        let mut extra_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

        let ws_min_pow = std::env::var("SHADOW_MIXNODE_WS_MIN_POW")
            .ok()
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(10);
        let ws_tls_opt = if std::env::var("SHADOW_MIXNODE_TLS_CERT_PATH")
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
            && std::env::var("SHADOW_MIXNODE_TLS_KEY_PATH")
                .ok()
                .is_some_and(|s| !s.trim().is_empty())
        {
            RealTlsWebTunnel::load_or_self_signed_tls13_server(
                "shadow-mixnode-ws",
                "SHADOW_MIXNODE_TLS_CERT_PATH",
                "SHADOW_MIXNODE_TLS_KEY_PATH",
                "SHADOW_MIXNODE_TLS_SNI",
                vec![b"http/1.1".to_vec()],
            )
            .ok()
            .map(|(cfg, _, _)| cfg)
        } else {
            None
        };

        // Optional Plane 3 Veilid VLD0 WebSocket DHT relay server (Y10 hardened: TLS 1.3 + PoW + rate limit!)
        if let Ok(v_bind) = std::env::var("SHADOW_MIXNODE_VEILID_WS_BIND")
            && !v_bind.trim().is_empty()
        {
            match shadow_public_net::veilid_plane::spawn_veilid_ws_dht_server_hardened(
                v_bind.trim(),
                ws_tls_opt.clone(),
                ws_min_pow,
            )
            .await
            {
                Ok((v_addr, vh)) => {
                    println!(
                        "shadow-mixnode [{node_id}] Veilid VLD0 WS DHT listening on {v_addr} (tls={}, min_pow={ws_min_pow})",
                        ws_tls_opt.is_some()
                    );
                    extra_handles.push(vh);
                }
                Err(e) => eprintln!("shadow-mixnode warn Veilid WS bind failed: {e}"),
            }
        }

        // Optional Plane 5 Nym Sphinx WebSocket Gateway server (Y10 hardened: TLS 1.3 + PoW + rate limit!)
        if let Ok(n_bind) = std::env::var("SHADOW_MIXNODE_NYM_WS_BIND")
            && !n_bind.trim().is_empty()
        {
            match shadow_public_net::nym_plane::spawn_nym_ws_gateway_server_hardened(
                n_bind.trim(),
                ws_tls_opt.clone(),
                ws_min_pow,
            )
            .await
            {
                Ok((n_addr, nh)) => {
                    println!(
                        "shadow-mixnode [{node_id}] Nym WS Gateway listening on {n_addr} (tls={}, min_pow={ws_min_pow})",
                        ws_tls_opt.is_some()
                    );
                    extra_handles.push(nh);
                }
                Err(e) => eprintln!("shadow-mixnode warn Nym WS bind failed: {e}"),
            }
        }

        // Optional native TLS 1.3 WebTunnel listener (Y10 PEM TLS + active-probe HTML 200 deflection)
        if let Ok(wt_bind) = std::env::var("SHADOW_MIXNODE_TLS_WEBTUNNEL_BIND")
            && !wt_bind.trim().is_empty()
            && let Ok((srv_tls, sni, from_pem)) = RealTlsWebTunnel::load_or_self_signed_tls13_server(
                "shadow-mixnode",
                "SHADOW_MIXNODE_TLS_CERT_PATH",
                "SHADOW_MIXNODE_TLS_KEY_PATH",
                "SHADOW_MIXNODE_TLS_SNI",
                vec![b"http/1.1".to_vec()],
            )
        {
            let secret = SecretBytes::from_array(pub_id.derive_dpi_key("SHADOW-PQ-WT-V1"));
            let wt = Arc::new(RealTlsWebTunnel::new(
                sni.clone(),
                "/ws/v1/stream".into(),
                secret,
            ));
            match spawn_mixnode_tls_webtunnel_listener(
                wt_bind.trim(),
                Arc::clone(&engine),
                wt,
                srv_tls,
            )
            .await
            {
                Ok((wt_addr, wh)) => {
                    println!(
                        "shadow-mixnode [{node_id}] native TLS 1.3 WebTunnel listening on {wt_addr} (sni={sni}, pem={from_pem})"
                    );
                    extra_handles.push(wh);
                }
                Err(e) => eprintln!("shadow-mixnode warn TLS WebTunnel bind failed: {e}"),
            }
        }

        // Optional native RFC 9000 UDP QUIC/HTTP3 MASQUE listener (Y10 PEM TLS!)
        if let Ok(q_bind) = std::env::var("SHADOW_MIXNODE_QUIC_MASQUE_BIND")
            && let Ok(q_sock) = q_bind.trim().parse::<std::net::SocketAddr>()
            && let Ok((srv_tls, sni, from_pem)) = RealTlsWebTunnel::load_or_self_signed_tls13_server(
                "shadow-mixnode",
                "SHADOW_MIXNODE_TLS_CERT_PATH",
                "SHADOW_MIXNODE_TLS_KEY_PATH",
                "SHADOW_MIXNODE_TLS_SNI",
                vec![b"h3".to_vec()],
            )
        {
            match spawn_mixnode_quic_masque_listener(q_sock, Arc::clone(&engine), srv_tls).await {
                Ok((q_addr, qh)) => {
                    println!(
                        "shadow-mixnode [{node_id}] native UDP QUIC/H3 MASQUE listening on {q_addr} (sni={sni}, pem={from_pem})"
                    );
                    extra_handles.push(qh);
                }
                Err(e) => eprintln!("shadow-mixnode warn QUIC MASQUE bind failed: {e}"),
            }
        }

        match spawn_mixnode_listener(&bind_addr, Arc::clone(&engine), dpi_obfs).await {
            Ok((addr, handle)) => {
                println!(
                    "shadow-mixnode [{node_id}] PQ-Sphinx relay listening on {addr} (mean_delay_ms={mean_delay_ms})"
                );
                wait_shutdown_signal().await;
                handle.abort();
                for eh in extra_handles {
                    eh.abort();
                }
                let _ = engine.flush_replay_cache().await;
            }
            Err(e) => {
                eprintln!("shadow-mixnode fatal bind error: {e}");
                std::process::exit(1);
            }
        }
    } else {
        println!(
            "shadow-mixnode [{node_id}] ready (set SHADOW_MIXNODE_LISTEN=1 SHADOW_MIXNODE_BIND=127.0.0.1:9501 to serve)."
        );
    }
}
