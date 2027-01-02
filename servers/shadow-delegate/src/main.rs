#![forbid(unsafe_code)]

//! `shadow-delegate` binary entrypoint (zero-log, mlock-hardened, encrypted-persistence,
//! `SIGTERM`-graceful 24/7 Groove PQ-Noise daemon).

use shadow_delegate::{
    DELEGATE_FIXED_DRAIN_BATCH, ObliviousDelegateEngine, sample_dp_laplace_interval_ms,
    spawn_shadow_delegate_listener_with_obfs, spawn_shadow_delegate_quic_masque_listener,
    spawn_shadow_delegate_tls_webtunnel_listener,
};
use shadow_transport::adapters::{
    PersistentPqNoiseClient, PqNoiseEndpointIdentity, PqNoisePublicIdentity,
};
use shadow_transport::obfuscation::{
    RealTlsWebTunnel, build_obfuscator_for_mode, parse_dpi_mode_strict,
};
use shadow_transport::shaper::ShaperConfig;
use shadow_types::SecretBytes;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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
            .unwrap_or("127.0.0.1:9444");
        let ok = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await
            .is_ok_and(|r| r.is_ok());
        std::process::exit(if ok { 0 } else { 1 });
    }
    let _ = shadow_memlock::harden_process_memory();

    let print_pub_only = args.iter().any(|a| a == "--print-public-id");

    let shard_idx = std::env::var("SHADOW_DELEGATE_SHARD_INDEX")
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(1);
    let threshold_t = std::env::var("SHADOW_DELEGATE_THRESHOLD_T")
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(2);
    let total_n = std::env::var("SHADOW_DELEGATE_TOTAL_N")
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(3);
    let min_pow = std::env::var("SHADOW_DELEGATE_MIN_POW_BITS")
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(8);
    let upstream_pow = std::env::var("SHADOW_DELEGATE_UPSTREAM_POW_BITS")
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(10);
    let data_dir = std::env::var("SHADOW_DELEGATE_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    let identity = match std::env::var("SHADOW_DELEGATE_KEY_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(path) => PqNoiseEndpointIdentity::load_or_generate(&PathBuf::from(path)),
        None => PqNoiseEndpointIdentity::generate(),
    };
    let identity = match identity {
        Ok(id) => Arc::new(id),
        Err(e) => {
            eprintln!("shadow-delegate fatal identity init: {e}");
            std::process::exit(1);
        }
    };
    let pub_id = identity.public_identity();
    if let Ok(pub_out) = std::env::var("SHADOW_DELEGATE_PUB_OUT")
        && !pub_out.trim().is_empty()
        && let Err(e) = identity.write_public_id_file(&PathBuf::from(pub_out))
    {
        eprintln!("shadow-delegate warn write pub id file: {e}");
    }
    if let Ok(b64) = pub_id.to_b64() {
        println!("SHADOW_DELEGATE_PUBLIC_ID={b64}");
        if print_pub_only {
            return;
        }
    }

    let storage_key = SecretBytes::from_array(
        identity.derive_storage_encryption_key("SHADOW-DELEGATE-DISK-KEY-V2"),
    );
    let engine = ObliviousDelegateEngine::new_hardened(
        ShaperConfig::default(),
        shard_idx,
        threshold_t,
        total_n,
        min_pow,
        data_dir,
        Some(storage_key),
    );

    let dpi_mode = match std::env::var("SHADOW_DELEGATE_DPI_MODE") {
        Ok(s) if !s.trim().is_empty() => match parse_dpi_mode_strict(&s) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("shadow-delegate invalid SHADOW_DELEGATE_DPI_MODE: {e}");
                std::process::exit(1);
            }
        },
        _ => None,
    };

    let dpi_obfs = dpi_mode.map(|mode| {
        let obfs_key = pub_id.derive_dpi_key("SHADOW-DELEGATE-DPI-KEY-V2");
        build_obfuscator_for_mode(mode, obfs_key)
    });

    let upstream_target: Option<(String, PqNoisePublicIdentity)> = match (
        std::env::var("SHADOW_DELEGATE_UPSTREAM_ADDR").ok(),
        std::env::var("SHADOW_DELEGATE_UPSTREAM_PUB").ok(),
    ) {
        (Some(addr), Some(pub_b64)) => PqNoisePublicIdentity::from_b64(&pub_b64)
            .ok()
            .map(|pk| (addr, pk)),
        _ => None,
    };

    // Periodic silent TTL purge + encrypted disk persistence flush
    let purge_eng = Arc::clone(&engine);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let _ = purge_eng.purge_expired().await;
            let _ = purge_eng.flush_to_disk().await;
        }
    });

    if std::env::var("SHADOW_DELEGATE_LISTEN").as_deref() == Ok("1") {
        let bind_addr =
            std::env::var("SHADOW_DELEGATE_BIND").unwrap_or_else(|_| "127.0.0.1:9444".into());

        // Background 24/7 DP-jittered cover emission loop transmitting REAL shadow-box packets over a
        // persistent pooled PQ-Noise tunnel (ZERO TIME_WAIT socket churn)!
        let cover_engine = Arc::clone(&engine);
        let upstream_pool = upstream_target.map(|(up_addr, up_pub)| {
            let up_obfs = dpi_mode.map(|mode| {
                let k = up_pub.derive_dpi_key("SHADOW-BOX-DPI-KEY-V2");
                build_obfuscator_for_mode(mode, k)
            });
            PersistentPqNoiseClient::new(up_addr, up_pub, up_obfs)
        });
        let cover_task = tokio::spawn(async move {
            loop {
                let sleep_ms = sample_dp_laplace_interval_ms(1500, 500.0, 1.0).unwrap_or(1500);
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                if let Some(ref pool) = upstream_pool {
                    let _ = cover_engine
                        .emit_live_cover_tick_pooled(pool, upstream_pow)
                        .await;
                } else {
                    let _ = cover_engine.run_cover_tick().await;
                }
            }
        });

        let mut extra_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        if let Ok(wt_bind) = std::env::var("SHADOW_DELEGATE_TLS_WEBTUNNEL_BIND")
            && !wt_bind.trim().is_empty()
            && let Ok((srv_tls, sni, from_pem)) = RealTlsWebTunnel::load_or_self_signed_tls13_server(
                "shadow-delegate",
                "SHADOW_DELEGATE_TLS_CERT_PATH",
                "SHADOW_DELEGATE_TLS_KEY_PATH",
                "SHADOW_DELEGATE_TLS_SNI",
                vec![b"http/1.1".to_vec()],
            )
        {
            let secret = SecretBytes::from_array(pub_id.derive_dpi_key("SHADOW-PQ-WT-V1"));
            let wt = Arc::new(RealTlsWebTunnel::new(
                sni.clone(),
                "/ws/v1/stream".into(),
                secret,
            ));
            match spawn_shadow_delegate_tls_webtunnel_listener(
                wt_bind.trim(),
                Arc::clone(&identity),
                Arc::clone(&engine),
                wt,
                srv_tls,
            )
            .await
            {
                Ok((wt_addr, wh)) => {
                    println!(
                        "shadow-delegate native TLS 1.3 WebTunnel listening on {wt_addr} (sni={sni}, pem={from_pem})"
                    );
                    extra_handles.push(wh);
                }
                Err(e) => eprintln!("shadow-delegate warn TLS WebTunnel bind failed: {e}"),
            }
        }
        if let Ok(q_bind) = std::env::var("SHADOW_DELEGATE_QUIC_MASQUE_BIND")
            && let Ok(q_sock) = q_bind.trim().parse::<std::net::SocketAddr>()
            && let Ok((srv_tls, sni, from_pem)) = RealTlsWebTunnel::load_or_self_signed_tls13_server(
                "shadow-delegate",
                "SHADOW_DELEGATE_TLS_CERT_PATH",
                "SHADOW_DELEGATE_TLS_KEY_PATH",
                "SHADOW_DELEGATE_TLS_SNI",
                vec![b"h3".to_vec()],
            )
        {
            match spawn_shadow_delegate_quic_masque_listener(
                q_sock,
                Arc::clone(&identity),
                Arc::clone(&engine),
                srv_tls,
            )
            .await
            {
                Ok((q_addr, qh)) => {
                    println!(
                        "shadow-delegate native UDP QUIC/H3 MASQUE listening on {q_addr} (sni={sni}, pem={from_pem})"
                    );
                    extra_handles.push(qh);
                }
                Err(e) => eprintln!("shadow-delegate warn QUIC MASQUE bind failed: {e}"),
            }
        }

        match spawn_shadow_delegate_listener_with_obfs(
            &bind_addr,
            identity,
            Arc::clone(&engine),
            dpi_obfs,
        )
        .await
        {
            Ok((addr, handle)) => {
                println!(
                    "shadow-delegate PQ-Noise Groove daemon listening on {addr} (shard={shard_idx}/{total_n}, t={threshold_t}, batch={DELEGATE_FIXED_DRAIN_BATCH})"
                );
                wait_shutdown_signal().await;
                cover_task.abort();
                handle.abort();
                for eh in extra_handles {
                    eh.abort();
                }
                let _ = engine.flush_to_disk().await;
            }
            Err(e) => {
                eprintln!("shadow-delegate fatal bind error: {e}");
                std::process::exit(1);
            }
        }
    } else {
        println!(
            "shadow-delegate PQ-Noise Groove daemon ready (set SHADOW_DELEGATE_LISTEN=1 SHADOW_DELEGATE_BIND=127.0.0.1:9444 to serve)."
        );
    }
}
