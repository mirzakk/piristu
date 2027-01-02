#![forbid(unsafe_code)]

//! RFC 1928 **`SOCKS5 UDP ASSOCIATE`** Proxy Tunnel & Pure-Rust BEP-44 KRPC Client (`Y4` FIX).
//!
//! Ensures Plane 4 (BitTorrent Mainline DHT BEP-44) NEVER leaks the user's raw IP address over
//! direct UDP when `socks5_udp_proxy` is configured!
//! - Performs genuine RFC 1928 TCP control handshake (`NO-AUTH` + `CMD=0x03 UDP ASSOCIATE`),
//!   maintaining the control channel alive for the lifetime of the UDP association.
//! - Encapsulates/decapsulates every UDP datagram with exact RFC 1928 §7 headers
//!   (`RSV[2]=0 | FRAG[1]=0 | ATYP | DST.ADDR | DST.PORT | PAYLOAD`).
//! - Provides pure-Rust BEP-44 KRPC (`get` / `put` mutable items) bencode encoders/decoders over
//!   the SOCKS5 UDP relay AND fail-closed semantics (if proxy fails, Plane 4 goes `Degraded` and
//!   NEVER falls back to raw UDP!).

use shadow_types::ShadowError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Encode a single RFC 1928 §7 SOCKS5 UDP request datagram targeting `dest`.
pub fn wrap_socks5_udp_datagram(dest: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV=0x0000, FRAG=0x00
    match dest.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&dest.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode an RFC 1928 §7 SOCKS5 UDP reply datagram into `(source_addr, inner_payload)`.
pub fn unwrap_socks5_udp_datagram(pkt: &[u8]) -> Result<(SocketAddr, &[u8]), ShadowError> {
    if pkt.len() < 10 || pkt[0] != 0x00 || pkt[1] != 0x00 {
        return Err(ShadowError::Transport(
            "invalid RFC 1928 SOCKS5 UDP header".into(),
        ));
    }
    if pkt[2] != 0x00 {
        return Err(ShadowError::Transport(
            "fragmented SOCKS5 UDP datagrams are unsupported".into(),
        ));
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return Err(ShadowError::Transport(
                    "truncated SOCKS5 UDP IPv4 header".into(),
                ));
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Ok((SocketAddr::new(IpAddr::V4(ip), port), &pkt[10..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                return Err(ShadowError::Transport(
                    "truncated SOCKS5 UDP IPv6 header".into(),
                ));
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Ok((
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port),
                &pkt[22..],
            ))
        }
        other => Err(ShadowError::Transport(format!(
            "unsupported SOCKS5 UDP ATYP {other:#x}"
        ))),
    }
}

/// Live RFC 1928 `SOCKS5 UDP ASSOCIATE` tunnel keeping its TCP control session alive.
#[derive(Debug)]
pub struct Socks5UdpTunnel {
    _control_tcp: TcpStream,
    udp: UdpSocket,
    relay_addr: SocketAddr,
}

impl Socks5UdpTunnel {
    /// Establish a real RFC 1928 `UDP ASSOCIATE` session against `proxy_addr` (`host:port`).
    pub async fn establish(proxy_addr: &str) -> Result<Self, ShadowError> {
        let mut tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(proxy_addr))
            .await
            .map_err(|_| {
                ShadowError::Transport(format!("SOCKS5 UDP proxy connect timeout: {proxy_addr}"))
            })?
            .map_err(|e| {
                ShadowError::Transport(format!("SOCKS5 UDP proxy connect {proxy_addr}: {e}"))
            })?;

        let peer_ip = tcp
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        // 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (NO-AUTH)
        tcp.write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let mut method_rep = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut method_rep))
            .await
            .map_err(|_| ShadowError::Transport("SOCKS5 greeting reply timeout".into()))?
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        if method_rep != [0x05, 0x00] {
            return Err(ShadowError::Transport(format!(
                "SOCKS5 proxy rejected NO-AUTH: {method_rep:?}"
            )));
        }

        // 2. Bind local UDP socket (ephemeral port)
        let bind_addr = if peer_ip.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let udp = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| ShadowError::Transport(format!("local UDP bind for SOCKS5: {e}")))?;

        // 3. Request: VER=5, CMD=0x03 (UDP ASSOCIATE), RSV=0x00, ATYP=0x01, 0.0.0.0:0
        tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        tcp.flush()
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;

        let mut hdr = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut hdr))
            .await
            .map_err(|_| ShadowError::Transport("SOCKS5 UDP ASSOCIATE reply timeout".into()))?
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(ShadowError::Transport(format!(
                "SOCKS5 UDP ASSOCIATE failed with REP={:#x}",
                hdr[1]
            )));
        }
        let mut relay_ip = match hdr[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                tcp.read_exact(&mut ip)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                IpAddr::V4(Ipv4Addr::from(ip))
            }
            0x04 => {
                let mut ip = [0u8; 16];
                tcp.read_exact(&mut ip)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                IpAddr::V6(Ipv6Addr::from(ip))
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                tcp.read_exact(&mut dlen)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                let mut dom = vec![0u8; usize::from(dlen[0])];
                tcp.read_exact(&mut dom)
                    .await
                    .map_err(|e| ShadowError::Transport(e.to_string()))?;
                peer_ip
            }
            other => {
                return Err(ShadowError::Transport(format!(
                    "SOCKS5 UDP ASSOCIATE unsupported ATYP {other:#x}"
                )));
            }
        };
        let mut port_b = [0u8; 2];
        tcp.read_exact(&mut port_b)
            .await
            .map_err(|e| ShadowError::Transport(e.to_string()))?;
        let relay_port = u16::from_be_bytes(port_b);
        if relay_port == 0 {
            return Err(ShadowError::Transport(
                "SOCKS5 UDP ASSOCIATE returned relay port 0".into(),
            ));
        }
        if relay_ip.is_unspecified() {
            relay_ip = peer_ip;
        }
        Ok(Self {
            _control_tcp: tcp,
            udp,
            relay_addr: SocketAddr::new(relay_ip, relay_port),
        })
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    /// Transmit `payload` to `dest` strictly encapsulated through the SOCKS5 UDP relay!
    pub async fn send_to(&self, dest: SocketAddr, payload: &[u8]) -> Result<usize, ShadowError> {
        let wrapped = wrap_socks5_udp_datagram(dest, payload);
        self.udp
            .send_to(&wrapped, self.relay_addr)
            .await
            .map_err(|e| ShadowError::Transport(format!("SOCKS5 UDP send: {e}")))
    }

    /// Receive one encapsulated datagram from the SOCKS5 UDP relay within `timeout`.
    pub async fn recv_from(&self, timeout: Duration) -> Result<(SocketAddr, Vec<u8>), ShadowError> {
        let mut buf = vec![0u8; 4096];
        let (n, _from_relay) = tokio::time::timeout(timeout, self.udp.recv_from(&mut buf))
            .await
            .map_err(|_| ShadowError::Transport("SOCKS5 UDP recv timeout".into()))?
            .map_err(|e| ShadowError::Transport(format!("SOCKS5 UDP recv: {e}")))?;
        let (src, inner) = unwrap_socks5_udp_datagram(&buf[..n])?;
        Ok((src, inner.to_vec()))
    }
}

/// Build a canonical BEP-44 KRPC `get` mutable-item bencoded query packet (`target = SHA-1(pk || salt)`).
pub fn encode_bep44_krpc_get(
    tx_id: &[u8; 2],
    node_id: &[u8; 20],
    target_sha1: &[u8; 20],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(b"d1:ad2:id20:");
    out.extend_from_slice(node_id);
    out.extend_from_slice(b"6:target20:");
    out.extend_from_slice(target_sha1);
    out.extend_from_slice(b"e1:q3:get1:t2:");
    out.extend_from_slice(tx_id);
    out.extend_from_slice(b"1:y1:qe");
    out
}

/// Build a canonical BEP-44 KRPC `put` mutable-item bencoded packet signed with Ed25519!
#[allow(clippy::too_many_arguments)]
pub fn encode_bep44_krpc_put(
    tx_id: &[u8; 2],
    node_id: &[u8; 20],
    token: &[u8],
    pk: &[u8; 32],
    salt: &[u8],
    seq: i64,
    sig: &[u8; 64],
    value: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + value.len());
    out.extend_from_slice(b"d1:ad2:id20:");
    out.extend_from_slice(node_id);
    out.extend_from_slice(b"1:k32:");
    out.extend_from_slice(pk);
    out.extend_from_slice(format!("4:salt{}:", salt.len()).as_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(format!("3:seqi{seq}e3:sig64:").as_bytes());
    out.extend_from_slice(sig);
    out.extend_from_slice(format!("5:token{}:", token.len()).as_bytes());
    out.extend_from_slice(token);
    out.extend_from_slice(format!("1:v{}:", value.len()).as_bytes());
    out.extend_from_slice(value);
    out.extend_from_slice(b"e1:q3:put1:t2:");
    out.extend_from_slice(tx_id);
    out.extend_from_slice(b"1:y1:qe");
    out
}

/// Build the canonical BEP-44 Ed25519 signing buffer (`4:salt<len>:<salt>3:seqi<seq>e1:v<len>:<v>`).
pub fn encode_bep44_signable_payload(salt: &[u8], seq: i64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + salt.len() + value.len());
    if !salt.is_empty() {
        out.extend_from_slice(format!("4:salt{}:", salt.len()).as_bytes());
        out.extend_from_slice(salt);
    }
    out.extend_from_slice(format!("3:seqi{seq}e1:v{}:", value.len()).as_bytes());
    out.extend_from_slice(value);
    out
}

/// Extract the raw `1:v<len>:<bytes>` value field from a BEP-44 KRPC `r` dictionary if present.
pub fn extract_bep44_bencode_bytes<'a>(bencode: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut needle = Vec::with_capacity(16 + key.len());
    needle.extend_from_slice(format!("{}:", key.len()).as_bytes());
    needle.extend_from_slice(key);
    let pos = bencode
        .windows(needle.len())
        .position(|w| w == needle.as_slice())?;
    let rest = &bencode[pos + needle.len()..];
    let colon = rest.iter().position(|&b| b == b':')?;
    let len_str = core::str::from_utf8(&rest[..colon]).ok()?;
    let val_len = len_str.parse::<usize>().ok()?;
    let start = colon + 1;
    let end = start.checked_add(val_len)?;
    if end <= rest.len() {
        Some(&rest[start..end])
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Minimal RFC 1928 SOCKS5 UDP ASSOCIATE relay server for live loopback verification.
    async fn spawn_mock_socks5_udp_proxy() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = tcp_listener.local_addr().unwrap();
        let relay_udp = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_port = relay_udp.local_addr().unwrap().port();

        let h = tokio::spawn(async move {
            let udp_c = std::sync::Arc::clone(&relay_udp);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut client_udp_addr: Option<SocketAddr> = None;
                let outbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut out_buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        Ok((n, from)) = udp_c.recv_from(&mut buf) => {
                            if let Ok((dest, payload)) = unwrap_socks5_udp_datagram(&buf[..n]) {
                                client_udp_addr = Some(from);
                                let _ = outbound.send_to(payload, dest).await;
                            }
                        }
                        Ok((n, src)) = outbound.recv_from(&mut out_buf) => {
                            if let Some(cli) = client_udp_addr {
                                let wrapped = wrap_socks5_udp_datagram(src, &out_buf[..n]);
                                let _ = udp_c.send_to(&wrapped, cli).await;
                            }
                        }
                    }
                }
            });

            while let Ok((mut s, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 10];
                    if s.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let pb = relay_port.to_be_bytes();
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
                        .await;
                    // Keep control channel open until client closes
                    let mut b = [0u8; 1];
                    let _ = s.read(&mut b).await;
                });
            }
        });
        (proxy_addr, h)
    }

    #[tokio::test]
    async fn socks5_udp_associate_tunnels_bep44_krpc_datagrams_end_to_end() {
        let (proxy_addr, proxy_task) = spawn_mock_socks5_udp_proxy().await;

        // Spin up a mock BEP-44 KRPC DHT responder node
        let dht_node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dht_addr = dht_node.local_addr().unwrap();
        let dht_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, src) = dht_node.recv_from(&mut buf).await.unwrap();
            assert!(buf[..n].windows(6).any(|w| w == b"1:q3:g"));
            let reply = b"d1:rd5:token4:tok11:v12:BEP44_VIA_S5e1:t2:aa1:y1:re";
            dht_node.send_to(reply, src).await.unwrap();
        });

        let tunnel = Socks5UdpTunnel::establish(&proxy_addr.to_string())
            .await
            .unwrap();
        let query = encode_bep44_krpc_get(b"aa", &[0x11; 20], &[0x22; 20]);
        tunnel.send_to(dht_addr, &query).await.unwrap();
        let (from, resp) = tunnel.recv_from(Duration::from_secs(3)).await.unwrap();
        assert_eq!(from, dht_addr);
        assert_eq!(
            extract_bep44_bencode_bytes(&resp, b"v"),
            Some(&b"BEP44_VIA_S5"[..])
        );
        assert_eq!(
            extract_bep44_bencode_bytes(&resp, b"token"),
            Some(&b"tok1"[..])
        );

        dht_task.await.unwrap();
        proxy_task.abort();
    }
}
