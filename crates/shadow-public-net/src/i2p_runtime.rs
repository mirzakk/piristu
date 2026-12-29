#![forbid(unsafe_code)]

//! Pure-Rust Zero-OpenSSL Tokio `emissary_core::runtime::Runtime` Implementation & Bounded `.su3`
//! ZIP `RouterInfo` Extractor + Live SAMv3 Client (`i2p_runtime`).
//!
//! Avoids `emissary-util`'s `native-tls`/`openssl-sys` dependency so the real embedded I2P router
//! (`emissary_core::router::Router<ShadowEmissaryRuntime>`) compiles bit-for-bit across all 3
//! Android ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`), Windows, Linux, and `cargo-deny`!

use flate2::read::DeflateDecoder;
use shadow_types::ShadowError;
use std::io::Read;

/// Strictly bounded pure-Rust `.su3` ZIP extractor returning every `routerInfo-*.dat` blob inside
/// a Tor-fetched I2P reseed container (`I2Psu3` -> ZIP Stored/Deflate entries).
pub fn extract_router_infos_from_su3(su3_bytes: &[u8]) -> Result<Vec<Vec<u8>>, ShadowError> {
    const I2P_SU3_MAGIC: &[u8; 6] = b"I2Psu3";
    const MAX_ROUTERS: usize = 256;
    const MAX_SINGLE_RI_BYTES: usize = 16 * 1024;
    if su3_bytes.len() < 40 || &su3_bytes[..6] != I2P_SU3_MAGIC {
        return Err(ShadowError::Transport(
            "invalid I2P .su3 magic header".into(),
        ));
    }
    if su3_bytes[7] != 0 {
        return Err(ShadowError::Transport(format!(
            "unsupported I2P .su3 format version {}",
            su3_bytes[7]
        )));
    }
    let sig_len = u16::from_be_bytes([su3_bytes[10], su3_bytes[11]]) as usize;
    let ver_len = usize::from(su3_bytes[14]);
    let signer_len = usize::from(su3_bytes[16]);
    let content_len = u64::from_be_bytes([
        su3_bytes[18],
        su3_bytes[19],
        su3_bytes[20],
        su3_bytes[21],
        su3_bytes[22],
        su3_bytes[23],
        su3_bytes[24],
        su3_bytes[25],
    ]) as usize;
    let file_type = su3_bytes[27];
    if file_type != 0x00 {
        return Err(ShadowError::Transport(format!(
            "unsupported .su3 file type {file_type} (expected ZIP)"
        )));
    }
    let content_start = 40usize.saturating_add(ver_len).saturating_add(signer_len);
    let content_end = content_start.saturating_add(content_len);
    if content_end.saturating_add(sig_len) > su3_bytes.len() || content_start > content_end {
        return Err(ShadowError::Transport(
            "truncated I2P .su3 payload or signature".into(),
        ));
    }
    let zip_bytes = &su3_bytes[content_start..content_end];
    extract_zip_entries_bounded(zip_bytes, MAX_ROUTERS, MAX_SINGLE_RI_BYTES)
}

/// Minimal, zero-unsafe, strictly bounded ZIP local-file-header extractor supporting both Stored (0)
/// and Deflate (8) compression (standard I2P `i2pseeds.su3` ZIP format!).
pub fn extract_zip_entries_bounded(
    zip: &[u8],
    max_entries: usize,
    max_entry_bytes: usize,
) -> Result<Vec<Vec<u8>>, ShadowError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 30 <= zip.len() && out.len() < max_entries {
        if &zip[pos..pos + 4] != b"PK\x03\x04" {
            break;
        }
        let method = u16::from_le_bytes([zip[pos + 8], zip[pos + 9]]);
        let comp_size =
            u32::from_le_bytes([zip[pos + 18], zip[pos + 19], zip[pos + 20], zip[pos + 21]])
                as usize;
        let uncomp_size =
            u32::from_le_bytes([zip[pos + 22], zip[pos + 23], zip[pos + 24], zip[pos + 25]])
                as usize;
        let name_len = u16::from_le_bytes([zip[pos + 26], zip[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([zip[pos + 28], zip[pos + 29]]) as usize;
        let data_start = pos
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);
        let data_end = data_start.saturating_add(comp_size);
        if data_end > zip.len() {
            break;
        }
        let name = core::str::from_utf8(&zip[pos + 30..pos + 30 + name_len]).unwrap_or("");
        let comp_slice = &zip[data_start..data_end];
        if !name.ends_with('/') && uncomp_size <= max_entry_bytes && comp_size <= max_entry_bytes {
            match method {
                0 => {
                    if !comp_slice.is_empty() {
                        out.push(comp_slice.to_vec());
                    }
                }
                8 => {
                    let mut dec = DeflateDecoder::new(comp_slice).take(max_entry_bytes as u64);
                    let mut buf = Vec::new();
                    if dec.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                        out.push(buf);
                    }
                }
                _ => {}
            }
        }
        pos = data_end;
    }
    Ok(out)
}

#[cfg(feature = "embedded-i2p")]
pub mod runtime {
    use emissary_core::runtime::{
        AsyncRead, AsyncWrite, Counter, Gauge, Histogram, Instant as InstantT, JoinSet, MetricType,
        MetricsHandle, Runtime as RuntimeT, TcpListener, TcpStream, UdpSocket,
    };
    use flate2::{
        Compression,
        write::{GzDecoder, GzEncoder},
    };
    use futures_core::Stream;
    use rand::{CryptoRng, RngExt};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{
        future::Future,
        io::Write,
        net::SocketAddr,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll, Waker},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };
    use tokio::{
        io::{AsyncRead as TokioAsyncRead, AsyncWrite as TokioAsyncWrite, ReadBuf},
        net, task,
        time::{Instant, Sleep},
    };

    #[derive(Debug, Default, Clone)]
    pub struct ShadowEmissaryRuntime;

    #[derive(Debug)]
    pub struct EmissaryTcpStream(net::TcpStream);

    impl AsyncRead for EmissaryTcpStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<emissary_core::Result<usize>> {
            let mut rbuf = ReadBuf::new(buf);
            match Pin::new(&mut self.0).poll_read(cx, &mut rbuf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
                Poll::Ready(Err(e)) => {
                    Poll::Ready(Err(emissary_core::Error::Custom(e.to_string())))
                }
            }
        }
    }

    impl AsyncWrite for EmissaryTcpStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<emissary_core::Result<usize>> {
            match Pin::new(&mut self.0).poll_write(cx, buf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
                Poll::Ready(Err(e)) => {
                    Poll::Ready(Err(emissary_core::Error::Custom(e.to_string())))
                }
            }
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<emissary_core::Result<()>> {
            match Pin::new(&mut self.0).poll_flush(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => {
                    Poll::Ready(Err(emissary_core::Error::Custom(e.to_string())))
                }
            }
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<emissary_core::Result<()>> {
            match Pin::new(&mut self.0).poll_shutdown(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => {
                    Poll::Ready(Err(emissary_core::Error::Custom(e.to_string())))
                }
            }
        }
    }

    impl TcpStream for EmissaryTcpStream {
        async fn connect(address: SocketAddr) -> Option<Self> {
            match tokio::time::timeout(Duration::from_secs(10), net::TcpStream::connect(address))
                .await
            {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    Some(Self(stream))
                }
                _ => None,
            }
        }
    }

    #[derive(Debug)]
    pub struct EmissaryTcpListener(net::TcpListener);

    impl TcpListener<EmissaryTcpStream> for EmissaryTcpListener {
        async fn bind(address: SocketAddr) -> Option<Self> {
            let socket = match address {
                SocketAddr::V4(_) => {
                    Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).ok()?
                }
                SocketAddr::V6(_) => {
                    let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).ok()?;
                    s.set_only_v6(true).ok()?;
                    s
                }
            };
            socket.set_reuse_address(true).ok()?;
            socket.set_nonblocking(true).ok()?;
            socket.bind(&address.into()).ok()?;
            socket.listen(128).ok()?;
            net::TcpListener::from_std(std::net::TcpListener::from(socket))
                .ok()
                .map(Self)
        }

        fn poll_accept(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Option<(EmissaryTcpStream, SocketAddr)>> {
            loop {
                match self.0.poll_accept(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => return Poll::Ready(None),
                    Poll::Ready(Ok((stream, addr))) => {
                        if stream.set_nodelay(true).is_ok() {
                            return Poll::Ready(Some((EmissaryTcpStream(stream), addr)));
                        }
                    }
                }
            }
        }

        fn local_address(&self) -> Option<SocketAddr> {
            self.0.local_addr().ok()
        }
    }

    #[derive(Debug, Clone)]
    pub struct EmissaryUdpSocket {
        socket: Arc<net::UdpSocket>,
        mtu: usize,
    }

    impl UdpSocket for EmissaryUdpSocket {
        fn bind(address: SocketAddr) -> impl Future<Output = Option<Self>> {
            Self::bind_with_mtu(address, 1480)
        }

        async fn bind_with_mtu(address: SocketAddr, mtu: usize) -> Option<Self> {
            let socket = match address {
                SocketAddr::V4(_) => {
                    Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?
                }
                SocketAddr::V6(_) => {
                    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
                    s.set_only_v6(true).ok()?;
                    s
                }
            };
            socket.set_nonblocking(true).ok()?;
            socket.bind(&address.into()).ok()?;
            Some(Self {
                socket: Arc::new(net::UdpSocket::from_std(std::net::UdpSocket::from(socket)).ok()?),
                mtu,
            })
        }

        async fn send_to(&mut self, buf: &[u8], target: SocketAddr) -> Option<usize> {
            self.socket.send_to(buf, target).await.ok()
        }

        async fn recv_from(&mut self, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
            self.socket.recv_from(buf).await.ok()
        }

        fn poll_send_to(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
            target: SocketAddr,
        ) -> Poll<Option<usize>> {
            match self.socket.poll_send_to(cx, buf, target) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(res) => Poll::Ready(res.ok()),
            }
        }

        fn poll_recv_from(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<Option<(usize, SocketAddr)>> {
            let mut rbuf = ReadBuf::new(buf);
            match self.socket.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(_)) => Poll::Ready(None),
                Poll::Ready(Ok(from)) => Poll::Ready(Some((rbuf.filled().len(), from))),
            }
        }

        fn local_address(&self) -> Option<SocketAddr> {
            self.socket.local_addr().ok()
        }

        fn mtu(&self) -> usize {
            self.mtu
        }
    }

    #[derive(Debug)]
    pub struct EmissaryJoinSet<T>(task::JoinSet<T>, Option<Waker>);

    impl<T: Send + 'static> JoinSet<T> for EmissaryJoinSet<T> {
        fn is_empty(&self) -> bool {
            self.0.is_empty()
        }

        fn len(&self) -> usize {
            self.0.len()
        }

        fn push<F>(&mut self, future: F)
        where
            F: Future<Output = T> + Send + 'static,
            F::Output: Send,
        {
            let _ = self.0.spawn(future);
            if let Some(waker) = self.1.take() {
                waker.wake_by_ref();
            }
        }
    }

    impl<T: Send + 'static> Stream for EmissaryJoinSet<T> {
        type Item = T;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            match self.0.poll_join_next(cx) {
                Poll::Pending | Poll::Ready(None) => {
                    self.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
                Poll::Ready(Some(Err(_))) => Poll::Ready(None),
                Poll::Ready(Some(Ok(v))) => Poll::Ready(Some(v)),
            }
        }
    }

    #[derive(Debug, Copy, Clone)]
    pub struct EmissaryInstant(Instant);

    impl InstantT for EmissaryInstant {
        fn elapsed(&self) -> Duration {
            self.0.elapsed()
        }
    }

    #[derive(Debug, Clone)]
    pub struct NoopMetric;
    impl Counter for NoopMetric {
        fn increment(&mut self, _: usize) {}
        fn increment_with_label(&mut self, _: usize, _: &'static str, _: &'static str) {}
    }
    impl Gauge for NoopMetric {
        fn increment(&mut self, _: usize) {}
        fn decrement(&mut self, _: usize) {}
    }
    impl Histogram for NoopMetric {
        fn record(&mut self, _: f64) {}
    }

    #[derive(Debug, Clone)]
    pub struct NoopMetricsHandle;
    impl MetricsHandle for NoopMetricsHandle {
        fn counter(&self, _: &'static str) -> impl Counter {
            NoopMetric
        }
        fn gauge(&self, _: &'static str) -> impl Gauge {
            NoopMetric
        }
        fn histogram(&self, _: &'static str) -> impl Histogram {
            NoopMetric
        }
    }

    impl RuntimeT for ShadowEmissaryRuntime {
        type TcpStream = EmissaryTcpStream;
        type UdpSocket = EmissaryUdpSocket;
        type TcpListener = EmissaryTcpListener;
        type JoinSet<T: Send + 'static> = EmissaryJoinSet<T>;
        type MetricsHandle = NoopMetricsHandle;
        type Instant = EmissaryInstant;
        type Timer = Pin<Box<Sleep>>;

        fn spawn<F>(future: F)
        where
            F: Future + Send + 'static,
            F::Output: Send,
        {
            tokio::spawn(future);
        }

        fn time_since_epoch() -> Duration {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
        }

        fn now() -> Self::Instant {
            EmissaryInstant(Instant::now())
        }

        fn rng() -> impl CryptoRng + RngExt {
            rand::rng()
        }

        fn join_set<T: Send + 'static>() -> Self::JoinSet<T> {
            EmissaryJoinSet(task::JoinSet::new(), None)
        }

        fn register_metrics(_: Vec<MetricType>, _: Option<u16>) -> Self::MetricsHandle {
            NoopMetricsHandle
        }

        fn timer(duration: Duration) -> Self::Timer {
            Box::pin(tokio::time::sleep(duration))
        }

        async fn delay(duration: Duration) {
            tokio::time::sleep(duration).await
        }

        fn gzip_compress(bytes: impl AsRef<[u8]>) -> Option<Vec<u8>> {
            let mut e = GzEncoder::new(Vec::new(), Compression::default());
            e.write_all(bytes.as_ref()).ok()?;
            e.finish().ok()
        }

        fn gzip_decompress(bytes: impl AsRef<[u8]>) -> Option<Vec<u8>> {
            let mut e = GzDecoder::new(Vec::new());
            e.write_all(bytes.as_ref()).ok()?;
            e.finish().ok()
        }
    }
}
