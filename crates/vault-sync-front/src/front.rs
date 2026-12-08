//! The post-quantum TLS front: TLS 1.3 with X25519MLKEM768 only
//! (`vault-pqtls`), then HTTP/1.1 to workerd on 127.0.0.1. WebSocket
//! upgrades (live sync) are passed through.
//!
//! Strangers can reach the port, so it has the same bounds as vault-server
//! (`src/limits.rs` there): at most 512 connections, 64 per address (an IPv6
//! address counts by its /64); 20 s for the TLS handshake and for each
//! request's headers; 2 minutes idle between requests and for a whole
//! request; and request bodies of at most the server's file size plus room
//! for its own "too large" answer. When full, the oldest connection that has
//! not shown a valid device token or admin key makes room.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Empty, Full, Limited, combinators::BoxBody};
use hyper::body::{Bytes, Incoming};
use hyper::header::{AUTHORIZATION, CONNECTION, CONTENT_LENGTH, UPGRADE};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

/// `MAX_FILE` in the sync server (server/sync/src/index.js).
pub const MAX_FILE: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub total: usize,
    pub per_address: usize,
    pub handshake: Duration,
    pub headers: Duration,
    pub idle: Duration,
    /// For a whole request, body included, and workerd's answer to it.
    pub request: Duration,
    /// For a live-update socket with no traffic either way (devices ping
    /// every 50 s).
    pub socket_idle: Duration,
    pub body: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            total: 512,
            per_address: 64,
            handshake: Duration::from_secs(20),
            headers: Duration::from_secs(20),
            idle: Duration::from_secs(120),
            request: Duration::from_secs(120),
            socket_idle: Duration::from_secs(300),
            // Larger than MAX_FILE, so the server's own 413 answers a file
            // just over it; anything bigger is cut here.
            body: MAX_FILE + 64 * 1024,
        }
    }
}

/// The address a limit counts by: IPv4, or an IPv6 address's /64.
pub fn group(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        v4 => v4,
    }
}

struct Entry {
    id: u64,
    group: IpAddr,
    trusted: Arc<AtomicBool>,
    close: Arc<Notify>,
}

/// Who holds the connection places, oldest first.
pub struct Gate {
    limits: Limits,
    inner: Mutex<(u64, Vec<Entry>)>,
}

/// One connection's place; leaving it frees the place.
pub struct Place {
    gate: Arc<Gate>,
    id: u64,
    /// Set once the connection showed a valid token or admin key.
    pub trusted: Arc<AtomicBool>,
    /// Told when the connection must make room.
    pub close: Arc<Notify>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut g = self.gate.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.1.retain(|e| e.id != self.id);
    }
}

impl Gate {
    pub fn new(limits: Limits) -> Arc<Gate> {
        Arc::new(Gate {
            limits,
            inner: Mutex::new((0, Vec::new())),
        })
    }

    /// A place for a connection from `addr`, pushing out the oldest
    /// untrusted one if needed; `None` when every place is trusted.
    pub fn enter(self: &Arc<Self>, addr: IpAddr) -> Option<Place> {
        let group = group(addr);
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let same = g.1.iter().filter(|e| e.group == group).count();
        let full_group = same >= self.limits.per_address;
        if full_group || g.1.len() >= self.limits.total {
            let victim = g.1.iter().position(|e| {
                !e.trusted.load(Ordering::Relaxed) && (!full_group || e.group == group)
            })?;
            let e = g.1.remove(victim);
            e.close.notify_one();
        }
        g.0 += 1;
        let id = g.0;
        let trusted = Arc::new(AtomicBool::new(false));
        let close = Arc::new(Notify::new());
        g.1.push(Entry {
            id,
            group,
            trusted: trusted.clone(),
            close: close.clone(),
        });
        Some(Place {
            gate: self.clone(),
            id,
            trusted,
            close,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).1.len()
    }
}

/// A stream that notes when it last moved a byte.
struct Watched<S> {
    inner: S,
    last: Arc<AtomicU64>,
    start: Instant,
}

impl<S> Watched<S> {
    fn touch(&self) {
        self.last
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() != before {
            self.touch();
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type Body = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

fn text(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut r = Response::new(Full::new(Bytes::from(msg)).map_err(|n| match n {}).boxed());
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONNECTION, hyper::header::HeaderValue::from_static("close"));
    r
}

fn is_websocket(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

#[derive(Clone)]
struct Ctx {
    upstream: SocketAddr,
    limits: Limits,
    trusted: Arc<AtomicBool>,
    busy: Arc<AtomicUsize>,
    last: Arc<AtomicU64>,
    start: Instant,
}

struct Busy(Arc<AtomicUsize>);
impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle(mut req: Request<Incoming>, c: Ctx) -> Result<Response<Body>, Infallible> {
    c.busy.fetch_add(1, Ordering::Relaxed);
    let _busy = Busy(c.busy.clone());
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > c.limits.body as u64) {
        return Ok(text(StatusCode::PAYLOAD_TOO_LARGE, "request too large\n"));
    }
    let token = req.headers().contains_key(AUTHORIZATION);
    let tcp = match TcpStream::connect(c.upstream).await {
        Ok(t) => t,
        Err(_) => {
            return Ok(text(
                StatusCode::BAD_GATEWAY,
                "the sync server is starting or has stopped\n",
            ));
        }
    };
    let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await
    else {
        return Ok(text(
            StatusCode::BAD_GATEWAY,
            "the sync server did not answer\n",
        ));
    };

    let answer = if is_websocket(&req) {
        tokio::spawn(conn.with_upgrades());
        let from_device = hyper::upgrade::on(&mut req);
        let (parts, _) = req.into_parts();
        let up: Request<Body> =
            Request::from_parts(parts, Empty::<Bytes>::new().map_err(|n| match n {}).boxed());
        let mut resp = match tokio::time::timeout(c.limits.request, sender.send_request(up)).await {
            Ok(Ok(r)) => r,
            _ => {
                return Ok(text(
                    StatusCode::BAD_GATEWAY,
                    "the sync server did not answer\n",
                ));
            }
        };
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let from_server = hyper::upgrade::on(&mut resp);
            let c2 = c.clone();
            tokio::spawn(async move {
                let (Ok(device), Ok(server)) = (from_device.await, from_server.await) else {
                    return;
                };
                let (mut device, mut server) = (TokioIo::new(device), TokioIo::new(server));
                let watch = async {
                    loop {
                        tokio::time::sleep(c2.limits.socket_idle / 4).await;
                        let quiet =
                            c2.start.elapsed().as_millis() as u64 - c2.last.load(Ordering::Relaxed);
                        if quiet > c2.limits.socket_idle.as_millis() as u64 {
                            return;
                        }
                    }
                };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut device, &mut server) => {}
                    _ = watch => {}
                }
            });
        }
        let (parts, body) = resp.into_parts();
        Response::from_parts(parts, body.map_err(Into::into).boxed())
    } else {
        tokio::spawn(conn);
        let (parts, body) = req.into_parts();
        let up: Request<Body> =
            Request::from_parts(parts, Limited::new(body, c.limits.body).boxed());
        match tokio::time::timeout(c.limits.request, sender.send_request(up)).await {
            Ok(Ok(r)) => {
                let (parts, body) = r.into_parts();
                Response::from_parts(parts, body.map_err(Into::into).boxed())
            }
            Ok(Err(e)) if e.is_user() || e.is_body_write_aborted() => {
                text(StatusCode::PAYLOAD_TOO_LARGE, "request too large\n")
            }
            Ok(Err(_)) => text(StatusCode::BAD_GATEWAY, "the sync server did not answer\n"),
            Err(_) => text(StatusCode::REQUEST_TIMEOUT, "the request took too long\n"),
        }
    };
    let s = answer.status();
    if token && s != StatusCode::UNAUTHORIZED && s != StatusCode::FORBIDDEN && s.as_u16() < 500 {
        c.trusted.store(true, Ordering::Relaxed);
    }
    Ok(answer)
}

/// Serves until the listener fails.
pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    upstream: SocketAddr,
    limits: Limits,
) -> std::io::Result<()> {
    let gate = Gate::new(limits);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cannot accept a connection: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Some(place) = gate.enter(peer.ip()) else {
            eprintln!("server full of trusted connections; refusing one from {peer}");
            continue;
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let tls = tokio::select! {
                r = tokio::time::timeout(limits.handshake, acceptor.accept(tcp)) => match r {
                    Ok(Ok(s)) => s,
                    _ => return,
                },
                _ = place.close.notified() => return,
            };
            let start = Instant::now();
            let last = Arc::new(AtomicU64::new(0));
            let c = Ctx {
                upstream,
                limits,
                trusted: place.trusted.clone(),
                busy: Arc::new(AtomicUsize::new(0)),
                last: last.clone(),
                start,
            };
            let io = Watched {
                inner: tls,
                last,
                start,
            };
            let busy = c.busy.clone();
            let ctx = c.clone();
            let svc = hyper::service::service_fn(move |req| handle(req, ctx.clone()));
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.headers)
                .serve_connection(TokioIo::new(io), svc)
                .with_upgrades();
            tokio::pin!(conn);
            let tick = (limits.idle / 4).max(Duration::from_millis(50));
            loop {
                tokio::select! {
                    _ = conn.as_mut() => return,
                    _ = place.close.notified() => return,
                    _ = tokio::time::sleep(tick) => {
                        let quiet = c.start.elapsed().as_millis() as u64 - c.last.load(Ordering::Relaxed);
                        if busy.load(Ordering::Relaxed) == 0 && quiet > limits.idle.as_millis() as u64 {
                            return;
                        }
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tight() -> Limits {
        Limits {
            total: 3,
            per_address: 2,
            ..Limits::default()
        }
    }

    #[test]
    fn counts_ipv6_by_its_64_and_mapped_ipv4_as_ipv4() {
        assert_eq!(
            group("2001:db8:1:2:aaaa::1".parse().unwrap()),
            group("2001:db8:1:2:bbbb::9".parse().unwrap())
        );
        assert_ne!(
            group("2001:db8:1:2::1".parse().unwrap()),
            group("2001:db8:1:3::1".parse().unwrap())
        );
        assert_eq!(
            group("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn the_oldest_untrusted_connection_makes_room() {
        let g = Gate::new(tight());
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let first = g.enter(a).unwrap();
        let second = g.enter(a).unwrap();
        // A third from the same address pushes out the oldest from it.
        let third = g.enter(a).unwrap();
        assert_eq!(g.len(), 2);
        drop(first); // already gone from the gate; dropping is harmless
        assert_eq!(g.len(), 2);
        second.trusted.store(true, Ordering::Relaxed);
        third.trusted.store(true, Ordering::Relaxed);
        // Both of a's places are trusted: a cannot push them out.
        assert!(g.enter(a).is_none());
        // Another address fills the last place, then the server is full of
        // trusted connections and one untrusted one, which makes room.
        let other = g.enter(b).unwrap();
        let last = g.enter(b).unwrap();
        assert!(!last.trusted.load(Ordering::Relaxed));
        drop(other);
        assert_eq!(g.len(), 3);
    }

    // ---- End to end, against a stand-in for workerd ----

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A stand-in for workerd: answers a request with what it got, and a
    /// WebSocket upgrade with 101 and then an echo.
    async fn upstream() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if s.read(&mut b).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(b[0]);
                    }
                    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    if head.contains("upgrade: websocket") {
                        let _ = s
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n")
                            .await;
                        let (mut r, mut w) = s.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        return;
                    }
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map(|v| v.trim().parse().unwrap())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    let _ = s.read_exact(&mut body).await;
                    let answer = format!("got {len} bytes");
                    let _ = s
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                                answer.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        addr
    }

    struct Front {
        addr: SocketAddr,
        ca: CertificateDer<'static>,
    }

    async fn front(limits: Limits) -> Front {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let cfg = vault_pqtls::server_config(
            vec![leaf.der().clone(), ca.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let up = upstream().await;
        tokio::spawn(serve(l, TlsAcceptor::from(Arc::new(cfg)), up, limits));
        Front {
            addr,
            ca: ca.der().clone(),
        }
    }

    fn client(
        ca: &CertificateDer<'static>,
        p: Option<rustls::crypto::CryptoProvider>,
    ) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        match p {
            None => vault_pqtls::client_config(roots).unwrap(),
            Some(p) => rustls::ClientConfig::builder_with_provider(Arc::new(p))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        }
    }

    async fn connect(
        f: &Front,
        cfg: rustls::ClientConfig,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(f.addr).await?;
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }

    async fn ask(f: &Front, request: &[u8]) -> String {
        let mut s = connect(f, client(&f.ca, None)).await.unwrap();
        s.write_all(request).await.unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn a_hybrid_client_gets_tls_1_3_with_ml_kem_and_the_server() {
        let f = front(Limits::default()).await;
        let s = connect(&f, client(&f.ca, None)).await.unwrap();
        let (_, c) = s.get_ref();
        assert_eq!(c.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(
            c.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        let r = ask(
            &f,
            b"PUT /v1/m HTTP/1.1\r\nhost: localhost\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with("got 5 bytes"), "{r}");
    }

    #[tokio::test]
    async fn classical_and_tls_1_2_clients_are_refused() {
        let f = front(Limits::default()).await;
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
        ];
        let e = connect(&f, client(&f.ca, Some(classical)))
            .await
            .err()
            .unwrap();
        let e = e
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
            .unwrap();
        assert_eq!(
            e,
            &rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(f.ca.clone()).unwrap();
        let tls12 = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        assert!(connect(&f, tls12).await.is_err());
    }

    #[tokio::test]
    async fn refuses_a_body_over_the_limit() {
        let f = front(Limits {
            body: 10,
            ..Limits::default()
        })
        .await;
        let r = ask(
            &f,
            b"PUT /v1/m HTTP/1.1\r\nhost: localhost\r\ncontent-length: 11\r\nconnection: close\r\n\r\nhello world",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 413"), "{r}");
        // A chunked body that grows past it is cut too.
        let r = ask(
            &f,
            b"PUT /v1/m HTTP/1.1\r\nhost: localhost\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n8\r\n12345678\r\n8\r\n12345678\r\n0\r\n\r\n",
        )
        .await;
        assert!(!r.starts_with("HTTP/1.1 200"), "{r}");
    }

    #[tokio::test]
    async fn passes_a_websocket_upgrade_both_ways() {
        let f = front(Limits::default()).await;
        let mut s = connect(&f, client(&f.ca, None)).await.unwrap();
        s.write_all(
            b"GET /v1/m/watch HTTP/1.1\r\nhost: localhost\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut b).await.unwrap(), 1);
            head.push(b[0]);
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        s.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut echo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echo, b"ping");
    }

    #[tokio::test]
    async fn closes_a_connection_that_says_nothing() {
        let f = front(Limits {
            headers: Duration::from_millis(300),
            idle: Duration::from_millis(300),
            ..Limits::default()
        })
        .await;
        let mut s = connect(&f, client(&f.ca, None)).await.unwrap();
        let mut b = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await;
        assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "{r:?}");
    }
}
