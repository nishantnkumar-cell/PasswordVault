//! The post-quantum TLS front: TLS 1.3 with X25519MLKEM768 only
//! (`vault-pqtls`), then HTTP/1.1 to workerd on 127.0.0.1. WebSocket
//! upgrades (live sync) are passed through.
//!
//! Strangers can reach the port, so it has the same bounds as vault-server
//! (`src/limits.rs` there): at most 512 connections, 64 per address (an IPv6
//! address counts by its /64); 20 s for the TLS handshake and for each
//! request's headers; 2 minutes idle between requests and for a whole
//! request; and request bodies of at most the server's file size plus room
//! for its own "too large" answer. A live-update socket keeps its
//! connection's place for as long as it is open, and one device token may
//! hold at most 4 of them.
//!
//! When full, the oldest connection that has not been trusted makes room. A
//! connection is trusted only once the sync server accepted its device token
//! (or admin key, or join ticket): the server marks those answers with
//! [`AUTHENTICATED`], which the front removes before passing them on. Merely
//! sending some Authorization header earns nothing.

use std::collections::HashMap;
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
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

/// `MAX_FILE` in the sync server (server/sync/src/index.js).
pub const MAX_FILE: usize = 4 * 1024 * 1024;

/// `AUTHENTICATED` in the sync server: set on its answer when it accepted
/// the request's device token, admin key or join ticket.
pub const AUTHENTICATED: &str = "x-vault-authenticated";

/// `forwardedProtoHeader` in workerd's config (setup.rs).
pub const FORWARDED_PROTO: &str = "x-forwarded-proto";

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub total: usize,
    pub per_address: usize,
    /// Open live-update sockets per device token.
    pub sockets_per_token: usize,
    /// Trusted connections (live-update ones too) per device token, so one
    /// stolen token cannot fill the places that cannot be evicted.
    pub connections_per_token: usize,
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
            sockets_per_token: 4,
            connections_per_token: 16,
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

#[derive(Default)]
struct Inner {
    next: u64,
    /// Oldest first.
    entries: Vec<Entry>,
    /// Open live-update sockets by the SHA-256 of their Authorization header.
    sockets: HashMap<[u8; 32], usize>,
    /// Trusted connections by the same key.
    connections: HashMap<[u8; 32], usize>,
}

/// Who holds the connection places.
pub struct Gate {
    limits: Limits,
    inner: Mutex<Inner>,
}

/// One connection's place; leaving it frees the place.
pub struct Place {
    gate: Arc<Gate>,
    id: u64,
    /// Set once the sync server accepted the connection's credentials.
    pub trusted: Arc<AtomicBool>,
    /// Told when the connection must make room.
    pub close: Arc<Notify>,
    /// The device credential this connection was accepted with.
    bound: Mutex<Option<Bound>>,
}

struct Bound {
    gate: Arc<Gate>,
    key: [u8; 32],
}

impl Drop for Bound {
    fn drop(&mut self) {
        let mut g = self.gate.lock();
        if let Some(n) = g.connections.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                g.connections.remove(&self.key);
            }
        }
    }
}

impl Place {
    /// Counts this connection against the credential the server accepted
    /// (replacing an earlier one's count); `false` when that credential
    /// already has its fill of connections.
    fn bind(&self, credential: &[u8]) -> bool {
        let key: [u8; 32] = Sha256::digest(credential).into();
        let mut mine = self.bound.lock().unwrap_or_else(|p| p.into_inner());
        if mine.as_ref().is_some_and(|b| b.key == key) {
            return true;
        }
        {
            let mut g = self.gate.lock();
            let n = g.connections.entry(key).or_insert(0);
            if *n >= self.gate.limits.connections_per_token {
                return false;
            }
            *n += 1;
        }
        // Dropping the old binding takes the gate's lock itself.
        *mine = Some(Bound {
            gate: self.gate.clone(),
            key,
        });
        true
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.gate.lock().entries.retain(|e| e.id != self.id);
    }
}

/// One open live-update socket of a device token.
pub struct Socket {
    gate: Arc<Gate>,
    key: [u8; 32],
}

impl Drop for Socket {
    fn drop(&mut self) {
        let mut g = self.gate.lock();
        if let Some(n) = g.sockets.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                g.sockets.remove(&self.key);
            }
        }
    }
}

impl Gate {
    pub fn new(limits: Limits) -> Arc<Gate> {
        Arc::new(Gate {
            limits,
            inner: Mutex::new(Inner::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A place for a connection from `addr`, pushing out the oldest
    /// untrusted one if needed; `None` when every place is trusted.
    pub fn enter(self: &Arc<Self>, addr: IpAddr) -> Option<Place> {
        let group = group(addr);
        let mut g = self.lock();
        let same = g.entries.iter().filter(|e| e.group == group).count();
        let full_group = same >= self.limits.per_address;
        if full_group || g.entries.len() >= self.limits.total {
            let victim = g.entries.iter().position(|e| {
                !e.trusted.load(Ordering::Relaxed) && (!full_group || e.group == group)
            })?;
            let e = g.entries.remove(victim);
            // Wake the connection and, after an upgrade, its socket; and
            // leave a permit for a waiter that is not listening just now.
            e.close.notify_waiters();
            e.close.notify_one();
        }
        g.next += 1;
        let id = g.next;
        let trusted = Arc::new(AtomicBool::new(false));
        let close = Arc::new(Notify::new());
        g.entries.push(Entry {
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
            bound: Mutex::new(None),
        })
    }

    /// Room for one more live-update socket of the device whose
    /// Authorization header is `token`; `None` when it has its fill.
    pub fn socket(self: &Arc<Self>, token: &[u8]) -> Option<Socket> {
        let key: [u8; 32] = Sha256::digest(token).into();
        let mut g = self.lock();
        let n = g.sockets.entry(key).or_insert(0);
        if *n >= self.limits.sockets_per_token {
            return None;
        }
        *n += 1;
        Some(Socket {
            gate: self.clone(),
            key,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    fn trusted(&self) -> usize {
        self.lock()
            .entries
            .iter()
            .filter(|e| e.trusted.load(Ordering::Relaxed))
            .count()
    }
}

/// Milliseconds since `start`; never runs backwards past `last`.
fn quiet_ms(start: Instant, last: &AtomicU64) -> u64 {
    // `last` may be moved on by another thread after `now` is read.
    let now = start.elapsed().as_millis() as u64;
    now.saturating_sub(last.load(Ordering::Relaxed))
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

/// Whether the sync server accepted the request's credentials; removes its
/// mark, which is only for the front.
fn accepted<B>(resp: &mut Response<B>) -> bool {
    let yes = resp
        .headers()
        .get_all(AUTHENTICATED)
        .iter()
        .any(|v| v.as_bytes() == b"1");
    // Removes every value of the header.
    resp.headers_mut().remove(AUTHENTICATED);
    yes
}

#[derive(Clone)]
struct Ctx {
    upstream: SocketAddr,
    limits: Limits,
    place: Arc<Place>,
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
    let websocket = is_websocket(&req);
    let credential = req
        .headers()
        .get(AUTHORIZATION)
        .map(|v| v.as_bytes().to_vec());
    // workerd speaks plain HTTP to us; the worker insists on https for any
    // host but localhost, so tell it the truth (workerd's
    // forwardedProtoHeader setting), whatever the client sent.
    req.headers_mut().insert(
        FORWARDED_PROTO,
        hyper::header::HeaderValue::from_static("https"),
    );
    // A device's live-update sockets are counted before the server sees the
    // request. Without a token the server refuses it anyway.
    let socket = match req.headers().get(AUTHORIZATION) {
        Some(token) if websocket => match c.place.gate.socket(token.as_bytes()) {
            Some(s) => Some(s),
            None => {
                return Ok(text(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many live-update connections for this device\n",
                ));
            }
        },
        _ => None,
    };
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

    let mut answer = if websocket {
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
                // The socket keeps the connection's place, and its count
                // against the device, until it closes.
                let _place = c2.place.clone();
                let _socket = socket;
                let (Ok(device), Ok(server)) = (from_device.await, from_server.await) else {
                    return;
                };
                let (mut device, mut server) = (TokioIo::new(device), TokioIo::new(server));
                let watch = async {
                    loop {
                        tokio::time::sleep(c2.limits.socket_idle / 4).await;
                        if quiet_ms(c2.start, &c2.last) > c2.limits.socket_idle.as_millis() as u64 {
                            return;
                        }
                    }
                };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut device, &mut server) => {}
                    _ = watch => {}
                    _ = c2.place.close.notified() => {}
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
                let (mut parts, body) = r.into_parts();
                // Hop-by-hop: about the front's own connection to workerd.
                parts.headers.remove(CONNECTION);
                parts.headers.remove("keep-alive");
                Response::from_parts(parts, body.map_err(Into::into).boxed())
            }
            Ok(Err(e)) if e.is_user() || e.is_body_write_aborted() => {
                text(StatusCode::PAYLOAD_TOO_LARGE, "request too large\n")
            }
            Ok(Err(_)) => text(StatusCode::BAD_GATEWAY, "the sync server did not answer\n"),
            Err(_) => text(StatusCode::REQUEST_TIMEOUT, "the request took too long\n"),
        }
    };
    if accepted(&mut answer) {
        match credential {
            Some(t) if c.place.bind(&t) => c.place.trusted.store(true, Ordering::Relaxed),
            Some(_) => {
                return Ok(text(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many connections for this device\n",
                ));
            }
            None => {}
        }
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
    serve_with(Gate::new(limits), listener, acceptor, upstream).await
}

async fn serve_with(
    gate: Arc<Gate>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    upstream: SocketAddr,
) -> std::io::Result<()> {
    let limits = gate.limits;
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
        let place = Arc::new(place);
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
                place: place.clone(),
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
            // After an upgrade `conn` ends here, but the socket's task holds
            // the place until the socket closes.
            loop {
                tokio::select! {
                    _ = conn.as_mut() => return,
                    _ = place.close.notified() => return,
                    _ = tokio::time::sleep(tick) => {
                        if busy.load(Ordering::Relaxed) == 0
                            && quiet_ms(c.start, &c.last) > limits.idle.as_millis() as u64
                        {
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

    /// The only device token the stand-in accepts.
    const GOOD: &str = "authorization: bearer good";

    /// A stand-in for workerd: answers a request with what it got, and a
    /// WebSocket upgrade with 101 and then an echo. Like the sync server, it
    /// marks an answer to the [`GOOD`] token with [`AUTHENTICATED`], and
    /// serves `/ca.pem` and unknown paths to anyone.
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
                    // Like the worker: plain http only for localhost.
                    let host = head
                        .lines()
                        .find_map(|l| l.strip_prefix("host:"))
                        .unwrap_or("")
                        .trim();
                    let loopback = host.starts_with("localhost") || host.starts_with("127.0.0.1");
                    if !loopback && !head.lines().any(|l| l == "x-forwarded-proto: https") {
                        let _ = s
                            .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 9\r\nconnection: close\r\n\r\nuse https")
                            .await;
                        return;
                    }
                    let mark = if head.lines().any(|l| l == GOOD) {
                        format!("{AUTHENTICATED}: 1\r\n")
                    } else {
                        String::new()
                    };
                    if head.contains("upgrade: websocket") {
                        let _ = s
                            .write_all(format!("HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n{mark}\r\n").as_bytes())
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
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n{mark}connection: close\r\n\r\n{answer}",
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
        gate: Arc<Gate>,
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
        let gate = Gate::new(limits);
        tokio::spawn(serve_with(
            gate.clone(),
            l,
            TlsAcceptor::from(Arc::new(cfg)),
            up,
        ));
        Front {
            addr,
            ca: ca.der().clone(),
            gate,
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

    type Tls = tokio_rustls::client::TlsStream<TcpStream>;

    /// Sends `request` on a new connection and reads the answer's head,
    /// leaving the connection open.
    async fn open(f: &Front, request: &str) -> (Tls, String) {
        let mut s = connect(f, client(&f.ca, None)).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut b).await.unwrap(), 1);
            head.push(b[0]);
        }
        (s, String::from_utf8_lossy(&head).into_owned())
    }

    fn get(path: &str, auth: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n")
    }

    fn watch(auth: &str) -> String {
        format!(
            "GET /v1/m/watch HTTP/1.1\r\nhost: localhost\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n{auth}\r\n"
        )
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn a_made_up_token_earns_no_place_and_locks_nobody_out() {
        let f = front(Limits {
            total: 4,
            per_address: 4,
            ..Limits::default()
        })
        .await;
        // The lockout attempt: fill every place with a connection that sends
        // some Authorization header and gets an answer below 400.
        let mut held = Vec::new();
        for path in ["/ca.pem", "/nope", "/", "/v1/m/x"] {
            let (s, head) = open(&f, &get(path, "authorization: x\r\n")).await;
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            held.push(s);
        }
        settle().await;
        assert_eq!(f.gate.len(), 4);
        assert_eq!(f.gate.trusted(), 0);
        // A new device still gets in, and its accepted token is trusted; the
        // mark does not leave the server.
        let (_device, head) = open(&f, &get("/v1/m/x", &format!("{GOOD}\r\n"))).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(!head.to_ascii_lowercase().contains(AUTHENTICATED), "{head}");
        settle().await;
        assert_eq!(f.gate.len(), 4);
        assert_eq!(f.gate.trusted(), 1);
    }

    #[tokio::test]
    async fn the_servers_mark_is_trusted_only_from_the_server() {
        let f = front(Limits::default()).await;
        // A device cannot mark its own request.
        let (_s, head) = open(&f, &get("/", &format!("{AUTHENTICATED}: 1\r\n"))).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        settle().await;
        assert_eq!(f.gate.trusted(), 0);
    }

    #[tokio::test]
    async fn a_live_socket_keeps_its_place_and_counts_against_its_device() {
        let f = front(Limits {
            total: 3,
            per_address: 3,
            sockets_per_token: 2,
            ..Limits::default()
        })
        .await;
        let good = format!("{GOOD}\r\n");
        let (mut one, head) = open(&f, &watch(&good)).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(!head.to_ascii_lowercase().contains(AUTHENTICATED), "{head}");
        let (_two, head) = open(&f, &watch(&good)).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        // The device's third socket is refused before the server sees it.
        let (_three, head) = open(&f, &watch(&good)).await;
        assert!(head.starts_with("HTTP/1.1 429"), "{head}");
        settle().await;
        // The open sockets still hold their places, trusted.
        assert_eq!(f.gate.len(), 2);
        assert_eq!(f.gate.trusted(), 2);
        one.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        one.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        // Closing one frees its place and its count.
        drop(one);
        settle().await;
        assert_eq!(f.gate.len(), 1);
        let (_four, head) = open(&f, &watch(&good)).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    }

    #[tokio::test]
    async fn an_untrusted_socket_makes_room_like_any_connection() {
        let f = front(Limits {
            total: 1,
            per_address: 1,
            ..Limits::default()
        })
        .await;
        let (mut stranger, head) = open(&f, &watch("authorization: x\r\n")).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        settle().await;
        assert_eq!(f.gate.len(), 1);
        let (_device, head) = open(&f, &get("/", "")).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut b = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(5), stranger.read(&mut b)).await;
        assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "{r:?}");
    }

    #[test]
    fn idle_time_never_underflows() {
        let start = Instant::now();
        let last = AtomicU64::new(u64::MAX / 2);
        assert_eq!(quiet_ms(start, &last), 0);
    }

    #[tokio::test]
    async fn the_worker_is_told_the_request_was_https_for_any_host() {
        let f = front(Limits::default()).await;
        for host in ["vault.local:8443", "192.168.1.20:8443", "localhost:8443"] {
            // A client cannot say otherwise.
            let r = ask(
                &f,
                format!("GET /v1/m/x HTTP/1.1\r\nhost: {host}\r\nx-forwarded-proto: http\r\nconnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await;
            assert!(r.starts_with("HTTP/1.1 200"), "{host}: {r}");
        }
        let (_ws, head) = open(
            &f,
            &watch("host-ignored: 1\r\n").replace("host: localhost", "host: vault.local:8443"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    }

    #[tokio::test]
    async fn one_device_token_cannot_fill_the_trusted_places() {
        let f = front(Limits {
            total: 4,
            per_address: 4,
            connections_per_token: 2,
            ..Limits::default()
        })
        .await;
        let good = format!("{GOOD}\r\n");
        let (a, head) = open(&f, &get("/v1/m/x", &good)).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let (_b, head) = open(&f, &get("/v1/m/x", &good)).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let (_c, head) = open(&f, &get("/v1/m/x", &good)).await;
        assert!(head.starts_with("HTTP/1.1 429"), "{head}");
        settle().await;
        // Two trusted places at most; the rest still serve other clients.
        assert!(f.gate.trusted() <= 2);
        let (_d, head) = open(&f, &get("/", "")).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        // Closing one frees a count for the token.
        drop(a);
        settle().await;
        let (_e, head) = open(&f, &get("/v1/m/x", &good)).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    }
}
