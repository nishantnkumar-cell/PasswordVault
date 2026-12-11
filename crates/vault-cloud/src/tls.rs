//! Every TLS connection Secret Vault makes for cloud sync: the Cloudflare
//! API, the sync server's HTTPS calls and its live-update WebSocket, on the
//! desktop and, through vault-mobile, on the phones.
//!
//! All of them use [`provider`] from `vault-pqtls`: aws-lc-rs, TLS 1.3 only,
//! and the hybrid X25519MLKEM768 key exchange (X25519 plus ML-KEM-768) as
//! the only group. There is no classical fallback, so traffic recorded today
//! cannot be decrypted later by a quantum computer. A server that cannot do
//! this is refused with [`NO_POST_QUANTUM`] (see [`explain`]).

use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore,
    SignatureScheme, StreamOwned,
};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, Transport,
    TransportAdapter,
};
pub use vault_pqtls::provider;

/// What the user sees when a server cannot do post-quantum TLS.
pub const NO_POST_QUANTUM: &str = "this server does not support post-quantum encryption (TLS 1.3 with the X25519MLKEM768 key exchange), so Secret Vault will not connect to it; if it is your own server, update it";

/// A rustls client trusting `roots`, built on [`provider`] and TLS 1.3.
pub fn client_config(roots: RootCertStore) -> crate::Result<ClientConfig> {
    vault_pqtls::client_config(roots).map_err(|e| crate::Error(e.to_string()))
}

/// A rustls client trusting the public web authorities (Cloudflare).
pub fn public_client_config() -> crate::Result<ClientConfig> {
    client_config(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
}

/// A rustls client that accepts any certificate but still checks the
/// handshake signatures, on [`provider`] and TLS 1.3. Only for fetching a
/// self-hosted server's own authority, which is then checked against the
/// fingerprint the user copied (`OwnCa::fetch`).
pub fn unverified_client_config() -> crate::Result<ClientConfig> {
    Ok(ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| crate::Error(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate))
        .with_no_client_auth())
}

#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A ureq agent whose HTTPS connections all use `tls`.
///
/// ureq is built without any TLS feature of its own (its rustls feature
/// always compiles in TLS 1.2 and wants to build the rustls client itself),
/// so [`PqTls`] does the TLS with our rustls client.
pub fn ureq_agent(config: ureq::config::Config, tls: ClientConfig) -> ureq::Agent {
    use ureq::unversioned::transport::{ConnectProxyConnector, TcpConnector};
    let connector =
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(PqTls(Arc::new(tls)));
    ureq::Agent::with_parts(config, connector, DefaultResolver::default())
}

/// ureq's TLS step: wraps an https connection in our rustls client.
#[derive(Debug)]
pub struct PqTls(Arc<ClientConfig>);

impl<In: Transport> Connector<In> for PqTls {
    type Out = Either<In, PqTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Ok(None);
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .host()
            .ok_or(ureq::Error::Tls("the address has no host name"))?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| ureq::Error::Tls("the address is not a valid server name"))?;
        let mut conn = ClientConnection::new(self.0.clone(), name)
            .map_err(|e| ureq::Error::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        let mut sock = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        sock.set_timeout(details.timeout);
        conn.complete_io(&mut sock)?;
        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Either::B(PqTransport {
            buffers,
            stream: StreamOwned { conn, sock },
        })))
    }
}

/// An https connection made by [`PqTls`].
pub struct PqTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl std::fmt::Debug for PqTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqTransport")
            .field("chained", &self.stream.sock.inner())
            .finish()
    }
}

impl Transport for PqTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

/// Whether a TLS failure means the server has no X25519MLKEM768 or no
/// TLS 1.3: it refused our only offer, or answered with something else.
pub fn refused_post_quantum(e: &rustls::Error) -> bool {
    matches!(
        e,
        rustls::Error::AlertReceived(
            AlertDescription::HandshakeFailure
                | AlertDescription::ProtocolVersion
                | AlertDescription::InsufficientSecurity
                | AlertDescription::IllegalParameter
        ) | rustls::Error::PeerIncompatible(_)
    )
}

fn io_refused_post_quantum(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(refused_post_quantum)
}

/// [`NO_POST_QUANTUM`] if a ureq failure is a server without post-quantum TLS.
pub fn explain(e: &ureq::Error) -> Option<&'static str> {
    let pq = match e {
        ureq::Error::Io(e) => io_refused_post_quantum(e),
        _ => false,
    };
    pq.then_some(NO_POST_QUANTUM)
}

/// [`NO_POST_QUANTUM`] if a WebSocket failure is a server without
/// post-quantum TLS.
pub fn explain_ws(e: &tungstenite::Error) -> Option<&'static str> {
    let pq = match e {
        tungstenite::Error::Tls(tungstenite::error::TlsError::Rustls(e)) => refused_post_quantum(e),
        tungstenite::Error::Io(e) => io_refused_post_quantum(e),
        _ => false,
    };
    pq.then_some(NO_POST_QUANTUM)
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustls::crypto::aws_lc_rs;

    #[test]
    fn offers_only_the_hybrid_group_and_tls_1_3() {
        let p = provider();
        let groups: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [rustls::NamedGroup::X25519MLKEM768]);
        assert!(!p.cipher_suites.is_empty());
        assert!(
            p.cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13 && s.tls13().is_some())
        );
        for cfg in [
            client_config(RootCertStore::empty()).unwrap(),
            public_client_config().unwrap(),
        ] {
            let groups: Vec<_> = cfg
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect();
            assert_eq!(groups, [rustls::NamedGroup::X25519MLKEM768]);
            assert!(
                cfg.crypto_provider()
                    .cipher_suites
                    .iter()
                    .all(|s| s.version() == &rustls::version::TLS13)
            );
        }
        // Even asked for every version (as ureq does), the builder has only
        // TLS 1.3 suites to offer.
        assert!(
            ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .is_err()
        );
    }

    #[test]
    fn names_a_server_without_post_quantum_tls() {
        for e in [
            rustls::Error::AlertReceived(AlertDescription::HandshakeFailure),
            rustls::Error::AlertReceived(AlertDescription::ProtocolVersion),
            rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon),
        ] {
            assert_eq!(
                explain(&ureq::Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    e.clone()
                ))),
                Some(NO_POST_QUANTUM)
            );
            assert_eq!(
                explain_ws(&tungstenite::Error::Tls(e.into())),
                Some(NO_POST_QUANTUM)
            );
        }
        assert_eq!(
            explain(&ureq::Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            ))),
            None
        );
        assert_eq!(explain(&ureq::Error::HostNotFound), None);
    }

    // ---- Against local servers ----

    use std::net::TcpListener;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::version::{TLS12, TLS13};
    use rustls::{
        NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, SupportedProtocolVersion,
    };

    type Seen = std::result::Result<(ProtocolVersion, NamedGroup), String>;

    struct Local {
        base: String,
        ca: String,
        seen: JoinHandle<Seen>,
    }

    /// A one-connection TLS server with its own authority, offering `groups`
    /// and `versions`; it answers one HTTP request with 200 "ok" and reports
    /// what the handshake agreed on.
    fn serve(
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Local {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let chain: Vec<CertificateDer<'static>> = vec![leaf.der().clone(), ca.der().clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = groups;
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(p))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        let seen = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().map_err(|e| e.to_string())?;
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut conn = ServerConnection::new(cfg).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
            }
            let agreed = (
                conn.protocol_version().unwrap(),
                conn.negotiated_key_exchange_group().unwrap().name(),
            );
            let mut s = rustls::StreamOwned::new(conn, tcp);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && s.read(&mut b).map_err(|e| e.to_string())? == 1 {
                req.push(b[0]);
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            let _ = s.flush();
            s.conn.send_close_notify();
            let _ = s.flush();
            Ok(agreed)
        });
        Local {
            base,
            ca: ca.pem(),
            seen,
        }
    }

    fn mailbox(l: &Local) -> crate::Mailbox {
        crate::Mailbox::new(
            &l.base,
            "0123456789abcdef0123456789abcdef",
            "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT",
            Some(&l.ca),
        )
        .unwrap()
    }

    /// Today's vault-server: hybrid first, classical groups after it.
    fn hybrid_server() -> Local {
        serve(
            vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::SECP256R1,
            ],
            &[&TLS13],
        )
    }

    /// A server with only classical key exchange, TLS 1.2 and 1.3.
    fn classical_server() -> Local {
        serve(
            vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
            &[&TLS13, &TLS12],
        )
    }

    #[test]
    fn https_to_a_hybrid_server_uses_ml_kem_and_tls_1_3() {
        let l = hybrid_server();
        let ca = crate::OwnCa::from_pem(&l.ca).unwrap();
        let mut r = crate::agent(Some(&ca))
            .unwrap()
            .get(&l.base)
            .call()
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(crate::read_text(&mut r), "ok");
        assert_eq!(
            l.seen.join().unwrap().unwrap(),
            (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn websocket_to_a_hybrid_server_uses_ml_kem_and_tls_1_3() {
        let l = hybrid_server();
        // The test server is not a WebSocket server: only the TLS under it
        // matters here.
        let e = mailbox(&l).watch(Duration::from_secs(10)).err().unwrap();
        assert_ne!(e.0, NO_POST_QUANTUM);
        assert_eq!(
            l.seen.join().unwrap().unwrap(),
            (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn https_to_a_classical_server_is_refused_with_a_clear_message() {
        let l = classical_server();
        let e = mailbox(&l).get(None).err().unwrap();
        assert_eq!(e.0, NO_POST_QUANTUM);
        assert!(l.seen.join().unwrap().is_err());
    }

    #[test]
    fn websocket_to_a_classical_server_is_refused_with_a_clear_message() {
        let l = classical_server();
        let e = mailbox(&l).watch(Duration::from_secs(10)).err().unwrap();
        assert_eq!(e.0, NO_POST_QUANTUM);
        assert!(l.seen.join().unwrap().is_err());
    }

    #[test]
    fn a_tls_1_2_server_is_refused_even_with_ml_kem_offered() {
        let l = serve(
            vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
            ],
            &[&TLS12],
        );
        let e = mailbox(&l).get(None).err().unwrap();
        assert_eq!(e.0, NO_POST_QUANTUM);
        assert!(l.seen.join().unwrap().is_err());
    }

    /// An own server (the Docker image, vault-server) at the address in
    /// `VAULT_TEST_SERVER`, with its authority in the PEM file named by
    /// `VAULT_TEST_CA`, takes our only offer. With the admin key in
    /// `VAULT_TEST_ADMIN` it also makes a mailbox, saves, and gets the live
    /// update over the WebSocket. CI's `sync-server` job runs it against the
    /// Docker image.
    #[test]
    #[ignore = "needs a running server"]
    fn own_server_speaks_post_quantum_tls() {
        let server = std::env::var("VAULT_TEST_SERVER").expect("VAULT_TEST_SERVER");
        let server = server.trim_end_matches('/');
        let pem = std::fs::read_to_string(std::env::var("VAULT_TEST_CA").expect("VAULT_TEST_CA"))
            .unwrap();
        let ca = crate::OwnCa::from_pem(&pem).unwrap();
        // The download a joining device makes before it trusts anything.
        assert_eq!(
            crate::OwnCa::fetch(server, &ca.fingerprint())
                .unwrap()
                .fingerprint(),
            ca.fingerprint()
        );
        let mut r = crate::agent(Some(&ca))
            .unwrap()
            .get(server)
            .call()
            .map_err(crate::net)
            .unwrap();
        assert_eq!(r.status(), 200);
        assert!(crate::read_text(&mut r).contains("secret-vault-sync"));
        let Some(admin) = std::env::var("VAULT_TEST_ADMIN")
            .ok()
            .filter(|a| !a.is_empty())
        else {
            return;
        };
        let s = crate::Server::with_ca(server, Some(ca.pem())).unwrap();
        s.info().unwrap();
        let (id, token) = (
            crate::random_mailbox().unwrap(),
            crate::random_token().unwrap(),
        );
        s.create(&id, &admin, &token, "CI").unwrap();
        let m = crate::Mailbox::new(server, &id, &token, Some(ca.pem())).unwrap();
        assert!(matches!(m.get(None).unwrap(), crate::Fetched::Empty(0)));
        let mut ws = m.watch(Duration::from_secs(20)).unwrap();
        assert_eq!(
            m.put(0, b"sealed vault bytes").unwrap(),
            crate::Saved::Saved(1)
        );
        // The version on connect, then after the save.
        let mut seen = Vec::new();
        while !seen.iter().any(|t: &String| t.contains("\"version\":1")) {
            if let tungstenite::Message::Text(t) = ws.read().unwrap() {
                seen.push(t.to_string());
            }
            assert!(seen.len() < 5, "{seen:?}");
        }
    }

    /// Cloudflare (the API that deploys the Worker, and the `workers.dev`
    /// edge that serves it) speaks X25519MLKEM768 with TLS 1.3. Needs the
    /// internet, so run it by hand:
    /// `cargo test -p vault-cloud cloudflare_speaks -- --ignored`.
    #[test]
    #[ignore = "needs the internet"]
    fn cloudflare_speaks_post_quantum_tls() {
        let agent = crate::agent(None).unwrap();
        // /cdn-cgi/trace reports the connection as Cloudflare saw it.
        let mut r = agent
            .get("https://cloudflare.com/cdn-cgi/trace")
            .call()
            .unwrap();
        let trace = crate::read_text(&mut r);
        println!("{trace}");
        assert!(trace.lines().any(|l| l == "tls=TLSv1.3"), "{trace}");
        assert!(trace.lines().any(|l| l == "kex=X25519MLKEM768"), "{trace}");
        // Any answer at all means the handshake, offering only the hybrid,
        // worked.
        for url in [
            "https://api.cloudflare.com/client/v4",
            "https://workers.dev/",
        ] {
            if let Err(e) = agent.get(url).call() {
                panic!("{url}: {}", crate::net(e));
            }
        }
        // The live-update WebSocket's TLS, through tungstenite.
        let tcp = std::net::TcpStream::connect(("workers.dev", 443)).unwrap();
        match tungstenite::client_tls_with_config(
            "wss://workers.dev/",
            tcp,
            None,
            Some(tungstenite::Connector::Rustls(Arc::new(
                public_client_config().unwrap(),
            ))),
        ) {
            // Not a WebSocket endpoint: an HTTP answer still means TLS worked.
            Ok(_) | Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(_))) => {}
            Err(e) => panic!("wss://workers.dev: {e}"),
        }
    }
}
