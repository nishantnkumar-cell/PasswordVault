//! The one TLS setting every Secret Vault connection uses, client and
//! server: rustls with aws-lc-rs, TLS 1.3 only, and the hybrid
//! X25519MLKEM768 (X25519 plus ML-KEM-768) as the only key exchange group.
//! There is no classical fallback, so traffic recorded today stays closed
//! unless both halves are broken.
//!
//! Used by `vault-cloud` (cloud sync on the desktop and, through
//! `vault-mobile`, the phones), by `vault-sync-front` (the TLS front of
//! the Docker sync server), and as the process default for libraries that
//! build their own rustls client from it ([`install_process_default`]: the
//! phone-passkey tunnel in `vault-hw`).

use std::sync::{Arc, OnceLock};

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// aws-lc-rs with X25519MLKEM768 as the one key exchange group, and TLS 1.3
/// cipher suites only (so even a library that asks for TLS 1.2 as well, as
/// ureq does, gets TLS 1.3).
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut p = aws_lc_rs::default_provider();
            p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
            p.cipher_suites
                .retain(|s| s.version() == &rustls::version::TLS13);
            Arc::new(p)
        })
        .clone()
}

/// Whether `p` offers only what [`provider`] does: the hybrid group and
/// TLS 1.3 suites.
pub fn is_post_quantum_only(p: &CryptoProvider) -> bool {
    p.kx_groups
        .iter()
        .map(|g| g.name())
        .eq([rustls::NamedGroup::X25519MLKEM768])
        && !p.cipher_suites.is_empty()
        && p.cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13)
}

/// Makes [`provider`] rustls's process-wide default, so a library that
/// builds its client with `ClientConfig::builder()` (libwebauthn's caBLE
/// tunnel to Google's and Apple's servers) gets TLS 1.3 and the hybrid
/// only, and a later attempt to install another default (that library
/// tries ring, with classical groups) fails. Returns whether the default is
/// now post-quantum only; `false` means something else got there first, and
/// the caller must not open such connections.
pub fn install_process_default() -> bool {
    let _ = provider().as_ref().clone().install_default();
    CryptoProvider::get_default().is_some_and(|p| is_post_quantum_only(p))
}

/// A client trusting `roots`, on [`provider`] and TLS 1.3.
pub fn client_config(roots: RootCertStore) -> Result<ClientConfig, rustls::Error> {
    Ok(ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// A server with `chain` (leaf first) and `key`, on [`provider`] and
/// TLS 1.3, speaking HTTP/1.1.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only_hybrid_and_tls13(p: &CryptoProvider) {
        let groups: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [rustls::NamedGroup::X25519MLKEM768]);
        assert!(!p.cipher_suites.is_empty());
        assert!(
            p.cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13 && s.tls13().is_some())
        );
    }

    #[test]
    fn the_process_default_is_ours_and_cannot_be_replaced() {
        assert!(install_process_default());
        // What libwebauthn's tunnel does next: try its own default.
        assert!(aws_lc_rs::default_provider().install_default().is_err());
        assert!(install_process_default());
        only_hybrid_and_tls13(CryptoProvider::get_default().unwrap());
        // A library's own client gets only the hybrid and TLS 1.3.
        only_hybrid_and_tls13(
            ClientConfig::builder()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth()
                .crypto_provider(),
        );
        // And our own configs are as before.
        only_hybrid_and_tls13(
            client_config(RootCertStore::empty())
                .unwrap()
                .crypto_provider(),
        );
        assert!(!is_post_quantum_only(&aws_lc_rs::default_provider()));
    }

    #[test]
    fn offers_only_the_hybrid_group_and_tls_1_3() {
        only_hybrid_and_tls13(&provider());
        only_hybrid_and_tls13(
            client_config(RootCertStore::empty())
                .unwrap()
                .crypto_provider(),
        );
        // Even asked for TLS 1.2, the provider has no suite for it.
        assert!(
            ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .is_err()
        );
    }

    /// The caBLE tunnel servers phone passkeys go through (pxp's
    /// KNOWN_TUNNEL_DOMAINS): both take TLS 1.3 with X25519MLKEM768 only.
    #[test]
    #[ignore = "needs the internet"]
    fn the_phone_tunnel_servers_speak_post_quantum_tls() {
        use std::io::Write;
        use std::sync::Arc;
        for host in ["cable.ua5v.com", "cable.auth.com"] {
            let cfg = client_config(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .unwrap();
            let name = rustls::pki_types::ServerName::try_from(host).unwrap();
            let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
            let mut tcp = std::net::TcpStream::connect((host, 443)).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp)
                    .unwrap_or_else(|e| panic!("{host}: {e}"));
            }
            assert_eq!(
                conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3),
                "{host}"
            );
            assert_eq!(
                conn.negotiated_key_exchange_group().unwrap().name(),
                rustls::NamedGroup::X25519MLKEM768,
                "{host}"
            );
            conn.send_close_notify();
            let _ = conn.write_tls(&mut tcp);
            let _ = tcp.flush();
        }
    }
}
