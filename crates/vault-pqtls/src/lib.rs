//! The one TLS setting every Secret Vault connection uses, client and
//! server: rustls with aws-lc-rs, TLS 1.3 only, and the hybrid
//! X25519MLKEM768 (X25519 plus ML-KEM-768) as the only key exchange group.
//! There is no classical fallback, so traffic recorded today stays closed
//! unless both halves are broken.
//!
//! Used by `vault-cloud` (cloud sync on the desktop and, through
//! `vault-mobile`, the phones) and by `vault-sync-front` (the TLS front of
//! the Docker sync server).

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
}
