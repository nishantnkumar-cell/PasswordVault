//! Everything the container keeps in `/data`, made on first start and kept
//! after (it replaces the old shell entrypoint, with the same files):
//!
//! - `admin-key`: made on first start; `vault cloud setup --server` asks for it
//! - `tls/ca.pem`, `tls/ca.key`: this server's own certificate authority
//!   (EC P-256, 20 years, path length 0). Devices pin it by fingerprint, so
//!   it is never made again while it is there.
//! - `tls/server.crt`, `tls/server.key`: the server certificate (10 years),
//!   made again whenever the names in `SYNC_HOSTS` change (`tls/hosts`)
//! - `mailboxes/`: the encrypted vault files (workerd's SQLite)
//! - `run/`: workerd's configuration and the `show` text, written on every
//!   start
//!
//! Keys made by the old entrypoint (OpenSSL, SEC1 PEM) are read as they are.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

pub type Result<T> = std::result::Result<T, String>;

/// Settings, from the environment (see [`Settings::from_env`]).
#[derive(Clone, Debug)]
pub struct Settings {
    pub data: PathBuf,
    pub app: PathBuf,
    /// Port the TLS front listens on inside the container.
    pub port: u16,
    /// Port devices connect to (what compose.yaml publishes).
    pub public_port: u16,
    /// workerd's plain HTTP port, on 127.0.0.1 only.
    pub internal_port: u16,
    pub hosts: String,
    pub admin_key: Option<String>,
}

impl Settings {
    /// `DATA_DIR` (/data), `APP_DIR` (/app), `SYNC_PORT` (8443),
    /// `SYNC_PUBLIC_PORT` (SYNC_PORT), `SYNC_INTERNAL_PORT` (8080),
    /// `SYNC_HOSTS`, `ADMIN_KEY`.
    pub fn from_env() -> Result<Settings> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let port_of = |k: &str, default: u16| -> Result<u16> {
            match var(k) {
                Some(v) => v
                    .trim()
                    .parse()
                    .map_err(|_| format!("{k} is not a port: {v}")),
                None => Ok(default),
            }
        };
        let port = port_of("SYNC_PORT", 8443)?;
        Ok(Settings {
            data: var("DATA_DIR").unwrap_or_else(|| "/data".into()).into(),
            app: var("APP_DIR").unwrap_or_else(|| "/app".into()).into(),
            port,
            public_port: port_of("SYNC_PUBLIC_PORT", port)?,
            internal_port: port_of("SYNC_INTERNAL_PORT", 8080)?,
            hosts: var("SYNC_HOSTS").unwrap_or_default(),
            admin_key: var("ADMIN_KEY"),
        })
    }
}

/// What starting needs, once `/data` is ready.
pub struct Prepared {
    pub admin_key: String,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub workerd_config: PathBuf,
    pub show: String,
}

fn mkdir(p: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|err| format!("making {}: {err}", p.display()))
}

/// Writes a file only this user can read (the old entrypoint's umask 077).
fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    let tmp = p.with_extension("new");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|err| format!("writing {}: {err}", tmp.display()))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(|err| format!("writing {}: {err}", tmp.display()))?;
    fs::rename(&tmp, p).map_err(|err| format!("writing {}: {err}", p.display()))
}

fn read(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().filter(|s| !s.is_empty())
}

/// base64url SHA-256 of the authority's DER: what join links carry.
pub fn fingerprint(der: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(&Sha256::digest(der))
}

/// The certificate's names, as the old entrypoint wrote them to `tls/hosts`:
/// `DNS:localhost,IP:127.0.0.1`, then each entry of `SYNC_HOSTS` (spaces
/// removed) as `IP:` when it is all digits and dots or has a `:`, else
/// `DNS:`. Also returns the first entry.
pub fn names(hosts: &str) -> (String, Option<String>) {
    let mut san = String::from("DNS:localhost,IP:127.0.0.1");
    let mut first = None;
    for h in hosts.split(',') {
        let h: String = h.chars().filter(|c| *c != ' ').collect();
        if h.is_empty() {
            continue;
        }
        first.get_or_insert_with(|| h.clone());
        let ip = h.contains(':') || h.chars().all(|c| c.is_ascii_digit() || c == '.');
        let _ = write!(san, ",{}:{h}", if ip { "IP" } else { "DNS" });
    }
    (san, first)
}

fn sans(san: &str) -> Result<Vec<SanType>> {
    san.split(',')
        .map(|n| match n.split_once(':') {
            Some(("DNS", h)) => h
                .try_into()
                .map(SanType::DnsName)
                .map_err(|_| format!("not a host name: {h}")),
            Some(("IP", h)) => h
                .parse::<IpAddr>()
                .map(SanType::IpAddress)
                .map_err(|_| format!("not an IP address: {h}")),
            _ => Err(format!("bad name: {n}")),
        })
        .collect()
}

fn validity(p: &mut CertificateParams, days: i64) {
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + time::Duration::days(days);
}

fn read_key(p: &Path) -> Result<KeyPair> {
    let der =
        PrivateKeyDer::from_pem_file(p).map_err(|err| format!("reading {}: {err}", p.display()))?;
    KeyPair::from_der_and_sign_algo(&der, &PKCS_ECDSA_P256_SHA256)
        .map_err(|err| format!("reading {}: {err}", p.display()))
}

fn random_admin_key() -> Result<String> {
    let mut b = [0u8; 32];
    vault_pqtls::provider()
        .secure_random
        .fill(&mut b)
        .map_err(|_| "no random numbers".to_string())?;
    Ok(data_encoding::BASE64URL_NOPAD.encode(&b))
}

/// Gets `/data` ready and writes workerd's configuration. Prints what it
/// makes, like the old entrypoint.
pub fn prepare(s: &Settings) -> Result<Prepared> {
    let tls = s.data.join("tls");
    let run = s.data.join("run");
    for d in [&tls, &run, &s.data.join("mailboxes")] {
        mkdir(d)?;
    }

    // ---- Admin key ----
    let admin_key = match &s.admin_key {
        Some(k) => k.clone(),
        None => {
            let p = s.data.join("admin-key");
            match read(&p) {
                Some(k) => k.trim().to_owned(),
                None => {
                    let k = random_admin_key()?;
                    write_private(&p, k.as_bytes())?;
                    k
                }
            }
        }
    };

    // ---- Certificates ----
    let (san, first) = names(&s.hosts);
    let (ca_pem_path, ca_key_path) = (tls.join("ca.pem"), tls.join("ca.key"));
    if read(&ca_pem_path).is_none() || read(&ca_key_path).is_none() {
        println!("Making this server's own certificate authority (once)...");
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| err.to_string())?;
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "private CA");
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        validity(&mut p, 7300);
        let cert = p.self_signed(&kp).map_err(|err| err.to_string())?;
        write_private(&ca_key_path, kp.serialize_pem().as_bytes())?;
        write_private(&ca_pem_path, cert.pem().as_bytes())?;
        let _ = fs::remove_file(tls.join("server.crt"));
    }
    let ca_pem = read(&ca_pem_path).ok_or("no certificate authority")?;
    let (crt_path, key_path, hosts_path) = (
        tls.join("server.crt"),
        tls.join("server.key"),
        tls.join("hosts"),
    );
    if read(&crt_path).is_none()
        || read(&key_path).is_none()
        || read(&hosts_path).as_deref() != Some(san.as_str())
    {
        println!("Making the server certificate for: {san}");
        let issuer = Issuer::from_ca_cert_pem(&ca_pem, read_key(&ca_key_path)?)
            .map_err(|err| format!("reading this server's certificate authority: {err}"))?;
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| err.to_string())?;
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            first.clone().unwrap_or_else(|| "localhost".into()),
        );
        p.distinguished_name = dn;
        p.subject_alt_names = sans(&san)?;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        validity(&mut p, 3650);
        let cert = p.signed_by(&kp, &issuer).map_err(|err| err.to_string())?;
        write_private(&key_path, kp.serialize_pem().as_bytes())?;
        write_private(&crt_path, cert.pem().as_bytes())?;
        write_private(&hosts_path, san.as_bytes())?;
    }

    let ca_der = CertificateDer::from_pem_slice(ca_pem.as_bytes())
        .map_err(|err| format!("reading ca.pem: {err}"))?;
    let fingerprint = fingerprint(ca_der.as_ref());
    let mut chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&crt_path)
        .and_then(|i| i.collect::<std::result::Result<_, _>>())
        .map_err(|err| format!("reading server.crt: {err}"))?;
    chain.push(ca_der);
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|err| format!("reading server.key: {err}"))?;

    // ---- workerd's configuration ----
    // workerd reads files next to its configuration ("embed"). It serves
    // plain HTTP on 127.0.0.1 only; the TLS front is the only way in.
    let index = fs::read(s.app.join("index.js"))
        .map_err(|err| format!("reading {}: {err}", s.app.join("index.js").display()))?;
    write_private(&run.join("index.js"), &index)?;
    write_private(&run.join("ca.pem"), ca_pem.as_bytes())?;
    let _ = fs::remove_file(run.join("server.key"));
    let _ = fs::remove_file(run.join("server.crt"));
    let config = run.join("config.capnp");
    write_private(
        &config,
        workerd_config(&s.data.join("mailboxes"), s.internal_port).as_bytes(),
    )?;

    let addr = first.clone();
    let show = format!(
        "Secret Vault sync server\n  address:      https://{}:{port}\n  certificate:  {san}\n  fingerprint:  {fingerprint}\n  admin key:    {admin_key}\nOn the first computer, with the vault unlocked:\n  vault cloud setup --server https://{}:{port} --fingerprint {fingerprint}\n",
        addr.as_deref().unwrap_or("<this computer's address>"),
        addr.as_deref().unwrap_or("ADDRESS"),
        port = s.public_port,
    );
    write_private(&run.join("show"), show.as_bytes())?;

    Ok(Prepared {
        admin_key,
        chain,
        key,
        workerd_config: config,
        show,
    })
}

/// workerd's configuration: the sync server, its Durable Objects on disk,
/// and one plain HTTP socket on 127.0.0.1.
pub fn workerd_config(mailboxes: &Path, internal_port: u16) -> String {
    format!(
        r#"using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "main", worker = .sync),
    (name = "mailboxes", disk = (path = "{mailboxes}", writable = true)),
  ],
  sockets = [
    (name = "http", address = "127.0.0.1:{internal_port}", service = "main", http = (forwardedProtoHeader = "x-forwarded-proto")),
  ],
);

const sync :Workerd.Worker = (
  modules = [(name = "index.js", esModule = embed "index.js")],
  compatibilityDate = "2026-11-01",
  bindings = [
    (name = "MAILBOX", durableObjectNamespace = "Mailbox"),
    (name = "SEND", durableObjectNamespace = "Send"),
    (name = "ADMIN_KEY", fromEnvironment = "ADMIN_KEY"),
    (name = "CA_PEM", text = embed "ca.pem"),
  ],
  durableObjectNamespaces = [
    (className = "Mailbox", uniqueKey = "secret-vault-sync-mailbox", enableSql = true),
    (className = "Send", uniqueKey = "secret-vault-sync-send", enableSql = true),
  ],
  durableObjectStorage = (localDisk = "mailboxes"),
);
"#,
        mailboxes = mailboxes.display()
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn settings(dir: &Path, hosts: &str) -> Settings {
        let app = dir.join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("index.js"), "export default {};\n").unwrap();
        Settings {
            data: dir.join("data"),
            app,
            port: 8443,
            public_port: 443,
            internal_port: 8080,
            hosts: hosts.into(),
            admin_key: None,
        }
    }

    fn ca_fingerprint(s: &Settings) -> String {
        let pem = fs::read_to_string(s.data.join("tls/ca.pem")).unwrap();
        fingerprint(
            CertificateDer::from_pem_slice(pem.as_bytes())
                .unwrap()
                .as_ref(),
        )
    }

    #[test]
    fn names_follow_the_old_entrypoint() {
        assert_eq!(
            names(" vault.local , 192.168.1.20,fe80::1,,"),
            (
                "DNS:localhost,IP:127.0.0.1,DNS:vault.local,IP:192.168.1.20,IP:fe80::1".into(),
                Some("vault.local".into())
            )
        );
        assert_eq!(names(""), ("DNS:localhost,IP:127.0.0.1".into(), None));
    }

    #[test]
    fn makes_everything_once_and_keeps_the_authority() {
        let dir = tempfile::tempdir().unwrap();
        let s = settings(dir.path(), "vault.local,192.168.1.20");
        let p = prepare(&s).unwrap();
        assert_eq!(p.admin_key.len(), 43);
        let fp = ca_fingerprint(&s);
        assert!(p.show.contains(&format!("fingerprint:  {fp}")));
        assert!(p.show.contains("https://vault.local:443"));
        assert_eq!(p.chain.len(), 2);
        for f in [
            "admin-key",
            "tls/ca.key",
            "tls/ca.pem",
            "tls/server.key",
            "tls/server.crt",
            "run/show",
        ] {
            let mode = fs::metadata(s.data.join(f)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{f}");
        }
        let cfg = fs::read_to_string(&p.workerd_config).unwrap();
        assert!(cfg.contains(r#"address = "127.0.0.1:8080""#));
        assert!(!cfg.contains("0.0.0.0") && !cfg.contains("https"));

        // Started again: the same key, authority and server certificate.
        let crt = fs::read(s.data.join("tls/server.crt")).unwrap();
        let again = prepare(&s).unwrap();
        assert_eq!(again.admin_key, p.admin_key);
        assert_eq!(ca_fingerprint(&s), fp);
        assert_eq!(fs::read(s.data.join("tls/server.crt")).unwrap(), crt);

        // New names: a new server certificate, the same authority.
        let s2 = settings(dir.path(), "other.local");
        prepare(&s2).unwrap();
        assert_ne!(fs::read(s.data.join("tls/server.crt")).unwrap(), crt);
        assert_eq!(ca_fingerprint(&s2), fp);
    }

    /// The contents of the tag-length-value at `at`: (start, end).
    fn tlv(d: &[u8], at: usize) -> (usize, usize) {
        let (len, head) = match d[at + 1] {
            n if n < 0x80 => (n as usize, 2),
            0x81 => (d[at + 2] as usize, 3),
            0x82 => (((d[at + 2] as usize) << 8) | d[at + 3] as usize, 4),
            _ => unreachable!(),
        };
        (at + head, at + head + len)
    }

    /// PKCS#8 to the SEC1 PEM `openssl ecparam -genkey` wrote.
    fn sec1_pem(pkcs8: &[u8]) -> String {
        let (body, _) = tlv(pkcs8, 0);
        let (_, version_end) = tlv(pkcs8, body);
        let (_, alg_end) = tlv(pkcs8, version_end);
        let (key, key_end) = tlv(pkcs8, alg_end);
        let b64 = data_encoding::BASE64.encode(&pkcs8[key..key_end]);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let label = ["EC", "PRIVATE", "KEY"].join(" ");
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn reads_the_old_entrypoints_sec1_keys() {
        let dir = tempfile::tempdir().unwrap();
        let s = settings(dir.path(), "");
        prepare(&s).unwrap();
        let fp = ca_fingerprint(&s);
        // Both keys in the old (OpenSSL SEC1) form, as an upgraded volume
        // has them; then the names change.
        for k in ["tls/ca.key", "tls/server.key"] {
            let der = PrivateKeyDer::from_pem_file(s.data.join(k)).unwrap();
            fs::write(s.data.join(k), sec1_pem(der.secret_der())).unwrap();
        }
        let p = prepare(&s).unwrap();
        assert!(matches!(p.key, PrivateKeyDer::Sec1(_)));
        assert!(vault_pqtls::server_config(p.chain, p.key).is_ok());
        let s2 = settings(dir.path(), "vault.local");
        let p2 = prepare(&s2).unwrap();
        assert_eq!(ca_fingerprint(&s2), fp);
        assert!(vault_pqtls::server_config(p2.chain, p2.key).is_ok());
    }
}
