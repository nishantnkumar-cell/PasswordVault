//! Cloud sync through the user's own Cloudflare Worker (docs/cloud-sync.md).
//!
//! - [`Cloudflare`] uploads the sync server ([`WORKER_JS`], the file in
//!   `server/sync/src/index.js`) to the user's account with their API token.
//! - [`Server`] and [`Mailbox`] talk to that server: create a mailbox, join a
//!   device with a one-time link, read and save the encrypted vault file.
//! - The `vault-sync` binary mirrors the mailbox to the folder `vaultd`
//!   already keeps in sync, so `vaultd` itself never touches the network.
//!
//! A server can also run on the user's own computer, in Docker
//! (`server/sync/Dockerfile`). It has its own certificate authority, which
//! [`OwnCa`] pins by its SHA-256 fingerprint.
//!
//! The server only ever holds the encrypted vault file; everything here
//! moves ciphertext and access tokens, never a vault key.

use std::fmt;
use std::io::Read;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use ureq::Agent;
use vault_core::{OsRandom, SecureRandom};
use vault_ipc::Secret;

pub mod flows;
pub mod revoke;
pub mod share;
pub mod tls;

/// The sync server, uploaded as it is by [`Cloudflare::deploy`].
pub const WORKER_JS: &str = include_str!("../../../server/sync/src/index.js");
/// The Workers compatibility date the server is written for.
pub const COMPATIBILITY_DATE: &str = "2026-11-01";
/// The Worker's name unless the user picks another.
pub const DEFAULT_WORKER: &str = "vault-sync";
/// Largest vault file the server accepts (`MAX_FILE` in the server).
pub const MAX_FILE: usize = 4 * 1024 * 1024;
/// Largest live-update message accepted from the server.
const MAX_NOTICE: usize = 4 * 1024;

/// `REVISION` in [`WORKER_JS`]: what this program would deploy.
pub fn worker_revision() -> u32 {
    WORKER_JS
        .lines()
        .find_map(|l| l.strip_prefix("const REVISION = ")?.strip_suffix(';'))
        .and_then(|n| n.trim().parse().ok())
        .expect("server/sync/src/index.js declares REVISION")
}

/// A failure, with a message safe to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn err(s: impl Into<String>) -> Error {
    Error(s.into())
}

fn agent(ca: Option<&OwnCa>) -> Result<Agent> {
    let tls = match ca {
        Some(ca) => ca.rustls()?,
        None => tls::public_client_config()?,
    };
    let config = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        // A redirect could lead to plain http or another host, with our
        // bearer token: never follow one (the answer is a refusal).
        .max_redirects(0)
        .user_agent(concat!("secret-vault/", env!("CARGO_PKG_VERSION")))
        .build();
    Ok(tls::ureq_agent(config, tls))
}

fn net(e: ureq::Error) -> Error {
    if let Some(m) = tls::explain(&e) {
        return err(m);
    }
    err(format!("could not reach the server: {e}"))
}

/// A random 256-bit token, base64url without padding (43 characters).
pub fn random_token() -> Result<Secret> {
    let mut b = zeroize::Zeroizing::new([0u8; 32]);
    OsRandom.fill(&mut b[..]).map_err(|e| err(e.to_string()))?;
    Ok(Secret::new(data_encoding::BASE64URL_NOPAD.encode(&b[..])))
}

/// A random mailbox id: 32 lowercase hex characters.
pub fn random_mailbox() -> Result<String> {
    let mut b = [0u8; 16];
    OsRandom.fill(&mut b).map_err(|e| err(e.to_string()))?;
    Ok(data_encoding::HEXLOWER.encode(&b))
}

/// A server address this program talks to: `https://`, or plain `http://` to
/// this computer only (`wrangler dev`, tests).
pub fn is_server_address(s: &str) -> bool {
    if s.contains(|c: char| c.is_whitespace() || c.is_control()) || s.contains(['#', '\\']) {
        return false;
    }
    let (rest, plain) = match (s.strip_prefix("https://"), s.strip_prefix("http://")) {
        (Some(rest), _) => (rest, false),
        (None, Some(rest)) => (rest, true),
        (None, None) => return false,
    };
    // The part naming the computer. An `@` would put the real name after a
    // user name that only looks like one, so it is never accepted.
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    if host.is_empty() || host.contains('@') {
        return false;
    }
    // Without TLS: exactly this computer, and a numeric port.
    !plain
        || matches!(
            host.split_once(':'),
            Some(("127.0.0.1" | "localhost", port))
                if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        )
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_token(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// SHA-256 of a file, to notice when it changed.
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// ---- A server's own certificate authority ----

/// The certificate authority of a server with its own certificate (the
/// Docker server). When a server has one, only it is trusted for that
/// server: not the public authorities.
#[derive(Clone)]
pub struct OwnCa {
    pem: String,
    der: CertificateDer<'static>,
}

impl OwnCa {
    /// Reads a PEM certificate (the first one in `pem`).
    pub fn from_pem(pem: &str) -> Result<OwnCa> {
        let der = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| err("that is not a PEM certificate"))?;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            data_encoding::BASE64
                .encode(der.as_ref())
                .as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n")
        );
        Ok(OwnCa { pem, der })
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// base64url SHA-256 of the certificate (43 characters), as the server's
    /// `show` command prints it and join links carry it.
    pub fn fingerprint(&self) -> String {
        data_encoding::BASE64URL_NOPAD.encode(&digest(self.der.as_ref()))
    }

    /// Downloads the server's authority from `<server>/ca.pem` and keeps it
    /// only if it has `fingerprint`. The download itself cannot be checked
    /// (it is how this computer learns what to trust), so the fingerprint,
    /// which the user copied from the server or a join link, is what makes
    /// it safe.
    pub fn fetch(server: &str, fingerprint: &str) -> Result<OwnCa> {
        let base = server.trim().trim_end_matches('/');
        if !is_server_address(base) {
            return Err(err("the server address must start with https://"));
        }
        let fingerprint = fingerprint.trim();
        if !is_fingerprint(fingerprint) {
            return Err(err(
                "the fingerprint is 43 characters, as `docker compose exec vault-sync show` prints it",
            ));
        }
        let unchecked = tls::ureq_agent(
            Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .http_status_as_error(false)
                .max_redirects(0)
                .build(),
            tls::unverified_client_config()?,
        );
        let mut r = unchecked
            .get(&format!("{base}/ca.pem?fp={fingerprint}"))
            .call()
            .map_err(net)?;
        if r.status() == 404 {
            return Err(err(
                "the server did not give its certificate: check the address and the fingerprint (a server with a public certificate takes no fingerprint)",
            ));
        }
        if r.status() != 200 {
            return Err(refused("getting the server's certificate", &mut r));
        }
        let ca = OwnCa::from_pem(&read_text(&mut r))?;
        if ca.fingerprint() != fingerprint {
            return Err(err(
                "the server's certificate does not have that fingerprint: check the address and the fingerprint (someone on the network may be pretending to be the server)",
            ));
        }
        Ok(ca)
    }

    fn rustls(&self) -> Result<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(self.der.clone())
            .map_err(|e| err(format!("unusable certificate: {e}")))?;
        tls::client_config(roots)
    }
}

fn is_fingerprint(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn own_ca(pem: Option<&str>) -> Result<Option<OwnCa>> {
    pem.map(OwnCa::from_pem).transpose()
}

// ---- Join links ----

/// What a join link carries: where the server is, which mailbox, and a
/// one-time ticket. No key or password.
#[derive(Clone, PartialEq, Eq)]
pub struct JoinLink {
    pub server: String,
    pub mailbox: String,
    pub ticket: Secret,
    /// The fingerprint of the server's own certificate authority, for a
    /// server that has one ([`OwnCa`]).
    pub fingerprint: Option<String>,
    /// An invite to a shared collection (`#s1.`) rather than a link to
    /// this person's own vault (`#v1.`).
    pub shared: bool,
}

impl JoinLink {
    /// `https://<server>/join#v1.<mailbox>.<ticket>[.<fingerprint>]`.
    /// Browsers never send the part after `#`, so the ticket stays out of
    /// server logs even if someone opens the link in a browser (which shows
    /// how to use it).
    pub fn to_link(&self) -> Secret {
        Secret::new(format!(
            "{}/join#{}.{}.{}{}",
            self.server.trim_end_matches('/'),
            if self.shared { "s1" } else { "v1" },
            self.mailbox,
            *self.ticket,
            self.fingerprint
                .as_ref()
                .map(|f| format!(".{f}"))
                .unwrap_or_default()
        ))
    }

    /// Reads [`Self::to_link`]'s format.
    pub fn parse(link: &str) -> Result<JoinLink> {
        let bad = || {
            err(
                "that is not a Secret Vault join link (it starts with https:// and has /join# in it)",
            )
        };
        let (base, frag) = link.trim().split_once("/join#").ok_or_else(bad)?;
        let mut parts = frag.split('.');
        let (Some(kind @ ("v1" | "s1")), Some(mailbox), Some(ticket), fingerprint, None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(bad());
        };
        if fingerprint.is_some_and(|f| !is_fingerprint(f)) {
            return Err(bad());
        }
        // `to_link` writes the server without a closing slash, so read it
        // the same way: one address, one link.
        let base = base.trim_end_matches('/');
        if !is_server_address(base) {
            return Err(bad());
        }
        if !is_hex(mailbox, 32) || !is_token(ticket) {
            return Err(bad());
        }
        Ok(JoinLink {
            server: base.to_owned(),
            mailbox: mailbox.to_owned(),
            ticket: Secret::new(ticket.to_owned()),
            fingerprint: fingerprint.map(str::to_owned),
            shared: kind == "s1",
        })
    }
}

// ---- The sync server ----

/// The sync server at `base` (such as `https://vault-sync.example-name.workers.dev`).
pub struct Server {
    agent: Agent,
    base: String,
    ca: Option<OwnCa>,
}

/// What `GET /` says.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub service: String,
    pub api: u32,
    pub revision: u32,
}

#[derive(Deserialize)]
struct DeviceId {
    device: String,
}

fn read_text(resp: &mut ureq::http::Response<ureq::Body>) -> String {
    resp.body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn read_json<T: for<'a> Deserialize<'a>>(resp: &mut ureq::http::Response<ureq::Body>) -> Result<T> {
    let text = read_text(resp);
    serde_json::from_str(&text)
        .map_err(|_| err("the server sent an answer this program does not understand"))
}

/// Turns an unexpected answer into an error with the server's message.
fn refused(what: &str, resp: &mut ureq::http::Response<ureq::Body>) -> Error {
    let status = resp.status().as_u16();
    let msg = read_text(resp);
    let hint = match status {
        // A server says the same to anyone it does not know (404; older ones 401).
        401 | 404 => " (this device may have been removed; join again with a new link)",
        _ => "",
    };
    err(format!("{what}: the server said {status} {msg}{hint}"))
}

impl Server {
    /// A server with a public certificate (Cloudflare's).
    pub fn new(base: &str) -> Result<Server> {
        Server::with_ca(base, None)
    }

    /// A server that, if `ca` is given, is trusted only with that
    /// certificate authority (PEM).
    pub fn with_ca(base: &str, ca: Option<&str>) -> Result<Server> {
        let base = base.trim().trim_end_matches('/');
        if !is_server_address(base) {
            return Err(err("the server address must start with https://"));
        }
        let ca = own_ca(ca)?;
        Ok(Server {
            agent: agent(ca.as_ref())?,
            base: base.to_owned(),
            ca,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// The server's name and revision; checks it is a Secret Vault sync server.
    /// A server tells only its owner: without the admin key it answers 404.
    pub fn info(&self, admin_key: &str) -> Result<ServerInfo> {
        let mut r = self
            .agent
            .get(&format!("{}/", self.base))
            .header("x-admin-key", admin_key)
            .call()
            .map_err(net)?;
        if r.status() != 200 {
            return Err(refused("checking the server", &mut r));
        }
        let info: ServerInfo = read_json(&mut r)?;
        if info.service != "secret-vault-sync" {
            return Err(err("that address is not a Secret Vault sync server"));
        }
        Ok(info)
    }

    /// Creates an empty mailbox; `token` becomes this device's. Returns the
    /// device id the server gave it.
    pub fn create(
        &self,
        mailbox: &str,
        admin_key: &str,
        token: &str,
        name: &str,
    ) -> Result<String> {
        let mut r = self
            .agent
            .post(&format!("{}/v1/m/{mailbox}", self.base))
            .header("authorization", &format!("Bearer {token}"))
            .header("x-admin-key", admin_key)
            .header("x-device-name", &header_name(name))
            .send_empty()
            .map_err(net)?;
        if r.status() != 201 {
            return Err(refused("creating the mailbox", &mut r));
        }
        Ok(read_json::<DeviceId>(&mut r)?.device)
    }

    /// Joins a device with a link's one-time ticket; `token` becomes the
    /// new device's. Returns its device id.
    pub fn join(&self, link: &JoinLink, token: &str, name: &str) -> Result<String> {
        let mut r = self
            .agent
            .post(&format!("{}/v1/m/{}/join", self.base, link.mailbox))
            .header("authorization", &format!("Bearer {token}"))
            .header("x-ticket", &*link.ticket)
            .header("x-device-name", &header_name(name))
            .send_empty()
            .map_err(net)?;
        if r.status() != 201 {
            if matches!(r.status().as_u16(), 401 | 404) {
                return Err(err(
                    "joining: the server refused this join link; it works once and for ten minutes, so make a new one",
                ));
            }
            return Err(refused("joining", &mut r));
        }
        Ok(read_json::<DeviceId>(&mut r)?.device)
    }
}

/// Device names go in a header: printable ASCII only, at most 64 characters.
fn header_name(name: &str) -> String {
    let s: String = name
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(64)
        .collect();
    if s.trim().is_empty() {
        "device".into()
    } else {
        s
    }
}

/// What a read of the mailbox found.
pub enum Fetched {
    /// Still the version asked about.
    Unchanged,
    /// Nothing saved yet; the version to save on top of (0).
    Empty(u64),
    /// The file and its version.
    File(u64, Vec<u8>),
}

/// What a save did.
#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    /// Saved; the new version.
    Saved(u64),
    /// Another device saved first; the version it made. Read, merge, retry.
    Conflict(u64),
}

/// One device in a mailbox.
#[derive(Deserialize, Debug, Clone)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub created: u64,
    #[serde(rename = "lastSeen")]
    pub last_seen: u64,
    /// The device asking.
    pub current: bool,
}

/// One of this mailbox's secure sends (docs/design/secure-send.md), as the
/// server reports it.
#[derive(Deserialize, Debug, Clone)]
pub struct SendInfo {
    /// The send id (22 base64url characters).
    pub id: String,
    /// Created, Unix seconds.
    pub created: u64,
    /// Expires, Unix seconds.
    pub expires: u64,
    /// Views left (0 once opened).
    #[serde(rename = "viewsLeft")]
    pub views_left: u32,
    /// Wrong proofs so far: a sign someone is guessing the passphrase.
    pub fails: u32,
    /// All views used.
    pub opened: bool,
}

/// A ticket for [`JoinLink`], with when it expires (Unix seconds).
pub struct Ticket {
    pub ticket: Secret,
    pub expires: u64,
}

#[derive(Deserialize)]
struct TicketJson {
    ticket: String,
    expires: u64,
}

/// One mailbox, as one device.
#[derive(Clone)]
pub struct Mailbox {
    agent: Agent,
    url: String,
    token: Secret,
    ca: Option<OwnCa>,
}

fn version_of(resp: &ureq::http::Response<ureq::Body>) -> Result<u64> {
    resp.headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .and_then(|t| t.trim_start_matches("W/").trim_matches('"').parse().ok())
        .ok_or_else(|| err("the server's answer has no version"))
}

impl Mailbox {
    /// `ca`: the server's own certificate authority (PEM), if it has one.
    pub fn new(server: &str, mailbox: &str, token: &str, ca: Option<&str>) -> Result<Mailbox> {
        let s = Server::with_ca(server, ca)?;
        if !is_hex(mailbox, 32) || !is_token(token) {
            return Err(err("malformed mailbox id or device token"));
        }
        Ok(Mailbox {
            agent: s.agent,
            url: format!("{}/v1/m/{mailbox}", s.base),
            token: Secret::new(token.to_owned()),
            ca: s.ca,
        })
    }

    pub fn from_device(d: &vault_ipc::CloudDevice) -> Result<Mailbox> {
        Mailbox::new(&d.server, &d.mailbox, &d.token, d.ca_cert.as_deref())
    }

    fn auth(&self) -> String {
        format!("Bearer {}", *self.token)
    }

    /// Reads the file, or only checks whether it is still at `known`.
    pub fn get(&self, known: Option<u64>) -> Result<Fetched> {
        let mut req = self
            .agent
            .get(&self.url)
            .header("authorization", &self.auth());
        if let Some(v) = known {
            req = req.header("if-none-match", &format!("\"{v}\""));
        }
        let mut r = req.call().map_err(net)?;
        match r.status().as_u16() {
            304 => Ok(Fetched::Unchanged),
            204 => Ok(Fetched::Empty(version_of(&r)?)),
            200 => {
                let v = version_of(&r)?;
                let mut body = Vec::new();
                r.body_mut()
                    .with_config()
                    .limit(MAX_FILE as u64 + 1)
                    .reader()
                    .read_to_end(&mut body)
                    .map_err(|e| err(format!("reading the vault from the server: {e}")))?;
                Ok(Fetched::File(v, body))
            }
            _ => Err(refused("reading the vault", &mut r)),
        }
    }

    /// Saves `file` on top of version `base`.
    pub fn put(&self, base: u64, file: &[u8]) -> Result<Saved> {
        let mut r = self
            .agent
            .put(&self.url)
            .header("authorization", &self.auth())
            .header("if-match", &format!("\"{base}\""))
            .content_type("application/octet-stream")
            .send(file)
            .map_err(net)?;
        match r.status().as_u16() {
            200 => Ok(Saved::Saved(version_of(&r)?)),
            412 => Ok(Saved::Conflict(version_of(&r)?)),
            _ => Err(refused("saving the vault", &mut r)),
        }
    }

    /// The server's address (what a secure-send link starts with).
    pub fn server(&self) -> &str {
        self.url.split("/v1/m/").next().unwrap_or(&self.url)
    }

    /// Uploads a secure send made by `vault_core::send::create`.
    pub fn create_send(
        &self,
        created: &vault_core::send::Created,
        views: u32,
        expires: u64,
    ) -> Result<()> {
        let body = zeroize::Zeroizing::new(
            serde_json::json!({
                "send_id": data_encoding::BASE64URL_NOPAD.encode(&created.link.send_id),
                "expires": expires,
                "views": views,
                "open_hash": created.open_hash,
                "blob": data_encoding::BASE64URL_NOPAD.encode(&created.blob),
            })
            .to_string(),
        );
        let mut r = self
            .agent
            .post(&format!("{}/sends", self.url))
            .header("authorization", &self.auth())
            .content_type("application/json")
            .send(body.as_bytes())
            .map_err(net)?;
        if r.status() != 201 {
            return Err(refused("sending", &mut r));
        }
        Ok(())
    }

    /// This mailbox's live sends.
    pub fn sends(&self) -> Result<Vec<SendInfo>> {
        let mut r = self
            .agent
            .get(&format!("{}/sends", self.url))
            .header("authorization", &self.auth())
            .call()
            .map_err(net)?;
        if r.status() != 200 {
            return Err(refused("listing sends", &mut r));
        }
        read_json(&mut r)
    }

    /// Deletes a send now.
    pub fn delete_send(&self, id: &str) -> Result<()> {
        if id.len() != 22
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(err("a send id is 22 characters; see `vault send --list`"));
        }
        let mut r = self
            .agent
            .delete(&format!("{}/sends/{id}", self.url))
            .header("authorization", &self.auth())
            .call()
            .map_err(net)?;
        if r.status() != 204 {
            return Err(refused("deleting the send", &mut r));
        }
        Ok(())
    }

    /// A one-time ticket for a join link, valid ten minutes.
    pub fn ticket(&self) -> Result<Ticket> {
        let mut r = self
            .agent
            .post(&format!("{}/tickets", self.url))
            .header("authorization", &self.auth())
            .send_empty()
            .map_err(net)?;
        if r.status() != 201 {
            return Err(refused("making a join link", &mut r));
        }
        let t: TicketJson = read_json(&mut r)?;
        Ok(Ticket {
            ticket: Secret::new(t.ticket),
            expires: t.expires,
        })
    }

    pub fn devices(&self) -> Result<Vec<DeviceInfo>> {
        let mut r = self
            .agent
            .get(&format!("{}/devices", self.url))
            .header("authorization", &self.auth())
            .call()
            .map_err(net)?;
        if r.status() != 200 {
            return Err(refused("listing devices", &mut r));
        }
        read_json(&mut r)
    }

    pub fn remove_device(&self, id: &str) -> Result<()> {
        if !is_hex(id, 16) {
            return Err(err(
                "a device id is 16 hex characters; see `vault cloud devices`",
            ));
        }
        let mut r = self
            .agent
            .delete(&format!("{}/devices/{id}", self.url))
            .header("authorization", &self.auth())
            .call()
            .map_err(net)?;
        if r.status() != 204 {
            return Err(refused("removing the device", &mut r));
        }
        Ok(())
    }

    /// Deletes the mailbox, its file and every device's access.
    pub fn delete(&self) -> Result<()> {
        let mut r = self
            .agent
            .delete(&self.url)
            .header("authorization", &self.auth())
            .call()
            .map_err(net)?;
        if r.status() != 204 {
            return Err(refused("deleting the mailbox", &mut r));
        }
        Ok(())
    }

    /// The WebSocket request that watches for changes.
    pub fn watch_request(&self) -> Result<tungstenite::handshake::client::Request> {
        use tungstenite::client::IntoClientRequest;
        let url = format!("{}/watch", self.url);
        let url = match url.strip_prefix("https://") {
            Some(rest) => format!("wss://{rest}"),
            None => url.replacen("http://", "ws://", 1),
        };
        let mut req = url.into_client_request().map_err(|e| err(e.to_string()))?;
        req.headers_mut().insert(
            "authorization",
            self.auth().parse().map_err(|_| err("bad token"))?,
        );
        Ok(req)
    }

    /// Opens the WebSocket that watches for changes, trusting only the
    /// server's own authority if it has one. Reads give up after
    /// `read_timeout` (a time to send a ping).
    pub fn watch(
        &self,
        read_timeout: Duration,
    ) -> Result<tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<TcpStream>>> {
        let req = self.watch_request()?;
        let uri = req.uri();
        let host = uri.host().ok_or_else(|| err("bad server address"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let tls = uri.scheme_str() == Some("wss");
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let stream = TcpStream::connect((host, port))
            .map_err(|e| err(format!("could not reach the server: {e}")))?;
        stream
            .set_read_timeout(Some(read_timeout))
            .map_err(|e| err(e.to_string()))?;
        // Always our own TLS settings (tls.rs), never tungstenite's default.
        let connector = match (&self.ca, tls) {
            (Some(ca), true) => Some(tungstenite::Connector::Rustls(Arc::new(ca.rustls()?))),
            (None, true) => Some(tungstenite::Connector::Rustls(Arc::new(
                tls::public_client_config()?,
            ))),
            (_, false) => None,
        };
        // The server only ever sends a short version notice: a large message is
        // not worth holding in memory.
        let small = tungstenite::protocol::WebSocketConfig::default()
            .max_message_size(Some(MAX_NOTICE))
            .max_frame_size(Some(MAX_NOTICE));
        let (ws, _) = tungstenite::client_tls_with_config(req, stream, Some(small), connector)
            .map_err(|e| match &e {
                tungstenite::HandshakeError::Failure(f) => match tls::explain_ws(f) {
                    Some(m) => err(m),
                    None => err(format!("could not watch the mailbox: {e}")),
                },
                _ => err(format!("could not watch the mailbox: {e}")),
            })?;
        Ok(ws)
    }
}

// ---- Cloudflare ----

const API: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare's "not found" error code. From the subdomain call it means the
/// account has not picked a `workers.dev` subdomain yet.
const NOT_FOUND: i64 = 10007;

const SUBDOMAIN_STEP: &str = "reading your workers.dev subdomain";

const NO_SUBDOMAIN: &str = "your account has no workers.dev subdomain yet: open Workers & Pages in the Cloudflare dashboard once and pick one";

/// The user's Cloudflare account, through an API token that needs only
/// "Account > Workers Scripts > Edit" (user guide, chapter 15).
pub struct Cloudflare {
    agent: Agent,
    account: String,
    token: Secret,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct ApiError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct Subdomain {
    subdomain: Option<String>,
}

#[derive(Deserialize)]
struct Script {
    id: String,
    #[serde(default)]
    migration_tag: Option<String>,
}

impl Cloudflare {
    pub fn new(account: &str, token: &str) -> Result<Cloudflare> {
        let account = account.trim();
        if !is_hex(account, 32) {
            return Err(err(
                "the account ID is 32 characters, digits and a to f: copy \"Account ID\" from Workers & Pages in the Cloudflare dashboard (not the API token)",
            ));
        }
        let token = token.trim();
        if token.is_empty() || token.contains(char::is_whitespace) {
            return Err(err("paste the API token as Cloudflare shows it"));
        }
        Ok(Cloudflare {
            agent: agent(None)?,
            account: account.to_owned(),
            token: Secret::new(token.to_owned()),
        })
    }

    fn auth(&self) -> String {
        format!("Bearer {}", *self.token)
    }

    fn result<T: for<'a> Deserialize<'a>>(
        what: &str,
        mut r: ureq::http::Response<ureq::Body>,
    ) -> Result<Option<T>> {
        let status = r.status().as_u16();
        let text = r
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_string()
            .unwrap_or_default();
        Self::parse(what, status, &text)
    }

    /// Reads Cloudflare's answer `text`, sent with HTTP status `status`.
    fn parse<T: for<'a> Deserialize<'a>>(what: &str, status: u16, text: &str) -> Result<Option<T>> {
        let env: Envelope<T> = serde_json::from_str(text).map_err(|_| {
            err(format!(
                "{what}: Cloudflare answered {status} with something unexpected"
            ))
        })?;
        if env.success {
            return Ok(env.result);
        }
        let msgs: Vec<String> = env
            .errors
            .iter()
            .map(|e| format!("{} (code {})", e.message, e.code))
            .collect();
        let hint = if matches!(status, 401 | 403) {
            ". Check the account ID and that the token has \"Workers Scripts: Edit\" for this account"
        } else {
            ""
        };
        Err(err(format!(
            "{what}: Cloudflare said {}{hint}",
            msgs.join("; ")
        )))
    }

    /// The account's `workers.dev` subdomain (`example-name` in
    /// `example-name.workers.dev`).
    pub fn subdomain(&self) -> Result<String> {
        let r = self
            .agent
            .get(&format!(
                "{API}/accounts/{}/workers/subdomain",
                self.account
            ))
            .header("authorization", &self.auth())
            .call()
            .map_err(net)?;
        Self::subdomain_of(Self::result(SUBDOMAIN_STEP, r))
    }

    /// Cloudflare reports an account without a subdomain as the error
    /// [`NOT_FOUND`], not as an empty result.
    fn subdomain_of(answer: Result<Option<Subdomain>>) -> Result<String> {
        match answer {
            Ok(found) => found
                .and_then(|s| s.subdomain)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| err(NO_SUBDOMAIN)),
            Err(e) if e.0.contains(&format!("(code {NOT_FOUND})")) => Err(err(NO_SUBDOMAIN)),
            Err(e) => Err(e),
        }
    }

    /// The Durable Object migration tag of an existing Worker named
    /// `worker`: `None` when there is no such Worker.
    fn existing(&self, worker: &str) -> Result<Option<Option<String>>> {
        let r = self
            .agent
            .get(&format!("{API}/accounts/{}/workers/scripts", self.account))
            .header("authorization", &self.auth())
            .call()
            .map_err(net)?;
        let list = Self::result::<Vec<Script>>("listing your Workers", r)?.unwrap_or_default();
        Ok(list
            .into_iter()
            .find(|s| s.id == worker)
            .map(|s| s.migration_tag))
    }

    /// Uploads [`WORKER_JS`] as `worker` with `admin_key` as its secret, and
    /// serves it on `workers.dev`. Running it again updates the code in
    /// place; the mailboxes stay.
    pub fn deploy(&self, worker: &str, admin_key: &str) -> Result<()> {
        if worker.is_empty()
            || worker.len() > 63
            || !worker
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(err("a Worker name uses only a-z, 0-9 and -"));
        }
        let mut meta = serde_json::json!({
            "main_module": "index.js",
            "compatibility_date": COMPATIBILITY_DATE,
            "bindings": [
                { "type": "durable_object_namespace", "name": "MAILBOX", "class_name": "Mailbox" },
                { "type": "durable_object_namespace", "name": "SEND", "class_name": "Send" },
                { "type": "secret_text", "name": "ADMIN_KEY", "text": admin_key },
            ],
        });
        match self.existing(worker)? {
            // v1 had only the mailbox; v2 adds the secure send object
            // (docs/design/secure-send.md).
            Some(Some(tag)) if tag == "v1" => {
                meta["migrations"] = serde_json::json!({
                    "old_tag": "v1", "new_tag": "v2", "new_sqlite_classes": ["Send"]
                });
            }
            Some(Some(tag)) if tag == "v2" => {}
            Some(Some(tag)) => {
                return Err(err(format!(
                    "a Worker named {worker} already exists and is something else (migration {tag}); choose another name"
                )));
            }
            Some(None) => {
                return Err(err(format!(
                    "a Worker named {worker} already exists and is not a Secret Vault server; choose another name"
                )));
            }
            None => {
                meta["migrations"] = serde_json::json!({
                    "new_tag": "v2",
                    "steps": [
                        { "new_sqlite_classes": ["Mailbox"] },
                        { "new_sqlite_classes": ["Send"] },
                    ],
                });
            }
        }
        let boundary = format!("secret-vault-{}", random_mailbox()?);
        let mut body = Vec::new();
        let part = |body: &mut Vec<u8>, name: &str, file: Option<&str>, ty: &str, data: &[u8]| {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            let fname = file
                .map(|f| format!("; filename=\"{f}\""))
                .unwrap_or_default();
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"{fname}\r\nContent-Type: {ty}\r\n\r\n").as_bytes(),
            );
            body.extend_from_slice(data);
            body.extend_from_slice(b"\r\n");
        };
        let meta = zeroize::Zeroizing::new(meta.to_string());
        part(
            &mut body,
            "metadata",
            None,
            "application/json",
            meta.as_bytes(),
        );
        part(
            &mut body,
            "index.js",
            Some("index.js"),
            "application/javascript+module",
            WORKER_JS.as_bytes(),
        );
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let body = zeroize::Zeroizing::new(body);
        let r = self
            .agent
            .put(&format!(
                "{API}/accounts/{}/workers/scripts/{worker}",
                self.account
            ))
            .header("authorization", &self.auth())
            .content_type(&format!("multipart/form-data; boundary={boundary}"))
            .send(&body[..])
            .map_err(net)?;
        Self::result::<serde_json::Value>("uploading the sync server", r)?;

        let r = self
            .agent
            .post(&format!(
                "{API}/accounts/{}/workers/scripts/{worker}/subdomain",
                self.account
            ))
            .header("authorization", &self.auth())
            .content_type("application/json")
            .send(r#"{"enabled":true,"previews_enabled":false}"#)
            .map_err(net)?;
        Self::result::<serde_json::Value>("turning on its workers.dev address", r)?;
        Ok(())
    }
}

/// The address a Worker gets on `workers.dev`.
pub fn worker_url(worker: &str, subdomain: &str) -> String {
    format!("https://{worker}.{subdomain}.workers.dev")
}

#[cfg(test)]
mod tests {
    /// Found by the `sync_wire` fuzz target: a link whose server ended in a
    /// slash was read with the slash, and written back without it.
    #[test]
    fn join_links_read_back_the_same_way_they_are_written() {
        let mailbox = "00112233445566778899aabbccddeeff";
        let ticket = "t".repeat(43);
        for server in ["https://sync.example.com", "https://sync.example.com/"] {
            let link = super::JoinLink::parse(&format!("{server}/join#v1.{mailbox}.{ticket}"))
                .expect("a valid link");
            assert_eq!(link.server, "https://sync.example.com");
            let again = super::JoinLink::parse(&link.to_link()).expect("round trip");
            assert!(again == link);
        }
        // Control characters never belong in an address.
        let bad = format!("https://sync\u{0}.example.com/join#v1.{mailbox}.{ticket}");
        assert!(super::JoinLink::parse(&bad).is_err());
    }

    /// Cloudflare reports a missing `workers.dev` subdomain as an error: the
    /// user must still be told what to do about it.
    #[test]
    fn a_missing_subdomain_says_what_to_do() {
        let ask = |status, text| {
            Cloudflare::subdomain_of(Cloudflare::parse(SUBDOMAIN_STEP, status, text))
        };
        for (status, text) in [
            (
                404,
                r#"{"success":false,"errors":[{"code":10007,"message":"haven't registered workers.dev"}],"result":null}"#,
            ),
            (
                200,
                r#"{"success":true,"errors":[],"result":{"subdomain":null}}"#,
            ),
        ] {
            assert_eq!(ask(status, text).unwrap_err().to_string(), NO_SUBDOMAIN);
        }
        assert_eq!(
            ask(
                200,
                r#"{"success":true,"result":{"subdomain":"example-name"}}"#
            )
            .unwrap(),
            "example-name"
        );
        let refused = ask(
            403,
            r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(refused.contains("Authentication error"), "{refused}");
        assert!(refused.contains("Workers Scripts: Edit"), "{refused}");
    }

    /// Plain HTTP is only for this computer. An address that merely *starts*
    /// like one, with the real host after an `@`, must be refused, or the
    /// device token would travel unencrypted to another computer.
    #[test]
    fn only_this_computer_may_be_reached_without_tls() {
        for good in [
            "https://vault.example.com",
            "https://vault.example.com:8443/base",
            "https://[::1]:8443",
            "http://127.0.0.1:8787",
            "http://localhost:8787/x",
        ] {
            assert!(is_server_address(good), "{good}");
        }
        for bad in [
            "http://localhost:80@evil.example",
            "http://127.0.0.1:@evil.example",
            "http://127.0.0.1:x@evil.example/",
            "http://localhost:8787.evil.example",
            "http://localhost:",
            "http://127.0.0.1:port",
            "http://evil.example",
            "https://user@evil.example",
            "https://",
            "https:///path",
            "ftp://localhost:1",
            "https://a b",
            "https://a#b",
            "https://a\\b",
        ] {
            assert!(!is_server_address(bad), "{bad}");
        }
        let link = format!(
            "http://localhost:1@evil.example/join#v1.{}.{}",
            "a".repeat(32),
            "b".repeat(43)
        );
        assert!(JoinLink::parse(&link).is_err());
    }

    use super::*;

    #[test]
    fn links_round_trip_and_refuse_junk() {
        let l = JoinLink {
            server: "https://vault-sync.example-name.workers.dev".into(),
            mailbox: "0123456789abcdef0123456789abcdef".into(),
            ticket: Secret::new("T".repeat(43)),
            fingerprint: None,
            shared: false,
        };
        let text = l.to_link();
        assert!(text.starts_with("https://vault-sync.example-name.workers.dev/join#v1."));
        assert!(JoinLink::parse(&text).unwrap() == l);
        assert!(JoinLink::parse(&format!("  {}\n", *text)).unwrap() == l);
        let own = JoinLink {
            server: "https://192.168.1.20:8443".into(),
            fingerprint: Some("F".repeat(43)),
            ..l.clone()
        };
        assert!(JoinLink::parse(&own.to_link()).unwrap() == own);
        let invite = JoinLink {
            shared: true,
            ..own.clone()
        };
        assert!(invite.to_link().contains("/join#s1."));
        assert!(JoinLink::parse(&invite.to_link()).unwrap() == invite);
        for bad in [
            "http://x.example.com/join#v1.0123456789abcdef0123456789abcdef.TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT",
            "https://x.example.com/join#v2.0123456789abcdef0123456789abcdef.TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT",
            "https://x.example.com/join#v1.XYZ.TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT",
            "https://x.example.com/join#v1.0123456789abcdef0123456789abcdef.short",
            "https://x.example.com/join#v1.0123456789abcdef0123456789abcdef.TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT.extra",
            "https://x.example.com/join#v1.0123456789abcdef0123456789abcdef.TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT.FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF.more",
            "not a link",
        ] {
            assert!(JoinLink::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn own_certificate_authorities_are_pinned_by_fingerprint() {
        // A throwaway authority (openssl req -x509), with the fingerprint
        // the Docker server's `show` prints for it.
        let pem = include_str!("testdata/example-ca.pem");
        let ca = OwnCa::from_pem(&format!("some text before\n{pem}")).unwrap();
        assert_eq!(
            ca.fingerprint(),
            "tbCvXr6N001Lm6NUgBwIgyL5MjAWEOiHLXJ0gQT5dRQ"
        );
        assert!(is_fingerprint(&ca.fingerprint()));
        assert_eq!(
            OwnCa::from_pem(ca.pem()).unwrap().fingerprint(),
            ca.fingerprint()
        );
        assert!(ca.rustls().is_ok());
        assert!(OwnCa::from_pem("not a certificate").is_err());
        assert!(Server::with_ca("https://192.168.1.20:8443", Some(pem)).is_ok());
        assert!(Server::with_ca("https://192.168.1.20:8443", Some("junk")).is_err());
    }

    #[test]
    fn tokens_and_ids_have_the_server_shapes() {
        let t = random_token().unwrap();
        assert!(is_token(&t) && t.len() == 43);
        assert!(is_hex(&random_mailbox().unwrap(), 32));
        assert_ne!(*random_token().unwrap(), *t);
    }

    #[test]
    fn the_embedded_server_declares_its_revision() {
        assert!(worker_revision() >= 1);
        assert!(WORKER_JS.contains("export class Mailbox"));
    }

    #[test]
    fn device_names_are_safe_headers() {
        assert_eq!(header_name("Alex's laptop"), "Alex's laptop");
        assert_eq!(header_name("\u{1F600}\n"), "device");
        assert_eq!(header_name(&"a".repeat(100)).len(), 64);
    }

    #[test]
    fn a_redirect_is_not_followed() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_url = format!("http://{}/x", target.local_addr().unwrap());
        target.set_nonblocking(true).unwrap();
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", first.local_addr().unwrap());
        let served = Arc::new(AtomicUsize::new(0));
        let n = served.clone();
        let t = std::thread::spawn(move || {
            let (mut s, _) = first.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            n.fetch_add(1, Ordering::SeqCst);
            let _ = write!(
                s,
                "HTTP/1.1 302 Found\r\nlocation: {target_url}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
        });
        let r = agent(None)
            .unwrap()
            .get(&format!("{base}/v1/m/x"))
            .header("authorization", "Bearer secret")
            .call()
            .unwrap();
        t.join().unwrap();
        assert_eq!(r.status(), 302);
        assert_eq!(served.load(Ordering::SeqCst), 1);
        // Nothing connected to the redirect's target.
        assert!(target.accept().is_err());
    }
}
