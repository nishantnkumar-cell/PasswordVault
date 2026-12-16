//! What `vault cloud` and the desktop app's Cloud sync page do, in one place.
//!
//! Each step talks to the sync server (or Cloudflare) here and to `vaultd`
//! through `call`, which sends one request and returns its answer: the CLI
//! passes its connection, the desktop app its worker thread's.

use std::time::{Duration, Instant};

use vault_core::OsRandom;
use vault_core::send::{self, Content, Passphrase};
use vault_ipc::{
    CloudDevice, CloudInfo, CloudSettings, Request, Response, Secret, SentField, SentSend,
    StatusInfo,
};

use crate::{
    Cloudflare, DEFAULT_WORKER, DeviceInfo, Fetched, JoinLink, Mailbox, OwnCa, Result, SendInfo,
    Server, err,
};

/// Sends one request to `vaultd`.
pub type Call<'a> = dyn FnMut(Request) -> Result<Response> + 'a;

fn ask(call: &mut Call<'_>, r: Request) -> Result<Response> {
    match call(r)? {
        Response::Error(m) => Err(err(m)),
        other => Ok(other),
    }
}

/// The vault's cloud settings and this device's access.
pub fn info(call: &mut Call<'_>) -> Result<CloudInfo> {
    match ask(call, Request::CloudGet)? {
        Response::Cloud(i) => Ok(i),
        _ => Err(err("unexpected answer from vaultd")),
    }
}

fn status(call: &mut Call<'_>) -> Result<StatusInfo> {
    match ask(call, Request::Status)? {
        Response::Status(s) => Ok(s),
        _ => Err(err("unexpected answer from vaultd")),
    }
}

fn need_unlocked(call: &mut Call<'_>) -> Result<()> {
    if status(call)?.unlocked {
        Ok(())
    } else {
        Err(err("the vault is locked; unlock it first"))
    }
}

/// This device's access, or why there is none.
pub fn device(i: &CloudInfo) -> Result<&CloudDevice> {
    i.device.as_ref().ok_or_else(|| {
        err("cloud sync is not set up on this device: set it up, or join with a link from another device")
    })
}

/// The vault's settings, or why there are none.
pub fn settings(i: &CloudInfo) -> Result<&CloudSettings> {
    i.settings.as_ref().ok_or_else(|| {
        err("the vault has no cloud sync settings (is it unlocked? was cloud sync set up?)")
    })
}

/// This computer's name, for the device list.
pub fn host_name() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "computer".into())
}

/// Where the sync server runs.
pub enum Host {
    /// Upload the server to the user's Cloudflare account.
    Cloudflare {
        account: String,
        token: Secret,
        /// The Worker's name; [`DEFAULT_WORKER`] if empty.
        worker: String,
        /// Keep the API token in the vault for later updates.
        keep_token: bool,
    },
    /// A server the user runs: in Docker on their own computer, or deployed
    /// by hand with `wrangler`.
    Own {
        server: String,
        /// The server's own certificate authority's fingerprint, as the
        /// Docker server's `show` prints it; `None` for a public certificate.
        fingerprint: Option<String>,
        admin_key: Secret,
    },
}

/// Sets cloud sync up for this vault: the server (uploaded to Cloudflare, or
/// the user's own), a new mailbox, this device, and the settings in the
/// vault. `progress` hears each step. Returns the server's address.
pub fn setup(
    call: &mut Call<'_>,
    host: Host,
    name: &str,
    progress: &dyn Fn(&str),
) -> Result<String> {
    need_unlocked(call)?;
    if info(call)?.settings.is_some() {
        return Err(err(
            "cloud sync is already set up for this vault; join other devices with a link instead",
        ));
    }
    let (url, account, worker, admin_key, token, ca) = match host {
        Host::Own {
            server,
            fingerprint,
            admin_key,
        } => {
            let url = server.trim().trim_end_matches('/').to_owned();
            let ca = match fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|f| !f.is_empty())
            {
                Some(f) => {
                    progress("Checking the server's certificate...");
                    Some(OwnCa::fetch(&url, f)?)
                }
                None => None,
            };
            let key = admin_key.trim().to_owned();
            if key.is_empty() {
                return Err(err("enter the server's admin key"));
            }
            (
                url,
                String::new(),
                String::new(),
                Secret::new(key),
                None,
                ca,
            )
        }
        Host::Cloudflare {
            account,
            token,
            worker,
            keep_token,
        } => {
            let worker = if worker.trim().is_empty() {
                DEFAULT_WORKER.to_owned()
            } else {
                worker.trim().to_owned()
            };
            let cf = Cloudflare::new(&account, &token)?;
            progress("Checking your Cloudflare account...");
            let sub = cf.subdomain()?;
            let admin_key = crate::random_token()?;
            progress(&format!(
                "Uploading the sync server as the Worker \"{worker}\"..."
            ));
            cf.deploy(&worker, &admin_key)?;
            let url = crate::worker_url(&worker, &sub);
            let kept = keep_token.then(|| Secret::new(token.trim().to_owned()));
            (
                url,
                account.trim().to_owned(),
                worker,
                admin_key,
                kept,
                None,
            )
        }
    };
    let ca_pem = ca.as_ref().map(|c| c.pem().to_owned());
    let server = Server::with_ca(&url, ca_pem.as_deref())?;
    // A Worker just uploaded can take a minute to answer on its new address;
    // a server the user runs should answer at once.
    let patience = if account.is_empty() {
        Duration::ZERO
    } else {
        progress(&format!(
            "Waiting for {url} to answer (a new address can take a minute)..."
        ));
        Duration::from_secs(120)
    };
    let start = Instant::now();
    loop {
        match server.info(&admin_key) {
            Ok(_) => break,
            Err(e) if start.elapsed() >= patience => {
                return Err(err(format!(
                    "the server did not come up: {e}. Try again in a few minutes"
                )));
            }
            Err(_) => std::thread::sleep(Duration::from_secs(3)),
        }
    }
    let mailbox = crate::random_mailbox()?;
    let device_token = crate::random_token()?;
    let device_id = server.create(&mailbox, &admin_key, &device_token, name)?;
    ask(
        call,
        Request::CloudSet {
            settings: Some(CloudSettings {
                server: url.clone(),
                mailbox: mailbox.clone(),
                account_id: account,
                worker,
                admin_key,
                api_token: token,
                ca_cert: ca_pem.clone(),
            }),
        },
    )?;
    ask(
        call,
        Request::CloudAttach {
            device: Some(CloudDevice {
                server: url.clone(),
                mailbox,
                device: device_id,
                token: device_token,
                ca_cert: ca_pem,
            }),
            file: None,
        },
    )?;
    Ok(url)
}

/// A one-time join link for another device, and the minutes it is valid.
pub fn link(i: &CloudInfo) -> Result<(Secret, u64)> {
    let d = device(i)?;
    let t = Mailbox::from_device(d)?.ticket()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let link = JoinLink {
        server: d.server.clone(),
        mailbox: d.mailbox.clone(),
        ticket: t.ticket,
        fingerprint: d
            .ca_cert
            .as_deref()
            .and_then(|p| OwnCa::from_pem(p).ok())
            .map(|c| c.fingerprint()),
        shared: false,
    };
    Ok((link.to_link(), t.expires.saturating_sub(now).div_ceil(60)))
}

/// Joins this device with a link from another one, and hands the
/// downloaded vault file to `vaultd`. Returns `vaultd`'s status after.
pub fn join(call: &mut Call<'_>, link: &str, name: &str) -> Result<(String, StatusInfo)> {
    let link = JoinLink::parse(link)?;
    if link.shared {
        return Err(err(
            "this is an invite to a shared collection: use it on the Sharing page, or with `vault share join`",
        ));
    }
    let ca_pem = match &link.fingerprint {
        Some(f) => Some(OwnCa::fetch(&link.server, f)?.pem().to_owned()),
        None => None,
    };
    let server = Server::with_ca(&link.server, ca_pem.as_deref())?;
    let token = crate::random_token()?;
    let device_id = server.join(&link, &token, name)?;
    let m = Mailbox::new(&link.server, &link.mailbox, &token, ca_pem.as_deref())?;
    let file = match m.get(None)? {
        Fetched::File(_, bytes) => Some(bytes),
        Fetched::Empty(_) | Fetched::Unchanged => None,
    };
    match ask(
        call,
        Request::CloudAttach {
            device: Some(CloudDevice {
                server: link.server.clone(),
                mailbox: link.mailbox.clone(),
                device: device_id,
                token,
                ca_cert: ca_pem,
            }),
            file,
        },
    )? {
        Response::Status(s) => Ok((link.server, s)),
        _ => Err(err("unexpected answer from vaultd")),
    }
}

/// Every device that joined.
pub fn devices(i: &CloudInfo) -> Result<Vec<DeviceInfo>> {
    Mailbox::from_device(device(i)?)?.devices()
}

/// Cuts another device off.
pub fn remove(i: &CloudInfo, id: &str) -> Result<()> {
    let d = device(i)?;
    if d.device == id {
        return Err(err("that is this device; turn cloud sync off here instead"));
    }
    Mailbox::from_device(d)?.remove_device(id)
}

/// Uploads this program's copy of the server to Cloudflare, with the
/// kept API token or `token`.
pub fn update(call: &mut Call<'_>, token: Option<Secret>) -> Result<String> {
    need_unlocked(call)?;
    let i = info(call)?;
    let s = settings(&i)?;
    if s.account_id.is_empty() {
        return Err(err(
            "this server was set up by hand: for Docker, `git pull` and `docker compose up -d --build` in server/sync; otherwise `npx wrangler deploy` there",
        ));
    }
    let token = token
        .or_else(|| s.api_token.clone())
        .ok_or_else(|| err("a Cloudflare API token is needed (Workers Scripts: Edit)"))?;
    Cloudflare::new(&s.account_id, &token)?.deploy(&s.worker, &s.admin_key)?;
    Ok(s.server.clone())
}

/// Stops keeping the Cloudflare API token in the vault.
pub fn forget_token(call: &mut Call<'_>) -> Result<()> {
    need_unlocked(call)?;
    let mut s = settings(&info(call)?)?.clone();
    s.api_token = None;
    ask(call, Request::CloudSet { settings: Some(s) })?;
    Ok(())
}

/// Turns cloud sync off on this device; with `everywhere`, also deletes the
/// mailbox from the server and the settings from the vault.
pub fn off(call: &mut Call<'_>, everywhere: bool) -> Result<()> {
    let i = info(call)?;
    if everywhere {
        need_unlocked(call)?;
        let i = info(call)?;
        settings(&i)?;
        if let Some(d) = &i.device {
            Mailbox::from_device(d)?.delete()?;
        }
        ask(call, Request::CloudSet { settings: None })?;
    } else {
        let d = device(&i)?;
        // Best effort: a device that was already removed cannot remove itself.
        if let Ok(m) = Mailbox::from_device(d) {
            let _ = m.remove_device(&d.device);
        }
    }
    ask(
        call,
        Request::CloudAttach {
            device: None,
            file: None,
        },
    )?;
    Ok(())
}

/// One line on how the `vault-sync` helper on this computer is doing, and
/// whether that is a problem.
pub fn helper_line(i: &CloudInfo) -> (String, bool) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let ago = |t: u64| {
        let s = now.saturating_sub(t);
        match s {
            0..60 => "just now".to_owned(),
            60..7200 => format!("{} minutes ago", s / 60),
            _ => format!("{} hours ago", s / 3600),
        }
    };
    match &i.helper {
        Some(h) if now.saturating_sub(h.written) <= 180 => match &h.error {
            Some(e) => (format!("running, but: {e}"), true),
            None if h.watching => (
                "running; connected to the server and listening for changes".into(),
                false,
            ),
            None if h.reached == 0 => ("running, has not reached the server yet".into(), false),
            None => (
                format!(
                    "running; server reached {} (checks every 30 seconds)",
                    ago(h.reached)
                ),
                false,
            ),
        },
        Some(h) => (
            format!(
                "not running (last seen {}); start vault-sync",
                ago(h.written)
            ),
            true,
        ),
        None => (
            "not started on this computer yet; start vault-sync".into(),
            true,
        ),
    }
}

/// A secure send to make (docs/design/secure-send.md 1).
pub struct NewSend<'a> {
    pub content: Content<'a>,
    pub passphrase: Passphrase,
    /// 1 to 10.
    pub views: u32,
    /// From now: one hour to seven days.
    pub seconds: u64,
    /// The sender's note, such as who it is for.
    pub note: String,
    /// The item it is made from, if any.
    pub what: Option<SentField>,
}

/// What to show once after [`send_new`]; none of it is kept.
pub struct MadeSend {
    pub link: Secret,
    pub passphrase: Option<Secret>,
    /// The send works, but the vault could not note it down.
    pub warning: Option<String>,
}

/// Seals a send, uploads it, then notes it in the vault (section 4.1).
pub fn send_new(call: &mut Call<'_>, new: NewSend<'_>) -> Result<MadeSend> {
    let i = info(call)?;
    let mailbox = Mailbox::from_device(device(&i)?)?;
    let created = send::create(&mut OsRandom, mailbox.server(), new.content, new.passphrase)
        .map_err(|e| err(format!("could not seal the send: {e}")))?;
    let now = unix_now();
    let expires = now + new.seconds;
    let send_id = data_encoding::BASE64URL_NOPAD.encode(&created.link.send_id);
    if let Err(e) = mailbox.create_send(&created, new.views, expires) {
        // The server may have stored it and only the answer got lost; nobody
        // has the link, so it must not stay there (section 8).
        let _ = mailbox.delete_send(&send_id);
        return Err(e);
    }
    let record = SentSend {
        send_id,
        created: now,
        expires,
        views: new.views,
        note: new.note,
        what: new.what,
    };
    let warning = ask(
        call,
        Request::SendsUpdate {
            add: vec![record],
            remove: Vec::new(),
        },
    )
    .err()
    .map(|e| format!("The send was made, but the vault could not note it: {e}"));
    Ok(MadeSend {
        link: created.link.to_url(),
        passphrase: created.passphrase,
        warning,
    })
}

/// One send: what the vault noted, what the server says, or both.
#[derive(Clone, Debug)]
pub struct Sent {
    pub id: String,
    /// `None` for a send the vault has no note of.
    pub record: Option<SentSend>,
    /// `None` when the server could not be asked.
    pub server: Option<SendInfo>,
}

/// The sends, oldest first.
#[derive(Clone, Debug, Default)]
pub struct SentList {
    pub entries: Vec<Sent>,
    /// Why the server could not be asked; the entries are then the vault's.
    pub error: Option<String>,
}

fn records(call: &mut Call<'_>) -> Result<Vec<SentSend>> {
    match ask(call, Request::Sends)? {
        Response::Sends(list) => Ok(list),
        _ => Err(err("unexpected answer from vaultd")),
    }
}

/// The vault's notes of sends, refreshed from the server (section 8). Notes
/// of sends the server no longer has are dropped.
pub fn sent(call: &mut Call<'_>) -> Result<SentList> {
    let i = info(call)?;
    // Read before asking the server, so a send made meanwhile is not
    // mistaken for a deleted one. A locked vault has no notes to show.
    let noted = records(call);
    let listed = device(&i).and_then(|d| Mailbox::from_device(d)?.sends());
    let now = unix_now();
    let mut noted = match (noted, &listed) {
        (Ok(n), _) => n,
        // Nothing to show at all: say why the server could not be asked.
        (Err(_), Err(e)) => return Err(err(e.0.clone())),
        (Err(_), Ok(_)) => Vec::new(),
    };
    noted.retain(|r| r.expires > now);
    let mut out = SentList::default();
    match listed {
        Ok(listed) => {
            let gone: Vec<String> = noted
                .iter()
                .filter(|r| !listed.iter().any(|s| s.id == r.send_id))
                .map(|r| r.send_id.clone())
                .collect();
            for s in listed {
                out.entries.push(Sent {
                    id: s.id.clone(),
                    record: noted.iter().find(|r| r.send_id == s.id).cloned(),
                    server: Some(s),
                });
            }
            if !gone.is_empty() {
                // Only tidying: the next listing tries again.
                let _ = ask(
                    call,
                    Request::SendsUpdate {
                        add: Vec::new(),
                        remove: gone,
                    },
                );
            }
        }
        Err(e) => {
            out.error = Some(e.0);
            out.entries = noted
                .into_iter()
                .map(|r| Sent {
                    id: r.send_id.clone(),
                    record: Some(r),
                    server: None,
                })
                .collect();
        }
    }
    out.entries.sort_by_key(|s| {
        s.server
            .as_ref()
            .map(|i| i.created)
            .or(s.record.as_ref().map(|r| r.created))
    });
    Ok(out)
}

/// Deletes a send now, on the server and then from the vault's notes.
pub fn send_delete(call: &mut Call<'_>, id: &str) -> Result<()> {
    let i = info(call)?;
    Mailbox::from_device(device(&i)?)?.delete_send(id)?;
    // A locked vault keeps the note until the next listing drops it.
    let _ = ask(
        call,
        Request::SendsUpdate {
            add: Vec::new(),
            remove: vec![id.to_owned()],
        },
    );
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_without_a_server_says_why() {
        // vaultd with no notes of sends and no cloud sync.
        let mut daemon = |r: Request| {
            Ok(match r {
                Request::CloudGet => Response::Cloud(CloudInfo {
                    settings: None,
                    device: None,
                    helper: None,
                }),
                Request::Sends => Response::Sends(Vec::new()),
                _ => Response::Ok,
            })
        };
        let list = sent(&mut daemon).unwrap();
        assert!(list.entries.is_empty());
        assert!(list.error.unwrap().contains("not set up"));
    }
}
