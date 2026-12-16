//! The socket server: one thread per connection, at most
//! [`MAX_CONNECTIONS`] at once, every connection checked against the peer's
//! user on the accepting thread before a thread is started for it. A Unix
//! socket (peer UID) or, on Windows, a named pipe (peer token's user SID).

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vault_ipc::{
    ClientScope, ClientToken, Envelope, ItemId, Request, Response, UnlockMethod, UserVerification,
    read_frame, write_frame,
};

use crate::approve::{
    self, CardPrompt, Field, LoginPrompt, PairPrompt, PasskeyAnswer, PasskeyAsk, PasskeyPrompt,
    Prompt,
};

use crate::daemon::{Daemon, SaveLogin};

pub type Shared = Arc<Mutex<Daemon>>;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

fn refuse(s: &mut impl Write) {
    let _ = write_frame(
        s,
        &Response::Error("this vault belongs to another user".into()),
    );
}

/// Ask the user, without holding the daemon lock while the window is open.
fn pair_by_prompt(
    daemon: &Shared,
    client_name: &str,
    scope: ClientScope,
    pid: Option<u32>,
) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    let approver = match lock().begin_prompt() {
        Ok(a) => a,
        Err(m) => return Response::Error(m),
    };
    let prompt = PairPrompt {
        client_name: approve::clean_name(client_name),
        scope,
        program: pid.and_then(approve::program_of),
    };
    let answer = approver.approve(&Prompt::Pair(prompt.clone()));
    lock().end_prompt(&prompt, answer)
}

/// Confirm with the user before a card leaves the daemon, again without
/// holding the daemon lock while the window is open.
fn card_by_prompt(
    daemon: &Shared,
    token: Option<&ClientToken>,
    id: ItemId,
    origin: String,
    pid: Option<u32>,
) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    let (approver, client_name, item) = match lock().begin_card_fill(token, &id, &origin) {
        Ok(x) => x,
        Err(m) => return Response::Error(m),
    };
    let card = item.card.as_ref().map(|c| c.describe()).unwrap_or_default();
    let prompt = Prompt::FillCard(CardPrompt {
        client_name: approve::clean_name(&client_name),
        card: approve::clean_name(&format!("{} ({card})", item.title)),
        // Never shortened: the end of a host name is the part that matters.
        origin: origin.chars().filter(|c| !c.is_control()).collect(),
        program: pid.and_then(approve::program_of),
    });
    let answer = approver.approve(&prompt);
    lock().end_card_fill(id, item, answer)
}

/// Fill a login saved for another website once the user allows it.
fn login_elsewhere_by_prompt(
    daemon: &Shared,
    token: Option<&ClientToken>,
    id: ItemId,
    origin: String,
    pid: Option<u32>,
) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    let begun = lock().begin_login_elsewhere(token, &id, &origin);
    let (approver, client_name, item) = match begun {
        Ok(x) => x,
        Err(m) => return Response::Error(m),
    };
    let describe = if item.username.is_empty() {
        format!("\u{201c}{}\u{201d}", item.title)
    } else {
        format!("\u{201c}{}\u{201d} ({})", item.title, item.username)
    };
    let prompt = Prompt::Login(LoginPrompt {
        client_name: approve::clean_name(&client_name),
        update: false,
        item: approve::clean_name(&describe),
        origin: origin.chars().filter(|c| !c.is_control()).collect(),
        like: None,
        program: pid.and_then(approve::program_of),
    });
    let answer = approver.approve(&prompt);
    lock().end_login_elsewhere(id, item, answer)
}

/// Save a login from a page; a changed password only once the user allows it.
fn save_login_by_prompt(
    daemon: &Shared,
    token: Option<&ClientToken>,
    (origin, title, username, secret): (String, String, String, vault_ipc::Secret),
    pid: Option<u32>,
) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    let begun = lock().begin_save_login(token, &origin, &title, &username, secret);
    match begun {
        Err(m) => Response::Error(m),
        Ok(SaveLogin::Done(r)) => r,
        Ok(SaveLogin::Ask {
            approver,
            client,
            id,
            item,
            describe,
            like,
        }) => {
            let prompt = Prompt::Login(LoginPrompt {
                client_name: approve::clean_name(&client),
                update: id.is_some(),
                item: approve::clean_name(&describe),
                origin: origin.chars().filter(|c| !c.is_control()).collect(),
                like: like.map(|l| approve::clean_name(&l)),
                program: pid.and_then(approve::program_of),
            });
            let answer = approver.approve(&prompt);
            lock().end_save_login(id, item, answer)
        }
    }
}

/// Make or use a passkey once the user allows it, without holding the daemon
/// lock while the window, or a presence check after it, is open.
fn passkey_by_prompt(
    daemon: &Shared,
    token: Option<&ClientToken>,
    request: Request,
    pid: Option<u32>,
) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    // Secret Vault answers first, even while locked: unlock here rather
    // than leave the page to the browser's own passkey prompt.
    let unlocked_now = match unlock_for_passkey(daemon, token, &request, pid) {
        Ok(Ok(now)) => now,
        Ok(Err(refusal)) => return Response::PasskeyRefused(refusal),
        Err(m) => return Response::Error(m),
    };
    // Bound first: the window must open with the lock released.
    let begun = lock().begin_passkey(token, &request);
    let pending = match begun {
        Ok(Ok(p)) => p,
        Ok(Err(refusal)) => return Response::PasskeyRefused(refusal),
        Err(m) => return Response::Error(m),
    };
    // Just unlocked in a window or with Touch ID or Windows Hello: that
    // proved who the user is, so the next window does not ask again.
    let wanted = !unlocked_now
        && pending.verification != UserVerification::Discouraged
        && pending.ask() != PasskeyAsk::AlreadySaved;
    // The operating system's check (Touch ID, Windows Hello, polkit) where it
    // works; otherwise the window asks for the master password.
    let presence = pending
        .presence
        .clone()
        .filter(|p| wanted && p.check_available_for(pid).is_ok());
    let field = match (wanted && presence.is_none(), pending.verification) {
        (false, _) => Field::Hidden,
        (true, UserVerification::Required) => Field::Required,
        (true, _) => Field::Optional,
    };
    let prompt = PasskeyPrompt {
        ask: pending.ask(),
        website: pending.website.clone(),
        // Never shortened: the end of a host name is the part that matters.
        origin: pending.origin.chars().filter(|c| !c.is_control()).collect(),
        accounts: pending
            .accounts
            .iter()
            .map(|a| approve::clean_name(a))
            .collect(),
        field,
        program: pid.and_then(approve::program_of),
    };
    let answer = match &pending.approver {
        Some(a) => a.passkey(&prompt),
        None => Err("no approval window".into()),
    };
    let mut present = unlocked_now;
    if matches!(answer, Ok(PasskeyAnswer::Allow { .. }))
        && let Some(p) = presence
    {
        present = p
            .verify_for("Confirm it's you to use a passkey", pid)
            .is_ok();
    }
    lock().end_passkey(pending, answer, present)
}

/// Unlock a locked vault for a passkey request: with Windows Hello or Touch
/// ID while quick unlock is open, otherwise in the passkey window with the
/// master password. `Ok(Ok(true))`: it was unlocked just now; `Ok(Ok(false))`:
/// it was open already.
fn unlock_for_passkey(
    daemon: &Shared,
    token: Option<&ClientToken>,
    request: &Request,
    pid: Option<u32>,
) -> Result<Result<bool, vault_ipc::PasskeyRefusal>, String> {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    let (origin, rp_id) = match request {
        Request::PasskeyCreate { origin, rp_id, .. }
        | Request::PasskeyGet { origin, rp_id, .. } => (origin.clone(), rp_id.clone()),
        _ => return Err("not a passkey request".into()),
    };
    let begun = lock().begin_passkey_unlock(token)?;
    let Some(approver) = begun else {
        return Ok(Ok(false));
    };
    // Quick unlock first, where it is open: no typing needed.
    let quick = lock().begin_quick_unlock(token);
    if let Ok(Some(hello)) = quick {
        let verdict = hello.verify_for("Unlock Secret Vault to use a passkey", pid);
        if matches!(lock().end_quick_unlock(verdict), Response::Ok) {
            lock().release_passkey_unlock();
            return Ok(Ok(true));
        }
    }
    let website = rp_id.unwrap_or_else(|| {
        origin
            .split_once("://")
            .map_or(origin.as_str(), |(_, h)| h)
            .to_owned()
    });
    let prompt = PasskeyPrompt {
        ask: PasskeyAsk::Unlock,
        website: approve::clean_name(&website),
        origin: origin.chars().filter(|c| !c.is_control()).collect(),
        accounts: Vec::new(),
        field: Field::Required,
        program: pid.and_then(approve::program_of),
    };
    let answer = approver.passkey(&prompt);
    match lock().end_passkey_unlock(token, answer)? {
        Some(refusal) => Ok(Err(refusal)),
        None => Ok(Ok(true)),
    }
}

/// Release `resp` only if the user allows this key use. Asks without
/// holding the daemon lock while the window is open.
fn confirm_use(
    daemon: &Shared,
    key: String,
    purpose: String,
    pid: Option<u32>,
    resp: Response,
) -> Response {
    let approver = daemon.lock().unwrap_or_else(|p| p.into_inner()).approver();
    let Some(approver) = approver else {
        return Response::Error(
            "this key asks before each use, but vaultd cannot show the approval window".into(),
        );
    };
    let prompt = approve::UsePrompt {
        key: approve::clean_name(&key),
        purpose,
        program: pid.and_then(approve::program_of),
    };
    match approver.confirm_use(&prompt) {
        Ok(true) => resp,
        Ok(false) => Response::Error(
            "declined in the approval window, or not answered within a minute".into(),
        ),
        Err(m) => Response::Error(format!("could not show the approval window: {m}")),
    }
}

/// Quick unlock with Windows Hello or Touch ID, without holding the daemon
/// lock while the prompt is open: an unanswered prompt must not stall
/// every other client.
fn quick_unlock_by_prompt(
    daemon: &Shared,
    token: Option<&ClientToken>,
    pid: Option<u32>,
) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    let hello = match lock().begin_quick_unlock(token) {
        Ok(Some(h)) => h,
        Ok(None) => return Response::Ok,
        Err(m) => return Response::Error(m),
    };
    let verdict = hello.verify_for("Unlock Secret Vault", pid);
    lock().end_quick_unlock(verdict)
}

/// Turn quick unlock on (asking Windows Hello, Touch ID or polkit first) or
/// off, without holding the daemon lock while the prompt is open.
fn set_quick_unlock_by_prompt(
    daemon: &Shared,
    token: Option<&ClientToken>,
    hours: u32,
    pid: Option<u32>,
) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    // Bound first: a guard in the `match` scrutinee would be held while the
    // prompt is open.
    let begun = lock().begin_set_quick_unlock(token, hours);
    let verdict = match begun {
        Ok(None) => Ok(()),
        Ok(Some(hello)) => hello
            .check_available_for(pid)
            .and_then(|()| hello.verify_for(crate::daemon::QUICK_ON_MESSAGE, pid)),
        Err(m) => return Response::Error(m),
    };
    lock().end_set_quick_unlock(token, hours, verdict)
}

/// `Request::Health`: decrypt the logins under the daemon lock, then do the
/// slow analysis without it so other requests are not held up.
fn health_unlocked(daemon: &Shared, token: Option<&ClientToken>) -> Response {
    if let Err(m) = daemon
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .full_client(token)
    {
        return Response::Error(m);
    }
    crate::healthjob::run_on_worker(daemon)
}

/// Copy passwords from the running Secret Service (Linux) without holding
/// the daemon lock: GNOME Keyring may ask for its password first.
fn import_app_passwords(daemon: &Shared, token: Option<&ClientToken>) -> Response {
    if let Err(m) = daemon
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .full_client(token)
    {
        return Response::Error(m);
    }
    #[cfg(all(feature = "secret-service", target_os = "linux"))]
    return match crate::secret_service::import_from_session(daemon) {
        Ok((imported, already, skipped)) => Response::AppPasswordsImported {
            imported,
            already,
            skipped,
        },
        Err(m) => Response::Error(m),
    };
    #[cfg(not(all(feature = "secret-service", target_os = "linux")))]
    Response::Error("app passwords come from the Secret Service, which is on Linux only".into())
}

/// Serve one client. `pid` is the peer process, for the pairing prompt.
pub fn connection(mut s: impl Read + Write, daemon: &Shared, pid: Option<u32>) -> io::Result<()> {
    loop {
        let env: Envelope = match read_frame(&mut s) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => {
                let _ = write_frame(&mut s, &Response::Error(format!("bad request: {e}")));
                return Err(e);
            }
        };
        let resp = match env.request {
            Request::Pair {
                client_name,
                scope,
                method: None,
            } => pair_by_prompt(daemon, &client_name, scope, pid),
            Request::CardForFill { id, origin } => {
                card_by_prompt(daemon, env.token.as_ref(), id, origin, pid)
            }
            Request::Health => health_unlocked(daemon, env.token.as_ref()),
            Request::ImportAppPasswords => import_app_passwords(daemon, env.token.as_ref()),
            Request::GetForFillElsewhere { id, origin } => {
                login_elsewhere_by_prompt(daemon, env.token.as_ref(), id, origin, pid)
            }
            Request::SaveLogin {
                origin,
                title,
                username,
                password,
            } => save_login_by_prompt(
                daemon,
                env.token.as_ref(),
                (origin, title, username, password),
                pid,
            ),
            request @ (Request::PasskeyCreate { .. } | Request::PasskeyGet { .. }) => {
                passkey_by_prompt(daemon, env.token.as_ref(), request, pid)
            }
            Request::Unlock {
                method: UnlockMethod::Hello,
            } => quick_unlock_by_prompt(daemon, env.token.as_ref(), pid),
            Request::SetQuickUnlock { hours } => {
                set_quick_unlock_by_prompt(daemon, env.token.as_ref(), hours, pid)
            }
            request => {
                let (resp, pending) = {
                    let mut d = daemon.lock().unwrap_or_else(|p| p.into_inner());
                    let r = d.handle(Envelope {
                        token: env.token,
                        request,
                    });
                    (r, d.take_pending_use())
                };
                match pending {
                    None => resp,
                    Some((key, purpose)) => confirm_use(daemon, key, purpose, pid, resp),
                }
            }
        };
        write_frame(&mut s, &resp)?;
    }
}

/// Most connections from the owner served at once on one socket. Past it a
/// new connection is closed at once, so another program cannot exhaust
/// threads and memory by opening connections.
pub const MAX_CONNECTIONS: usize = 64;
/// Most connections from other users answered at once (with
/// "this vault belongs to another user"); past it they are closed unanswered.
pub const MAX_REFUSALS: usize = 4;
/// An owner's connection closes after this long without a request.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// A response the client does not read within this long ends the connection.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a refused connection is given to read its answer.
const REFUSE_TIMEOUT: Duration = Duration::from_secs(10);

/// A pool of at most `max` connection slots, shared by the accepting thread
/// and the connection threads.
#[derive(Clone)]
pub struct Slots {
    used: Arc<AtomicUsize>,
    max: usize,
}

/// One taken slot, given back when dropped (when its connection ends).
pub struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Slots {
    pub fn new(max: usize) -> Slots {
        Slots {
            used: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// A slot, if one is free.
    pub fn take(&self) -> Option<Slot> {
        let mut n = self.used.load(Ordering::Acquire);
        loop {
            if n >= self.max {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(Slot(self.used.clone())),
                Err(now) => n = now,
            }
        }
    }

    /// Slots in use now.
    pub fn in_use(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// What the accepting thread does with a new connection.
pub enum Admit {
    /// The owner: serve it on its own thread, holding the slot.
    Serve(Slot),
    /// Another user: answer with a refusal on its own thread.
    Refuse(Slot),
    /// Close it at once: the peer is unknown, or every slot is taken.
    Close,
}

/// Decide about a connection from `peer` (`None`: the OS did not say who
/// it is) before any thread is started for it. Only `owner` is served.
pub fn admit<O: PartialEq>(peer: Option<&O>, owner: &O, conns: &Slots, refusals: &Slots) -> Admit {
    match peer {
        None => Admit::Close,
        Some(p) if p == owner => match conns.take() {
            Some(s) => Admit::Serve(s),
            None => {
                busy_warning();
                Admit::Close
            }
        },
        Some(_) => refusals.take().map_or(Admit::Close, Admit::Refuse),
    }
}

/// Said once per run, the first time every slot is taken.
fn busy_warning() {
    static SAID: AtomicBool = AtomicBool::new(false);
    if !SAID.swap(true, Ordering::Relaxed) {
        eprintln!(
            "vaultd: warning: {MAX_CONNECTIONS} connections are open; closing new ones until some end"
        );
    }
}

/// Lock the vault when idle. Runs on its own thread.
pub fn idle_locker(daemon: Shared) {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        daemon.lock().unwrap_or_else(|p| p.into_inner()).tick();
    }
}

#[cfg(unix)]
mod unix {
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::*;

    /// What keeps a peer's PID from being reused while it is in use: its
    /// pidfd (Linux 6.5 and later), held until the connection ends.
    #[cfg(target_os = "linux")]
    type PeerGuard = Option<std::os::fd::OwnedFd>;
    #[cfg(not(target_os = "linux"))]
    type PeerGuard = ();

    /// The peer's UID and, where the OS says, its PID.
    ///
    /// On Linux 6.5 and later the PID comes from the peer's pidfd
    /// (`SO_PEERPIDFD`), which is kept open for the whole connection: the PID
    /// cannot be given to another process meanwhile, so `/proc/<pid>/exe` read
    /// for the approval window names the program that is really connected.
    /// Older kernels fall back to `SO_PEERCRED`, whose PID could in theory be
    /// reused after the peer exits.
    #[cfg(target_os = "linux")]
    fn peer(conn: &UnixStream) -> Option<(u32, Option<u32>, PeerGuard)> {
        use nix::sys::socket::{getsockopt, sockopt::PeerCredentials, sockopt::PeerPidfd};
        let cred = getsockopt(conn, PeerCredentials).ok()?;
        let cred_pid: Option<u32> = cred.pid().try_into().ok();
        match getsockopt(conn, PeerPidfd) {
            Ok(fd) => {
                let pid = std::fs::read_to_string(format!(
                    "/proc/self/fdinfo/{}",
                    std::os::fd::AsRawFd::as_raw_fd(&fd)
                ))
                .ok()
                .and_then(|t| pid_from_fdinfo(&t));
                // A pidfd whose process is gone has no PID: say none, not a stale one.
                Some((cred.uid(), pid, Some(fd)))
            }
            Err(_) => Some((cred.uid(), cred_pid, None)),
        }
    }

    /// The `Pid:` line of `/proc/self/fdinfo/<pidfd>`: -1 once the process has exited.
    #[cfg(target_os = "linux")]
    pub(super) fn pid_from_fdinfo(text: &str) -> Option<u32> {
        let pid: i64 = text
            .lines()
            .find_map(|l| l.strip_prefix("Pid:"))?
            .trim()
            .parse()
            .ok()?;
        u32::try_from(pid).ok().filter(|p| *p > 0)
    }

    /// The peer's UID and, where the OS says, its PID.
    #[cfg(target_os = "macos")]
    fn peer(conn: &UnixStream) -> Option<(u32, Option<u32>, PeerGuard)> {
        use nix::sys::socket::{getsockopt, sockopt::LocalPeerPid};
        let (uid, _) = nix::unistd::getpeereid(conn).ok()?;
        let pid = getsockopt(conn, LocalPeerPid)
            .ok()
            .and_then(|p| p.try_into().ok());
        Some((uid.as_raw(), pid, ()))
    }

    #[cfg(all(test, target_os = "linux"))]
    #[test]
    fn peer_pid_is_this_process_with_or_without_a_pidfd() {
        let dir = std::env::temp_dir().join(format!("peer-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let l = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (conn, _) = l.accept().unwrap();
        let (uid, pid, guard) = peer(&conn).unwrap();
        assert_eq!(uid, nix::unistd::getuid().as_raw());
        // Kernels before 6.5 give no pidfd and the PID comes from SO_PEERCRED.
        assert_eq!(pid, Some(std::process::id()), "pidfd: {}", guard.is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Who may connect: a UID.
    pub type Owner = u32;
    pub type Listener = UnixListener;

    /// The user running this process.
    pub fn current_user() -> Owner {
        nix::unistd::getuid().as_raw()
    }

    /// The folder and socket modes for a daemon serving its own user, and
    /// for one running as a separate system user (`shared`).
    pub fn modes(shared: bool) -> (u32, u32) {
        if shared {
            (0o755, 0o666)
        } else {
            (0o700, 0o600)
        }
    }

    /// Bind the socket, replacing a stale one. A daemon serving its own user
    /// makes the socket 0600 in a 0700 directory. A daemon running as a
    /// separate system user (`shared`) must let the owner reach it, so the
    /// socket is 0666 in a 0755 directory and the peer-UID check in [`serve`]
    /// is the gate. Either way the folder and socket must then belong to
    /// this process's user with exactly those modes, or binding fails and
    /// vaultd does not start ([`check_modes`]).
    pub fn bind(path: &Path, shared: bool) -> io::Result<UnixListener> {
        use nix::fcntl::{OFlag, open};
        use nix::sys::stat::{FchmodatFlags, Mode, fchmod, fchmodat};
        let (dir_mode, sock_mode) = modes(shared);
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("the socket path has no file name"))?;
        // A symbolic link in place of the folder is refused before anything
        // is created or changed, so the target of a link is never touched.
        let real_folder = || match std::fs::symlink_metadata(dir) {
            Ok(m) if m.file_type().is_symlink() => Err(io::Error::other(format!(
                "refusing to serve: the socket folder {} is a symbolic link; remove the link \
                 (vaultd makes the folder itself) or give --socket a path in a real folder",
                dir.display()
            ))),
            Ok(m) if !m.is_dir() => Err(io::Error::other(format!(
                "refusing to serve: {} is not a folder",
                dir.display()
            ))),
            other => other.map(drop),
        };
        match real_folder() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir)?;
                real_folder()?;
            }
            r => r?,
        }
        // Change the mode through the folder itself, opened without
        // following a link, never through its path.
        let dir_fd = open(
            dir,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| io::Error::other(format!("{}: {e}", dir.display())))?;
        fchmod(&dir_fd, Mode::from_bits_truncate(dir_mode as _)).map_err(io::Error::from)?;
        if std::fs::symlink_metadata(path).is_ok() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::other(
                    "another vaultd is listening on this socket",
                ));
            }
            std::fs::remove_file(path)?;
        }
        let l = UnixListener::bind(path)?;
        fchmodat(
            &dir_fd,
            name,
            Mode::from_bits_truncate(sock_mode as _),
            FchmodatFlags::FollowSymlink,
        )
        .map_err(io::Error::from)?;
        check_modes(dir, dir_mode, true)?;
        check_modes(path, sock_mode, false)?;
        Ok(l)
    }

    /// Refuse a socket `path` (or its folder, `dir`) that is not owned by
    /// this process's user, is a symbolic link, or whose permission bits
    /// are not exactly `mode`.
    pub fn check_modes(path: &Path, mode: u32, dir: bool) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path)?;
        let what = if dir { "folder" } else { "socket" };
        let bad = |why: String| {
            Err(io::Error::other(format!(
                "refusing to serve: the {what} {} {why}",
                path.display()
            )))
        };
        if m.file_type().is_symlink() || (dir && !m.is_dir()) {
            return bad("is not a plain folder".into());
        }
        if m.uid() != nix::unistd::geteuid().as_raw() {
            return bad(format!("belongs to UID {}, not to vaultd's user", m.uid()));
        }
        let got = m.mode() & 0o7777;
        if got != mode {
            return bad(format!("has mode {got:04o}, not {mode:04o}"));
        }
        Ok(())
    }

    /// A connection from the owner, with the peer's PID.
    pub type Conn = UnixStream;

    /// Accept connections forever, handing each one from the owner to `f`
    /// on its own thread.
    pub fn serve<F>(listener: UnixListener, owner: Owner, f: F)
    where
        F: Fn(Conn, Option<u32>) + Send + Sync + Clone + 'static,
    {
        serve_refusing(listener, owner, super::refuse, f)
    }

    /// Like `serve`, answering other users' connections with `refusal`.
    pub fn serve_refusing<F>(listener: UnixListener, owner: Owner, refusal: fn(&mut Conn), f: F)
    where
        F: Fn(Conn, Option<u32>) + Send + Sync + Clone + 'static,
    {
        serve_with(listener, owner, refusal, f, peer)
    }

    /// The accept loop, with the peer lookup passed in so that tests can
    /// stand in for another user. The peer is checked here, on the accepting
    /// thread, so neither other users nor too many connections start threads.
    pub(super) fn serve_with<F, P>(
        listener: UnixListener,
        owner: Owner,
        refusal: fn(&mut Conn),
        f: F,
        peer: P,
    ) where
        F: Fn(Conn, Option<u32>) + Send + Sync + Clone + 'static,
        P: Fn(&UnixStream) -> Option<(u32, Option<u32>, PeerGuard)>,
    {
        let conns = Slots::new(MAX_CONNECTIONS);
        let refusals = Slots::new(MAX_REFUSALS);
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let found = peer(&conn);
            let (uid, pid, guard) = match found {
                Some((uid, pid, guard)) => (Some(uid), pid, Some(guard)),
                None => (None, None, None),
            };
            match admit(uid.as_ref(), &owner, &conns, &refusals) {
                Admit::Serve(slot) => {
                    let f = f.clone();
                    let _ = conn.set_read_timeout(Some(IDLE_TIMEOUT));
                    let _ = conn.set_write_timeout(Some(WRITE_TIMEOUT));
                    std::thread::spawn(move || {
                        let _keep = (slot, guard);
                        f(conn, pid);
                    });
                }
                Admit::Refuse(slot) => {
                    let _ = conn.set_read_timeout(Some(REFUSE_TIMEOUT));
                    let _ = conn.set_write_timeout(Some(REFUSE_TIMEOUT));
                    std::thread::spawn(move || {
                        let _slot = slot;
                        refusal(&mut conn);
                    });
                }
                Admit::Close => drop(conn),
            }
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
    use std::ptr::null_mut;

    use vault_ipc::win;
    use windows_sys::Win32::Foundation::{
        ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    use super::*;

    /// Who may connect: a user SID.
    pub type Owner = Vec<u8>;

    /// The user running this process.
    pub fn current_user() -> Owner {
        win::current_user().expect("reading this process's token")
    }

    /// A named pipe whose ACL admits only the owner, local clients only.
    pub struct Listener {
        name: Vec<u16>,
        sd: PSECURITY_DESCRIPTOR,
        first: Option<OwnedHandle>,
    }

    // SAFETY: the raw security descriptor is owned by the listener, freed
    // only in Drop, and only read (by CreateNamedPipeW) from the one thread
    // that runs the accept loop, so moving it to that thread is sound.
    unsafe impl Send for Listener {}

    impl Drop for Listener {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.sd) };
        }
    }

    impl Listener {
        fn instance(&self, first: bool) -> io::Result<OwnedHandle> {
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.sd,
                bInheritHandle: 0,
            };
            let flags = PIPE_ACCESS_DUPLEX
                | if first {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                };
            // SAFETY: `name` is NUL-terminated and `sa` outlives the call.
            let h = unsafe {
                CreateNamedPipeW(
                    self.name.as_ptr(),
                    flags,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a new handle we own.
            Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
        }
    }

    /// Create the pipe. Fails if the name is taken: another vaultd, or
    /// someone squatting it. `shared` (a separate system user) is Unix-only.
    pub fn bind(path: &Path, shared: bool) -> io::Result<Listener> {
        if shared {
            return Err(io::Error::other(
                "serving another user is not supported on Windows",
            ));
        }
        let sid = win::sid_string(&win::current_user()?)?;
        // Protected DACL: full access for this user, nobody else.
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{sid})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut l = Listener {
            name: path.as_os_str().encode_wide().chain([0]).collect(),
            sd,
            first: None,
        };
        l.first = Some(l.instance(true).map_err(|e| {
            io::Error::other(format!(
                "cannot create the pipe (another vaultd may be running): {e}"
            ))
        })?);
        Ok(l)
    }

    /// A served pipe. Named pipes opened for synchronous I/O have no read
    /// timeout, so each read and write records when it started, and a
    /// watchdog thread ([`watch`]) cancels one that waits too long with
    /// `CancelSynchronousIo`; the connection then ends.
    pub struct Conn {
        file: File,
        io: Arc<PipeIo>,
        read_limit: Duration,
    }

    /// The read or write in progress on a pipe: when it started, and how
    /// long it may take.
    #[derive(Default)]
    pub struct PipeIo(Mutex<Option<(std::time::Instant, Duration)>>);

    impl PipeIo {
        fn begin(&self, limit: Duration) {
            *self.0.lock().unwrap_or_else(|p| p.into_inner()) =
                Some((std::time::Instant::now(), limit));
        }
        fn end(&self) {
            *self.0.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
        /// Whether the operation in progress has run past its limit.
        fn overdue(&self) -> bool {
            self.0
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some_and(|(at, limit)| at.elapsed() > limit)
        }
    }

    impl Conn {
        fn new(file: File, read_limit: Duration) -> (Conn, Arc<PipeIo>) {
            let io = Arc::new(PipeIo::default());
            (
                Conn {
                    file,
                    io: io.clone(),
                    read_limit,
                },
                io,
            )
        }
    }

    impl Read for Conn {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.io.begin(self.read_limit);
            let r = self.file.read(buf);
            self.io.end();
            r
        }
    }

    impl Write for Conn {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.io.begin(WRITE_TIMEOUT);
            let r = self.file.write(buf);
            self.io.end();
            r
        }
        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    /// Run `work` on its own thread and cancel its pipe I/O once an
    /// operation is overdue. The thread handle stays valid while the
    /// `JoinHandle` is held, so the cancel can never reach another thread.
    fn watch(io: Arc<PipeIo>, work: impl FnOnce() + Send + 'static) {
        let worker = std::thread::spawn(work);
        std::thread::spawn(move || {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::IO::CancelSynchronousIo;
            while !worker.is_finished() {
                std::thread::sleep(Duration::from_secs(1));
                if io.overdue() {
                    // SAFETY: the worker's thread handle, kept open by
                    // `worker`; the call only aborts its blocking I/O.
                    unsafe { CancelSynchronousIo(worker.as_raw_handle() as _) };
                }
            }
        });
    }

    /// Accept connections forever, handing each one from the owner to `f`
    /// on its own thread.
    pub fn serve<F>(listener: Listener, owner: Owner, f: F)
    where
        F: Fn(Conn, Option<u32>) + Send + Sync + Clone + 'static,
    {
        serve_refusing(listener, owner, super::refuse, f)
    }

    /// Like `serve`, answering other users' connections with `refusal`.
    pub fn serve_refusing<F>(mut listener: Listener, owner: Owner, refusal: fn(&mut Conn), f: F)
    where
        F: Fn(Conn, Option<u32>) + Send + Sync + Clone + 'static,
    {
        let conns = Slots::new(MAX_CONNECTIONS);
        let refusals = Slots::new(MAX_REFUSALS);
        loop {
            let h = match listener.first.take() {
                Some(h) => h,
                None => match listener.instance(false) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("vaultd: cannot create a pipe instance: {e}");
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                },
            };
            use std::os::windows::io::AsRawHandle;
            // SAFETY: `h` is a pipe instance we own; blocks until a client connects.
            let ok = unsafe { ConnectNamedPipe(h.as_raw_handle() as _, null_mut()) };
            // SAFETY: reads this thread's last error code; no arguments.
            if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                continue;
            }
            let conn = File::from(h);
            // The client's token, checked here before a thread is started.
            let pid = win::pipe_client_pid(&conn).ok();
            let user = pid.map(win::process_user).and_then(Result::ok);
            match admit(user.as_ref(), &owner, &conns, &refusals) {
                Admit::Serve(slot) => {
                    let f = f.clone();
                    let (conn, io) = Conn::new(conn, IDLE_TIMEOUT);
                    watch(io, move || {
                        let _slot = slot;
                        f(conn, pid);
                    });
                }
                Admit::Refuse(slot) => {
                    let (mut conn, io) = Conn::new(conn, REFUSE_TIMEOUT);
                    watch(io, move || {
                        let _slot = slot;
                        refusal(&mut conn);
                    });
                }
                Admit::Close => drop(conn),
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod pidfd_tests {
    #[test]
    fn reads_the_pid_from_fdinfo() {
        let text = "pos:\t0\nflags:\t02000000\nmnt_id:\t16\nino:\t1031\nPid:\t4242\nNSpid:\t4242\n";
        assert_eq!(super::unix::pid_from_fdinfo(text), Some(4242));
        // A process that has exited shows -1.
        assert_eq!(super::unix::pid_from_fdinfo("Pid:\t-1\n"), None);
        assert_eq!(super::unix::pid_from_fdinfo("nothing here"), None);
    }
}

#[cfg(test)]
mod admit_tests {
    use super::*;

    #[test]
    fn other_users_are_refused_and_never_served() {
        let (conns, refusals) = (Slots::new(2), Slots::new(1));
        assert!(matches!(
            admit(Some(&1001u32), &1000, &conns, &refusals),
            Admit::Refuse(_)
        ));
        assert_eq!(conns.in_use(), 0);
        // An unknown peer is closed, not served.
        assert!(matches!(
            admit(None, &1000u32, &conns, &refusals),
            Admit::Close
        ));
    }

    #[test]
    fn connections_are_capped_and_slots_come_back() {
        let (conns, refusals) = (Slots::new(2), Slots::new(1));
        let a = admit(Some(&1000u32), &1000, &conns, &refusals);
        let b = admit(Some(&1000u32), &1000, &conns, &refusals);
        assert!(matches!((&a, &b), (Admit::Serve(_), Admit::Serve(_))));
        assert!(matches!(
            admit(Some(&1000u32), &1000, &conns, &refusals),
            Admit::Close
        ));
        drop(a);
        assert!(matches!(
            admit(Some(&1000u32), &1000, &conns, &refusals),
            Admit::Serve(_)
        ));
        // Refusals have their own, smaller pool.
        let r = admit(Some(&7u32), &1000, &conns, &refusals);
        assert!(matches!(r, Admit::Refuse(_)));
        assert!(matches!(
            admit(Some(&7u32), &1000, &conns, &refusals),
            Admit::Close
        ));
    }
}

#[cfg(all(test, unix))]
mod socket_tests {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;

    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vaultd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn bind_makes_and_checks_private_modes() {
        let dir = temp("modes");
        let sock = dir.join("s/vaultd.sock");
        let _l = bind(&sock, false).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(sock.parent().unwrap()), 0o700);
        assert_eq!(mode(&sock), 0o600);
        check_modes(sock.parent().unwrap(), 0o700, true).unwrap();
        // A folder others can read is refused.
        std::fs::set_permissions(
            sock.parent().unwrap(),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let e = check_modes(sock.parent().unwrap(), 0o700, true).unwrap_err();
        assert!(e.to_string().contains("0755"), "{e}");
        // So is a symbolic link in place of the folder.
        let link = dir.join("link");
        std::os::unix::fs::symlink(sock.parent().unwrap(), &link).unwrap();
        assert!(check_modes(&link, 0o700, true).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refuses_a_symlinked_socket_folder_and_leaves_its_target_alone() {
        let dir = temp("link");
        let target = dir.join("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.join("vault");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = bind(&link.join("vaultd.sock"), false).unwrap_err();
        assert!(e.to_string().contains("symbolic link"), "{e}");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "the link's target was changed");
        assert!(!target.join("vaultd.sock").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The `n`th connection is served while `MAX_CONNECTIONS` are open; the
    /// next is closed unanswered; another user is answered with a refusal.
    #[test]
    fn caps_connections_and_refuses_other_uids() {
        let dir = temp("cap");
        let sock = dir.join("vaultd.sock");
        let l = bind(&sock, false).unwrap();
        let me = current_user();
        // Stand in for another user: every connection whose client wrote
        // a 1 first claims UID me + 1.
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release = Arc::new(Mutex::new(release_rx));
        std::thread::spawn(move || {
            unix::serve_with(
                l,
                me,
                super::refuse,
                move |mut c: Conn, _| {
                    let _ = c.write_all(b"k");
                    let _ = release.lock().unwrap().recv();
                },
                move |c: &UnixStream| {
                    let mut b = [0u8; 1];
                    let mut c = c;
                    c.read_exact(&mut b).ok()?;
                    let uid = if b[0] == 1 { me + 1 } else { me };
                    #[cfg(target_os = "linux")]
                    let guard = None;
                    #[cfg(not(target_os = "linux"))]
                    let guard = ();
                    Some((uid, None, guard))
                },
            )
        });
        let connect = |first: u8| {
            let mut c = UnixStream::connect(&sock).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            c.write_all(&[first]).unwrap();
            c
        };
        // Another user gets the refusal frame.
        let mut other = connect(1);
        let r: Response = vault_ipc::read_frame(&mut other).unwrap();
        assert!(matches!(r, Response::Error(m) if m.contains("another user")));

        let mut open = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let mut c = connect(0);
            let mut b = [0u8; 1];
            c.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"k");
            open.push(c);
        }
        // One more: closed without a byte.
        let mut extra = connect(0);
        let mut b = [0u8; 1];
        assert_eq!(extra.read(&mut b).unwrap_or(0), 0);
        // One ends: there is room again.
        release_tx.send(()).unwrap();
        drop(open.pop());
        let mut served = false;
        for _ in 0..50 {
            let mut c = connect(0);
            if c.read(&mut b).unwrap_or(0) == 1 {
                served = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(served);
        for _ in 0..=MAX_CONNECTIONS {
            let _ = release_tx.send(());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn oversized_messages_end_the_connection() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let daemon: Shared = {
            let dir = temp("big");
            std::fs::create_dir_all(&dir).unwrap();
            let store = crate::store::Store::open(dir.join("v.svault"), dir.join("state")).unwrap();
            Arc::new(Mutex::new(Daemon::new(
                store,
                crate::hw::Hardware {
                    fido2: None,
                    tpm: None,
                    presence: None,
                },
                vault_core::KdfCost::MINIMUM,
                Duration::from_secs(60),
            )))
        };
        let t = std::thread::spawn(move || connection(server, &daemon, None));
        client
            .write_all(&((vault_ipc::MAX_FRAME + 1) as u32).to_le_bytes())
            .unwrap();
        let r: Response = vault_ipc::read_frame(&mut client).unwrap();
        assert!(matches!(r, Response::Error(m) if m.contains("too large")));
        assert!(t.join().unwrap().is_err());
        let mut b = [0u8; 1];
        assert_eq!(client.read(&mut b).unwrap(), 0);
    }
}
