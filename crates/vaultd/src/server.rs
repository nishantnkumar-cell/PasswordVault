//! The socket server: one thread per connection, every connection checked
//! against the peer's user before it reaches the daemon. A Unix socket
//! (peer UID) or, on Windows, a named pipe (peer token's user SID).

use std::io::{self, Read, Write};
use std::path::Path;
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

/// Lock the vault when idle. Runs on its own thread.
pub fn idle_locker(daemon: Shared) {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        daemon.lock().unwrap_or_else(|p| p.into_inner()).tick();
    }
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::PermissionsExt;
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

    /// Bind the socket, replacing a stale one. A daemon serving its own user
    /// makes the socket 0600 in a 0700 directory. A daemon running as a
    /// separate system user (`shared`) must let the owner reach it, so the
    /// socket is 0666 in a 0755 directory and the peer-UID check in [`serve`]
    /// is the gate.
    pub fn bind(path: &Path, shared: bool) -> io::Result<UnixListener> {
        let (dir_mode, sock_mode) = if shared {
            (0o755, 0o666)
        } else {
            (0o700, 0o600)
        };
        if path.exists() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::other(
                    "another vaultd is listening on this socket",
                ));
            }
            std::fs::remove_file(path)?;
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dir_mode))?;
        }
        let l = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(sock_mode))?;
        Ok(l)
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
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let f = f.clone();
            std::thread::spawn(move || {
                let Some((uid, pid, _guard)) = peer(&conn) else {
                    return;
                };
                if uid != owner {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
                    refusal(&mut conn);
                    return;
                }
                let _ = conn.set_read_timeout(Some(Duration::from_secs(600)));
                f(conn, pid);
            });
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

    // The security descriptor is only read, from the accept loop.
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

    /// A connection from the owner, with the peer's PID.
    pub type Conn = File;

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
            if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                continue;
            }
            let mut conn = File::from(h);
            let f = f.clone();
            let owner = owner.clone();
            std::thread::spawn(move || {
                let pid = win::pipe_client_pid(&conn).ok();
                let peer = pid.map(win::process_user);
                if !matches!(peer, Some(Ok(u)) if u == owner) {
                    refusal(&mut conn);
                    return;
                }
                f(conn, pid);
            });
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
