//! Approval by the user: the daemon asks itself, in a window it starts
//! (`vault-prompt`), naming the program that asked. Used for pairing a
//! client, before releasing a card to the browser, before each use of a
//! key marked `confirm`, and before an application first uses the Secret
//! Service. A client can make the request but cannot answer it.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use vault_ipc::{ClientScope, Secret, UnlockMethod};
use zeroize::Zeroizing;

/// What a passkey window is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAsk {
    /// Save a new passkey.
    Create,
    /// Tell the user one is saved already; there is nothing to save.
    AlreadySaved,
    /// Sign in with one of the accounts.
    SignIn,
    /// The vault is locked: unlock it with the master password first. No
    /// accounts are listed, since none can be read yet.
    Unlock,
}

/// A website asking to make or use a passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyPrompt {
    pub ask: PasskeyAsk,
    /// The relying party the daemon accepted for the page.
    pub website: String,
    /// The page, as the browser reported it.
    pub origin: String,
    /// The account to save, or the accounts to choose from.
    pub accounts: Vec<String>,
    /// Whether the window asks the user to prove who they are.
    pub field: Field,
    /// The connecting process's executable, as the OS reports it.
    pub program: Option<String>,
}

/// The passkey window's field for proving who the user is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Hidden,
    Optional,
    Required,
}

/// What the user chose in a passkey window.
pub enum PasskeyAnswer {
    /// Go ahead with account number `account`; `typed` if the master
    /// password was entered.
    Allow {
        account: usize,
        typed: Option<Zeroizing<String>>,
    },
    /// Use the browser's own passkeys, a security key or a phone.
    Elsewhere,
    Deny,
}

/// The line the passkey window starts a typed master password with.
pub const TYPED_PREFIX: &str = "typed:";

/// The passkey window's output: `account=N`, then the typed line if any.
fn passkey_answer(out: &str, accounts: usize) -> Result<PasskeyAnswer, String> {
    let mut account = None;
    let mut typed = None;
    for line in out.lines() {
        if let Some(n) = line.strip_prefix("account=") {
            // An unlock window lists no accounts and answers account 0.
            account = n.parse::<usize>().ok().filter(|n| *n < accounts.max(1));
        } else if let Some(t) = line.strip_prefix(TYPED_PREFIX) {
            typed = Some(Zeroizing::new(t.to_owned()));
        }
    }
    Ok(PasskeyAnswer::Allow {
        account: account.ok_or("the approval window gave an unreadable answer")?,
        typed,
    })
}

/// What the user is asked to approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairPrompt {
    /// The name the client gave. Not verified.
    pub client_name: String,
    /// What the client may do once paired.
    pub scope: ClientScope,
    /// The connecting process's executable, as the OS reports it.
    pub program: Option<String>,
}

/// A card about to be filled into a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPrompt {
    /// The paired client's name. Not verified.
    pub client_name: String,
    /// The card's title and network with its last four digits.
    pub card: String,
    /// The page the card would be filled into, as the browser reported it.
    pub origin: String,
    /// The connecting process's executable, as the OS reports it.
    pub program: Option<String>,
}

/// A login to fill on another website, or whose password a page changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginPrompt {
    /// The paired client's name. Not verified.
    pub client_name: String,
    /// Change its password (true), or fill it on another website (false;
    /// with `like`, save it as a new login instead).
    pub update: bool,
    /// The login's title and username.
    pub item: String,
    /// The page, as the browser reported it.
    pub origin: String,
    /// The saved site the page looks like (saving a login there).
    pub like: Option<String>,
    /// The connecting process's executable, as the OS reports it.
    pub program: Option<String>,
}

/// A key use the user is asked to approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsePrompt {
    /// The key item's title.
    pub key: String,
    /// What the signature is for, read from the request. Not verified.
    pub purpose: String,
    /// The connecting process's executable, as the OS reports it.
    pub program: Option<String>,
}

/// An application asking to use the Secret Service (Linux).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPrompt {
    /// The connecting process's executable, as the OS reports it.
    pub program: Option<String>,
    /// Its command line, shortened, for telling scripts of one interpreter
    /// apart. Informational.
    pub command: Option<String>,
}

/// A factor the user can check again with before an item's secrets are
/// released (docs/design/item-reauth.md 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReauthFactor {
    /// A password-only slot: the master password.
    Password,
    /// A password plus FIDO2 security key slot.
    SecurityKey,
    /// A password plus TPM slot (Windows Hello's chip).
    Tpm,
    /// The recovery slot.
    Recovery,
    /// Windows Hello or Touch ID.
    Presence,
}

impl ReauthFactor {
    /// The window's label for the factor, as the design words the question.
    pub fn label(self) -> &'static str {
        match self {
            ReauthFactor::Password => "your master password",
            ReauthFactor::SecurityKey => "your security key",
            ReauthFactor::Tpm => "your security chip",
            ReauthFactor::Recovery => "your recovery code",
            ReauthFactor::Presence => vault_hw::PRESENCE_NAME,
        }
    }

    /// The word the window takes and prints for the factor.
    pub fn arg(self) -> &'static str {
        match self {
            ReauthFactor::Password => "password",
            ReauthFactor::SecurityKey => "security-key",
            ReauthFactor::Tpm => "tpm",
            ReauthFactor::Recovery => "recovery",
            ReauthFactor::Presence => "presence",
        }
    }
}

/// A request to check again before releasing an item's secrets
/// (docs/design/item-reauth.md 5.4): the user picks a factor and proves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReauthPrompt {
    /// The item's title.
    pub item: String,
    /// What is being released, in a few words, for the window's question.
    pub what: String,
    /// The factors this vault can check with, in the order they are offered.
    pub factors: Vec<ReauthFactor>,
    /// The connecting process's executable, as the OS reports it.
    pub program: Option<String>,
}

/// What the user is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    /// Let a new client use the vault.
    Pair(PairPrompt),
    /// Release a card for filling.
    FillCard(CardPrompt),
    /// Fill a login on another website, or change its password.
    Login(LoginPrompt),
    /// Let an application read and store its passwords through the Secret
    /// Service.
    App(AppPrompt),
}

/// Something that can ask the user. `Ok(true)` means approved.
pub trait Approver: Send + Sync {
    fn approve(&self, prompt: &Prompt) -> Result<bool, String>;

    /// Ask about a passkey. Approvers that cannot ask refuse.
    fn passkey(&self, _prompt: &PasskeyPrompt) -> Result<PasskeyAnswer, String> {
        Err("this approver cannot ask about passkeys".into())
    }

    /// Ask before using a key. Approvers that cannot ask refuse.
    fn confirm_use(&self, _prompt: &UsePrompt) -> Result<bool, String> {
        Err("this approver cannot ask about key use".into())
    }

    /// Ask before releasing an item's secrets, because the item asks again
    /// (docs/design/item-reauth.md): the user picks a factor, and the answer
    /// is the method that proves it. Approvers that cannot ask refuse.
    fn reauth(&self, prompt: &ReauthPrompt) -> Result<UnlockMethod, String> {
        let _ = prompt;
        Err("this approver cannot ask to check again".into())
    }
}

/// Any closure can approve (tests, embedders).
impl<F: Fn(&Prompt) -> Result<bool, String> + Send + Sync> Approver for F {
    fn approve(&self, prompt: &Prompt) -> Result<bool, String> {
        self(prompt)
    }
}

/// Runs the `vault-prompt` window: exit 0 approves, 1 declines, anything
/// else (no display, a crash) is an error. Declines after `timeout`.
pub struct Helper {
    pub exe: PathBuf,
    pub timeout: Duration,
}

impl Helper {
    /// `VAULT_PROMPT`, else `vault-prompt` next to this executable.
    pub fn find() -> Option<Helper> {
        let exe = match vault_hw::helper_override("VAULT_PROMPT") {
            Some(p) => p,
            None => std::env::current_exe()
                .ok()?
                .with_file_name(format!("vault-prompt{}", std::env::consts::EXE_SUFFIX)),
        };
        exe.is_file().then_some(Helper {
            exe,
            timeout: Duration::from_secs(65),
        })
    }
}

impl Helper {
    /// Run the window with `args`: exit 0 approves, 1 declines.
    fn run(&self, cmd: &mut Command) -> Result<bool, String> {
        cmd.stdout(Stdio::null());
        match self.wait(cmd)? {
            (Some(0), _) => Ok(true),
            (Some(1) | None, _) => Ok(false),
            (Some(c), _) => Err(format!("the approval window failed (exit status {c})")),
        }
    }

    /// Run the window and wait: its exit status (`None` if it was left open
    /// past the time limit) and whatever it wrote to a piped output.
    fn wait(&self, cmd: &mut Command) -> Result<(Option<i32>, Zeroizing<String>), String> {
        cmd.stdin(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("{}: {e}", self.exe.display()))?;
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                let code = status
                    .code()
                    .ok_or_else(|| format!("the approval window failed ({status})"))?;
                let mut out = Zeroizing::new(String::new());
                if let Some(pipe) = child.stdout.take() {
                    // The window writes a few lines at most, then exits.
                    pipe.take(8 * 1024)
                        .read_to_string(&mut out)
                        .map_err(|e| e.to_string())?;
                }
                return Ok((Some(code), out));
            }
            if start.elapsed() >= self.timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Ok((None, Zeroizing::new(String::new())));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Approver for Helper {
    fn passkey(&self, p: &PasskeyPrompt) -> Result<PasskeyAnswer, String> {
        let mut cmd = Command::new(&self.exe);
        let ask = match p.ask {
            PasskeyAsk::Create => "create",
            PasskeyAsk::AlreadySaved => "saved",
            PasskeyAsk::SignIn => "sign-in",
            PasskeyAsk::Unlock => "unlock",
        };
        let field = match p.field {
            Field::Hidden => "hidden",
            Field::Optional => "optional",
            Field::Required => "required",
        };
        cmd.arg("--passkey")
            .arg(ask)
            .arg("--website")
            .arg(&p.website)
            .arg("--origin")
            .arg(&p.origin)
            .arg("--verify")
            .arg(field);
        for a in &p.accounts {
            cmd.arg("--account").arg(a);
        }
        if let Some(prog) = &p.program {
            cmd.arg("--program").arg(prog);
        }
        cmd.stdout(Stdio::piped());
        match self.wait(&mut cmd)? {
            (Some(0), out) => passkey_answer(&out, p.accounts.len()),
            (Some(1) | None, _) => Ok(PasskeyAnswer::Deny),
            (Some(3), _) => Ok(PasskeyAnswer::Elsewhere),
            (Some(c), _) => Err(format!("the approval window failed (exit status {c})")),
        }
    }

    fn confirm_use(&self, p: &UsePrompt) -> Result<bool, String> {
        let mut cmd = Command::new(&self.exe);
        cmd.arg("--use")
            .arg("--key")
            .arg(&p.key)
            .arg("--purpose")
            .arg(&p.purpose);
        if let Some(prog) = &p.program {
            cmd.arg("--program").arg(prog);
        }
        self.run(&mut cmd)
    }

    fn reauth(&self, p: &ReauthPrompt) -> Result<UnlockMethod, String> {
        let mut cmd = Command::new(&self.exe);
        cmd.arg("--reauth")
            .arg("--item")
            .arg(&p.item)
            .arg("--what")
            .arg(&p.what);
        for f in &p.factors {
            cmd.arg("--factor").arg(f.arg());
        }
        if let Some(prog) = &p.program {
            cmd.arg("--program").arg(prog);
        }
        cmd.stdout(Stdio::piped());
        match self.wait(&mut cmd)? {
            (Some(0), out) => reauth_answer(&out, &p.item),
            (Some(1) | None, _) => Err(format!("checking again for {} was declined", p.item)),
            (Some(c), _) => Err(format!("the approval window failed (exit status {c})")),
        }
    }

    fn approve(&self, p: &Prompt) -> Result<bool, String> {
        let mut cmd = Command::new(&self.exe);
        let program = match p {
            Prompt::Pair(p) => {
                let scope = match p.scope {
                    ClientScope::Full => "full",
                    ClientScope::Autofill => "autofill",
                };
                cmd.arg("--client")
                    .arg(&p.client_name)
                    .arg("--scope")
                    .arg(scope);
                &p.program
            }
            Prompt::FillCard(p) => {
                cmd.arg("--client")
                    .arg(&p.client_name)
                    .arg("--fill-card")
                    .arg(&p.card)
                    .arg("--origin")
                    .arg(&p.origin);
                &p.program
            }
            Prompt::Login(p) => {
                cmd.arg("--client")
                    .arg(&p.client_name)
                    .arg("--login")
                    .arg(match (p.update, &p.like) {
                        (true, _) => "update",
                        (false, Some(_)) => "save",
                        (false, None) => "fill",
                    })
                    .arg("--item")
                    .arg(&p.item)
                    .arg("--origin")
                    .arg(&p.origin);
                if let Some(like) = &p.like {
                    cmd.arg("--like").arg(like);
                }
                &p.program
            }
            Prompt::App(p) => {
                cmd.arg("--secret-service");
                if let Some(c) = &p.command {
                    cmd.arg("--command").arg(c);
                }
                &p.program
            }
        };
        if let Some(prog) = program {
            cmd.arg("--program").arg(prog);
        }
        self.run(&mut cmd)
    }
}

/// The re-auth window's output: a `factor:` line naming the factor the user
/// picked, then the secret lines that factor needs (`password:`, `pin:` or
/// `code:`). A password may hold any character but a newline, so the rest of
/// the line is taken as it is.
fn reauth_answer(out: &str, item: &str) -> Result<UnlockMethod, String> {
    let mut factor: Option<&str> = None;
    let mut password: Option<Secret> = None;
    let mut pin: Option<Secret> = None;
    let mut code: Option<Secret> = None;
    for line in out.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(v) = line.strip_prefix("factor:") {
            factor = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("password:") {
            password = Some(Zeroizing::new(v.to_owned()));
        } else if let Some(v) = line.strip_prefix("pin:") {
            pin = Some(Zeroizing::new(v.to_owned()));
        } else if let Some(v) = line.strip_prefix("code:") {
            code = Some(Zeroizing::new(v.to_owned()));
        }
    }
    let password =
        password.ok_or_else(|| format!("the window did not return a password for {item}"))?;
    let want = |s: Option<Secret>, what: &str| {
        s.ok_or_else(|| format!("the window did not return {what} for {item}"))
    };
    Ok(match factor {
        Some("password") => UnlockMethod::Password { password },
        Some("security-key") => UnlockMethod::Fido2 { password, pin },
        Some("tpm") => UnlockMethod::Tpm { password, pin },
        Some("recovery") => UnlockMethod::Recovery {
            code: want(code, "a recovery code")?,
        },
        Some("presence") => UnlockMethod::Hello,
        Some(other) => return Err(format!("the window returned an unknown factor {other}")),
        None => return Err(format!("the window did not return a factor for {item}")),
    })
}

/// The executable of process `pid`, for the prompt. Informational: on Linux
/// the PID could be reused between the connection and this lookup.
pub fn program_of(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    return std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.display().to_string());
    #[cfg(windows)]
    return vault_ipc::win::process_path(pid).ok();
    #[cfg(target_os = "macos")]
    return mac_pidpath(pid);
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = pid;
        None
    }
}

/// The command line of process `pid`, single-line and at most 200
/// characters, for the prompt. Informational, like [`program_of`].
pub fn command_of(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let line = raw
            .split(|&b| b == 0)
            .filter(|a| !a.is_empty())
            .map(String::from_utf8_lossy)
            .collect::<Vec<_>>()
            .join(" ");
        let line: String = line.chars().filter(|c| !c.is_control()).take(200).collect();
        (!line.is_empty()).then_some(line)
    }
    // macOS keeps no /proc; ps reads the arguments through sysctl.
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/bin/ps")
            .args(["-o", "command=", "-p", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let line = String::from_utf8_lossy(&out.stdout);
        let line: String = line
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        (out.status.success() && !line.is_empty()).then_some(line)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

/// The executable of process `pid`, from the kernel.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn mac_pidpath(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; nix::libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is writable for the length passed, and the kernel
    // writes at most that many bytes.
    let n = unsafe {
        nix::libc::proc_pidpath(
            pid.try_into().ok()?,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok()
}

/// A client name fit to show: printable, single-line, at most 64 characters.
pub fn clean_name(name: &str) -> String {
    let s: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    let s = s.trim();
    if s.is_empty() {
        "unnamed client".into()
    } else {
        s.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned_for_display() {
        assert_eq!(clean_name("  my\napp\u{7}  "), "myapp");
        assert_eq!(clean_name(""), "unnamed client");
        assert_eq!(clean_name(&"x".repeat(100)).len(), 64);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn finds_our_own_program() {
        let me = program_of(std::process::id()).unwrap();
        assert_eq!(me, std::env::current_exe().unwrap().display().to_string());
        assert!(command_of(std::process::id()).is_some());
    }

    /// Run in a child by `hardened_clients_stay_identifiable`: harden like
    /// a client (or like vaultd), say so, and wait to be looked at.
    #[cfg(unix)]
    #[test]
    #[ignore = "run as a child process by hardened_clients_stay_identifiable"]
    fn hardened_child() {
        match std::env::var("VAULTD_TEST_CHILD").as_deref() {
            Ok("client") => vault_ipc::harden::harden_client("child"),
            Ok("daemon") => drop(vault_ipc::harden::deny_dumps()),
            _ => return,
        }
        println!("hardened-ready");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    /// vaultd names a connecting program by its executable; a client's
    /// start-up hardening must not hide it (Linux: no PR_SET_DUMPABLE 0).
    #[cfg(unix)]
    #[test]
    fn hardened_clients_stay_identifiable() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let spawn = |mode: &str| {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "approve::tests::hardened_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("VAULTD_TEST_CHILD", mode)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut out = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            while out.read_line(&mut line).unwrap() > 0 && !line.contains("hardened-ready") {
                line.clear();
            }
            assert!(line.contains("hardened-ready"), "child did not start");
            (child, out)
        };
        let me = std::env::current_exe().unwrap().display().to_string();
        let (mut child, _out) = spawn("client");
        assert_eq!(program_of(child.id()), Some(me));
        drop(child.stdin.take());
        child.wait().unwrap();
        // The check is real: a non-dumpable process (vaultd) hides its exe.
        #[cfg(target_os = "linux")]
        {
            let (mut child, _out) = spawn("daemon");
            assert_eq!(program_of(child.id()), None);
            drop(child.stdin.take());
            child.wait().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn passkey_window_answers() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = |name: &str, body: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            Helper {
                exe: p,
                timeout: Duration::from_secs(5),
            }
        };
        let p = PasskeyPrompt {
            ask: PasskeyAsk::SignIn,
            website: "example.com".into(),
            origin: "https://example.com".into(),
            accounts: vec!["a".into(), "b".into()],
            field: Field::Optional,
            program: None,
        };
        let echo = script(
            "args",
            r#"[ "$*" = "--passkey sign-in --website example.com --origin https://example.com --verify optional --account a --account b" ] || exit 2
echo account=1"#,
        );
        match echo.passkey(&p) {
            Ok(PasskeyAnswer::Allow { account, typed }) => {
                assert_eq!(account, 1);
                assert!(typed.is_none());
            }
            _ => panic!("expected an allowed answer"),
        }
        let is = |h: Helper, want: fn(&PasskeyAnswer) -> bool| {
            assert!(h.passkey(&p).is_ok_and(|a| want(&a)))
        };
        is(script("no", "exit 1"), |a| matches!(a, PasskeyAnswer::Deny));
        is(script("else", "exit 3"), |a| {
            matches!(a, PasskeyAnswer::Elsewhere)
        });
        // No choice, or one out of range, is never taken as approval.
        assert!(script("silent", "exit 0").passkey(&p).is_err());
        assert!(script("range", "echo account=2").passkey(&p).is_err());
        assert!(script("broken", "exit 2").passkey(&p).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn helper_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        let script = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            Helper {
                exe: p,
                timeout: Duration::from_millis(500),
            }
        };
        let p = Prompt::Pair(PairPrompt {
            client_name: "x".into(),
            scope: ClientScope::Autofill,
            program: None,
        });
        assert_eq!(script("yes", "exit 0").approve(&p), Ok(true));
        assert_eq!(script("no", "exit 1").approve(&p), Ok(false));
        assert!(script("broken", "exit 2").approve(&p).is_err());
        assert_eq!(script("slow", "sleep 5").approve(&p), Ok(false));
        // The arguments the window gets.
        let echo = script(
            "echo",
            r#"[ "$*" = "--client x --scope autofill" ] || exit 2"#,
        );
        assert_eq!(echo.approve(&p), Ok(true));
        let card = Prompt::FillCard(CardPrompt {
            client_name: "browser".into(),
            card: "Visa 1111".into(),
            origin: "https://shop.example".into(),
            program: None,
        });
        let echo = script(
            "echo-card",
            r#"[ "$*" = "--client browser --fill-card Visa 1111 --origin https://shop.example" ] || exit 2"#,
        );
        assert_eq!(echo.approve(&card), Ok(true));
        let u = UsePrompt {
            key: "laptop".into(),
            purpose: "sign a git commit or tag".into(),
            program: Some("/usr/bin/ssh-keygen".into()),
        };
        let echo = script(
            "echo-use",
            r#"[ "$*" = "--use --key laptop --purpose sign a git commit or tag --program /usr/bin/ssh-keygen" ] || exit 2"#,
        );
        assert_eq!(echo.confirm_use(&u), Ok(true));
        assert_eq!(script("no-use", "exit 1").confirm_use(&u), Ok(false));
        let app = Prompt::App(AppPrompt {
            program: Some("/usr/bin/python3".into()),
            command: Some("python3 mail.py".into()),
        });
        let echo = script(
            "echo-app",
            r#"[ "$*" = "--secret-service --command python3 mail.py --program /usr/bin/python3" ] || exit 2"#,
        );
        assert_eq!(echo.approve(&app), Ok(true));
    }
}
