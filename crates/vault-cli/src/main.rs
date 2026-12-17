//! `vault`: command-line client for `vaultd`. Run `vault help`.

#![forbid(unsafe_code)]

mod cloud;
mod release;
mod send;
mod share;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::SecureRandom;
use vault_core::item::{Card, CustomField, FieldKind, Identity, ItemData, ItemKind, UrlEntry};
use vault_core::origin::MatchMode;
use vault_core::totp::TotpConfig;
use vault_hw::phone::{self, PasskeyCred, PhoneEvent};
use vault_ipc::{
    ClientScope, ClientToken, Envelope, GenerateOptions, ImportFormat, ItemSummary, KeyKind,
    PasswordStyle, QuickUnlockInfo, Request, Response, Secret, SecretBytes, SlotInfo, SyncInfo,
    UnlockMethod, hex, local, parse_id, read_frame, write_frame,
};
use zeroize::Zeroizing;

const HELP: &str = r"vault: command-line client for vaultd

USAGE: vault <COMMAND> [ARGS]

SETUP
  init                         create a vault (password + recovery code)
  pair [--autofill] [METHOD]   pair this client: approve it in the window vaultd opens,
                               or prove METHOD instead
  status                       daemon and vault state
  version                      this program's version (also --version)

UNLOCKING                      METHOD is one of --password (default), --fido2, --phone, --tpm,
                               --recovery
  unlock [METHOD]              unlock the vault
  unlock --hello               quick unlock with Windows Hello, Touch ID or (Linux) your
                               login password (after a full unlock, see below);
                               --touch-id is the same
  lock [--full]                lock it and wipe keys from memory (--full: forget the
                               quick unlock key too, so the next unlock needs METHOD)
  quick-unlock [HOURS|off]     show, turn on (for HOURS after each full unlock, 1 to 24)
                               or turn off quick unlock with Windows Hello (Windows),
                               Touch ID (macOS) or your login password or fingerprint
                               through polkit (Linux)

ITEMS                          ID may be any unique prefix of an item ID
  ls [KIND]                    list items, or only logins, notes, cards, identities or keys
  show ID [--reveal]           show an item (secrets hidden unless --reveal)
  add [KIND] [--generate]      add an item interactively; KIND is login (default),
                               note, card or identity
  edit ID                      edit an item interactively (Enter keeps a field)
  rm ID                        move an item to the trash for 30 days
  trash                        list the items in the trash
  restore ID                   take an item out of the trash
  purge ID                     delete a trashed item for good
  empty-trash                  delete everything in the trash for good
  history ID                   a login's earlier passwords
  find ORIGIN                  items that may be filled on ORIGIN, e.g. https://example.com
  item reauth ID on|off        ask for a fresh check before releasing an item's secrets
                               (docs/design/item-reauth.md); a check lasts 60 seconds
                               per client and item, and locking ends every grant
  gen [--length N] [--no-symbols] [--no-ambiguous]
                               a random password (24 characters unless --length)
  gen --words [N] [--separator S] [--no-capitals] [--number-and-symbol]
                               N random words, 3 by default (UK NCSC style)
  gen --apple                  Apple style: three groups of six, like abcdef-gh1jkl-Mnopqr
  import bitwarden|csv|apple|zoho FILE    import an unencrypted export (delete the file afterwards)
  health                       reused, weak and old passwords and logins without a one-time
                               code; checked inside vaultd, nothing sent over the network
  health install DIR           install a downloaded breach list (pwned.svf and its
                               SHA256SUMS.txt and .sig)

ONE-TIME CODES                 two-step sign-in codes, like an authenticator app
  code add [--qr IMAGE] [--to ID] [--title T] [--account A] [--replace]
                               add a code: paste the setup key or otpauth:// link the site
                               shows when asked, or read its QR code from a screenshot with
                               --qr. It goes on login ID, or on a new login titled T (or
                               after the site the link names)
  code ls                      every code and its current value
  totp ID                      the current code of one item

SSH KEYS                       keys stay in vaultd; ssh and git use them through its agent
  ssh new TITLE [--ecdsa] [--no-confirm]  generate a key (Ed25519 unless --ecdsa)
  ssh import TITLE FILE [--no-confirm]    store an OpenSSH private key (asks its passphrase)
  ssh ls                       list SSH keys
  ssh pub ID                   print the public key (ID may also be the title), for authorized_keys or GitHub
  ssh confirm ID on|off        ask before each use (on by default)
  ssh export ID [METHOD]       print the private key after proving a factor again
  ssh agent                    print the line that points SSH_AUTH_SOCK at vaultd

OPENPGP KEYS                   keys stay in vaultd; FILE defaults to stdin, -o to stdout
  pgp new TITLE USERID [--classic] [--no-confirm]
                               generate a key for USERID, like 'Name <mail>': a
                               post-quantum v6 key (RFC 9980); --classic makes a v4
                               Ed25519 key for software that can't use PQ keys yet
  pgp import TITLE FILE [--no-confirm]    store a secret key (asks its passphrase)
  pgp ls | pub ID | confirm ID on|off | export ID [METHOD]
  pgp update-prefs ID          give a key made before 0.2.0-beta.1 hash and cipher
                               preferences (so GnuPG stops signing with SHA-1); prints
                               the updated public key to hand out again
  pgp encrypt [-r ID].. [-R CERT].. [--sign ID] [--binary] [FILE] [-o OUT]
                               -r: a key in the vault, -R: a certificate file
  pgp decrypt [FILE] [-o OUT]  with whichever vault key the message is for
  pgp sign ID [--binary] [FILE] [-o OUT]  detached signature
  pgp verify SIG [-R CERT].. [FILE]       against vault keys and CERT files

KEYSLOTS
  slots                        list keyslots
  add-slot password [--label L]
  add-slot fido2 [--uv] [--label L]       touch the key when it blinks
  add-slot phone [--label L]              a passkey on your phone: scan the QR code with it
  add-slot tpm [--pin] [--pcr7] [--label L]
                               on a Mac: this Mac's Secure Enclave (no --pin or --pcr7)
  add-slot recovery [--label L]
  recovery sheet [--label L]  make an emergency sheet: a new recovery code
                               with the steps to get back in; an earlier sheet's
                               code is removed only after you type two groups
                               of the new code back
  rm-slot SLOT                 remove a slot (no key rotation)
  revoke --keep SLOT[,SLOT..]  rotate the vault key, keeping only these slots

BACKUPS
  backup FILE [--snapshot NAME] [--force]
                               save the encrypted vault file (or a snapshot) to FILE
  snapshots                    list the copies vaultd keeps before merges, imports and revokes
  panic [--local]              lock now and forget quick unlock; without --local also lock
                               every other device that syncs this vault (folder sync)
  devices                      this vault's devices: name, system, last seen, safety code
  devices rename NAME          rename this device
  activity [--last N]          what unlocked, read, exported or signed lately (no secrets)
  activity --all-devices       the synced, signed log of every device, with its chain status
  activity --export FILE       the signed log as JSON, for an investigation
  activity --verify FILE       check an exported log (chain, signatures, gaps)
  activity --settings          the log's privacy settings
  activity [--detail full|unlocks] [--keep 30|90|365]
                               change them (synced; logging less or keeping
                               less asks for your master password)
  activity --confirm           use here what another device set

SYNC                           keep one vault on several devices. Pick ONE way (`vault sync` explains):
  1. A FOLDER                  you already use OneDrive, Google Drive, Dropbox or Syncthing
  sync on FILE                 keep the vault merged with FILE, e.g. ~/OneDrive/vault.svault;
                               on a device with no vault yet, this joins the vault in FILE
  sync                         show sync state (or, when off, the ways to turn it on)
  sync off                     stop syncing (the copy in the folder stays)
  sync now                     merge now instead of at the next check
  2. YOUR OWN SERVER           a small server at home or in Docker (user guide, chapter 16)
  3. YOUR CLOUDFLARE ACCOUNT   free, nothing to host yourself (user guide, chapter 15)
  Ways 2 and 3 are called cloud sync and use the commands below. Add another device with
  `cloud link` here, then `cloud join LINK` there.

CLOUD SYNC                     ways 2 and 3 above (user guide, chapters 15 and 16)
  cloud                        show cloud sync state
  cloud setup [--account ID] [--worker NAME] [--keep-token] [--name DEVICE]
                               way 3: put the sync server in your Cloudflare account and start
                               syncing; asks for an API token (Workers Scripts: Edit)
  cloud setup --server URL [--fingerprint FP] [--name DEVICE]
                               way 2: use a sync server you run yourself (asks for its admin
                               key); --fingerprint for one with its own certificate (Docker)
  cloud link                   a one-time link and QR code (10 minutes) to add a device
  cloud join LINK [--name DEVICE]
                               add this device; on a device with no vault yet, this joins it
  cloud devices                list devices; `cloud remove ID` cuts one off (a lost phone)
  cloud update                 upload this program's newer sync server code
  cloud forget-token           stop keeping the Cloudflare API token in the vault
  cloud off [--everywhere]     stop on this device; --everywhere also deletes the server copy
  share card [--name NAME]     your sharing card, to send to whoever makes a shared collection
  share list                   shared collections you belong to, with members and safety codes
  send ITEM [--field NAME] [--views N] [--expires 24h] [--passphrase|--no-passphrase|--own-passphrase]
       [--note WHO]
  send --text - | --file PATH [same options]
                               a one-time encrypted link for someone without Secret Vault (needs
                               cloud sync; the key stays in the link, a passphrase is on by default
                               for passwords); `send --list`, `send --delete ID`
  share create NAME            make a shared collection on your cloud sync server
  share add COLLECTION CARD [--name NAME]
                               add someone (you made it); prints a one-time invite link for them
  share invite COLLECTION      a new invite link for someone you added
  share join LINK              join with an invite link (the owner added your card first)
  share remove COLLECTION MEMBER
                               remove someone (you made it); the collection gets a new key
  share leave COLLECTION       leave it; if you made it, delete it for everyone
  share move ITEM COLLECTION   move an item into a shared collection (--mine moves it back)

APP PASSWORDS (Linux)          what apps keep through the Secret Service (vaultd --secret-service)
  apps                         programs allowed to use them since vaultd started
  apps revoke PROGRAM|--all    take an approval back; the program is asked again next time
  apps import                  copy every password from GNOME Keyring or KWallet into the
                               vault (run it before vaultd takes over the Secret Service)

DOWNLOADS
  verify-release SHA256SUMS.txt SHA256SUMS.txt.sig FILE..|--all
                               check the release's checksum file is signed with the Secret
                               Vault release key (ML-DSA-65 and Ed25519), then each FILE
                               against it; --all: every listed file in the same folder
                               (user guide, chapter 11)

ENVIRONMENT
  VAULT_SOCKET                 socket or pipe [default: $XDG_RUNTIME_DIR/vault/vaultd.sock,
                               on Windows \\.\pipe\vaultd-<your SID>]
  VAULT_TOKEN_FILE             pairing token [default: $XDG_CONFIG_HOME/vault/token,
                               on Windows %APPDATA%\vault\token]";

/// The quick unlock check on this system.
const PRESENCE: &str = if cfg!(target_os = "macos") {
    "Touch ID"
} else if cfg!(windows) {
    "Windows Hello"
} else {
    "your login password"
};
const CONFIRM: &str = if cfg!(target_os = "macos") {
    "Confirm it's you with Touch ID or your Mac password..."
} else if cfg!(windows) {
    "Confirm it's you in the Windows Security window..."
} else {
    "Confirm it's you in the password window on your desktop..."
};

fn print_quick(q: &QuickUnlockInfo) {
    if q.hours == 0 {
        println!("quick unlock: off (turn on with `vault quick-unlock 8`)");
        return;
    }
    println!(
        "quick unlock: {PRESENCE}, for {} h after each full unlock",
        q.hours
    );
    if let Some(t) = q.until {
        let left = t.saturating_sub(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        );
        println!(
            "              available now for {} h {} min (`vault unlock --hello`)",
            left / 3600,
            left % 3600 / 60
        );
    }
}

/// What to do to turn sync on: the three ways, in plain words.
pub fn print_sync_options() {
    println!("sync:      off");
    println!();
    println!("To keep this vault on more than one device, pick ONE of these:");
    println!();
    println!("  1. A folder you already sync (OneDrive, Google Drive, Dropbox, Syncthing)");
    println!("       vault sync on ~/OneDrive/vault.svault");
    println!("  2. Your own server (a small computer at home, or Docker)");
    println!("       vault cloud setup --server https://HOST:8443 --fingerprint FP");
    println!("  3. Your free Cloudflare account (nothing to host yourself)");
    println!("       vault cloud setup");
    println!();
    println!("Already have the vault on another device and want it here?");
    println!("  - folder:  vault sync on <the same file>");
    println!("  - cloud:   run `vault cloud link` on the other device, then");
    println!("             vault cloud join '<the link>'    (here)");
    println!();
    println!("Step by step: user guide, chapter 10 (folder), 15 (Cloudflare), 16 (own server).");
}

fn print_sync(s: &SyncInfo) {
    print_sync_as(s, "synced:   ");
}

/// [`print_sync`] with another label for the time of the last merge. Cloud
/// sync says "merged here": vaultd merges with this computer's copy of the
/// server file, and whether the server was reached is the helper's line.
fn print_sync_as(s: &SyncInfo, label: &str) {
    println!("sync:      {}", s.path);
    match s.last_sync {
        Some(t) => {
            let ago = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                .saturating_sub(t);
            println!("{label} {ago} s ago");
        }
        None => println!("{label} not yet (unlock to sync)"),
    }
    if let Some(e) = &s.error {
        println!("sync problem: {e}");
    }
    if s.conflicts > 0 {
        println!(
            "conflicts: {} item(s) were edited on two devices at once; the other edit is kept as \"... (conflict)\"",
            s.conflicts
        );
    }
    if !s.other_copies.is_empty() {
        println!(
            "merged copies you can delete: {}",
            s.other_copies.join(", ")
        );
    }
}

/// An absolute path, with a leading `~` meaning the home folder.
fn sync_file(arg: &str) -> PathBuf {
    let home = || {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| die("cannot tell where your home folder is"))
    };
    let p = match arg.strip_prefix("~/").or_else(|| arg.strip_prefix("~\\")) {
        Some(rest) => home().join(rest),
        None => PathBuf::from(arg),
    };
    std::path::absolute(&p).unwrap_or(p)
}

/// `vault health`. The check runs inside `vaultd`; only titles come back.
fn health_report(args: &[String]) {
    if args.iter().any(|a| a == "--online") {
        die(
            "--online was removed: the vault never sends passwords, hashes or hash prefixes \
             over the network. `vault health` checks everything offline, with a breach list \
             you can install (docs/user-guide/03-items.md#password-health)",
        );
    }
    match args {
        [] => {}
        [cmd, dir] if cmd == "install" => return health_install(Path::new(dir)),
        _ => die("usage: vault health\n       vault health install DIR"),
    }
    let r = match Client::connect().try_call(Request::Health) {
        Response::Health(r) => r,
        // An older daemon cannot read the request.
        Response::Error(m) if m.starts_with("bad request") => die(
            "the running vaultd is older than this command; restart it (or your computer) and try again",
        ),
        Response::Error(m) => die(m),
        _ => die("unexpected reply from vaultd"),
    };
    let list = |v: &[vault_ipc::HealthItem]| {
        if v.is_empty() {
            "none".to_owned()
        } else {
            v.iter()
                .map(|i| i.title.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    println!("Checked {} logins.", r.checked);
    println!();
    if r.reused.is_empty() {
        println!("Reused: none.");
    }
    for g in &r.reused {
        println!("Reused: one password is shared by {}.", list(g));
    }
    println!("Weak (easy to guess): {}", list(&r.weak));
    println!("Old (not changed in over a year): {}", list(&r.old));
    println!("Website but no one-time code: {}", list(&r.no_code));
    println!(
        "Could use one-time codes (site supports them): {}",
        list(&r.twofa)
    );
    println!();
    match &r.breach {
        vault_ipc::BreachState::NotInstalled => println!(
            "Breach list: not installed, so breaches were not checked. Download it from a \
             release and run `vault health install DIR` \
             (docs/user-guide/03-items.md#password-health)."
        ),
        vault_ipc::BreachState::Unusable(why) => {
            println!("Breach list: cannot be used ({why}), so breaches were not checked.");
        }
        vault_ipc::BreachState::Installed {
            date,
            entries,
            size,
        } => {
            println!(
                "Breach list: {entries} passwords, {} MB, from {}.",
                size / 1_000_000,
                day(*date)
            );
            println!("Likely breached: {}", list(&r.breached));
            println!(
                "Likely means the password is probably in the Pwned Passwords list; about 1 in 256 \
                 passwords that were never leaked is flagged too. Changing a flagged password is still safe."
            );
        }
    }
    for i in r
        .breached
        .iter()
        .chain(&r.reused.concat())
        .chain(&r.weak)
        .chain(&r.old)
    {
        if let Some(u) = &i.change_url {
            println!("Change password for {}: {u}", i.title);
        }
    }
}

/// `vault health install DIR`: hand `vaultd` a downloaded breach list. It
/// checks the release signature and keeps the old list unless this is newer.
fn health_install(dir: &Path) {
    use std::io::Read;
    let read = |name: &str| {
        let p = dir.join(name);
        std::fs::read(&p).unwrap_or_else(|e| die(format!("cannot read {}: {e}", p.display())))
    };
    let (sums, sig) = (read("SHA256SUMS.txt"), read("SHA256SUMS.txt.sig"));
    let path = dir.join(vault_core::breach::FILE_NAME);
    let cannot = |e: std::io::Error| -> ! { die(format!("cannot read {}: {e}", path.display())) };
    let mut file = std::fs::File::open(&path).unwrap_or_else(|e| cannot(e));
    let size = file.metadata().unwrap_or_else(|e| cannot(e)).len();
    let mut daemon = Client::connect();
    daemon.call(Request::HealthFilterBegin { size, sums, sig });
    let mut buf = vec![0; vault_ipc::FILTER_CHUNK];
    loop {
        match file.read(&mut buf).unwrap_or_else(|e| cannot(e)) {
            0 => break,
            n => daemon.call(Request::HealthFilterChunk {
                data: buf[..n].to_vec(),
            }),
        };
    }
    daemon.call(Request::HealthFilterCommit);
    println!("Breach list installed.");
}

/// A Unix time as `YYYY-MM-DD` (UTC).
fn day(t: u64) -> String {
    let z = (t / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `vault devices` and `vault devices rename NAME`.
fn devices(rest: &[String]) {
    let mut c = Client::connect();
    match rest.first().map(String::as_str) {
        None => {}
        Some("rename") => {
            let name = rest[1..].join(" ");
            if name.trim().is_empty() {
                die("usage: vault devices rename NAME");
            }
            c.call(Request::DeviceRename { name });
            println!("Renamed this device.");
            return;
        }
        Some(other) => die(format!(
            "unknown option {other}; usage: vault devices [rename NAME]"
        )),
    }
    let Response::Devices(list) = c.call(Request::Devices) else {
        die("unexpected response")
    };
    if list.is_empty() {
        println!("No device has a key yet: unlock once with this version.");
    }
    for d in list {
        let day = d.last_seen / 86_400;
        println!(
            "{}{}  ({}, keys {})\n    last seen {}  safety code {}",
            d.name,
            if d.this_device { "  [this device]" } else { "" },
            d.platform,
            d.key_epoch + 1,
            date_of_day(day),
            d.safety_code
        );
    }
}

/// `YYYY-MM-DD` for a day number since 1970-01-01 (civil calendar).
fn date_of_day(days: u64) -> String {
    // Howard Hinnant's days-to-civil algorithm.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("vault: {msg}");
    exit(1)
}

fn socket_path() -> PathBuf {
    local::client_endpoint().unwrap_or_else(|e| die(e))
}

fn token_path() -> PathBuf {
    if let Some(p) = std::env::var_os("VAULT_TOKEN_FILE") {
        return p.into();
    }
    local::config_dir().join("token")
}

fn load_token() -> Option<ClientToken> {
    let bytes = Zeroizing::new(std::fs::read(token_path()).ok()?);
    let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
    Some(Zeroizing::new(arr))
}

fn save_token(t: &ClientToken) {
    let p = token_path();
    local::write_private(&p, &t[..]).unwrap_or_else(|e| die(format!("{}: {e}", p.display())));
}

struct Client {
    stream: local::Stream,
    token: Option<ClientToken>,
}

impl Client {
    fn connect() -> Client {
        let p = socket_path();
        let stream = local::connect(&p).unwrap_or_else(|e| {
            die(format!(
                "cannot reach vaultd at {}: {e}. Is it running?",
                p.display()
            ))
        });
        Client {
            stream,
            token: load_token(),
        }
    }

    fn call(&mut self, request: Request) -> Response {
        match self.try_call(request) {
            Response::Error(m) => die(m),
            r => r,
        }
    }

    /// Like [`Self::call`], but returns errors.
    fn try_call(&mut self, request: Request) -> Response {
        let env = Envelope {
            token: self.token.clone(),
            request,
        };
        write_frame(&mut self.stream, &env).unwrap_or_else(|e| die(e));
        read_frame(&mut self.stream).unwrap_or_else(|e| die(e))
    }
}

/// Read a secret: hidden from a terminal, else one line from stdin (for scripts).
fn secret(prompt: &str) -> Secret {
    if io::stdin().is_terminal() {
        Zeroizing::new(rpassword::prompt_password(prompt).unwrap_or_else(|e| die(e)))
    } else {
        line_from_stdin().unwrap_or_default()
    }
}

/// Standard input as a file of its own (a duplicate descriptor), read
/// without the standard library's shared buffer, which would keep a copy
/// of a piped password until the program ends.
fn raw_stdin() -> std::fs::File {
    #[cfg(unix)]
    let owned = std::os::fd::AsFd::as_fd(&io::stdin()).try_clone_to_owned();
    #[cfg(windows)]
    let owned = std::os::windows::io::AsHandle::as_handle(&io::stdin()).try_clone_to_owned();
    std::fs::File::from(owned.unwrap_or_else(|e| die(e)))
}

/// One line from standard input, read a byte at a time straight from the
/// descriptor into locked memory, so nothing past the line is consumed and
/// no unwiped copy is left: a longer line regrows the buffer by copying and
/// wiping the old one ([`vault_core::SecretVec`]). `None` means standard
/// input ended.
fn line_from_stdin() -> Option<Secret> {
    use std::io::Read;
    let mut input = raw_stdin();
    let mut line = vault_core::SecretVec::with_capacity(256);
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match input.read(&mut byte[..]) {
            Ok(0) => return None,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => line.push(byte[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => die(e),
        }
    }
    let mut text = std::str::from_utf8(&line).unwrap_or_else(|_| die("the input is not UTF-8"));
    text = text.trim_end_matches('\r');
    // Windows PowerShell 5.1 starts piped text with a byte-order mark, which
    // would otherwise become part of the password and never match a typed one.
    text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // One exactly sized allocation, wiped on drop.
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    out.push_str(text);
    Some(out)
}

fn ask(prompt: &str) -> String {
    if io::stdin().is_terminal() {
        print!("{prompt}");
        io::stdout().flush().ok();
        let mut s = String::new();
        io::stdin().read_line(&mut s).unwrap_or_else(|e| die(e));
        s.truncate(s.trim_end_matches(['\n', '\r']).len());
        return s;
    }
    line_from_stdin().map_or_else(String::new, |s| s.to_string())
}

fn new_password(prompt: &str) -> Secret {
    let a = secret(prompt);
    if io::stdin().is_terminal() {
        let b = secret("Repeat: ");
        if a != b {
            die("the passwords do not match");
        }
    }
    a
}

fn optional(s: Secret) -> Option<Secret> {
    if s.is_empty() { None } else { Some(s) }
}

fn method(args: &[String]) -> UnlockMethod {
    if args.iter().any(|a| a == "--recovery") {
        UnlockMethod::Recovery {
            code: secret("Recovery code: "),
        }
    } else if args.iter().any(|a| a == "--fido2") {
        let password = secret("Password: ");
        // Windows asks for the PIN in its own window.
        let pin = if cfg!(windows) {
            None
        } else {
            optional(secret("Security key PIN (Enter if the slot has none): "))
        };
        eprintln!("Touch your security key...");
        UnlockMethod::Fido2 { password, pin }
    } else if args.iter().any(|a| a == "--phone") {
        phone_method()
    } else if args.iter().any(|a| a == "--tpm") {
        let password = secret("Password: ");
        // A Mac's Secure Enclave slot has no PIN.
        let pin = if cfg!(target_os = "macos") {
            None
        } else {
            optional(secret("TPM PIN (Enter if none): "))
        };
        UnlockMethod::Tpm { password, pin }
    } else {
        UnlockMethod::Password {
            password: secret("Password: "),
        }
    }
}

/// A QR code on stderr, light modules on dark as terminals usually are
/// (phones read both).
fn print_qr(text: &str) {
    let code = qrcode::QrCode::new(text.as_bytes()).unwrap_or_else(|e| die(e));
    let img = code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .build();
    eprintln!("\n{img}\n");
}

/// Show what the phone ceremony needs: the QR code (Linux) and progress.
fn phone_event(e: PhoneEvent) {
    match e {
        PhoneEvent::Qr(uri) => {
            print_qr(&uri);
            eprintln!(
                "Scan this with your phone's camera, keep Bluetooth on on both, and confirm on the phone."
            );
        }
        PhoneEvent::Status(s) => eprintln!("{s}..."),
    }
}

fn phone_method() -> UnlockMethod {
    let password = secret("Password: ");
    // Every slot's password has 8 or more characters: don't bother the phone.
    if password.chars().count() < 8 {
        die("wrong password or factor");
    }
    let Response::PasskeySlots(slots) = Client::connect().call(Request::PasskeySlots) else {
        die("unexpected response")
    };
    let creds: Vec<PasskeyCred> = slots
        .iter()
        .filter(|s| s.rp_id == vault_hw::RP_ID)
        .map(|s| PasskeyCred {
            credential_id: s.credential_id.clone(),
            prf_input: s.prf_input,
        })
        .collect();
    let (credential_id, out) =
        phone::prf(vault_hw::RP_ID, &creds, &phone_event).unwrap_or_else(|e| die(e));
    UnlockMethod::Passkey {
        password,
        credential_id,
        prf_output: Zeroizing::new(out.expose().to_vec()),
    }
}

fn add_phone_slot(c: &mut Client, label: String) -> Request {
    let password = secret("Master password: ");
    phone::check_available().unwrap_or_else(|e| die(e));
    let mut prf_input = [0u8; 32];
    vault_core::OsRandom
        .fill(&mut prf_input)
        .unwrap_or_else(|e| die(e));
    // Make sure the vault is open before the phone is asked.
    c.call(Request::ListSlots);
    eprintln!("Creating a passkey on your phone...");
    let made = phone::enroll(vault_hw::RP_ID, &prf_input, &phone_event).unwrap_or_else(|e| die(e));
    let out = match made.prf {
        Some(out) => out,
        None => {
            eprintln!("Passkey created. Now confirm it once more, so the vault can test it...");
            let cred = PasskeyCred {
                credential_id: made.credential_id.clone(),
                prf_input,
            };
            phone::prf(vault_hw::RP_ID, &[cred], &phone_event)
                .unwrap_or_else(|e| die(e))
                .1
        }
    };
    Request::AddPasskeySlot {
        password,
        credential_id: made.credential_id,
        prf_input,
        prf_output: Zeroizing::new(out.expose().to_vec()),
        label,
    }
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).map(|i| {
        args.get(i + 1)
            .cloned()
            .unwrap_or_else(|| die(format!("{name} needs a value")))
    })
}

fn positional(args: &[String], n: usize, what: &str) -> String {
    args.iter()
        .filter(|a| !a.starts_with("--"))
        .nth(n)
        .cloned()
        .unwrap_or_else(|| die(format!("missing {what}; see `vault help`")))
}

fn items(c: &mut Client) -> Vec<ItemSummary> {
    match c.call(Request::ListItems) {
        Response::Items(v) => v,
        _ => die("unexpected response"),
    }
}

fn slots(c: &mut Client) -> Vec<SlotInfo> {
    match c.call(Request::ListSlots) {
        Response::Slots(v) => v,
        _ => die("unexpected response"),
    }
}

/// Resolve a full ID or a unique hex prefix.
fn resolve<T>(ids: impl Iterator<Item = ([u8; 16], T)>, s: &str) -> ([u8; 16], T) {
    if let Some(id) = parse_id(s) {
        if let Some(hit) = ids.into_iter().find(|(i, _)| *i == id) {
            return hit;
        }
        die("no item or slot with that ID");
    }
    let s = s.to_ascii_lowercase();
    let mut hits: Vec<_> = ids.filter(|(i, _)| hex(i).starts_with(&s)).collect();
    match hits.len() {
        1 => hits.remove(0),
        0 => die("no item or slot with that ID"),
        _ => die("that ID prefix is ambiguous"),
    }
}

fn item_id(c: &mut Client, s: &str) -> [u8; 16] {
    resolve(items(c).into_iter().map(|i| (i.id, ())), s).0
}

fn get(c: &mut Client, id: [u8; 16]) -> ItemData {
    match c.call(Request::GetItem { id }) {
        Response::Item { item, .. } => item,
        _ => die("unexpected response"),
    }
}

fn short(id: &[u8; 16]) -> String {
    hex(&id[..4])
}

/// Ask for a field, showing the current value; Enter keeps it.
fn keep(prompt: &str, cur: &str) -> String {
    let shown = if cur.is_empty() {
        String::new()
    } else {
        format!(" [{cur}]")
    };
    let v = ask(&format!("{prompt}{shown}: "));
    if v.is_empty() { cur.to_owned() } else { v }
}

/// Ask for a secret field; Enter keeps it, '-' clears it.
fn keep_secret(prompt: &str, cur: &mut String) {
    let set = if cur.is_empty() { "" } else { ", '-' to clear" };
    let v = secret(&format!("{prompt} (Enter to keep{set}): "));
    match v.as_str() {
        "" => {}
        "-" => cur.clear(),
        s => *cur = s.to_owned(),
    }
}

fn edit_item(item: &mut ItemData, generate: bool, c: &mut Client) {
    item.title = keep("Title", &item.title);
    if item.title.is_empty() {
        die("a title is required");
    }
    match item.kind {
        ItemKind::Login => edit_login(item, generate, c),
        ItemKind::Note => {}
        // The website and key are fixed; the account name is only a label.
        ItemKind::Passkey => item.username = keep("Username", &item.username),
        ItemKind::Card => edit_card(item.card.get_or_insert_with(Card::default)),
        ItemKind::Identity => edit_identity(item.identity.get_or_insert_with(Identity::default)),
    }
    edit_fields(&mut item.fields);
    item.notes = keep("Notes", &item.notes);
}

fn edit_login(item: &mut ItemData, generate: bool, c: &mut Client) {
    item.username = keep("Username", &item.username);
    let url = keep("URL", item.urls.first().map_or("", |u| u.url.as_str()));
    if !url.is_empty() {
        let mode = if ask("Match the whole site including subdomains? [y/N]: ")
            .eq_ignore_ascii_case("y")
        {
            MatchMode::RegistrableDomain
        } else {
            MatchMode::Origin
        };
        let entry = UrlEntry {
            url: url.clone(),
            mode,
            allow_http: url.starts_with("http://"),
        };
        if item.urls.is_empty() {
            item.urls.push(entry)
        } else {
            item.urls[0] = entry
        }
    }
    if generate {
        if let Response::Generated(p) = c.call(Request::Generate {
            options: GenerateOptions {
                length: 24,
                symbols: true,
                avoid_ambiguous: false,
            },
        }) {
            item.password = p.to_string();
        }
        eprintln!("Generated a 24-character password.");
    } else {
        let p = secret("Password (Enter to keep): ");
        if !p.is_empty() {
            item.password = p.to_string();
        }
    }
    let t = secret("TOTP secret or otpauth:// URI (Enter to keep, '-' to remove): ");
    match t.as_str() {
        "" => {}
        "-" => item.totp = None,
        s => item.totp = Some(TotpConfig::parse(s).unwrap_or_else(|e| die(format!("TOTP: {e}")))),
    }
}

fn edit_card(card: &mut Card) {
    card.holder = keep("Name on card", &card.holder);
    keep_secret("Card number", &mut card.number);
    card.number = Card::clean_number(&card.number);
    if !card.number.is_empty() && !card.luhn_ok() {
        eprintln!("Note: that card number fails the checksum; check it for typos.");
    }
    loop {
        let e = keep("Expiry (MM/YY)", &card.expiry());
        if e.is_empty() {
            break;
        }
        match Card::parse_expiry(&e) {
            Some((m, y)) => {
                (card.exp_month, card.exp_year) = (m, y);
                break;
            }
            None => eprintln!("Type the expiry as MM/YY, for example 07/31."),
        }
    }
    keep_secret("Security code", &mut card.cvv);
    keep_secret("PIN", &mut card.pin);
}

fn edit_identity(id: &mut Identity) {
    for (label, field) in [
        ("Title (Mr, Ms, Dr...)", &mut id.honorific),
        ("First name", &mut id.given_name),
        ("Middle name", &mut id.middle_name),
        ("Last name", &mut id.family_name),
        ("Company", &mut id.company),
        ("Email", &mut id.email),
        ("Phone", &mut id.phone),
        ("Address line 1", &mut id.address1),
        ("Address line 2", &mut id.address2),
        ("Address line 3", &mut id.address3),
        ("City", &mut id.city),
        ("State / region", &mut id.region),
        ("Postcode", &mut id.postcode),
        ("Country", &mut id.country),
    ] {
        *field = keep(label, field);
    }
}

/// Edit existing custom fields, then offer to add more.
fn edit_fields(fields: &mut Vec<CustomField>) {
    for f in fields.iter_mut() {
        if f.kind == FieldKind::Hidden {
            keep_secret(&f.name, &mut f.value);
        } else {
            let v = keep(&format!("{} ('-' to clear)", f.name), &f.value);
            f.value = if v == "-" { String::new() } else { v };
        }
    }
    fields.retain(|f| !f.value.is_empty());
    loop {
        let name = ask("Add a custom field? Name (Enter to finish): ");
        if name.is_empty() {
            break;
        }
        let hidden = ask("Hide its value like a password? [y/N]: ").eq_ignore_ascii_case("y");
        let value = if hidden {
            secret("Value: ").to_string()
        } else {
            ask("Value: ")
        };
        fields.push(CustomField {
            name,
            value,
            kind: if hidden {
                FieldKind::Hidden
            } else {
                FieldKind::Text
            },
        });
    }
}

/// What `show` prints for a secret: the value with `--reveal`, else stars.
fn masked(value: &str, reveal: bool) -> &str {
    if reveal || value.is_empty() {
        value
    } else {
        "******** (use --reveal)"
    }
}

/// Item kind from the first word after the command, if there is one.
fn kind_arg(rest: &[String]) -> Option<ItemKind> {
    let k = rest.iter().find(|a| !a.starts_with("--"))?;
    let singular = match k.as_str() {
        "identities" => "identity",
        k => k.strip_suffix('s').unwrap_or(k),
    };
    Some(ItemKind::from_name(singular).unwrap_or_else(|| {
        die(format!(
            "unknown item kind {k}; use login, note, card, identity or key"
        ))
    }))
}

/// `vault ls | head` closes the pipe early: end quietly, as a program killed
/// by SIGPIPE would (exit status 141), instead of printing a panic.
fn quiet_on_broken_pipe() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or("");
        if msg.contains("failed printing to stdout") && msg.contains("Broken pipe") {
            std::process::exit(141);
        }
        default(info);
    }));
}

fn main() {
    // Before any password is read or item received (vault_ipc::harden).
    vault_ipc::harden::harden_client("vault");
    quiet_on_broken_pipe();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        println!("{HELP}");
        return;
    };
    let rest = &args[1..];

    match cmd {
        "help" | "-h" | "--help" => println!("{HELP}"),
        "version" | "-V" | "--version" => println!("vault {}", vault_ipc::VERSION),
        "init" => {
            let mut c = Client::connect();
            let password = new_password("New master password (at least 8 characters): ");
            eprintln!("Creating the vault (this takes a few seconds)...");
            let Response::Initialized {
                recovery_code,
                token,
            } = c.call(Request::Init {
                password,
                client_name: "vault-cli".into(),
            })
            else {
                die("unexpected response")
            };
            save_token(&token);
            println!(
                "Vault created and unlocked.\n\nRECOVERY CODE (shown once; write it down and store it offline):\n\n    {}\n",
                recovery_code.as_str()
            );
            println!("It unlocks the vault on its own. Anyone who has it can read your vault.");
        }
        "pair" => {
            let mut c = Client::connect();
            let scope = if rest.iter().any(|a| a == "--autofill") {
                ClientScope::Autofill
            } else {
                ClientScope::Full
            };
            let by_method = ["--password", "--fido2", "--phone", "--tpm", "--recovery"]
                .iter()
                .any(|m| rest.iter().any(|a| a == m));
            let Response::Status(s) = c.call(Request::Status) else {
                die("unexpected response")
            };
            if !s.initialized {
                die("no vault exists yet; run `vault init` first");
            }
            if !by_method {
                eprintln!("Approve the request in the window vaultd opens...");
            }
            let Response::Paired { token } = c.call(Request::Pair {
                client_name: "vault-cli".into(),
                scope,
                method: by_method.then(|| method(rest)),
            }) else {
                die("unexpected response")
            };
            save_token(&token);
            println!("Paired.");
        }
        "status" => {
            let Response::Status(s) = Client::connect().call(Request::Status) else {
                die("unexpected response")
            };
            println!(
                "vault:     {}",
                if !s.initialized {
                    "none (run `vault init`)"
                } else if s.unlocked {
                    "unlocked"
                } else {
                    "locked"
                }
            );
            if let Some(g) = s.generation {
                println!("generation: {g}");
            }
            if let Some(t) = s.idle_lock_in {
                println!("auto-lock in: {t} s");
            }
            if s.quick_unlock.supported {
                print_quick(&s.quick_unlock);
            }
            println!(
                "paired:    {}",
                if load_token().is_some() { "yes" } else { "no" }
            );
            if let Some(sync) = &s.sync {
                print_sync(sync);
            }
            if s.rollback_detected {
                println!(
                    "WARNING: the vault file is older than one vaultd saw before. Someone may have restored an old copy. Writes are refused."
                );
            }
        }
        "sync" => {
            let mut c = Client::connect();
            let req = match rest.first().map(String::as_str) {
                None => Request::Status,
                Some("on") => {
                    let file = rest
                        .get(1)
                        .unwrap_or_else(|| die("usage: vault sync on FILE"));
                    Request::SetSync {
                        path: Some(sync_file(file).display().to_string()),
                    }
                }
                Some("off") => Request::SetSync { path: None },
                Some("now") => Request::SyncNow,
                Some(other) => die(format!("unknown sync command {other}; see `vault help`")),
            };
            let was_new = rest.first().is_some_and(|a| a == "on") && load_token().is_none();
            let Response::Status(s) = c.call(req) else {
                die("unexpected response")
            };
            match &s.sync {
                Some(sync) => print_sync(sync),
                None => print_sync_options(),
            }
            if was_new && s.initialized {
                println!("Joined. Pair this client with `vault pair --password`.");
            }
        }
        "unlock" => {
            let method = if rest.iter().any(|a| a == "--hello" || a == "--touch-id") {
                // Ask only when vaultd will accept the check, so a refused
                // quick unlock does not first ask the user to confirm.
                let Response::Status(s) = Client::connect().call(Request::Status) else {
                    die("unexpected response")
                };
                if !s.unlocked && s.quick_unlock.until.is_none() {
                    die(
                        "quick unlock is not available now: unlock with your password (or another method) first",
                    );
                }
                eprintln!("{CONFIRM}");
                UnlockMethod::Hello
            } else {
                method(rest)
            };
            Client::connect().call(Request::Unlock { method });
            println!("Unlocked.");
        }
        "lock" => {
            if rest.iter().any(|a| a == "--full") {
                Client::connect().call(Request::LockFully);
                println!("Locked. The next unlock needs your password or another full method.");
            } else {
                Client::connect().call(Request::Lock);
                println!("Locked.");
            }
        }
        "quick-unlock" => {
            let mut c = Client::connect();
            let req = match rest.first().map(String::as_str) {
                None => Request::Status,
                Some("off" | "0") => Request::SetQuickUnlock { hours: 0 },
                Some(h) => {
                    let hours = h.parse().unwrap_or_else(|_| {
                        die("usage: vault quick-unlock [HOURS|off], HOURS from 1 to 24")
                    });
                    eprintln!("{CONFIRM}");
                    Request::SetQuickUnlock { hours }
                }
            };
            let Response::Status(s) = c.call(req) else {
                die("unexpected response")
            };
            if !s.quick_unlock.supported {
                die(
                    "quick unlock needs Windows Hello, Touch ID or (on Linux) polkit, which this \
                     system does not have",
                );
            }
            print_quick(&s.quick_unlock);
        }
        "ls" => {
            // SSH and OpenPGP keys are stored as logins that carry a key;
            // list them as keys, and let `vault ls keys` pick them out.
            let keys_only = rest
                .iter()
                .find(|a| !a.starts_with("--"))
                .is_some_and(|k| k == "key" || k == "keys");
            let only = if keys_only { None } else { kind_arg(rest) };
            let mut notes = QuantumNotes::default();
            for i in items(&mut Client::connect()) {
                let is_key = i.key.is_some();
                if only.is_some_and(|k| k != i.kind || is_key) || (keys_only && !is_key) {
                    continue;
                }
                let totp = if i.has_totp { "  [totp]" } else { "" };
                let pq = notes.label(&i);
                let shared = i
                    .collection
                    .as_ref()
                    .map(|(_, n)| format!("  [shared: {n}]"))
                    .unwrap_or_default();
                let kind = if i.key.is_some() {
                    "key"
                } else {
                    i.kind.name()
                };
                println!(
                    "{}  {:<8} {:<28} {:<24} {}{totp}{shared}{pq}",
                    short(&i.id),
                    kind,
                    i.title,
                    i.subtitle,
                    i.urls.join(" ")
                );
            }
            notes.print();
        }
        "show" => {
            let mut c = Client::connect();
            let id = item_id(&mut c, &positional(rest, 0, "ID"));
            let it = get(&mut c, id);
            let reveal = rest.iter().any(|a| a == "--reveal");
            let line = |label: &str, value: &str| {
                if !value.is_empty() {
                    println!("{:<16}{value}", format!("{label}:"));
                }
            };
            line("id", &hex(&id));
            line("kind", it.kind.label());
            line("title", &it.title);
            match it.kind {
                ItemKind::Login => {
                    line("username", &it.username);
                    line("password", masked(&it.password, reveal));
                    for u in &it.urls {
                        let mode = match u.mode {
                            MatchMode::Origin => "exact origin",
                            MatchMode::RegistrableDomain => "whole site",
                        };
                        let http = if u.allow_http { ", http allowed" } else { "" };
                        line("url", &format!("{} ({mode}{http})", u.url));
                    }
                    if it.totp.is_some() {
                        line("totp", &format!("yes (vault totp {})", short(&id)));
                    }
                }
                ItemKind::Note => {}
                ItemKind::Passkey => {
                    line("username", &it.username);
                    for u in &it.urls {
                        line("website", &u.url);
                    }
                }
                ItemKind::Card => {
                    let card = it.card.clone().unwrap_or_default();
                    line("name on card", &card.holder);
                    line("card", &card.describe());
                    if reveal {
                        line("number", &card.number);
                    }
                    line("expires", &card.expiry());
                    line("security code", masked(&card.cvv, reveal));
                    line("PIN", masked(&card.pin, reveal));
                }
                ItemKind::Identity => {
                    let i = it.identity.clone().unwrap_or_default();
                    let name = [i.honorific.as_str(), &i.full_name()]
                        .iter()
                        .filter(|s| !s.is_empty())
                        .copied()
                        .collect::<Vec<_>>()
                        .join(" ");
                    line("name", &name);
                    line("company", &i.company);
                    line("email", &i.email);
                    line("phone", &i.phone);
                    let address: Vec<&str> = [
                        &i.address1,
                        &i.address2,
                        &i.address3,
                        &i.city,
                        &i.region,
                        &i.postcode,
                        &i.country,
                    ]
                    .into_iter()
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
                    .collect();
                    line("address", &address.join(", "));
                }
            }
            for f in &it.fields {
                let v = if f.kind == FieldKind::Hidden {
                    masked(&f.value, reveal)
                } else {
                    &f.value
                };
                line(&f.name, v);
            }
            // A secure note's text is its secret.
            let secret_note = it.kind == ItemKind::Note;
            line("notes", masked(&it.notes, reveal || !secret_note));
        }
        "add" => {
            let mut c = Client::connect();
            let mut item = ItemData::new(kind_arg(rest).unwrap_or_default(), "");
            edit_item(&mut item, rest.iter().any(|a| a == "--generate"), &mut c);
            let Response::ItemSaved { id } = c.call(Request::PutItem { id: None, item }) else {
                die("unexpected response")
            };
            println!("Saved {}.", short(&id));
        }
        "edit" => {
            let mut c = Client::connect();
            let id = item_id(&mut c, &positional(rest, 0, "ID"));
            let mut item = get(&mut c, id);
            edit_item(&mut item, rest.iter().any(|a| a == "--generate"), &mut c);
            c.call(Request::PutItem { id: Some(id), item });
            println!("Saved {}.", short(&id));
        }
        "health" => health_report(rest),
        "rm" => {
            let mut c = Client::connect();
            let id = item_id(&mut c, &positional(rest, 0, "ID"));
            c.call(Request::DeleteItem { id });
            println!("Moved to the trash for 30 days (`vault restore ID` brings it back).");
        }
        "trash" => {
            let Response::Trash(list) = Client::connect().call(Request::ListTrash) else {
                die("unexpected response")
            };
            if list.is_empty() {
                println!("the trash is empty");
            }
            for t in list {
                println!(
                    "{}  {:<30} deleted {}, gone {}",
                    short(&t.id),
                    t.title,
                    utc(t.trashed_at),
                    utc(t.purge_at)
                );
            }
        }
        "restore" | "purge" => {
            let mut c = Client::connect();
            let Response::Trash(list) = c.call(Request::ListTrash) else {
                die("unexpected response")
            };
            let id = resolve(
                list.into_iter().map(|t| (t.id, ())),
                &positional(rest, 0, "ID"),
            )
            .0;
            if cmd == "restore" {
                c.call(Request::RestoreItem { id });
                println!("Restored.");
            } else {
                c.call(Request::PurgeItem { id });
                println!("Deleted for good.");
            }
        }
        "empty-trash" => {
            Client::connect().call(Request::EmptyTrash);
            println!("The trash is empty.");
        }
        "history" => {
            let mut c = Client::connect();
            let id = item_id(&mut c, &positional(rest, 0, "ID"));
            let Response::History(list) = c.call(Request::PasswordHistory { id }) else {
                die("unexpected response")
            };
            if list.is_empty() {
                println!("no earlier passwords");
            }
            for (t, p) in list {
                println!("{}  {}", utc(t), p.as_str());
            }
        }
        "totp" => {
            let mut c = Client::connect();
            let id = item_id(&mut c, &positional(rest, 0, "ID"));
            let Response::Totp { code, remaining } = c.call(Request::Totp { id }) else {
                die("unexpected response")
            };
            println!("{} ({remaining} s left)", code.as_str());
        }
        "find" => {
            let origin = positional(rest, 0, "ORIGIN");
            let Response::Items(v) = Client::connect().call(Request::FindForOrigin { origin })
            else {
                die("unexpected response")
            };
            for i in v {
                println!("{}  {:<28} {}", short(&i.id), i.title, i.subtitle);
            }
        }
        "gen" => {
            let has = |f: &str| rest.iter().any(|a| a == f);
            let style = if has("--apple") {
                PasswordStyle::Apple
            } else if has("--words") {
                let words = rest
                    .iter()
                    .skip_while(|a| *a != "--words")
                    .nth(1)
                    .filter(|a| !a.starts_with("--"))
                    .map_or(3, |v| {
                        v.parse()
                            .unwrap_or_else(|_| die("--words takes a number from 3 to 10"))
                    });
                PasswordStyle::Words {
                    words,
                    separator: flag_value(rest, "--separator").unwrap_or_default(),
                    capitalize: !has("--no-capitals"),
                    number_and_symbol: has("--number-and-symbol"),
                }
            } else {
                let length = flag_value(rest, "--length").map_or(24, |v| {
                    v.parse()
                        .unwrap_or_else(|_| die("--length must be a number"))
                });
                PasswordStyle::Random(GenerateOptions {
                    length,
                    symbols: !has("--no-symbols"),
                    avoid_ambiguous: has("--no-ambiguous"),
                })
            };
            let Response::Generated(p) = Client::connect().call(Request::GenerateStyled { style })
            else {
                die("unexpected response")
            };
            println!("{}", p.as_str());
        }
        "import" => {
            let format = match positional(rest, 0, "format").as_str() {
                "bitwarden" => ImportFormat::BitwardenJson,
                "csv" | "apple" => ImportFormat::BrowserCsv,
                "zoho" => ImportFormat::ZohoCsv,
                f => die(format!(
                    "unknown format {f}; use bitwarden, csv, apple or zoho"
                )),
            };
            let path = positional(rest, 1, "FILE");
            let data = Zeroizing::new(
                std::fs::read_to_string(&path).unwrap_or_else(|e| die(format!("{path}: {e}"))),
            );
            let Response::Imported {
                added,
                duplicates,
                conflicts,
                conflict_sites,
            } = Client::connect().call(Request::Import { format, data })
            else {
                die("unexpected response")
            };
            println!("Imported {added} items; skipped {duplicates} already in the vault.");
            if conflicts > 0 {
                println!(
                    "{conflicts} logins have the same site and user name as an existing one but a \
                     different password. Both were kept; the new ones are noted. Review them:"
                );
                for site in &conflict_sites {
                    println!("  ! {site}");
                }
            }
            println!("Delete {path} now: it holds your passwords in plain text.");
        }
        "snapshots" => {
            let Response::Snapshots(list) = Client::connect().call(Request::Snapshots) else {
                die("unexpected response")
            };
            if list.is_empty() {
                println!("no snapshots yet");
            }
            for s in list {
                println!(
                    "{}  {:>9} bytes  {}",
                    utc(s.taken),
                    s.size,
                    s.name.trim_end_matches(".svault")
                );
            }
        }
        "devices" => devices(rest),
        "activity"
            if rest.iter().any(|a| a == "--settings" || a == "--confirm")
                || flag_value(rest, "--detail").is_some()
                || flag_value(rest, "--keep").is_some() =>
        {
            let mut c = Client::connect();
            let Response::ActivitySettings {
                full_detail,
                keep_days,
                pending,
            } = c.call(Request::ActivitySettings)
            else {
                die("unexpected response")
            };
            let confirm = rest.iter().any(|a| a == "--confirm");
            let (base_detail, base_keep) = match (confirm, pending) {
                (true, Some(p)) => p,
                (true, None) => die("no settings from another device are waiting"),
                _ => (full_detail, keep_days),
            };
            let detail = match flag_value(rest, "--detail").as_deref() {
                None => base_detail,
                Some("full") => true,
                Some("unlocks") => false,
                Some(_) => die("--detail is full or unlocks"),
            };
            let keep = match flag_value(rest, "--keep") {
                None => base_keep,
                Some(k) => k
                    .parse()
                    .ok()
                    .filter(|k| vault_core::actlog::KEEP_CHOICES.contains(k))
                    .unwrap_or_else(|| die("--keep is 30, 90 or 365 (days)")),
            };
            let (full_detail, keep_days, pending) = if (detail, keep) != (full_detail, keep_days) {
                let set = |proof| Request::SetActivitySettings {
                    full_detail: detail,
                    keep_days: keep,
                    proof,
                };
                let mut r = c.try_call(set(None));
                if matches!(&r, Response::Error(m) if m.contains("master password")) {
                    let password = secret("Master password (to log less or keep less): ");
                    r = c.try_call(set(Some(UnlockMethod::Password { password })));
                }
                match r {
                    Response::ActivitySettings {
                        full_detail,
                        keep_days,
                        pending,
                    } => (full_detail, keep_days, pending),
                    Response::Error(m) => die(m),
                    _ => die("unexpected response"),
                }
            } else {
                (full_detail, keep_days, pending)
            };
            let words = |full: bool| {
                if full {
                    "full (item events, with the item)"
                } else {
                    "unlocks only (no item events, no items named)"
                }
            };
            println!("detail: {}\nkeep:   {keep_days} days", words(full_detail));
            if let Some((d, k)) = pending {
                println!(
                    "another device set: {}, {k} days. It logs less or keeps less, so it \
                     is not used here until you confirm it: vault activity --confirm",
                    words(d)
                );
            }
        }
        "activity" if flag_value(rest, "--verify").is_some() => {
            verify_activity(&flag_value(rest, "--verify").unwrap_or_default());
        }
        "activity"
            if rest.iter().any(|a| a == "--all-devices")
                || flag_value(rest, "--export").is_some() =>
        {
            let Response::ActivityAll { vault_id, devices } =
                Client::connect().call(Request::ActivityAll)
            else {
                die("unexpected response")
            };
            if let Some(file) = flag_value(rest, "--export") {
                export_activity(&file, &vault_id, &devices);
                println!("wrote {file}");
                exit(0);
            }
            let mut lines: Vec<(u64, u64, String, &vault_ipc::LogLine)> = Vec::new();
            for d in &devices {
                println!(
                    "device {:016x}{}{}: {}",
                    d.device_id,
                    d.name
                        .as_ref()
                        .map(|n| format!(" \"{n}\""))
                        .unwrap_or_default(),
                    if d.own { " (this one)" } else { "" },
                    d.status
                );
                for e in &d.entries {
                    lines.push((e.time, d.device_id, d.status.clone(), e));
                }
            }
            lines.sort_by_key(|l| std::cmp::Reverse((l.0, l.1, l.3.seq)));
            for (_, dev, _, e) in lines {
                let what = match (&e.title, e.item) {
                    (Some(t), _) => format!("  {t}"),
                    (None, Some(_)) => "  deleted item".to_owned(),
                    (None, None) => String::new(),
                };
                println!(
                    "{}  {:08x}  {:<22} {}{}{}{}",
                    utc(e.time),
                    dev & 0xffff_ffff,
                    e.event,
                    e.client,
                    what,
                    if e.detail.is_empty() {
                        String::new()
                    } else {
                        format!("  [{}]", e.detail)
                    },
                    if e.ok { "" } else { "  (failed)" }
                );
            }
        }
        "panic" => {
            let all = !rest.iter().any(|a| a == "--local");
            match Client::connect().call(Request::Panic { all }) {
                Response::Panicked { sent_to: Some(dir) } => println!(
                    "Locked. The lock for your other devices is in {dir}; each locks when it sees it (seconds to minutes, only while it is on and syncing). Their next unlock needs the full password and key."
                ),
                _ => println!(
                    "Locked. The next unlock needs the full password and key, not quick unlock."
                ),
            }
        }
        "activity" => {
            let limit = flag_value(rest, "--last")
                .and_then(|n| n.parse().ok())
                .unwrap_or(30);
            let Response::Activity(list) = Client::connect().call(Request::Activity { limit })
            else {
                die("unexpected response")
            };
            if list.is_empty() {
                println!("nothing logged yet");
            }
            for a in list {
                println!(
                    "{}  {:<14} {}{}",
                    utc(a.time),
                    a.event,
                    a.who,
                    if a.ok { "" } else { "  (failed)" }
                );
            }
        }
        "backup" => {
            let file = positional(rest, 0, "FILE");
            let force = rest.iter().any(|a| a == "--force");
            let snapshot = flag_value(rest, "--snapshot");
            let Response::Bytes(bytes) = Client::connect().call(Request::ExportVault { snapshot })
            else {
                die("unexpected response")
            };
            let mut o = std::fs::OpenOptions::new();
            o.write(true);
            if force {
                o.create(true).truncate(true);
            } else {
                o.create_new(true);
            }
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(&file).unwrap_or_else(|e| {
                die(format!(
                    "cannot write {file}: {e} (use --force to replace it)"
                ))
            });
            std::io::Write::write_all(&mut f, &bytes)
                .and_then(|()| f.sync_all())
                .unwrap_or_else(|e| die(format!("cannot write {file}: {e}")));
            println!(
                "saved {} bytes to {file}. The file is encrypted: it opens with your password, \
                 key or recovery code as they were when it was saved.",
                bytes.len()
            );
        }
        "slots" => {
            for s in slots(&mut Client::connect()) {
                println!("{}  {:<9} {}", short(&s.id), s.kind, s.label);
                if let Some(w) = &s.warning {
                    println!("{:8}  note: {w}", "");
                }
            }
        }
        "add-slot" => {
            let mut c = Client::connect();
            let label = flag_value(rest, "--label").unwrap_or_default();
            let req = match positional(rest, 0, "slot kind").as_str() {
                "password" => Request::AddPasswordSlot {
                    password: new_password("Password for the new slot: "),
                    label,
                },
                "fido2" => {
                    let password = secret("Master password: ");
                    let require_uv = rest.iter().any(|a| a == "--uv");
                    // Windows asks for the PIN in its own window. Elsewhere a
                    // key with a PIN set may want it even for a touch-only slot.
                    let pin = if cfg!(windows) {
                        None
                    } else if require_uv {
                        Some(secret("Security key PIN: "))
                    } else {
                        optional(secret("Security key PIN (Enter if the key has none): "))
                    };
                    eprintln!(
                        "Touch your security key (twice: once to create, once to confirm)..."
                    );
                    Request::AddFido2Slot {
                        password,
                        pin,
                        require_uv,
                        label,
                    }
                }
                "phone" => add_phone_slot(&mut c, label),
                "tpm" => {
                    let password = secret("Master password: ");
                    let pin = if rest.iter().any(|a| a == "--pin") {
                        Some(new_password("New TPM PIN: "))
                    } else {
                        None
                    };
                    Request::AddTpmSlot {
                        password,
                        pin,
                        bind_pcr7: rest.iter().any(|a| a == "--pcr7"),
                        label,
                    }
                }
                "recovery" => Request::AddRecoverySlot { label },
                k => die(format!("unknown slot kind {k}")),
            };
            let Response::SlotAdded { id, recovery_code } = c.call(req) else {
                die("unexpected response")
            };
            println!("Added slot {} and test-unlocked it.", short(&id));
            if let Some(code) = recovery_code {
                println!("\nRECOVERY CODE (shown once):\n\n    {}\n", code.as_str());
            }
        }
        "rm-slot" => {
            let mut c = Client::connect();
            let all = slots(&mut c);
            let (id, _) = resolve(
                all.into_iter().map(|s| (s.id, ())),
                &positional(rest, 0, "SLOT"),
            );
            c.call(Request::RemoveSlot { slot: id });
            println!(
                "Removed. The vault key is unchanged; use `vault revoke` if the factor may be compromised."
            );
        }
        "revoke" => {
            let mut c = Client::connect();
            let all = slots(&mut c);
            let list = flag_value(rest, "--keep")
                .unwrap_or_else(|| die("--keep SLOT[,SLOT..] is required"));
            let mut keep = Vec::new();
            for s in list.split(',') {
                let (id, info) = resolve(all.iter().map(|i| (i.id, i.clone())), s.trim());
                if info.warning.as_deref() == Some(vault_core::OLD_WIN_TPM_SLOT) {
                    die(format!(
                        "slot {}: {}",
                        short(&id),
                        vault_hw::OLD_WIN_TPM_NOT_KEPT
                    ));
                }
                eprintln!("Prove slot {} ({}, {}):", short(&id), info.kind, info.label);
                let m = match info.kind.as_str() {
                    "recovery" => vec!["--recovery".to_string()],
                    // Phone passkeys are FIDO2 slots too.
                    "fido2" if ask("Security key or phone? [K/p]: ").trim() == "p" => {
                        vec!["--phone".to_string()]
                    }
                    "fido2" => vec!["--fido2".to_string()],
                    "tpm" => vec!["--tpm".to_string()],
                    _ => vec![],
                };
                keep.push((id, method(&m)));
            }
            let Response::Revoked {
                removed,
                old_windows_removed,
            } = c.call(Request::Revoke { keep })
            else {
                die("unexpected response")
            };
            println!("Vault key rotated. Removed {} slot(s):", removed.len());
            for id in removed {
                let old = if old_windows_removed.contains(&id) {
                    "  (old Windows Hello slot, no longer used)"
                } else {
                    ""
                };
                println!("  {}{old}", short(&id));
            }
            println!("Copies of the old file can still be opened with the old factors.");
        }
        "apps" => apps(rest),
        "cloud" => cloud::cloud(rest),
        "share" => share::share(rest),
        "send" => send::send(rest),
        "verify-release" => release::verify_release(rest),
        // Hidden: for the release owner and the release workflow.
        "release-key" => release::release_key(rest),
        "code" | "codes" => code(rest),
        "recovery" => recovery(rest),
        "ssh" => ssh(rest),
        "pgp" => pgp(rest),
        "item" => item(rest),
        _ => die(format!("unknown command {cmd}; see `vault help`")),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `vault recovery ...`.
fn recovery(args: &[String]) {
    match args.first().map(String::as_str) {
        None | Some("sheet") => recovery_sheet(args),
        Some(other) => die(format!(
            "unknown recovery command {other}; see `vault help`"
        )),
    }
}

/// `vault recovery sheet`: print the emergency sheet to the terminal only
/// (no PDF), then type two groups of the new code back before the old
/// sheet's slot is removed (emergency-sheet.md 1, 4, 11).
fn recovery_sheet(args: &[String]) {
    let label = flag_value(args, "--label").unwrap_or_default();
    let mut c = Client::connect();
    let Response::SlotAdded { recovery_code, .. } = c.call(Request::RecoverySheetBegin { label })
    else {
        die("unexpected response")
    };
    let code = recovery_code.unwrap_or_else(|| die("the sheet's slot carries no recovery code"));
    println!("{}", vault_core::sheet::TITLE);
    println!();
    println!("RECOVERY CODE (shown once; write it down and store it offline):");
    println!();
    println!("    {}", code.as_str());
    println!();
    println!("Steps to get back into the vault:");
    for step in vault_core::sheet::STEPS {
        println!("  {step}");
    }
    println!();
    println!("{}", vault_core::sheet::WARNING);
    println!();
    eprintln!(
        "The code now sits in this terminal's scrollback: anyone who can see your \n\
         screen, a recording, or the terminal's history can read it. Clear the \n\
         scrollback or close this terminal once the code is safely stored."
    );
    // Type back two groups chosen at random (emergency-sheet.md 1, 4): an
    // earlier sheet's slot is removed only after this check.
    let groups = sheet_groups(code.as_str());
    let (a, b) =
        pick_two_groups(&mut vault_core::OsRandom, groups.len()).unwrap_or_else(|e| die(e));
    for (n, idx) in [(1, a), (2, b)] {
        let want = groups[idx];
        loop {
            print!(
                "Type back group {n} of the code above (group {}): ",
                idx + 1
            );
            io::stdout().flush().ok();
            let got = line_from_stdin().unwrap_or_else(|| {
                die("stdin ended before the sheet was confirmed; the new slot stays until you remove it or confirm it another way")
            });
            if normalize_group(&got) == want {
                break;
            }
            eprintln!(
                "That is not what group {} says; look again and type it once more.",
                idx + 1
            );
        }
    }
    c.call(Request::RecoverySheetConfirm);
    println!("Confirmed. An earlier emergency sheet's code no longer opens the vault.");
}

/// The groups of a recovery code as displayed: six characters, dash-separated.
fn sheet_groups(code: &str) -> Vec<&str> {
    code.split('-').collect()
}

/// Two different group indices, chosen at random.
fn pick_two_groups(
    rng: &mut dyn SecureRandom,
    n: usize,
) -> Result<(usize, usize), vault_core::Error> {
    if n < 2 {
        die("a recovery code has fewer than two groups");
    }
    loop {
        let mut buf = [0u8; 2];
        rng.fill(&mut buf)?;
        // Rejection keeps the choice uniform.
        let limit = 256 - (256 % n);
        if usize::from(buf[0]) < limit && usize::from(buf[1]) < limit {
            let (i, j) = ((buf[0] as usize) % n, (buf[1] as usize) % n);
            if i != j {
                return Ok((i, j));
            }
        }
    }
}

/// Typed text as a group to compare against: capitals, nothing else.
fn normalize_group(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_uppercase)
        .collect()
}

/// `vault code ...`.
/// `vault item ...`: commands that act on one item.
fn item(args: &[String]) {
    let Some(sub) = args.first().map(String::as_str) else {
        die("usage: vault item reauth ID on|off");
    };
    let rest = &args[1..];
    match sub {
        "reauth" => {
            let on = match positional(rest, 1, "on|off").to_lowercase().as_str() {
                "on" => true,
                "off" => false,
                other => die(format!("usage: vault item reauth ID on|off, not {other}")),
            };
            let mut c = Client::connect();
            let id = item_id(&mut c, &positional(rest, 0, "ID"));
            match c.call(Request::SetItemReauth { id, on }) {
                Response::Ok => println!(
                    "{}: ask again {}",
                    short(&id),
                    if on { "on" } else { "off" }
                ),
                Response::Error(m) => die(m),
                _ => die("unexpected response"),
            }
        }
        _ => die(format!("unknown item command {sub}; see `vault help`")),
    }
}

fn code(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("add") => code_add(&args[1..]),
        None | Some("ls") => {
            let mut c = Client::connect();
            let list: Vec<ItemSummary> = items(&mut c).into_iter().filter(|i| i.has_totp).collect();
            if list.is_empty() {
                println!("No one-time codes yet. Add one with `vault code add`.");
            }
            for i in list {
                let Response::Totp { code, remaining } = c.call(Request::Totp { id: i.id }) else {
                    die("unexpected response")
                };
                println!(
                    "{}  {:<10} {:>3} s  {:<28} {}",
                    short(&i.id),
                    code.as_str(),
                    remaining,
                    i.title,
                    i.subtitle
                );
            }
        }
        Some(other) => die(format!(
            "unknown code command {other}; use `vault code add` or `vault code ls`"
        )),
    }
}

/// `vault code add`: the setup key is never taken from the command line,
/// where it would stay in the shell's history.
fn code_add(args: &[String]) {
    let input: Secret = match flag_value(args, "--qr") {
        Some(path) => {
            let bytes = std::fs::read(&path).unwrap_or_else(|e| die(format!("{path}: {e}")));
            vault_import::qr::otpauth_from_image(&bytes)
                .unwrap_or_else(|e| die(format!("{path}: {e}")))
        }
        None => secret("Setup key or otpauth:// link: "),
    };
    let totp = TotpConfig::parse(&input).unwrap_or_else(|_| {
        die("that is not a setup key or otpauth:// link; copy it again from the site")
    });
    let now = unix_now();
    let first = totp.code_at(now).unwrap_or_else(|e| die(e));
    eprintln!(
        "Current code: {first} ({} s left). Type it on the site to finish turning on two-step sign-in.",
        totp.remaining(now)
    );
    let title = flag_value(args, "--title").unwrap_or_default();
    let account = flag_value(args, "--account").unwrap_or_default();
    let mut c = Client::connect();
    let list = items(&mut c);
    let logins = || {
        list.iter()
            .filter(|i| i.kind == ItemKind::Login && i.key.is_none())
    };
    let tty = io::stdin().is_terminal();
    let target = match flag_value(args, "--to") {
        Some(s) => {
            let (id, ()) = resolve(logins().map(|i| (i.id, ())), &s);
            Some(id)
        }
        // The link names the site: offer the one login it fits, if any.
        None if tty && title.is_empty() => {
            let (issuer, _) = TotpConfig::label(&input).unwrap_or_default();
            let issuer = issuer.to_lowercase();
            let fits: Vec<&ItemSummary> = logins()
                .filter(|i| {
                    !issuer.is_empty()
                        && !i.has_totp
                        && (i.title.to_lowercase().contains(&issuer)
                            || i.urls.iter().any(|u| u.to_lowercase().contains(&issuer)))
                })
                .collect();
            match fits.as_slice() {
                [one]
                    if !ask(&format!(
                        "Put it on your login {} ({})? [Y/n]: ",
                        one.title,
                        short(&one.id)
                    ))
                    .eq_ignore_ascii_case("n") =>
                {
                    Some(one.id)
                }
                _ => None,
            }
        }
        None => None,
    };
    let (id, item) = match target {
        Some(id) => {
            let mut item = get(&mut c, id);
            if item.totp.is_some() && !args.iter().any(|a| a == "--replace") {
                let replace = tty
                    && ask(&format!(
                        "{} already has a code. Replace it? [y/N]: ",
                        item.title
                    ))
                    .eq_ignore_ascii_case("y");
                if !replace {
                    die("kept the code it has (use --replace to swap it)");
                }
            }
            item.totp = Some(totp);
            (Some(id), item)
        }
        None => {
            let (mut title, mut username) =
                TotpConfig::login_names(&input, &title, &account).unwrap_or_default();
            if title.is_empty() {
                if !tty {
                    die("give the code a name with --title, such as the site it's for");
                }
                title = ask("Title (the site it's for): ");
                if title.trim().is_empty() {
                    die("a title is required");
                }
                if username.is_empty() {
                    username = ask("Username or email on that site (Enter for none): ");
                }
            }
            let mut item = ItemData::new(ItemKind::Login, title.trim());
            item.username = username;
            item.totp = Some(totp);
            (None, item)
        }
    };
    let name = item.title.clone();
    let Response::ItemSaved { id: saved } = c.call(Request::PutItem { id, item }) else {
        die("unexpected response")
    };
    println!(
        "Added the code to {name} ({}). See it with `vault totp {}`.",
        short(&saved),
        short(&saved)
    );
}

/// `vault apps ...`.
fn apps(args: &[String]) {
    let mut c = Client::connect();
    match args.first().map(String::as_str) {
        None | Some("ls") => {
            let Response::AppApprovals(list) = c.call(Request::AppApprovals) else {
                die("unexpected response")
            };
            if list.is_empty() {
                println!("No program is allowed to use app passwords (since vaultd started).");
                return;
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            for a in list {
                println!(
                    "{}  (allowed {} ago)",
                    a.program,
                    duration(now.saturating_sub(a.since))
                );
            }
        }
        Some("revoke") => {
            let program = match args.get(1).map(String::as_str) {
                Some("--all") => None,
                Some(p) => Some(p.to_owned()),
                None => die("usage: vault apps revoke PROGRAM|--all"),
            };
            let all = program.is_none();
            let Response::Ok = c.call(Request::RevokeAppApproval { program }) else {
                die("unexpected response")
            };
            println!(
                "{}",
                if all {
                    "Every approval taken back."
                } else {
                    "Approval taken back."
                }
            );
        }
        Some("import") => {
            eprintln!(
                "Reading the Secret Service (GNOME Keyring or KWallet may ask for its password)..."
            );
            let Response::AppPasswordsImported {
                imported,
                already,
                skipped,
            } = c.call(Request::ImportAppPasswords)
            else {
                die("unexpected response")
            };
            println!("Imported {imported} app password(s); {already} were already in the vault.");
            for s in skipped {
                println!("Not imported, still locked: {s}");
            }
        }
        Some(other) => die(format!("unknown apps command {other}; see `vault help`")),
    }
}

/// "5 min", "2 h", "3 days".
fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min", secs / 60),
        3600..86400 => format!("{} h", secs / 3600),
        _ => format!("{} days", secs / 86400),
    }
}

/// `vault ssh ...`.
fn ssh(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("ls");
    let rest = args.get(1..).unwrap_or_default();
    let confirm = !rest.iter().any(|a| a == "--no-confirm");
    let key_id = |c: &mut Client, s: &str| key_item(c, s, |k| !k.starts_with("OpenPGP"));
    match sub {
        "new" => {
            let title = positional(rest, 0, "TITLE");
            let kind = if rest.iter().any(|a| a == "--ecdsa") {
                KeyKind::SshEcdsaP256
            } else {
                KeyKind::SshEd25519
            };
            let mut c = Client::connect();
            let Response::ItemSaved { id } = c.call(Request::GenerateKey {
                title,
                kind,
                confirm,
            }) else {
                die("unexpected response")
            };
            print_public(&mut c, id);
        }
        "import" => {
            let title = positional(rest, 0, "TITLE");
            let file = positional(rest, 1, "FILE");
            let private = Zeroizing::new(
                std::fs::read_to_string(&file).unwrap_or_else(|e| die(format!("{file}: {e}"))),
            );
            let passphrase = if private.contains("BEGIN OPENSSH PRIVATE KEY") && encrypted(&private)
            {
                Some(secret("Key passphrase: "))
            } else {
                None
            };
            let mut c = Client::connect();
            let Response::ItemSaved { id } = c.call(Request::ImportSshKey {
                title,
                private,
                passphrase,
                confirm,
            }) else {
                die("unexpected response")
            };
            print_public(&mut c, id);
            eprintln!("Stored. You can delete {file} once ssh works through the vault.");
        }
        "ls" => {
            let mut notes = QuantumNotes::default();
            for i in items(&mut Client::connect()) {
                if let Some(k) = &i.key {
                    let pq = notes.label(&i);
                    println!("{}  {:<28} {k}{pq}", short(&i.id), i.title);
                }
            }
            notes.print();
        }
        "pub" => {
            let mut c = Client::connect();
            let id = key_id(&mut c, &positional(rest, 0, "ID"));
            print_public(&mut c, id);
        }
        "confirm" => {
            let mut c = Client::connect();
            let id = key_id(&mut c, &positional(rest, 0, "ID"));
            let on = match positional(rest, 1, "on|off").as_str() {
                "on" => true,
                "off" => false,
                _ => die("say on or off"),
            };
            c.call(Request::SetKeyConfirm { id, confirm: on });
            println!(
                "{}",
                if on {
                    "Each use will ask first."
                } else {
                    "Any program running as you can now use this key while the vault is unlocked."
                }
            );
        }
        "export" => {
            let mut c = Client::connect();
            let id = key_id(&mut c, &positional(rest, 0, "ID"));
            eprintln!("Prove an unlock factor again to export a private key.");
            let Response::ExportedKey(k) = c.call(Request::ExportKey {
                id,
                method: method(rest),
            }) else {
                die("unexpected response")
            };
            print!("{}", k.as_str());
        }
        "agent" => {
            let p = local::client_ssh_agent_endpoint().unwrap_or_else(|e| die(e));
            #[cfg(unix)]
            println!("export SSH_AUTH_SOCK={}", p.display());
            #[cfg(windows)]
            println!("$env:SSH_AUTH_SOCK = '{}'", p.display());
        }
        _ => die(format!("unknown ssh command {sub}; see `vault help`")),
    }
}

/// A key item by exact title or ID prefix, among keys whose description
/// passes `kind`.
fn key_item(c: &mut Client, s: &str, kind: impl Fn(&str) -> bool) -> [u8; 16] {
    let keys: Vec<ItemSummary> = items(c)
        .into_iter()
        .filter(|i| i.key.as_deref().is_some_and(&kind))
        .collect();
    let named: Vec<_> = keys.iter().filter(|i| i.title == s).collect();
    match named.len() {
        1 => named[0].id,
        0 => resolve(keys.iter().map(|i| (i.id, ())), s).0,
        _ => die(format!("several keys are titled {s}; use the ID")),
    }
}

/// Arguments of `vault pgp ...`: flags with values, switches, positionals.
struct PgpArgs {
    recipients: Vec<String>,
    certs: Vec<String>,
    sign: Option<String>,
    out: Option<String>,
    binary: bool,
    /// `--classic`: a v4 Ed25519/Curve25519 key instead of a post-quantum one.
    classic: bool,
    confirm: bool,
    pos: Vec<String>,
}

/// The "not quantum-safe" label on listed keys and passkeys, and the line
/// that explains each kind, printed once under the list.
#[derive(Default)]
struct QuantumNotes(Vec<&'static str>);

impl QuantumNotes {
    /// The label to append to `i`'s line, if any.
    fn label(&mut self, i: &ItemSummary) -> String {
        let Some(why) = i.not_quantum_safe() else {
            return String::new();
        };
        if !self.0.contains(&why) {
            self.0.push(why);
        }
        format!("  [{}]", vault_ipc::NOT_QUANTUM_SAFE.to_lowercase())
    }

    /// One line per kind of key listed, to print under the list.
    fn lines(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|why| format!("{}: {why}", vault_ipc::NOT_QUANTUM_SAFE))
            .collect()
    }

    fn print(&self) {
        for line in self.lines() {
            println!("{line}");
        }
    }
}

/// Printed when `vault pgp new --classic` makes a key.
const CLASSIC_PGP_WARNING: &str = "warning: a classic key is not quantum-safe: messages \
     encrypted to this key could be read by a future quantum computer";

fn pgp_args(args: &[String]) -> PgpArgs {
    let mut a = PgpArgs {
        recipients: vec![],
        certs: vec![],
        sign: None,
        out: None,
        binary: false,
        classic: false,
        confirm: true,
        pos: vec![],
    };
    let mut it = args.iter();
    while let Some(x) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .unwrap_or_else(|| die(format!("{x} needs a value")))
        };
        match x.as_str() {
            "-r" => a.recipients.push(val()),
            "-R" => a.certs.push(val()),
            "--sign" => a.sign = Some(val()),
            "-o" => a.out = Some(val()),
            "--binary" => a.binary = true,
            "--classic" => a.classic = true,
            // Post-quantum is the default; still accepted.
            "--pq" => {}
            "--no-confirm" => a.confirm = false,
            // Unlock methods for `export`.
            "--password" | "--fido2" | "--phone" | "--tpm" | "--recovery" => {}
            f if f.starts_with('-') && f.len() > 1 => die(format!("unknown option {f}")),
            _ => a.pos.push(x.clone()),
        }
    }
    a
}

/// A file's bytes, or stdin's for `None` or `-`.
fn read_input(path: Option<&String>) -> Vec<u8> {
    use std::io::Read;
    match path.map(String::as_str) {
        None | Some("-") => {
            let mut v = Vec::new();
            io::stdin().read_to_end(&mut v).unwrap_or_else(|e| die(e));
            v
        }
        Some(p) => std::fs::read(p).unwrap_or_else(|e| die(format!("{p}: {e}"))),
    }
}

fn write_output(path: Option<&String>, bytes: &[u8]) {
    match path {
        None => io::stdout().write_all(bytes).unwrap_or_else(|e| die(e)),
        Some(p) => local::write_private(std::path::Path::new(p), bytes)
            .unwrap_or_else(|e| die(format!("{p}: {e}"))),
    }
}

/// `vault pgp ...`.
fn pgp(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("ls");
    let a = pgp_args(args.get(1..).unwrap_or_default());
    let pos = |n: usize, what: &str| {
        a.pos
            .get(n)
            .cloned()
            .unwrap_or_else(|| die(format!("missing {what}; see `vault help`")))
    };
    let key_id = |c: &mut Client, s: &str| key_item(c, s, |k| k.starts_with("OpenPGP"));
    let mut c = Client::connect();
    match sub {
        "new" => {
            if a.classic {
                eprintln!("{CLASSIC_PGP_WARNING}");
            }
            let Response::ItemSaved { id } = c.call(Request::GeneratePgpKey {
                title: pos(0, "TITLE"),
                user_id: pos(1, "user ID"),
                post_quantum: !a.classic,
                confirm: a.confirm,
            }) else {
                die("unexpected response")
            };
            print_public(&mut c, id);
        }
        "import" => {
            let title = pos(0, "TITLE");
            let key: SecretBytes = Zeroizing::new(read_input(Some(&pos(1, "FILE"))));
            let req = |passphrase| Request::ImportPgpKey {
                title: title.clone(),
                key: key.clone(),
                passphrase,
                confirm: a.confirm,
            };
            let r = match c.try_call(req(None)) {
                Response::Error(m) if m.contains("give its passphrase") => {
                    c.call(req(Some(secret("Key passphrase: "))))
                }
                Response::Error(m) => die(m),
                r => r,
            };
            let Response::ItemSaved { id } = r else {
                die("unexpected response")
            };
            print_public(&mut c, id);
        }
        "ls" => {
            let mut notes = QuantumNotes::default();
            for i in items(&mut c) {
                if let Some(k) = i.key.as_deref().filter(|k| k.starts_with("OpenPGP")) {
                    let pq = notes.label(&i);
                    println!("{}  {:<20} {k}{pq}", short(&i.id), i.title);
                }
            }
            notes.print();
        }
        "pub" => {
            let id = key_id(&mut c, &pos(0, "ID"));
            print_public(&mut c, id);
        }
        "update-prefs" => {
            let id = key_id(&mut c, &pos(0, "ID"));
            let Response::PublicKey(text) = c.call(Request::UpdatePgpPreferences { id }) else {
                die("unexpected response")
            };
            eprintln!(
                "The key states its preferences now. Give the public key below to the people \
                 and programs that have the old one (for Thunderbird: import it again)."
            );
            print!("{text}");
        }
        "confirm" => {
            let id = key_id(&mut c, &pos(0, "ID"));
            let on = match pos(1, "on|off").as_str() {
                "on" => true,
                "off" => false,
                _ => die("say on or off"),
            };
            c.call(Request::SetKeyConfirm { id, confirm: on });
        }
        "export" => {
            let id = key_id(&mut c, &pos(0, "ID"));
            eprintln!("Prove an unlock factor again to export a secret key.");
            let Response::ExportedKey(k) = c.call(Request::ExportKey {
                id,
                method: method(args),
            }) else {
                die("unexpected response")
            };
            eprintln!("This key has no passphrase: keep the output safe.");
            print!("{}", k.as_str());
        }
        "encrypt" => {
            let to_items = a.recipients.iter().map(|r| key_id(&mut c, r)).collect();
            let to_certs = a.certs.iter().map(|p| read_input(Some(p))).collect();
            let sign_with = a.sign.as_ref().map(|s| key_id(&mut c, s));
            let data = Zeroizing::new(read_input(a.pos.first()));
            let Response::Bytes(out) = c.call(Request::PgpEncrypt {
                to_items,
                to_certs,
                data,
                armor: !a.binary,
                sign_with,
            }) else {
                die("unexpected response")
            };
            write_output(a.out.as_ref(), &out);
        }
        "decrypt" => {
            let message = read_input(a.pos.first());
            let Response::Decrypted { plaintext, key } = c.call(Request::PgpDecrypt { message })
            else {
                die("unexpected response")
            };
            eprintln!("Decrypted with \u{201c}{key}\u{201d}.");
            write_output(a.out.as_ref(), &plaintext);
        }
        "sign" => {
            let id = key_id(&mut c, &pos(0, "ID"));
            let data = read_input(a.pos.get(1));
            let Response::Bytes(sig) = c.call(Request::PgpSign {
                id,
                data,
                armor: !a.binary,
                text: false,
            }) else {
                die("unexpected response")
            };
            write_output(a.out.as_ref(), &sig);
        }
        "verify" => {
            let signature = read_input(Some(&pos(0, "SIG")));
            let data = read_input(a.pos.get(1));
            let certs = a.certs.iter().map(|p| read_input(Some(p))).collect();
            let Response::Verified(who) = c.call(Request::PgpVerify {
                data,
                signature,
                certs,
            }) else {
                die("unexpected response")
            };
            println!("Good signature from {who}");
        }
        _ => die(format!("unknown pgp command {sub}; see `vault help`")),
    }
}

fn print_public(c: &mut Client, id: [u8; 16]) {
    let Response::PublicKey(line) = c.call(Request::PublicKey { id }) else {
        die("unexpected response")
    };
    println!("{line}");
}

/// Whether an OpenSSH private key file is passphrase-protected: its cipher
/// name, the first field after the magic, is not "none".
fn encrypted(pem: &str) -> bool {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .concat();
    let Ok(raw) = data_encoding::BASE64.decode(body.trim().as_bytes()) else {
        return false;
    };
    let rest = raw.strip_prefix(b"openssh-key-v1\0").unwrap_or_default();
    let n = rest.get(..4).map_or(0, |b| {
        u32::from_be_bytes(b.try_into().unwrap_or_default()) as usize
    });
    rest.get(4..4 + n).is_some_and(|c| c != b"none")
}

/// `YYYY-MM-DD HH:MM:SS` (UTC) for a Unix time.
fn utc(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod recovery_sheet_tests {
    use super::{normalize_group, pick_two_groups, sheet_groups};
    use vault_core::Error;
    use vault_core::SecureRandom;

    /// A deterministic source: the first byte counts up, the second counts
    /// down, so `pick_two_groups` sees different values each call.
    struct TestRng(std::sync::atomic::AtomicU8);

    impl SecureRandom for TestRng {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
            for (i, b) in buf.iter_mut().enumerate() {
                let v = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                *b = if i == 0 { v } else { v.wrapping_sub(7) };
            }
            Ok(())
        }
    }

    #[test]
    fn groups_split_on_dashes() {
        assert_eq!(
            sheet_groups("ABC123-DEF456-GHI789"),
            ["ABC123", "DEF456", "GHI789"]
        );
    }

    #[test]
    fn typed_group_compares_ignoring_case_and_separators() {
        assert_eq!(normalize_group("abc-123"), "ABC123");
        assert_eq!(normalize_group(" a b c "), "ABC");
        assert_eq!(normalize_group("abc123"), normalize_group("ABC-123"));
    }

    #[test]
    fn picks_two_different_groups() {
        let mut rng = TestRng(std::sync::atomic::AtomicU8::new(0));
        for _ in 0..50 {
            let (i, j) = pick_two_groups(&mut rng, 10).unwrap();
            assert_ne!(i, j);
            assert!(i < 10 && j < 10);
        }
    }
}

#[cfg(test)]
mod utc_tests {
    #[test]
    fn formats_unix_times() {
        assert_eq!(super::utc(0), "1970-01-01 00:00:00");
        assert_eq!(super::utc(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(super::utc(1_794_355_200 + 3_661), "2026-11-11 01:01:01");
    }
}

#[cfg(test)]
mod quantum_notes_tests {
    use super::QuantumNotes;
    use vault_ipc::{ItemKind, ItemSummary};

    fn item(kind: ItemKind, key: Option<&str>) -> ItemSummary {
        ItemSummary {
            id: [0; 16],
            kind,
            title: "t".into(),
            subtitle: String::new(),
            urls: vec![],
            has_totp: false,
            key: key.map(Into::into),
            key_confirm: false,
            reauth: false,
            collection: None,
        }
    }

    #[test]
    fn one_label_per_item_and_one_line_per_kind() {
        let mut n = QuantumNotes::default();
        let ssh = item(ItemKind::Login, Some("ssh-ed25519 SHA256:abc"));
        assert_eq!(n.label(&ssh), "  [not quantum-safe]");
        assert_eq!(n.label(&ssh), "  [not quantum-safe]");
        let pq = item(
            ItemKind::Login,
            Some("OpenPGP V6 MlDsa65Ed25519 0123 Alex <a@example.com>"),
        );
        assert_eq!(n.label(&pq), "");
        let classic = item(
            ItemKind::Login,
            Some("OpenPGP V4 EdDSALegacy 0123 Alex <a@example.com>"),
        );
        assert_eq!(n.label(&classic), "  [not quantum-safe]");
        assert_eq!(
            n.label(&item(ItemKind::Passkey, None)),
            "  [not quantum-safe]"
        );
        assert_eq!(n.label(&item(ItemKind::Login, None)), "");
        let lines = n.lines();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines.iter().all(|l| l.starts_with("Not quantum-safe: ")));
        assert!(lines[0].contains("SSH") && lines[1].contains("classic"));
        assert!(lines[2].contains("WebAuthn"));
    }
}

/// Write the synced activity log with its signatures (activity-log.md 2).
fn export_activity(file: &str, vault_id: &[u8; 16], devices: &[vault_ipc::DeviceLog]) {
    use data_encoding::HEXLOWER;
    let devs: Vec<serde_json::Value> = devices
        .iter()
        .map(|d| {
            serde_json::json!({
                "device_id": d.device_id,
                "status": d.status,
                "key": d.key.as_ref().map(|k| HEXLOWER.encode(k)),
                "segments": d.segments.iter().map(|s| HEXLOWER.encode(s)).collect::<Vec<_>>(),
            })
        })
        .collect();
    let doc = serde_json::json!({
        "format": "secret-vault-activity/1",
        "vault_id": HEXLOWER.encode(vault_id),
        "devices": devs,
    });
    let text = serde_json::to_string_pretty(&doc).unwrap_or_default();
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    if let Err(e) = o.open(file).and_then(|mut f| f.write_all(text.as_bytes())) {
        die(format!("cannot write {file}: {e}"));
    }
}

/// Check an exported log: signatures against the key in the file (a device
/// without a key is reported as unverified), hash chains and gaps. The key
/// comes from the same file, so this shows the file is consistent, not who
/// made it; compare the key's fingerprint with the device list.
fn verify_activity(file: &str) {
    use data_encoding::HEXLOWER;
    use vault_core::actlog::{LogSegment, verify_device_log};
    use vault_core::device::DevicePublic;
    let text =
        std::fs::read_to_string(file).unwrap_or_else(|e| die(format!("cannot read {file}: {e}")));
    let doc: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|_| die("not an activity export"));
    if doc["format"] != "secret-vault-activity/1" {
        die("not an activity export");
    }
    let hex = |v: &serde_json::Value| v.as_str().and_then(|s| HEXLOWER.decode(s.as_bytes()).ok());
    let vault_id: [u8; 16] = hex(&doc["vault_id"])
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| die("bad vault id"));
    let mut bad = false;
    for d in doc["devices"].as_array().into_iter().flatten() {
        let id = d["device_id"].as_u64().unwrap_or(0);
        let segs: Option<Vec<LogSegment>> = d["segments"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| hex(s).and_then(|b| LogSegment::from_record(&b).ok()))
            .collect();
        let key = hex(&d["key"]).and_then(|b| DevicePublic::from_bytes(&b).ok());
        let (Some(segs), Some(key)) = (segs, key) else {
            let ok = d["key"].is_null();
            println!(
                "device {id:016x}: {}",
                if ok {
                    "unverified (no key in the file)"
                } else {
                    "broken (unreadable)"
                }
            );
            bad |= !ok;
            continue;
        };
        let r = verify_device_log(&vault_id, id, segs, &[key]);
        let status = if !r.bad.is_empty() {
            bad = true;
            format!("broken (segments {:?})", r.bad)
        } else if !r.gaps.is_empty() {
            bad = true;
            format!("gap (seq {:?})", r.gaps)
        } else if !r.foreign.is_empty() {
            bad = true;
            format!(
                "unverified (segments {:?} signed by another key), {} entries checked",
                r.foreign,
                r.entries.len()
            )
        } else {
            format!(
                "chain intact, {} entries; signatures match the key in the file, which \
                 is not verified (compare its safety code in `vault devices`)",
                r.entries.len()
            )
        };
        println!("device {id:016x}: {status}");
    }
    if bad {
        std::process::exit(1);
    }
}
